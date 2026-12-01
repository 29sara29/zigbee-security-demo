// zb_living.ino  -  the LIVING room board. this is a normal Zigbee end device.
// board: ESP32 dev module (MAC 08:B6:1F:B8:51:F8)
// wiring: lamp LED on D26 (through a 220 ohm resistor), DHT11 on D4,
//         water sensor on D34, buzzer on D25.
// short BOOT press = rejoin with the install code. long press = rejoin the old way (default key).
// the ZB COMMON block below is the same one used in the hub.

#include <WiFi.h>
#include <esp_wifi.h>
#include <esp_now.h>
#include <esp_arduino_version.h>
#include "mbedtls/ccm.h"
#include "mbedtls/aes.h"

#define ZB_CHANNEL  1 // Wi-Fi / ESP-NOW channel used by everyone
#define ZB_PAN      0xBEEF // PAN ID (network identifier)
#define ZB_HUB      0x0000 // short address of the coordinator / Trust Center
#define ZB_LIVING   0x796F // short address given to the LIVING board
#define ZB_NOADDR   0xFFFF // "no address yet"
#define ZB_MIC_LEN  4 // MIC-32
#define ZB_SEC_LVL  5 // ENC-MIC-32

// frame types
#define T_JOIN_REQ  1 // device -> hub   (not encrypted, like association)
#define T_TRANSPORT 2 // hub -> device   (network key, encrypted with LINK key)
#define T_ANNOUNCE  3 // device -> hub   (encrypted with NETWORK key)
#define T_DATA      4 // both ways       (encrypted with NETWORK key)
// key used
#define K_NONE 0
#define K_LINK 1
#define K_NWK  2
// commands inside DATA
#define C_LAMP   0x01 // hub -> living : [state]
#define C_BEEP   0x02 // hub -> living : [1 granted | 2 denied]
#define C_REPORT 0x10 // living -> hub : [temp][hum][waterLo][waterHi][alarm][lamp]
#define C_ALERT  0x20 // living -> hub : [1 replay | 2 bad MIC][ctr x4]
// join modes
#define JOIN_INSTALL 0 // link key from install code  (secure, Zigbee 3.0)
#define JOIN_LEGACY  1 // public default link key     (old Zigbee, weak)

#pragma pack(push, 1)
struct ZbHdr { // 19 bytes, sent in clear, protected by the MIC
  uint8_t  magic; // 'Z'
  uint8_t  type; // T_xxx
  uint8_t  key; // K_xxx
  uint16_t pan;
  uint16_t src;
  uint16_t dst;
  uint8_t  ext[6]; // source extended address (the board MAC)
  uint32_t ctr; // frame counter
};
#pragma pack(pop)
struct ZbRx { int len; uint8_t d[250]; }; // one received radio frame
#define ZB_HDR_LEN ((int)sizeof(ZbHdr))

// Demo stand-in for the public "default Trust Center link key" (NOT the real one)
static const uint8_t DEFAULT_LINK_KEY[16] =
  {'D','E','M','O','-','D','E','F','A','U','L','T','-','K','E','Y'};
static const uint8_t ZB_BCAST[6] = {0xFF,0xFF,0xFF,0xFF,0xFF,0xFF};

static uint8_t  zbMyMac[6];
static uint32_t zbCtr = 1; // my outgoing frame counter

// small helpers
static String zbHex(const uint8_t* d, int n, const char* sep) {
  String s; char b[3];
  for (int i = 0; i < n; i++) {
    sprintf(b, "%02X", d[i]); s += b;
    if (i < n - 1) s += sep;
  }
  return s;
}
static String zbMacStr(const uint8_t* m) { return zbHex(m, 6, ":"); }

// CRC-16/X-25 (the CRC appended to a Zigbee install code)
static uint16_t zbCrc16(const uint8_t* d, int n) {
  uint16_t crc = 0xFFFF;
  for (int i = 0; i < n; i++) {
    crc ^= d[i];
    for (int b = 0; b < 8; b++) crc = (crc & 1) ? (crc >> 1) ^ 0x8408 : (crc >> 1);
  }
  return crc ^ 0xFFFF;
}

// AES-MMO hash (Zigbee spec, Matyas-Meyer-Oseas), for inputs < 8 kB
static void zbMmo(const uint8_t* msg, int len, uint8_t out[16]) {
  uint8_t buf[64]; // enough for our 18-byte input
  int total = ((len + 1 + 2 + 15) / 16) * 16; // pad to full blocks
  memset(buf, 0, sizeof(buf));
  memcpy(buf, msg, len);
  buf[len] = 0x80; // the '1' bit
  uint16_t bits = (uint16_t)(len * 8);
  buf[total - 2] = bits >> 8; // bit length, big-endian
  buf[total - 1] = bits & 0xFF;
  uint8_t h[16] = {0}, e[16];
  mbedtls_aes_context a;
  for (int off = 0; off < total; off += 16) {
    mbedtls_aes_init(&a);
    mbedtls_aes_setkey_enc(&a, h, 128); // key = previous hash
    mbedtls_aes_crypt_ecb(&a, MBEDTLS_AES_ENCRYPT, buf + off, e);
    mbedtls_aes_free(&a);
    for (int i = 0; i < 16; i++) h[i] = e[i] ^ buf[off + i];
  }
  memcpy(out, h, 16);
}

// install code (16 bytes) + CRC -> link key  (exactly like Zigbee 3.0)
static void zbLinkKeyFromInstallCode(const uint8_t ic[16], uint8_t key[16]) {
  uint8_t full[18];
  memcpy(full, ic, 16);
  uint16_t crc = zbCrc16(ic, 16);
  full[16] = crc & 0xFF; // CRC little-endian
  full[17] = crc >> 8;
  zbMmo(full, 18, key);
}

// 13-byte CCM* nonce = ext address (8) + frame counter (4) + security control (1)
static void zbNonce(const ZbHdr& h, uint8_t n[13]) {
  memset(n, 0, 13);
  memcpy(n, h.ext, 6); // bytes 6..7 stay 0 (MAC is 6 bytes)
  n[8]  = h.ctr & 0xFF;  n[9]  = (h.ctr >> 8) & 0xFF;
  n[10] = (h.ctr >> 16) & 0xFF; n[11] = (h.ctr >> 24) & 0xFF;
  n[12] = ZB_SEC_LVL | (h.key << 3);
}

static bool zbCcm(bool enc, const uint8_t key[16], const uint8_t nonce[13],
                  const uint8_t* aad, int aadLen, const uint8_t* in, int n,
                  uint8_t* out, uint8_t* tag) {
  mbedtls_ccm_context c;
  mbedtls_ccm_init(&c);
  int r = mbedtls_ccm_setkey(&c, MBEDTLS_CIPHER_ID_AES, key, 128);
  if (r == 0) {
    if (enc) r = mbedtls_ccm_encrypt_and_tag(&c, n, nonce, 13, aad, aadLen, in, out, tag, ZB_MIC_LEN);
    else     r = mbedtls_ccm_auth_decrypt  (&c, n, nonce, 13, aad, aadLen, in, out, tag, ZB_MIC_LEN);
  }
  mbedtls_ccm_free(&c);
  return r == 0;
}

// Build a frame. keyBytes = nullptr when key == K_NONE. Returns total length.
static int zbBuild(uint8_t* out, uint8_t type, uint8_t key, uint16_t src, uint16_t dst,
                   const uint8_t* keyBytes, const uint8_t* payload, int plen) {
  ZbHdr h;
  h.magic = 'Z'; h.type = type; h.key = key;
  h.pan = ZB_PAN; h.src = src; h.dst = dst;
  memcpy(h.ext, zbMyMac, 6);
  h.ctr = zbCtr++;
  memcpy(out, &h, ZB_HDR_LEN);
  if (key == K_NONE) {
    memcpy(out + ZB_HDR_LEN, payload, plen);
    return ZB_HDR_LEN + plen;
  }
  uint8_t nonce[13];
  zbNonce(h, nonce);
  zbCcm(true, keyBytes, nonce, out, ZB_HDR_LEN, payload, plen,
        out + ZB_HDR_LEN, out + ZB_HDR_LEN + plen);
  return ZB_HDR_LEN + plen + ZB_MIC_LEN;
}

// Open a frame. Returns payload length, or -1 = bad frame, -2 = MIC failed.
static int zbOpen(const uint8_t* f, int len, const uint8_t* keyBytes, ZbHdr& h, uint8_t* plain) {
  if (len < ZB_HDR_LEN || f[0] != 'Z') return -1;
  memcpy(&h, f, ZB_HDR_LEN);
  if (h.key == K_NONE) {
    memcpy(plain, f + ZB_HDR_LEN, len - ZB_HDR_LEN);
    return len - ZB_HDR_LEN;
  }
  int n = len - ZB_HDR_LEN - ZB_MIC_LEN;
  if (n <= 0) return -1;
  uint8_t nonce[13];
  zbNonce(h, nonce);
  uint8_t tag[ZB_MIC_LEN];
  memcpy(tag, f + ZB_HDR_LEN + n, ZB_MIC_LEN);
  if (!zbCcm(false, keyBytes, nonce, f, ZB_HDR_LEN, f + ZB_HDR_LEN, n, plain, tag)) return -2;
  return n;
}

// Human-readable meaning of a decrypted payload (for LCD / dashboard / spy)
static String zbDescribe(uint8_t type, const uint8_t* p, int n) {
  if (type == T_ANNOUNCE) return "ANNOUNCE (device online)";
  if (type == T_TRANSPORT) return "TRANSPORT KEY (network key)";
  if (type == T_JOIN_REQ) return String("JOIN REQUEST (") + (n > 0 && p[0] == JOIN_LEGACY ? "default key)" : "install code)");
  if (n < 1) return "?";
  char b[80];
  switch (p[0]) {
    case C_LAMP:   return String("LAMP -> ") + (n > 1 && p[1] ? "ON" : "OFF");
    case C_BEEP:   return String("DOOR BEEP ") + (n > 1 && p[1] == 1 ? "granted" : "denied");
    case C_REPORT:
      if (n < 7) return "REPORT ?";
      if ((int8_t)p[1] == -127) snprintf(b, sizeof b, "REPORT temp=-- hum=-- water=%u lamp=%s%s",
                                         p[3] | (p[4] << 8), p[6] ? "ON" : "OFF", p[5] ? " ALARM" : "");
      else snprintf(b, sizeof b, "REPORT temp=%dC hum=%u%% water=%u lamp=%s%s", (int8_t)p[1], p[2],
                    p[3] | (p[4] << 8), p[6] ? "ON" : "OFF", p[5] ? " ALARM" : "");
      return String(b);
    case C_ALERT:  return String("ALERT ") + (n > 1 && p[1] == 1 ? "replay" : "bad MIC");
  }
  return "DATA ?";
}

// radio (ESP-NOW broadcast = our 802.15.4 "air")
static QueueHandle_t zbQ = nullptr;

#if ESP_ARDUINO_VERSION_MAJOR >= 3
static void zbOnRecv(const esp_now_recv_info_t* info, const uint8_t* d, int len) {
#else
static void zbOnRecv(const uint8_t* mac, const uint8_t* d, int len) {
#endif
  if (len <= 0 || len > 250 || zbQ == nullptr) return;
  ZbRx r;
  r.len = len;
  memcpy(r.d, d, len);
  xQueueSend(zbQ, &r, 0);
}

static bool zbRadioBegin() {
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  delay(100);
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_channel(ZB_CHANNEL, WIFI_SECOND_CHAN_NONE);
  esp_wifi_set_promiscuous(false);
  esp_wifi_get_mac(WIFI_IF_STA, zbMyMac);
  zbQ = xQueueCreate(12, sizeof(ZbRx));
  if (esp_now_init() != ESP_OK) return false;
  esp_now_register_recv_cb(zbOnRecv);
  esp_now_peer_info_t p;
  memset(&p, 0, sizeof(p));
  memcpy(p.peer_addr, ZB_BCAST, 6);
  p.channel = ZB_CHANNEL;
  p.ifidx = WIFI_IF_STA;
  p.encrypt = false;
  return esp_now_add_peer(&p) == ESP_OK;
}

static void zbSendRaw(const uint8_t* d, int len) { esp_now_send(ZB_BCAST, d, len); }

static bool zbPoll(ZbRx& r) { return zbQ && xQueueReceive(zbQ, &r, 0) == pdTRUE; }
// ======================= end of ZB COMMON ===========================

#include <DHT.h>

// printed on this device's label -> also registered on the HUB (Trust Center)
static const uint8_t MY_INSTALL_CODE[16] = {
  0x3B, 0x7A, 0x91, 0xC4, 0xE2, 0x58, 0x0D, 0xF6, 0x14, 0x9E, 0x6A, 0x27, 0xD0, 0x85, 0x4C, 0xB3};

#define PIN_LAMP    26
#define PIN_BUZZ    25
#define PIN_DHT     4
#define PIN_WATER   34
#define PIN_BOOT    0
#define PIN_STATUS  2 // on-board blue LED: blinks while joining, ON when joined
#define USE_WATER   true // set to false if the water sensor is not connected
#define WATER_LIMIT 1500 // analog value (0..4095) above which = water detected

DHT dht(PIN_DHT, DHT11);

uint8_t  linkKey[16], netKey[16];
bool     joined = false;
uint8_t  joinMode = JOIN_INSTALL;
uint16_t myShort = ZB_NOADDR;
uint32_t lastHubCtr = 0;

bool     lampOn = false, alarmOn = false;
int8_t   temp = -127;
uint8_t  hum = 0;
uint16_t water = 0;

void buzz(int freq, int ms) { tone(PIN_BUZZ, freq, ms); }

void sendJoinReq() {
  uint8_t p[1] = {joinMode}, f[64];
  int len = zbBuild(f, T_JOIN_REQ, K_NONE, ZB_NOADDR, ZB_HUB, nullptr, p, 1);
  zbSendRaw(f, len);
  Serial.println(String("-> JOIN request (") + (joinMode == JOIN_LEGACY ? "default key" : "install code") + ")");
}

void sendSecure(uint8_t type, const uint8_t* p, int n) {
  if (!joined && type != T_ANNOUNCE) return;
  uint8_t f[96];
  int len = zbBuild(f, type, K_NWK, myShort, ZB_HUB, netKey, p, n);
  zbSendRaw(f, len);
}

void sendReport() {
  uint8_t p[7] = {C_REPORT, (uint8_t)temp, hum, (uint8_t)(water & 0xFF), (uint8_t)(water >> 8),
                  (uint8_t)alarmOn, (uint8_t)lampOn};
  sendSecure(T_DATA, p, 7);
  Serial.println("-> " + zbDescribe(T_DATA, p, 7));
}

void sendAlert(uint8_t kind, uint32_t ctr) {
  uint8_t p[6] = {C_ALERT, kind, (uint8_t)ctr, (uint8_t)(ctr >> 8), (uint8_t)(ctr >> 16), (uint8_t)(ctr >> 24)};
  sendSecure(T_DATA, p, 6);
}

void setLamp(bool on) {
  lampOn = on;
  digitalWrite(PIN_LAMP, on ? HIGH : LOW);
}

void startJoin(uint8_t mode) {
  joined = false;
  joinMode = mode;
  myShort = ZB_NOADDR;
  Serial.println(mode == JOIN_LEGACY ? "== Rejoin with DEFAULT key (legacy) ==" : "== Join with INSTALL CODE ==");
  sendJoinReq();
}

void handleFrame(const uint8_t* f, int len) {
  if (len < ZB_HDR_LEN || f[0] != 'Z') return;
  ZbHdr h; uint8_t p[240];
  memcpy(&h, f, ZB_HDR_LEN);
  if (h.pan != ZB_PAN || h.src != ZB_HUB) return;

  // network key delivery (only while joining)
  if (h.type == T_TRANSPORT && !joined) {
    const uint8_t* k = (joinMode == JOIN_LEGACY) ? DEFAULT_LINK_KEY : linkKey;
    int n = zbOpen(f, len, k, h, p);
    if (n < 19) return; // not for me / wrong key
    memcpy(netKey, p, 16);
    myShort = p[16] | (p[17] << 8);
    lastHubCtr = h.ctr;
    joined = true;
    Serial.printf("<- TRANSPORT KEY ok: short 0x%04X, network key #%u\n", myShort, p[18]);
    uint8_t a[1] = {1};
    sendSecure(T_ANNOUNCE, a, 1);
    delay(30);
    sendReport();
    return;
  }

  // secured commands
  if (h.type != T_DATA || !joined || h.dst != myShort || h.key != K_NWK) return;
  int n = zbOpen(f, len, netKey, h, p);
  if (n == -2) {
    Serial.println("!! MIC failed -> command dropped");
    sendAlert(2, h.ctr);
    return;
  }
  if (n < 1) return;
  if (h.ctr <= lastHubCtr) {
    Serial.printf("!! REPLAY blocked (ctr %lu <= %lu)\n", (unsigned long)h.ctr, (unsigned long)lastHubCtr);
    sendAlert(1, h.ctr);
    return;
  }
  lastHubCtr = h.ctr;
  Serial.println("<- " + zbDescribe(T_DATA, p, n));
  if (p[0] == C_LAMP && n >= 2) {
    setLamp(p[1] != 0);
    sendReport();
  } else if (p[0] == C_BEEP && n >= 2) {
    if (p[1] == 1) { buzz(2500, 120); delay(200); buzz(2500, 120); } // granted: 2 short beeps
    else           { buzz(600, 700); } // denied: 1 long low beep
  }
}

void readSensors() {
  static uint32_t lastDht = 0, lastWater = 0;
  static int wetCount = 0, dryCount = 0;
  if (millis() - lastDht > 2500) {
    lastDht = millis();
    float t = dht.readTemperature(), hu = dht.readHumidity();
    if (isnan(t) || isnan(hu)) temp = -127;
    else { temp = (int8_t)lroundf(t); hum = (uint8_t)lroundf(hu); }
  }
  if (USE_WATER && millis() - lastWater > 400) {
    lastWater = millis();
    water = analogRead(PIN_WATER);
    if (water > WATER_LIMIT) { wetCount++; dryCount = 0; } else { dryCount++; wetCount = 0; }
    bool before = alarmOn;
    if (!alarmOn && wetCount >= 2) alarmOn = true;
    if (alarmOn && dryCount >= 3) alarmOn = false;
    if (alarmOn != before) {
      Serial.println(alarmOn ? "!! WATER detected" : "Water gone");
      if (!alarmOn) noTone(PIN_BUZZ);
      sendReport();
    }
  }
}

void setup() {
  Serial.begin(115200);
  delay(300);
  pinMode(PIN_LAMP, OUTPUT);
  pinMode(PIN_STATUS, OUTPUT);
  pinMode(PIN_BOOT, INPUT_PULLUP);
  setLamp(false);
  dht.begin();
  analogReadResolution(12);

  zbLinkKeyFromInstallCode(MY_INSTALL_CODE, linkKey);
  bool ok = zbRadioBegin();
  Serial.println();
  Serial.println("=== ZIGBEE END DEVICE: LIVING ROOM ===");
  Serial.println("MAC   " + zbMacStr(zbMyMac) + (ok ? "  radio OK" : "  radio FAIL"));
  uint16_t crc = zbCrc16(MY_INSTALL_CODE, 16);
  Serial.printf("Install code %s + CRC %02X%02X\n", zbHex(MY_INSTALL_CODE, 16, "").c_str(), crc & 0xFF, crc >> 8);
  Serial.println("Link key     " + zbHex(linkKey, 16, ""));
  buzz(2000, 80);
  startJoin(JOIN_INSTALL);
}

void loop() {
  static uint32_t lastJoin = 0, lastReport = 0, lastBlink = 0, lastAlarmBeep = 0, bootDown = 0;
  static bool bootWas = false, blinkState = false;

  ZbRx r;
  while (zbPoll(r)) handleFrame(r.d, r.len);

  // BOOT: short = secure rejoin, long = legacy rejoin
  bool b = digitalRead(PIN_BOOT) == LOW;
  if (b && !bootWas) bootDown = millis();
  if (!b && bootWas && millis() - bootDown > 40) {
    startJoin(millis() - bootDown > 1500 ? JOIN_LEGACY : JOIN_INSTALL);
    lastJoin = millis();
  }
  bootWas = b;

  if (!joined) {
    if (millis() - lastJoin > 2000) { lastJoin = millis(); sendJoinReq(); }
    if (millis() - lastBlink > 250) { lastBlink = millis(); blinkState = !blinkState; digitalWrite(PIN_STATUS, blinkState); }
  } else {
    digitalWrite(PIN_STATUS, HIGH);
  }

  readSensors();
  if (joined && millis() - lastReport > 5000) { lastReport = millis(); sendReport(); }
  if (alarmOn && millis() - lastAlarmBeep > 500) { lastAlarmBeep = millis(); buzz(3000, 250); }
}
