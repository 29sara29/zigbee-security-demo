// zb_hub.ino  -  the HUB. it is our Zigbee coordinator and also the Trust Center.
// board: ESP32 dev module (this one's MAC is 20:9B:A9:89:69:6C)
// wiring: LCD on D21/D22 (power from VIN), RC522 reader on D5/D18/D23/D19/D4 (3V3),
//         push button on D15. the BOOT button opens joining for a bit.
// serial is 115200. it also prints lines starting with @ for the web dashboard.
// the ZB COMMON block below is shared with the living sketch (keys, AES, frame stuff).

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

#include <Wire.h>
#include <SPI.h>
#include <MFRC522.h>
#include <LiquidCrystal_I2C.h>
#include <Preferences.h>

// devices this Trust Center knows (install code = printed on the device)
static const uint8_t LIVING_MAC[6] = {0x08, 0xB6, 0x1F, 0xB8, 0x51, 0xF8};
static const uint8_t LIVING_INSTALL_CODE[16] = {
  0x3B, 0x7A, 0x91, 0xC4, 0xE2, 0x58, 0x0D, 0xF6, 0x14, 0x9E, 0x6A, 0x27, 0xD0, 0x85, 0x4C, 0xB3};
#define ALLOW_LEGACY_JOIN true // accept old-style joins with the public default key (for the demo)

// pins
#define PIN_BTN   15
#define PIN_BOOT  0
#define RFID_SS   5
#define RFID_RST  4

LiquidCrystal_I2C* lcd = nullptr;
MFRC522 rfid(RFID_SS, RFID_RST);
Preferences prefs;
bool rfidOk = false;

// network state
uint8_t  netKey[16]; // network key (rotated at each join)
uint8_t  keySeq = 0;
uint8_t  livingLinkKey[16]; // derived from LIVING's install code
bool     livingJoined = false;
bool     livingLegacy = false;
uint32_t livingLastCtr = 0; // last accepted frame counter from LIVING
uint32_t lastJoinMs = 0;
uint32_t permitUntil = 0; // joining allowed until this millis()

// house state
int8_t   temp = -127;  uint8_t hum = 0;  uint16_t water = 0;
bool     alarmOn = false, lampOn = false;
uint32_t lastReportMs = 0;
String   masterUid = "";

// LCD
String   lcdMsg = "";  uint32_t lcdMsgUntil = 0;
String   shown0 = "", shown1 = "";

void showMsg(const String& m, uint32_t ms) { lcdMsg = m; lcdMsgUntil = millis() + ms; }

void lcdRow(int row, String s, String& shown) {
  while (s.length() < 16) s += ' ';
  s = s.substring(0, 16);
  if (s == shown || lcd == nullptr) return;
  lcd->setCursor(0, row); lcd->print(s); shown = s;
}

void lcdUpdate() {
  char b[20], t[5], h[5];
  if (temp == -127) { strcpy(t, "--"); strcpy(h, "--"); }
  else { snprintf(t, sizeof t, "%d", temp); snprintf(h, sizeof h, "%u", hum); }
  if (alarmOn) strcpy(b, "!!WATER ALARM!!");
  else snprintf(b, sizeof b, "Lamp:%-3s %sC %s%%", lampOn ? "ON" : "OFF", t, h);
  lcdRow(0, b, shown0);
  String l1;
  if (millis() < lcdMsgUntil) l1 = lcdMsg;
  else if (livingJoined) l1 = livingLegacy ? "Net OK (legacy)" : "Net OK  secure";
  else if (millis() < permitUntil) l1 = "Join open " + String((permitUntil - millis()) / 1000) + "s";
  else l1 = "Waiting LIVING";
  lcdRow(1, l1, shown1);
}

// dashboard JSON
String jsonSafe(String s) { s.replace("\"", "'"); s.replace("\\", "/"); return s; }

void jsonFrame(const char* dir, const ZbHdr& h, const uint8_t* raw, int len, const String& plain, const char* status) {
  Serial.printf("@{\"t\":\"frame\",\"dir\":\"%s\",\"type\":%u,\"key\":%u,\"src\":\"0x%04X\",\"dst\":\"0x%04X\","
                "\"ctr\":%lu,\"hex\":\"%s\",\"plain\":\"%s\",\"st\":\"%s\"}\n",
                dir, h.type, h.key, h.src, h.dst, (unsigned long)h.ctr,
                zbHex(raw, len, "").c_str(), jsonSafe(plain).c_str(), status);
}
void jsonEvent(const char* t, const String& msg) {
  Serial.printf("@{\"t\":\"%s\",\"msg\":\"%s\"}\n", t, jsonSafe(msg).c_str());
}
void jsonState() {
  Serial.printf("@{\"t\":\"state\",\"joined\":%d,\"legacy\":%d,\"temp\":%d,\"hum\":%u,\"water\":%u,"
                "\"alarm\":%d,\"lamp\":%d,\"permit\":%lu,\"keyseq\":%u,\"key\":\"%s\"}\n",
                livingJoined, livingLegacy, temp, hum, water, alarmOn, lampOn,
                (unsigned long)(millis() < permitUntil ? (permitUntil - millis()) / 1000 : 0),
                keySeq, zbHex(netKey, 4, "").c_str());
}

// SIMULATED ATTACKER (we have only 2 working boards)
// Runs the same algorithm as a real sniffer on every frame that goes over the air:
// it only uses the bytes it captured + the PUBLIC default key. It never reads the
// hub's own keys. Attacks are injected from the hub radio; LIVING does the real checks.
#define SIM_ATTACKER true
uint8_t vsKey[16];  bool vsHave = false;
uint8_t vsCap[250]; int vsCapLen = 0; // last captured hub->LIVING command

void vsSpy(const String& m) { Serial.println("[attacker] " + m); jsonEvent("spy", m); }

void vsSee(const uint8_t* f, int len) {
  if (!SIM_ATTACKER || len < ZB_HDR_LEN || f[0] != 'Z') return;
  ZbHdr h; uint8_t p[240];
  memcpy(&h, f, ZB_HDR_LEN);
  String hx = zbHex(f + ZB_HDR_LEN, min(8, len - ZB_HDR_LEN), " ") + "...";
  if (h.type == T_JOIN_REQ) {
    vsSpy("Sniffed JOIN request from " + zbMacStr(h.ext) + (len > ZB_HDR_LEN && f[ZB_HDR_LEN] == JOIN_LEGACY ? " (legacy: default key!)" : " (install code)"));
    return;
  }
  if (h.type == T_TRANSPORT) {
    int n = zbOpen(f, len, DEFAULT_LINK_KEY, h, p);
    if (n >= 16) { memcpy(vsKey, p, 16); vsHave = true; vsSpy("TRANSPORT KEY decrypted with the PUBLIC default key -> NETWORK KEY STOLEN: " + zbHex(vsKey, 16, "")); }
    else { vsHave = false; vsSpy("Captured TRANSPORT KEY " + hx + " but it is protected by an install-code key -> cannot read it"); }
    return;
  }
  if (h.type != T_DATA && h.type != T_ANNOUNCE) return;
  if (h.src == ZB_HUB && h.type == T_DATA) { memcpy(vsCap, f, len); vsCapLen = len; }
  if (vsHave) {
    int n = zbOpen(f, len, vsKey, h, p);
    if (n > 0) { vsSpy("READ 0x" + String(h.src, HEX) + "->0x" + String(h.dst, HEX) + ": " + zbDescribe(h.type, p, n)); return; }
  }
  vsSpy("Captured ENCRYPTED frame 0x" + String(h.src, HEX) + "->0x" + String(h.dst, HEX) + " ctr=" + String(h.ctr) + " : " + hx + " (unreadable)");
}

void handleFrame(const uint8_t* f, int len); // defined below

void vsAttack(char k) {
  uint8_t f[250];
  if (k == 'G') { // rogue join from a device with no install code
    static const uint8_t evil[6] = {0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01};
    uint8_t p[1] = {JOIN_INSTALL};
    int n = zbBuild(f, T_JOIN_REQ, K_NONE, ZB_NOADDR, ZB_HUB, nullptr, p, 1);
    memcpy(f + 9, evil, 6); // ext address field of the header
    vsSpy("ATTACK 3: ROGUE JOIN - unknown device DE:AD:BE:EF:00:01 asks to join");
    handleFrame(f, n);
    return;
  }
  if (k == 'E') { // EVIL TWIN: forge a coordinator command without the network key
    uint8_t p[2] = {C_LAMP, 1}; // "LAMP ON" as if it came from the coordinator 0x0000
    int n = zbBuild(f, T_DATA, K_NWK, ZB_HUB, ZB_LIVING, DEFAULT_LINK_KEY, p, 2); // sealed with the PUBLIC default key (NOT the network key)
    vsSpy("ATTACK 4: EVIL TWIN - sending LAMP ON as coordinator 0x0000, sealed with the public default key (I have no network key)");
    zbSendRaw(f, n);
    return;
  }
  if (vsCapLen == 0) { vsSpy("Nothing captured yet - press the lamp button first"); return; }
  int len = vsCapLen;
  memcpy(f, vsCap, len);
  ZbHdr h; memcpy(&h, f, ZB_HDR_LEN);
  if (k == 'P') vsSpy("ATTACK 1: REPLAY - re-sending the captured command unchanged (ctr=" + String(h.ctr) + ")");
  else {
    h.ctr += 1000; memcpy(f, &h, ZB_HDR_LEN);
    f[ZB_HDR_LEN] ^= 0x01;
    vsSpy("ATTACK 2: TAMPER - flipped 1 encrypted bit, ctr set to " + String(h.ctr));
  }
  zbSendRaw(f, len);
}

void newNetKey() { for (int i = 0; i < 16; i++) netKey[i] = (uint8_t)random(256); } // hardware RNG

// sending
void sendCmd(uint8_t cmd, uint8_t arg) {
  if (!livingJoined) { showMsg("LIVING offline", 4000); jsonEvent("warn", "LIVING is not joined"); return; }
  uint8_t p[2] = {cmd, arg}, f[64];
  int len = zbBuild(f, T_DATA, K_NWK, ZB_HUB, ZB_LIVING, netKey, p, 2);
  zbSendRaw(f, len);
  vsSee(f, len);
  ZbHdr h; memcpy(&h, f, ZB_HDR_LEN);
  String d = zbDescribe(T_DATA, p, 2);
  Serial.println("TX " + d);
  jsonFrame("tx", h, f, len, d, "ok");
}

void openJoin(uint32_t secs) {
  permitUntil = millis() + secs * 1000;
  showMsg("Join open " + String(secs) + "s", 2000);
  Serial.printf("Joining open for %lu s\n", (unsigned long)secs);
  jsonEvent("info", "Permit joining opened for " + String(secs) + " s");
}

// receiving
void handleJoin(const ZbHdr& h, const uint8_t* p, int n) {
  uint8_t mode = (n > 0) ? p[0] : JOIN_INSTALL;
  String who = zbMacStr(h.ext);
  Serial.println("JOIN request from " + who + (mode == JOIN_LEGACY ? " (default key)" : " (install code)"));
  if (memcmp(h.ext, LIVING_MAC, 6) != 0) {
    jsonEvent("attack", "ROGUE JOIN refused: " + who + " has no install code registered on the Trust Center");
    showMsg("ROGUE JOIN DENY!", 5000);
    return;
  }
  if (millis() > permitUntil) {
    jsonEvent("refused", "Join from LIVING refused: joining is closed (press HUB BOOT)");
    showMsg("Join closed:BOOT", 4000);
    return;
  }
  if (mode == JOIN_LEGACY && !ALLOW_LEGACY_JOIN) {
    jsonEvent("refused", "Legacy (default key) join refused");
    return;
  }
  // rotate the network key, unless this is a retry of the same join
  if (millis() - lastJoinMs > 5000 || livingLegacy != (mode == JOIN_LEGACY) || lastJoinMs == 0) {
    newNetKey();
    keySeq++;
  }
  lastJoinMs = millis();
  livingLegacy = (mode == JOIN_LEGACY);
  livingJoined = false;
  livingLastCtr = 0;
  uint8_t pl[19];
  memcpy(pl, netKey, 16);
  pl[16] = ZB_LIVING & 0xFF; pl[17] = ZB_LIVING >> 8; pl[18] = keySeq;
  uint8_t f[64];
  const uint8_t* lk = livingLegacy ? DEFAULT_LINK_KEY : livingLinkKey;
  int len = zbBuild(f, T_TRANSPORT, K_LINK, ZB_HUB, ZB_LIVING, lk, pl, sizeof pl);
  zbSendRaw(f, len);
  vsSee(f, len);
  ZbHdr th; memcpy(&th, f, ZB_HDR_LEN);
  jsonFrame("tx", th, f, len, String("TRANSPORT KEY #") + keySeq + (livingLegacy ? " under DEFAULT key" : " under install-code key"), "ok");
  if (livingLegacy) jsonEvent("warn", "LEGACY join: network key sent encrypted with the PUBLIC default link key!");
  else              jsonEvent("info", "Network key sent encrypted with LIVING's install-code link key " + zbHex(livingLinkKey, 4, "") + "...");
  showMsg(livingLegacy ? "Key->LIVING WEAK" : "Key->LIVING safe", 4000);
}

void handleSecured(const uint8_t* f, int len) {
  ZbHdr h; uint8_t p[240];
  memcpy(&h, f, ZB_HDR_LEN);
  if (h.key != K_NWK || h.dst != ZB_HUB) return;
  if (h.src != ZB_LIVING) {
    jsonEvent("attack", "Frame from unknown short address 0x" + String(h.src, HEX) + " dropped");
    return;
  }
  int n = zbOpen(f, len, netKey, h, p);
  if (n == -2) {
    jsonFrame("rx", h, f, len, "?", "mic");
    jsonEvent("attack", "MIC CHECK FAILED (ctr " + String(h.ctr) + "): frame was modified or forged -> dropped");
    showMsg("MIC FAILED!", 5000);
    Serial.println("!! MIC failed -> frame dropped");
    return;
  }
  if (n < 0) return;
  if (h.ctr <= livingLastCtr) {
    jsonFrame("rx", h, f, len, zbDescribe(h.type, p, n), "replay");
    jsonEvent("attack", "REPLAY BLOCKED: counter " + String(h.ctr) + " <= last accepted " + String(livingLastCtr));
    showMsg("REPLAY BLOCKED!", 5000);
    Serial.println("!! Replay blocked");
    return;
  }
  livingLastCtr = h.ctr;
  String d = zbDescribe(h.type, p, n);
  Serial.println("RX " + d);
  jsonFrame("rx", h, f, len, d, "ok");

  if (h.type == T_ANNOUNCE) {
    livingJoined = true;
    lastReportMs = millis();
    jsonEvent(livingLegacy ? "warn" : "ok", String("LIVING joined (0x796F) using ") +
              (livingLegacy ? "the DEFAULT key - insecure!" : "its install code - secure"));
    showMsg("LIVING joined", 4000);
  } else if (h.type == T_DATA && n >= 1) {
    if (p[0] == C_REPORT && n >= 7) {
      temp = (int8_t)p[1]; hum = p[2]; water = p[3] | (p[4] << 8);
      bool a = p[5]; lampOn = p[6];
      if (a && !alarmOn) jsonEvent("alarm", "WATER DETECTED in the living room!");
      alarmOn = a;
      lastReportMs = millis();
      jsonState();
    } else if (p[0] == C_ALERT && n >= 6) {
      uint32_t c = p[2] | (p[3] << 8) | (p[4] << 16) | ((uint32_t)p[5] << 24);
      if (p[1] == 1) { jsonEvent("attack", "LIVING blocked a REPLAYED command (counter " + String(c) + " already used)"); showMsg("REPLAY BLOCKED!", 5000); }
      else           { jsonEvent("attack", "LIVING dropped a command with a BAD MIC (modified/forged, ctr " + String(c) + ")"); showMsg("MIC FAILED!", 5000); }
    }
  }
}

void handleFrame(const uint8_t* f, int len) {
  if (len >= 2 && f[0] == 'S') { // demo: attacker's screen, relayed to the dashboard
    String m;
    for (int i = 1; i < len; i++) m += (char)f[i];
    Serial.println("[attacker] " + m);
    jsonEvent("spy", m);
    return;
  }
  if (len < ZB_HDR_LEN || f[0] != 'Z') return;
  ZbHdr h; memcpy(&h, f, ZB_HDR_LEN);
  if (h.pan != ZB_PAN || h.src == ZB_HUB) return;
  if (memcmp(h.ext, zbMyMac, 6) != 0) vsSee(f, len);
  if (h.type == T_JOIN_REQ) {
    uint8_t p[64]; int n = zbOpen(f, len, nullptr, h, p);
    jsonFrame("rx", h, f, len, zbDescribe(T_JOIN_REQ, p, n), "ok");
    handleJoin(h, p, n);
  } else if (h.type == T_ANNOUNCE || h.type == T_DATA) {
    handleSecured(f, len);
  }
}

// RFID door
void checkCard() {
  static uint32_t lastScan = 0;
  static String lastUid = "";
  if (!rfidOk || millis() - lastScan < 150) return;
  lastScan = millis();
  if (!rfid.PICC_IsNewCardPresent() || !rfid.PICC_ReadCardSerial()) return;
  String uid = zbHex(rfid.uid.uidByte, rfid.uid.size, ":");
  rfid.PICC_HaltA();
  rfid.PCD_StopCrypto1();
  static uint32_t lastSame = 0;
  if (uid == lastUid && millis() - lastSame < 2000) return;
  lastUid = uid; lastSame = millis();
  Serial.println("Card " + uid);
  if (masterUid == "") {
    masterUid = uid;
    prefs.putString("master", uid);
    jsonEvent("info", "Card " + uid + " registered as the door key");
    showMsg("Card saved: KEY", 4000);
    return;
  }
  bool ok = (uid == masterUid);
  Serial.printf("@{\"t\":\"door\",\"uid\":\"%s\",\"ok\":%d}\n", uid.c_str(), ok);
  showMsg(ok ? "Door: GRANTED" : "Door: DENIED", 4000);
  sendCmd(C_BEEP, ok ? 1 : 2);
}

// buttons
bool pressed(int pin, bool& last, uint32_t& t) { // falling edge with debounce
  bool now = digitalRead(pin) == LOW;
  bool edge = false;
  if (now != last && millis() - t > 40) { t = millis(); if (now) edge = true; last = now; }
  return edge;
}

void setup() {
  Serial.begin(115200);
  delay(300);
  pinMode(PIN_BTN, INPUT_PULLUP);
  pinMode(PIN_BOOT, INPUT_PULLUP);

  // LCD (auto-detect address 0x27 / 0x3F)
  Wire.begin(21, 22);
  for (uint8_t a = 0x20; a < 0x40; a++) {
    Wire.beginTransmission(a);
    if (Wire.endTransmission() == 0) { lcd = new LiquidCrystal_I2C(a, 16, 2); break; }
  }
  if (lcd) { lcd->init(); lcd->backlight(); lcd->clear(); lcd->print("Zigbee Hub boot"); }

  // RFID
  SPI.begin(18, 19, 23, RFID_SS);
  rfid.PCD_Init();
  byte v = rfid.PCD_ReadRegister(MFRC522::VersionReg);
  rfidOk = (v != 0x00 && v != 0xFF);
  prefs.begin("zbhub", false);
  masterUid = prefs.getString("master", "");

  // keys
  zbLinkKeyFromInstallCode(LIVING_INSTALL_CODE, livingLinkKey);
  newNetKey();

  bool radioOk = zbRadioBegin();
  Serial.println();
  Serial.println("=== ZIGBEE HUB (Trust Center) ===");
  Serial.println("MAC   " + zbMacStr(zbMyMac));
  Serial.printf("Radio %s | LCD %s | RFID %s (0x%02X)\n", radioOk ? "OK" : "FAIL", lcd ? "OK" : "missing",
                rfidOk ? "OK" : "missing", v);
  Serial.println("LIVING install code " + zbHex(LIVING_INSTALL_CODE, 16, "") + " -> link key " + zbHex(livingLinkKey, 16, ""));
  Serial.printf("@{\"t\":\"boot\",\"mac\":\"%s\",\"radio\":%d,\"lcd\":%d,\"rfid\":%d,\"door\":\"%s\"}\n",
                zbMacStr(zbMyMac).c_str(), radioOk, lcd != nullptr, rfidOk, masterUid.c_str());
  jsonEvent("info", "Trust Center: LIVING install code registered, link key = AES-MMO(code+CRC) = " + zbHex(livingLinkKey, 4, "") + "...");
  if (lcd) {
    lcd->setCursor(0, 1);
    lcd->print(String("R:") + (radioOk ? "ok " : "NO ") + "RFID:" + (rfidOk ? "ok " : "NO "));
    delay(1500);
  }
  openJoin(120); // allow LIVING to join after power-up
}

void loop() {
  static bool lb = false, lboot = false;
  static uint32_t tb = 0, tboot = 0, lastLcd = 0, lastState = 0;

  ZbRx r;
  while (zbPoll(r)) handleFrame(r.d, r.len);

  if (pressed(PIN_BTN, lb, tb)) sendCmd(C_LAMP, lampOn ? 0 : 1);
  if (pressed(PIN_BOOT, lboot, tboot)) openJoin(60);
  checkCard();

  while (Serial.available()) { // commands from the dashboard
    char c = Serial.read();
    if (c == 'L') sendCmd(C_LAMP, lampOn ? 0 : 1);
    if (c == 'J') openJoin(60);
    if (c == 'P' || c == 'T' || c == 'G' || c == 'E') vsAttack(c);
    if (c == 'R') { masterUid = ""; prefs.putString("master", ""); jsonEvent("info", "Door key cleared: next card scanned becomes the key"); showMsg("Scan new key", 4000); }
  }

  if (livingJoined && lastReportMs && millis() - lastReportMs > 20000) {
    livingJoined = false;
    jsonEvent("warn", "LIVING silent for 20 s -> marked offline");
  }
  if (millis() - lastLcd > 300) { lastLcd = millis(); lcdUpdate(); }
  if (millis() - lastState > 3000) { lastState = millis(); jsonState(); }
}
