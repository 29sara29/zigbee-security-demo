# How the demo works

This is the detailed write-up of the project: the logic, the frames, the keys and
the attacks. We tried to keep it simple and use diagrams.

## 1. What we made

A tiny smart house with two ESP32 boards. One is the hub (the coordinator), the
other is a room with a lamp and sensors. A laptop shows everything live. Then we
attack our own network and watch the protections work.

We did not use a Zigbee library. The ESP32 has no Zigbee radio, so we wrote the
Zigbee security logic ourselves (keys, joining, encryption, counters) and used the
chip's built-in AES. The radio part is done with ESP-NOW, which plays the role of
the real Zigbee radio.

## 2. The setup

![topology](images/topology.jpg)

The house has two rooms. In the hall sits the hub (the coordinator) with the
laptop. The living room has the LIVING board with the lamp, the DHT11, the water
sensor and the buzzer. The attacker listens from outside, on the same radio
channel.

The hub talks to the laptop over USB. The two boards talk to each other over the
radio. The hub also has an LCD, a button and an RFID reader. In a real house those
would be separate Zigbee devices, but we only had two boards, so the hub plays the
coordinator and the control panel at the same time.

## 3. Who plays what (Zigbee 3.0 roles)

Zigbee uses a centralized model: one device, the Trust Center, decides who can
join and holds the keys. We copied that.

| Our board | Zigbee role | What it does |
| --- | --- | --- |
| HUB | Coordinator + Trust Center | starts the network, makes the keys, decides who joins |
| LIVING | End device | joins, gets an address, sends sensor data, obeys commands |
| (simulated) | Attacker | listens to the radio, tries the attacks |

## 4. The frame

Every message is a frame. It has a header anyone can read, then the encrypted
part, then the MIC (the seal).

```
+-------------------------------+-----------+-------------+
| header (19 bytes)             | cipher    | MIC (4)     |
| type, PAN, from, to, counter  | "lamp on" | the seal    |
+-------------------------------+-----------+-------------+
 readable, but protected by MIC   encrypted   proves nobody
                                               changed it
```

In the code the header is a simple struct:

```cpp
struct ZbHdr {         // 19 bytes, sent in clear
  uint8_t  magic;      // 'Z', so we ignore other wifi traffic
  uint8_t  type;       // join, transport key, announce, or data
  uint8_t  key;        // which key seals this frame
  uint16_t pan;        // 0xBEEF, our network id
  uint16_t src, dst;   // from / to short addresses
  uint8_t  ext[6];     // the sender's MAC
  uint32_t ctr;        // frame counter (goes up every time)
};
```

## 5. The keys

Two keys matter.

- Network key: one shared key for the whole network. The hub makes it randomly.
  Every normal message is sealed with it.
- Link key: a key just between the hub and one device. We use it only to deliver
  the network key during joining.

The link key comes from an install code printed on the device. The device and the
hub both turn the install code into the same link key, and the key itself never
travels on the air.

```mermaid
flowchart LR
  IC["install code (16 bytes) + CRC"] --> H["AES-MMO hash"] --> K["link key"]
```

We checked our hash against the official Zigbee test vector and it matches.

## 6. How a device joins

Joining takes three messages.

```mermaid
sequenceDiagram
  participant L as LIVING
  participant A as Attacker
  participant H as HUB (Trust Center)
  L->>H: 1. join request (in clear)
  Note over A: hears it, nothing secret inside
  H->>L: 2. network key, sealed with the link key
  Note over A: captures it, but cannot open it
  L->>H: 3. announce (sealed with the network key)
  Note over A: encrypted, unreadable
```

The network key is never sent in the open. It is wrapped with the link key that
came from the install code.

## 7. The encryption (AES-128 CCM*)

We use AES-128 in CCM* mode, the same as Zigbee security level 5. It hides the
payload and makes the MIC at the same time.

The input that makes every frame different is the nonce. It is built from the
sender address, the frame counter and the security level. Because the counter
changes every time, the same command "lamp on" never looks the same twice.

```
nonce (13 bytes) = sender MAC (6) + 00 00 + frame counter (4) + level (1)
```

Both sides call the chip's mbedtls library:

```cpp
mbedtls_ccm_encrypt_and_tag(... key, nonce, header, payload ...);   // seal
mbedtls_ccm_auth_decrypt   (... key, nonce, header, cipher, tag ...); // open + check
```

## 8. What the receiver checks before it obeys

This is the main protection. Before LIVING does anything, the frame has to pass
these checks, in order.

```mermaid
flowchart LR
  A["frame arrives"] --> B{"for me?"}
  B -- no --> X["drop"]
  B -- yes --> C{"MIC valid?"}
  C -- no --> X
  C -- yes --> D{"counter new?"}
  D -- no --> X
  D -- yes --> E["obey and save the counter"]
```

In the code it is a few `if` lines. If the MIC does not match, `zbOpen` returns an
error. If the counter is not bigger than the last one we accepted, it is a replay.

```cpp
int n = zbOpen(frame, len, netKey, h, plain);
if (n == -2)            // MIC failed  -> drop, send "bad MIC" alert
if (h.ctr <= lastCtr)   // replay      -> drop, send "replay" alert
else                    // ok          -> do it, remember h.ctr
```

When a check fails, LIVING drops the frame and sends an encrypted alert to the
hub. That is how attacks show up on the dashboard.

## 9. The attacks and why they fail

| Attack | What the attacker does | Why it fails |
| --- | --- | --- |
| Listening | captures every frame | frames are encrypted, reads nothing |
| Replay | re-sends an old valid frame | the counter is old, dropped |
| Tamper | changes a byte in a frame | the MIC no longer matches, dropped |
| Rogue join | a new device asks to join | not in the Trust Center table, refused |
| Evil twin | sends a command as the coordinator 0x0000 | no network key, invalid MIC, dropped |

The one case that works is the default key. If LIVING joins the old way, with a
key everyone knows, the attacker opens the key delivery and steals the network
key. After that it can read everything. That is not a weakness of AES. It is a
weakness of key management, and it is exactly what the install code fixes.

### The evil twin in more detail

A fake coordinator can copy the public parts of the network: the PAN id 0xBEEF and
the coordinator address 0x0000. So its frame looks like it comes from the hub. What
it cannot copy is the network key. When it tries to seal the frame, it has to use
the only key it has, the public default key. LIVING checks the seal with the real
network key, the two do not match, and the frame is thrown away. A fake coordinator
can make noise on the channel, but it cannot control a device.

In the hub code this is one small function. It builds a fresh command as 0x0000 and
seals it with the wrong key:

```cpp
// EVIL TWIN: forge a coordinator command without the network key
uint8_t p[2] = {C_LAMP, 1};                 // "lamp on" as if from 0x0000
int n = zbBuild(f, T_DATA, K_NWK, ZB_HUB, ZB_LIVING, DEFAULT_LINK_KEY, p, 2);
zbSendRaw(f, n);                             // LIVING will reject it (bad MIC)
```

## 10. The attacker and the hub share one board

We planned a third board as the attacker, but it would not flash on our laptop. So
we put the attacker as a second role inside the hub program. It is important to say
how we kept them separate.

They are separate by what each part is allowed to know. The attacker functions only
use things a real attacker could have: the frames it captured, the public default
key, and a key it manages to steal during a bad join. The attacker code never reads
the variable that holds the real network key, even though it is in the same memory.
That is why the evil twin fails for real: it genuinely does not have the secret, so
it cannot make a valid seal.

They also only share the radio, which is fair, because a real attacker is on the
same channel anyway. They do not run at the same time. The board runs one loop that
checks the radio, the buttons and the serial port in turn, very fast, so it looks
like it happens at once but it is one thing at a time. The attacker only acts when
we trigger it.

## 11. The dashboard

The dashboard is a web page in Chrome. It reads the hub over USB with Web Serial.
The hub prints lines that start with `@` followed by a small JSON object, and the
page turns them into the map, the frame table and the event log. There is a second
page, the evil twin dashboard, that shows only the fake coordinator attack.

![main dashboard](images/dashboard.jpg)

![evil twin dashboard](images/evil-twin.jpg)

## 12. Conclusion

The cryptography in Zigbee is strong, and in our demo every active attack is blocked
by the counter, the MIC and the Trust Center. The only successful attack comes from
using a key that everyone knows. So the security does not really depend on AES being
unbreakable. It depends on how the keys are made and shared, and that is what Zigbee
3.0 install codes are for.
