# Zigbee security demo on ESP32

A small smart house built with two ESP32 boards, where we rebuilt the Zigbee 3.0
security (install codes, AES-128 CCM*, frame counters) on top of ESP-NOW, and
then attacked our own network to see the protections work. A web dashboard shows
every frame live.

This was a university project for an IoT / Zigbee security module. We did not use
a Zigbee library. The ESP32 has no Zigbee radio, so we wrote the security logic
ourselves and used the chip's built-in AES.

![topology](docs/images/topology.jpg)

## What it does

- One board is the **HUB**: the coordinator and the Trust Center. It makes the
  keys and decides who joins.
- The other is **LIVING**: an end device with a lamp (LED), a DHT11, a water
  sensor and a buzzer.
- The two talk over an encrypted radio. Every frame has a header, an encrypted
  payload and a 4-byte MIC (the seal).
- A laptop reads the HUB over USB and shows the network, the frames and the
  security events on a web page.
- We run five attacks and watch them fail (except the one that is meant to show
  the weak case).

| Attack | Result |
| --- | --- |
| Listening | frames are encrypted, reads nothing |
| Replay | old counter, dropped |
| Tamper | MIC no longer matches, dropped |
| Rogue join | not registered, refused by the Trust Center |
| Evil twin (fake coordinator) | no network key, invalid MIC, dropped |
| Default key (legacy join) | **succeeds** - the key is public, so the attacker steals it |

The last one is the point of the project: the crypto is strong, but a key that
everyone knows breaks everything. That is what Zigbee 3.0 install codes fix.

## How it works

The full write-up, with diagrams, is in [docs/REPORT.md](docs/REPORT.md). Short
version:

- Install code -> link key with the AES-MMO hash (our value matches the official
  Zigbee test vector).
- Joining takes three messages. The network key is delivered sealed with the link
  key, so it never travels in the open.
- Each frame is sealed with AES-128 CCM* (security level 5, ENC-MIC-32). The
  nonce uses the frame counter, so the same command never looks the same twice.
- Before it obeys, the receiver checks: is it for me, is the MIC valid, is the
  counter new. Only then it acts.

## Repository layout

```
code/
  zb_hub/zb_hub.ino       the HUB (coordinator + Trust Center), with the attacks
  zb_living/zb_living.ino  the LIVING board (lamp, sensors)
dashboards/
  dashboard.html           the main live dashboard
  evil-twin.html           a separate page for the fake-coordinator attack
docs/
  REPORT.md                detailed explanation with diagrams
  images/                  screenshots
```

## Hardware

- 2x ESP32 dev board (we used DevKit V1 style boards)
- LED + 220 ohm resistor (the lamp)
- DHT11 temperature and humidity sensor
- water level sensor
- small buzzer
- LCD 16x2 with I2C, and an RC522 RFID reader on the hub (optional)
- a breadboard and jumper wires

## Run it

### Boards (Arduino IDE)

1. Board: ESP32 Dev Module. Upload speed: 115200.
2. Flash `code/zb_hub/zb_hub.ino` to one board (the HUB).
3. Flash `code/zb_living/zb_living.ino` to the other (LIVING).
4. Power both. LIVING joins the HUB on its own after a few seconds.

Libraries used by the boards: LiquidCrystal I2C, MFRC522, DHT sensor library,
Adafruit Unified Sensor. The AES comes from the ESP32 core (mbedtls), nothing to
install.

### Dashboard (Chrome)

The dashboard uses Web Serial, so it needs Chrome and a page served over
localhost.

```
cd dashboards
python -m http.server 8000
```

Open `http://localhost:8000/dashboard.html` in Chrome and click "Connect to HUB",
then pick the COM port of the HUB. The fake-coordinator page is
`http://localhost:8000/evil-twin.html` (close the other tab first so the port is
free).

The main dashboard, showing an encrypted frame and the security events:

![main dashboard](docs/images/dashboard.jpg)

The fake-coordinator (evil twin) page, after the attack is blocked:

![evil twin dashboard](docs/images/evil-twin.jpg)

## What is real and what is simplified

We want to be honest about the limits:

- The radio is ESP-NOW, not the real 802.15.4 Zigbee radio. The security logic is
  the Zigbee one, the radio layer is not.
- Our third board (the attacker) would not flash, so the attacker runs as a second
  role inside the hub program. It only uses what a real attacker could know (the
  captured frames and the public default key) and never reads the real network
  key. LIVING, which does the rejecting, is a separate board, so the defense is
  real.
- Some parts are simplified compared to the full Zigbee spec, like the key
  transport and keeping counters after a reboot.
- The default key here is a stand-in, not the real published one. There are no
  real secrets in this repo.

## Authors

Khiter Sara Nadjet, Fadla Rekia, Adjeneg Nour Elhouda.

## License

MIT, see [LICENSE](LICENSE).
