# Case Study Design — Burglary Assisted by a Compromised Smart Home

*Checkpoint 1, 2026-11-16. One-page design; details in PLAN.md section 4.*

## Testbed

Everything runs in Docker on one host, on an isolated bridge network `172.28.0.0/24`. Only Home Assistant's UI is reachable, and only from `127.0.0.1`. The broker is deliberately weak (plain MQTT on 1883, no TLS, short passwords), as many consumer setups are.

```
                       ┌───────────────────────── iotnet 172.28.0.0/24 ─────────────────────────┐
                       │                                                                        │
  investigator ──────► │  Home Assistant 172.28.0.20  ◄──── MQTT ────►  Mosquitto 172.28.0.10   │
  127.0.0.1:8123       │  (hub: recorder DB, logs)                      (broker: log, retained) │
                       │                                                   ▲       ▲            │
                       │   capture (tcpdump, shares broker netns) ─────────┘       │            │
                       │                                                           │ MQTT       │
                       │   door-lock .31   motion .32*  camera .33*  plug .34*  thermostat .35* │
                       │                                                                        │
                       │   attacker .66*                ESP32 (Tasmota/ESPHome, real)*          │
                       └────────────────────────────────────────────────────────────────────────┘
                         * added in Phase 2; the capture moves to a gateway container then.
```

## Incident scenario

| Step | Attacker action | Expected traces |
|---|---|---|
| 1 | Joins the home network and scans it (`nmap`) | SYN scan in pcap; Suricata alerts; new MAC/IP in DHCP/ARP |
| 2 | Sniffs the lock's MQTT CONNECT (cleartext) or brute-forces the broker | Username/password in pcap; failed CONNACKs in broker log |
| 3 | Disables motion sensor and camera, then publishes `UNLOCK` to `home/frontdoor_lock/set` | PUBLISH from attacker IP; lock state change in HA recorder DB; device event log |
| 4 | Covers tracks: clears retained messages (empty retained publish), deletes a log | Zero-length retained PUBLISH in pcap; gaps vs. other sources |

**Investigation questions:** what happened and when; from which host (IP, MAC, MQTT client ID); how access was obtained; which claims are supported by more than one evidence source; what the cover-up removed and what survived.

## Evidence plan (order of volatility, RFC 3227)

| # | Zone | Evidence item | Method / tool | Status |
|---|---|---|---|---|
| E1 | Network | Full packet capture at broker/gateway | tcpdump → pcap | **Working (Phase 1)** |
| E2 | Network | DHCP leases, ARP table, router logs | Export from gateway | Phase 2 |
| E3 | Hub | Mosquitto log, retained messages | Log file copy; `mosquitto_sub -t '#' -v` | **Working (Phase 1)** |
| E4 | Hub | Home Assistant `home-assistant_v2.db`, `home-assistant.log`, `.storage/auth` | Copy of the config volume | **Working (Phase 1)** |
| E5 | Device | Simulated device event log and container filesystem | `docker export` / volume copy | **Working (Phase 1)** |
| E6 | Device | ESP32 flash image | `esptool.py read_flash` over UART | When board arrives |
| E7 | Mobile | Companion-app databases and cache | Android emulator, `adb pull` | Optional |

Each item: SHA-256 at collection, entry in `evidence/hashes.sha256`, chain-of-custody form (who, when, how, where stored).

**Process model:** NIST SP 800-86 phases (collection → examination → analysis → reporting), applied per zone; results merged into a single timeline.

## Roles (to fill in at the team meeting)

| Role | Member |
|---|---|
| Theory lead (surveys, frameworks) | |
| Testbed and scenario builder | |
| Acquisition and analysis lead | |
| Report and slides editor | |
