# IoT Forensics — Smart Home Case Study

Network Forensics course project. The plan is in `PLAN.md`.

## Checkpoint 1 package (Phase 1, due ~2026-11-22)

| Deliverable | File | Status |
|---|---|---|
| Report outline (2–3 bullets per section) | `docs/01-report-outline.md` | Done |
| Reading list | `docs/02-reading-list.md` | Done. Citations still need checking; Zotero group still to set up |
| One-page case study design (diagram, scenario, evidence table) | `docs/03-case-study-design.md` | Done; roles table is blank until the team meets |
| Captured MQTT traffic with a device message and cleartext credentials | `evidence/phase1/mqtt-summary.txt`, `evidence/phase1/connect-packet-detail.txt` | Done; **a Wireshark screenshot still needs taking** (see below) |
| Hashed evidence from three zones (network, hub, device) | `evidence/phase1/hashes.sha256` | Done (goes beyond Phase 1) |

Still to do by hand: Wireshark screenshot, split roles, order the ESP32, read the Stoyanova and Yaqoob surveys, set up Zotero.

### Taking the Wireshark screenshot
```
wireshark evidence/phase1/E1-broker-capture-*.pcap
```
Display filter `mqtt.msgtype == 1 && ip.src == 172.28.0.31`, expand *MQ Telemetry Transport → Connect Command* so that *User Name: frontdoor* and *Password: lock1234* are visible. For a second shot, use filter `mqtt.topic == "home/frontdoor_lock/set"` to show the UNLOCK command.

## Running the testbed

Requires Docker with Compose v2. Everything stays on the isolated `172.28.0.0/24` bridge; only HA's UI is published, on `127.0.0.1:8123`.

```
cd testbed
cp .env.example .env          # edit it: set HA_OWNER_PASS (and TZ if you want)
./setup.sh                    # creates the Mosquitto password file
docker compose up -d --build
python3 ../scripts/ha_bootstrap.py   # first run only: creates the HA owner account, adds MQTT
```
`ha_bootstrap.py` reads its credentials from the environment, so export the `.env` values first (`set -a; source .env; set +a`) or onboard by hand in the browser.

Send a test command (it acts as a client on the lab network, so the capture sees it):
```
docker run --rm --network iot-forensics_iotnet eclipse-mosquitto:2.0.20 \
  mosquitto_pub -h 172.28.0.10 -u homeassistant -P homeassistant -t home/frontdoor_lock/set -m UNLOCK
```

Summarise a capture: `scripts/mqtt_summary.sh evidence/pcap/<file>.pcap`

Stop: `docker compose down` (keeps data). Full reset: also delete `testbed/homeassistant/config/` except `configuration.yaml`, plus `testbed/mosquitto/{data,log}` and `evidence/pcap`.

## Layout
```
docs/                 checkpoint documents
testbed/              docker-compose.yml, broker config, HA config, device simulators
  devices/door_lock/  simulated MQTT lock (discovery, state, commands, local event log)
  capture/            tcpdump container sharing the broker's network namespace
scripts/              ha_bootstrap.py (headless onboarding), mqtt_summary.sh (tshark report)
evidence/pcap/        rolling live capture (hourly files)
evidence/phase1/      frozen, hashed checkpoint evidence
```

## Security notes
- The broker is **insecure on purpose** (no TLS, weak passwords in `.env.example`). That is the attack surface for the staged incident. Never publish port 1883 or connect the lab network to a real one.
- Real credentials are not hardcoded; they live in `testbed/.env`, which should stay out of version control.
- Pcaps in `evidence/pcap/` are owned by root (written by tcpdump) but world-readable; analyse frozen copies, never the live file.
