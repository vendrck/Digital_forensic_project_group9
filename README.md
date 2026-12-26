# IoT Forensics: Smart Home Case Study

Network Forensics course project (HUST IT4450E). A small smart home is built in Docker,
a burglary-style intrusion is staged in it, and the incident is then investigated across
three evidence zones (network, hub, device). The plan is in `PLAN.md`; the design
documents are under `docs/`.

## One-command demonstration

With Docker (Compose v2) and a `testbed/.env` in place (see below):

```
scripts/demo.sh
```

This resets the lab, brings up the testbed, stages the incident (sealing a ground-truth
timeline), acquires evidence in RFC 3227 order of volatility (building a sealed
chain-of-custody manifest), verifies the package and runs a tamper demo, analyses every
zone (MQTT, Home Assistant recorder DB, Suricata, Zeek), builds a unified timeline,
reconstructs the incident blind, scores the reconstruction against the sealed ground
truth, and writes `analysis-out/report.html`. Suricata and Zeek run as Docker images, so
no host install is needed. `scripts/demo.sh --no-reset` reuses a running lab.

A full run scores **precision, recall and F1 of 1.00** and **owner-vs-attacker
attribution 7/7**, the result reported in Chapter 6. The scan event (G1) is reconstructed
only from Suricata's SYN-scan alerts, so if the Suricata step is skipped (for example, the
image cannot be pulled) recall drops to 6/7 (about 0.86) while precision stays 1.00.

## Setup

```
cd testbed
cp .env.example .env          # then edit it (see the variables below)
```

`testbed/.env` must define (weak passwords are deliberate; they are the attack surface):

```
TZ=Asia/Ho_Chi_Minh
HA_OWNER_USER=owner
HA_OWNER_PASS=<choose one>
LOCK_MQTT_USER=frontdoor
LOCK_MQTT_PASS=lock1234
HA_MQTT_USER=homeassistant
HA_MQTT_PASS=homeassistant
DEV_MQTT_USER=sensors        # shared account for motion/camera/plug/thermostat
DEV_MQTT_PASS=sensors2024
```

`scripts/demo.sh` and `scripts/acquire.sh` read these from `testbed/.env` automatically.

## Running the testbed by hand

```
cd testbed
./setup.sh                    # builds the Mosquitto password file + runtime dirs
docker compose up -d --build  # broker, hub, 5 devices, attacker, fabric capture
python3 ../scripts/ha_bootstrap.py   # first run: onboards HA, adds the MQTT integration
```

Everything sits on the isolated `172.28.0.0/24` bridge (`iot0`); only Home Assistant's UI
is published, on `127.0.0.1:8123`. The fabric capture runs in the host network namespace
and sniffs `iot0`, so it sees every inter-container flow, all MQTT **and** the attacker's
scan.

| Host | IP | Role |
|---|---|---|
| mosquitto | .10 | MQTT broker (plain 1883, weak auth, insecure on purpose) |
| homeassistant | .20 | hub: recorder DB, logs, auth |
| door-lock | .31 | lock (own account) |
| motion / camera / plug / thermostat | .32–.35 | devices (shared `sensors` account) |
| attacker | .66 | toolbox (nmap, mosquitto-clients, tcpdump); idle until the incident |

Stop: `docker compose down`. Full reset is handled by `scripts/demo.sh` (reset is on by
default).

## The incident and the investigation

Staged by `scripts/incident.py` and recorded in a sealed `evidence/case/ground-truth.json`:

| Event | Actor | Action |
|---|---|---|
| G0 | owner | unlock via the HA UI/API (authenticated; the control event) |
| G1 | attacker | nmap SYN scan of the subnet |
| G2 | attacker | brute-force the broker (bad credentials refused, then a good one) |
| G3/G4 | attacker | disable the motion sensor and the camera |
| G5 | attacker | unlock the front door directly through the broker |
| G6 | attacker | clear retained MQTT messages (cover tracks) |

The investigation distinguishes the owner's unlock (G0) from the attacker's (G5) by
network origin (owner via .20, attacker via .66). See `docs/05` for the evidence-ledger
and blind-scoring methodology.

## Scripts

```
scripts/
  incident.py          stage the incident; emit + seal ground-truth.json
  acquire.sh           collect evidence in volatility order; build the sealed manifest
  ledger.py            manifest + hashes.sha256 + chain of custody (init/add/checkout/seal)
  verify.py            verify the package against the manifest; --demo-tamper for the byte-flip demo
  ha_bootstrap.py      headless HA onboarding + MQTT integration
  demo.sh              one-command end-to-end run
  analysis/
    mqtt_extract.py    pcap -> mqtt_events.csv (CONNECT credentials, PUBLISH topics)
    ha_timeline.py     recorder DB -> ha_states.csv (incl. context_user_id)
    run_suricata.sh / suricata/scan-detect.rules   scan + MQTT CONNECT detection
    run_zeek.sh        connection logs
    build_timeline.py  merge all sources -> unified timeline.csv (UTC)
    reconstruct.py     timeline -> reconstructed.json (blind event claims + evidence locators)
    score.py           reconstructed vs sealed ground truth -> score.json (P/R/F1, attribution)
    make_report.py     manifest + timeline + score -> report.html
```

## Evidence package (`evidence/case/`)

`manifest.json` (sealed, `evidence-ledger-v1`) is the source of truth; `hashes.sha256`
lets any examiner run `sha256sum -c` with no scripts. Items E1 (network capture),
E2 (ARP/topology), E3a (retained snapshot), E3b (broker log), E4a (HA log),
E4b (recorder DB + auth), E5a–e (device logs), E5f (container fs export).

```
python3 scripts/verify.py --manifest evidence/case/manifest.json
(cd evidence/case && sha256sum -c hashes.sha256)
```

## Phase 1 checkpoint package

The frozen, hashed Phase 1 evidence is under `evidence/phase1/` with its own
`hashes.sha256`; the checkpoint documents are `docs/01`–`docs/03`.

## Security notes

- The broker is **insecure on purpose** (no TLS, weak passwords). That is the attack
  surface for the staged incident. Never publish port 1883 or bridge this to a real network.
- Real credentials live only in `testbed/.env`, which is git-ignored. Code reads them from
  the environment; nothing is hardcoded.
- The evidence package is not safe to publish as-is: Home Assistant onboarding
  (`POST /api/onboarding/users`) crosses the `iot0` bridge, so the capture (E1) holds
  `HA_OWNER_PASS` in cleartext. Use a throwaway owner password for any run whose package
  you intend to share; redacting afterwards would break the sealed hashes.
- On SELinux hosts (e.g. Fedora), `scripts/demo.sh` runs its helper containers with
  `--security-opt label=disable` so they can read the bind-mounted repo; the compose
  services relabel their own volumes with `:Z`.
- Pcaps and some logs are written by containers as root; analyse the sealed working copies
  (`scripts/ledger.py checkout`), never the live capture.

## Layout

```
docs/        plan docs, design docs (03 case study, 05 ledger+scoring, 06 citations)
testbed/     docker-compose.yml, broker/HA config, device simulators, attacker, capture
scripts/     incident, acquisition, verification, and the analysis/ pipeline
evidence/    phase1/ (frozen checkpoint) and case/ (the current run, sealed)
analysis-out/ derived analysis artefacts and report.html (git-ignored)
```
