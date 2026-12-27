#!/usr/bin/env bash
# One-command end-to-end demonstration of the smart-home IoT forensics case study:
#   reset -> bring up the testbed -> stage the incident (sealed ground truth) ->
#   acquire evidence in volatility order (sealed manifest) -> verify + tamper demo ->
#   analyse (MQTT, HA recorder DB, Suricata, Zeek) -> unified timeline ->
#   blind reconstruction -> score against ground truth -> HTML report.
#
# Credentials come from testbed/.env (see testbed/.env.example). Suricata and Zeek run
# as Docker images, so no host install is needed. Nothing leaves the isolated lab.
#
# Usage: scripts/demo.sh [--no-reset]   (--no-reset reuses the running testbed/evidence)
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
COMPOSE=(docker compose -f testbed/docker-compose.yml)
URL="http://127.0.0.1:8123"
RESET=1
[[ "${1:-}" == "--no-reset" ]] && RESET=0

say() { printf '\n\033[1;36m== %s ==\033[0m\n' "$*"; }

# --- credentials ---
if [[ -f testbed/.env ]]; then set -a; source testbed/.env; set +a; fi
for v in TZ HA_OWNER_USER HA_OWNER_PASS LOCK_MQTT_USER LOCK_MQTT_PASS \
         HA_MQTT_USER HA_MQTT_PASS DEV_MQTT_USER DEV_MQTT_PASS; do
  [[ -n "${!v:-}" ]] || { echo "missing $v (set it in testbed/.env)"; exit 1; }
done

if (( RESET )); then
  say "Reset"
  "${COMPOSE[@]}" down -v >/dev/null 2>&1 || true
  rm -rf analysis-out work evidence/case
  # Several artefacts (pcaps, HA .storage, broker data, device state) are written by
  # containers as root, so clean them from inside a throwaway root container.
  # label=disable lets it reach the repo on SELinux hosts (see the Suricata note below).
  docker run --rm --security-opt label=disable -v "$ROOT:/w" alpine:3.20 sh -c '
    rm -rf /w/evidence/pcap
    find /w/testbed/homeassistant/config -mindepth 1 -maxdepth 1 \
         ! -name configuration.yaml -exec rm -rf {} + 2>/dev/null || true
    rm -rf /w/testbed/devices/*/state /w/testbed/mosquitto/data /w/testbed/mosquitto/log
  ' || true
fi
mkdir -p analysis-out evidence/case

say "Build password file and bring up the testbed"
( cd testbed && ./setup.sh )
"${COMPOSE[@]}" up -d --build

say "Onboard Home Assistant"
./scripts/ha_bootstrap.py --url "$URL"

say "Wait for MQTT discovery (lock entity)"
for i in $(seq 1 40); do
  if ./scripts/_wait_lock.py "$URL" "$HA_OWNER_USER" "$HA_OWNER_PASS" 2>/dev/null; then
    echo "lock entity present"; break
  fi
  sleep 2
  [[ $i -eq 40 ]] && { echo "lock entity never appeared"; exit 1; }
done

say "Stage the incident (emits + seals ground truth)"
./scripts/incident.py --url "$URL"

say "Seal ground truth"
echo "sealed hash: evidence/case/ground-truth.json.sha256"
if [[ "${SEAL_GIT:-0}" == "1" ]]; then
  # Committing timestamps the seal in git history (docs/05 1.9). Opt-in.
  git add -f evidence/case/ground-truth.json evidence/case/ground-truth.json.sha256 2>/dev/null || true
  git commit -q -m "seal ground truth $(date -u +%Y%m%dT%H%M%SZ)" 2>/dev/null \
    && echo "committed to git" || echo "(git commit skipped)"
else
  echo "(set SEAL_GIT=1 to also commit the seal into git history)"
fi

say "Acquire evidence in RFC 3227 volatility order"
./scripts/acquire.sh --collector "acq-lead (demo)"

say "Verify the evidence package"
./scripts/verify.py --manifest evidence/case/manifest.json

say "Tamper demonstration (one-byte flip on a throwaway copy)"
./scripts/verify.py --manifest evidence/case/manifest.json --demo-tamper E1

say "Check out working copies"
for item in E1 E3b E4b E4b-shm E4b-wal E5a E5b E5c E5d E5e; do
  ./scripts/ledger.py checkout --manifest evidence/case/manifest.json --id "$item"
done
# SQLite expects the WAL and SHM next to the main DB file.
cp work/E4b-wal/home-assistant_v2.db-wal work/E4b/
cp work/E4b-shm/home-assistant_v2.db-shm work/E4b/

say "Analyse: MQTT (network)"
./scripts/analysis/mqtt_extract.py work/E1/capture.pcap --out-dir analysis-out

say "Analyse: Home Assistant recorder DB (hub)"
./scripts/analysis/ha_timeline.py work/E4b/home-assistant_v2.db --out-dir analysis-out

# label=disable: on SELinux hosts (e.g. Fedora) a container cannot read bind-mounted
# files whose label it is not allowed (and :z cannot relabel FAT/exFAT or similar mounts).
# The mounts are read-only inputs, so dropping label confinement here is low risk.
# --runmode single: the SYN-scan rule uses a threshold (20 SYNs/10 s per source), and
# with multiple worker threads the threshold count races, so the scan alert could land
# at a later, unrelated SYN or not at all. One thread makes the alert deterministic.
say "Analyse: Suricata (scan + MQTT CONNECT detection, via Docker)"
docker run --rm --security-opt label=disable \
  -v "$ROOT/work/E1:/pcap:ro" \
  -v "$ROOT/scripts/analysis/suricata:/rules:ro" \
  -v "$ROOT/analysis-out:/out" \
  jasonish/suricata:latest \
  --runmode single -r /pcap/capture.pcap -S /rules/scan-detect.rules -l /out -k none \
  --set app-layer.protocols.mqtt.enabled=yes >/dev/null 2>&1 \
  && echo "suricata: eve.json + fast.log written" \
  || echo "(suricata step skipped)"

say "Analyse: Zeek (connection logs, via Docker; best-effort)"
docker run --rm --security-opt label=disable -w /out \
  -v "$ROOT/work/E1:/pcap:ro" -v "$ROOT/analysis-out:/out" \
  zeek/zeek:latest zeek -C -r /pcap/capture.pcap >/dev/null 2>&1 \
  && echo "zeek: logs written" || echo "(zeek step skipped)"

say "Build the unified timeline"
EVE=(); [[ -f analysis-out/eve.json ]] && EVE=(--eve analysis-out/eve.json)
FAST=(); [[ -f analysis-out/fast.log ]] && FAST=(--fast analysis-out/fast.log)
./scripts/analysis/build_timeline.py --out-dir analysis-out \
  --mqtt analysis-out/mqtt_events.csv --ha analysis-out/ha_states.csv \
  --device "work/E5?/*-events.log" --broker work/E3b/mosquitto.log \
  "${EVE[@]}" "${FAST[@]}"

say "Blind reconstruction"
./scripts/analysis/reconstruct.py --timeline analysis-out/timeline.csv \
  --out analysis-out/reconstructed.json

say "Score the reconstruction against the sealed ground truth"
./scripts/analysis/score.py --reconstructed analysis-out/reconstructed.json \
  --ground-truth evidence/case/ground-truth.json --out analysis-out/score.json

say "Generate the HTML report"
./scripts/analysis/make_report.py evidence/case/manifest.json --out-dir analysis-out

say "Done"
echo "Evidence package : evidence/case/   (manifest.json, hashes.sha256, sealed)"
echo "Ground truth     : evidence/case/ground-truth.json (sealed)"
echo "Analysis outputs : analysis-out/    (timeline.csv, reconstructed.json, score.json)"
echo "Report           : analysis-out/report.html"
echo
echo "Open the report with:  xdg-open analysis-out/report.html"
