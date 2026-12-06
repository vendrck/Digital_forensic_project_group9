#!/usr/bin/env bash
# Collect evidence from the running testbed in RFC 3227 order of volatility and
# record every item in a sealed chain-of-custody manifest (docs/05 Part 1).
#
# Affects: reads the running containers (docker cp / docker exec) and writes files
# under evidence/case/ plus evidence/case/manifest.json and hashes.sha256. Makes no
# network calls except mosquitto_sub to the lab broker. Run AFTER scripts/incident.py.
#
# Credentials (for the retained-message snapshot) come from testbed/.env, exactly
# like setup.sh. Usage: scripts/acquire.sh [--collector NAME]
set -euo pipefail
cd "$(dirname "$0")/.."              # project root

COLLECTOR="acq-lead"
[[ "${1:-}" == "--collector" ]] && COLLECTOR="${2:?}"
HOST_LABEL="analyst-workstation (docker host)"

CASE_DIR="evidence/case"
MANIFEST="$CASE_DIR/manifest.json"
LEDGER=(python3 scripts/ledger.py)

# Load broker credentials for the retained snapshot.
if [[ -f testbed/.env ]]; then set -a; source testbed/.env; set +a; fi
: "${HA_MQTT_USER:?set broker creds in testbed/.env}" "${HA_MQTT_PASS:?}"

NET="iot-forensics_iotnet"
BROKER="172.28.0.10"
RUN_ID="$(python3 -c 'import json,sys; print(json.load(open("evidence/case/ground-truth.json")).get("run_id","")) ' 2>/dev/null || echo "")"
GIT_SHA="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"

mkdir -p "$CASE_DIR"/{E1,E2,E3a,E3b,E4a,E4b,E5}
ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }

echo "== Initialise manifest =="
"${LEDGER[@]}" init --manifest "$MANIFEST" --case-id "SH-2026-001" \
  --run-id "$RUN_ID" --git-commit "$GIT_SHA"

add() { "${LEDGER[@]}" add --manifest "$MANIFEST" --collector "$COLLECTOR" --host "$HOST_LABEL" "$@"; }

echo "== Tier 1: live / volatile =="
# E1 — network capture. Stop the running span cleanly, then seal the newest pcap.
TCPDUMP_VER="$(docker exec capture tcpdump --version 2>&1 | head -1 || echo tcpdump)"
T0="$(ts)"
docker kill -s INT capture >/dev/null 2>&1 || true   # close the current pcap cleanly
sleep 1
NEWEST_PCAP="$(ls -t evidence/pcap/fabric-*.pcap 2>/dev/null | head -1 || true)"
[[ -n "$NEWEST_PCAP" ]] || { echo "no pcap found in evidence/pcap/"; exit 1; }
cp -p "$NEWEST_PCAP" "$CASE_DIR/E1/capture.pcap"
add --id E1 --zone network --tier 1 \
  --desc "Full packet capture at the bridge span (iot0) for the incident window" \
  --source "capture container, host-netns span on bridge iot0" \
  --stored "$CASE_DIR/E1/capture.pcap" \
  --method "stop the running span capture (SIGINT) and seal the pcap" \
  --tool "tcpdump" --tool-version "$TCPDUMP_VER" \
  --command "tcpdump -i iot0 -s 0 -U -w /pcap/fabric-%Y%m%d-%H%M%S.pcap -G 3600 (SIGINT to stop)" \
  --t-start "$T0" --t-end "$(ts)"

# E2 — ARP cache + network topology (static addressing stands in for DHCP leases).
T0="$(ts)"
{ echo "# ip neigh (ARP) from attacker container"; docker exec attacker ip neigh show || true
  echo; echo "# docker network inspect $NET (static IP/MAC map)"
  docker network inspect "$NET"; } > "$CASE_DIR/E2/arp_and_network.txt"
add --id E2 --zone network --tier 1 \
  --desc "ARP cache and network topology (static IP/MAC map; no DHCP in this testbed)" \
  --source "attacker container ARP table; docker network $NET" \
  --stored "$CASE_DIR/E2/arp_and_network.txt" \
  --method "read ARP cache and inspect the docker network" \
  --tool "iproute2/docker" --tool-version "$(docker --version)" \
  --command "docker exec attacker ip neigh show; docker network inspect $NET" \
  --t-start "$T0" --t-end "$(ts)"

# E3a — current retained messages (expected EMPTY post-incident: that is evidence).
T0="$(ts)"
docker run --rm --network "$NET" eclipse-mosquitto:2.0.20 \
  mosquitto_sub -h "$BROKER" -p 1883 -u "$HA_MQTT_USER" -P "$HA_MQTT_PASS" \
  -t '#' -v -W 3 > "$CASE_DIR/E3a/retained_snapshot.txt" 2>/dev/null || true
add --id E3a --zone hub --tier 1 \
  --desc "Current retained MQTT messages (empty after the cover-up: negative corroboration)" \
  --source "broker retained store, subscribed via mosquitto_sub -t '#'" \
  --stored "$CASE_DIR/E3a/retained_snapshot.txt" \
  --method "subscribe to all topics for 3s and record retained messages" \
  --tool "mosquitto_sub" --tool-version "eclipse-mosquitto 2.0.20" \
  --command "mosquitto_sub -h $BROKER -u *** -t '#' -v -W 3" \
  --t-start "$T0" --t-end "$(ts)"

echo "== Tier 2: logs being appended =="
# E3b — Mosquitto broker log.
T0="$(ts)"
docker cp mosquitto:/mosquitto/log/mosquitto.log "$CASE_DIR/E3b/mosquitto.log"
add --id E3b --zone hub --tier 2 \
  --desc "Mosquitto broker log (connections, auth failures, publishes)" \
  --source "mosquitto:/mosquitto/log/mosquitto.log" \
  --stored "$CASE_DIR/E3b/mosquitto.log" \
  --method "copy the broker log from the container" \
  --tool "docker cp" --tool-version "$(docker --version)" \
  --command "docker cp mosquitto:/mosquitto/log/mosquitto.log ..." \
  --t-start "$T0" --t-end "$(ts)"

# E4a — Home Assistant log.
T0="$(ts)"
docker cp homeassistant:/config/home-assistant.log "$CASE_DIR/E4a/home-assistant.log" 2>/dev/null || \
  echo "(home-assistant.log not present)" > "$CASE_DIR/E4a/home-assistant.log"
add --id E4a --zone hub --tier 2 \
  --desc "Home Assistant application log (auth, MQTT, service calls)" \
  --source "homeassistant:/config/home-assistant.log" \
  --stored "$CASE_DIR/E4a/home-assistant.log" \
  --method "copy the HA log from the container" \
  --tool "docker cp" --tool-version "$(docker --version)" \
  --command "docker cp homeassistant:/config/home-assistant.log ..." \
  --t-start "$T0" --t-end "$(ts)"

echo "== Tier 3: data at rest =="
# E4b — HA recorder DB (+ WAL sidecars) and auth store.
T0="$(ts)"
docker cp homeassistant:/config/home-assistant_v2.db "$CASE_DIR/E4b/home-assistant_v2.db"
for sc in -wal -shm; do
  docker cp "homeassistant:/config/home-assistant_v2.db${sc}" \
    "$CASE_DIR/E4b/home-assistant_v2.db${sc}" 2>/dev/null || true
done
docker cp homeassistant:/config/.storage/auth "$CASE_DIR/E4b/auth" 2>/dev/null || \
  echo "{}" > "$CASE_DIR/E4b/auth"
add --id E4b --zone hub --tier 3 \
  --desc "HA recorder database main file (open together with its WAL, item E4b-wal)" \
  --source "homeassistant:/config/home-assistant_v2.db" \
  --stored "$CASE_DIR/E4b/home-assistant_v2.db" \
  --method "copy the recorder DB main file from the container" \
  --tool "docker cp" --tool-version "$(docker --version)" \
  --command "docker cp homeassistant:/config/home-assistant_v2.db ..." \
  --t-start "$T0" --t-end "$(ts)"
# The recent recorder keeps current rows in the WAL; hashing the main file alone
# would cover an almost-empty database. Register the WAL and SHM sidecars and the
# auth store as their own items so the evidence backing the hub-zone findings is
# covered. The recorder set (E4b + E4b-wal + E4b-shm) must be opened together.
if [[ -f "$CASE_DIR/E4b/home-assistant_v2.db-wal" ]]; then
  add --id E4b-wal --zone hub --tier 3 \
    --desc "HA recorder write-ahead log (holds the most recent state rows)" \
    --source "homeassistant:/config/home-assistant_v2.db-wal" \
    --stored "$CASE_DIR/E4b/home-assistant_v2.db-wal" \
    --method "copy the recorder WAL sidecar from the container" \
    --tool "docker cp" --tool-version "$(docker --version)" \
    --command "docker cp homeassistant:/config/home-assistant_v2.db-wal ..." \
    --t-start "$T0" --t-end "$(ts)"
fi
if [[ -f "$CASE_DIR/E4b/home-assistant_v2.db-shm" ]]; then
  add --id E4b-shm --zone hub --tier 3 \
    --desc "HA recorder shared-memory index sidecar" \
    --source "homeassistant:/config/home-assistant_v2.db-shm" \
    --stored "$CASE_DIR/E4b/home-assistant_v2.db-shm" \
    --method "copy the recorder SHM sidecar from the container" \
    --tool "docker cp" --tool-version "$(docker --version)" \
    --command "docker cp homeassistant:/config/home-assistant_v2.db-shm ..." \
    --t-start "$T0" --t-end "$(ts)"
fi
add --id E4c --zone hub --tier 3 \
  --desc "HA authentication store (maps context_user_id to the owner account)" \
  --source "homeassistant:/config/.storage/auth" \
  --stored "$CASE_DIR/E4b/auth" \
  --method "copy the auth store from the container" \
  --tool "docker cp" --tool-version "$(docker --version)" \
  --command "docker cp homeassistant:/config/.storage/auth ..." \
  --t-start "$T0" --t-end "$(ts)"

# E5 — device event logs (all five) and one container filesystem export.
T0="$(ts)"
for pair in door-lock:frontdoor_lock motion:motion_hall camera:cam_frontdoor \
            plug:plug_livingroom thermostat:thermostat_main; do
  c="${pair%%:*}"
  docker cp "$c:/state/events.log" "$CASE_DIR/E5/${c}-events.log" 2>/dev/null || \
    echo "(no events.log for $c)" > "$CASE_DIR/E5/${c}-events.log"
done
docker export door-lock -o "$CASE_DIR/E5/door-lock-fs.tar"
# Register each device log as a sub-item E5a..E5e, plus the fs export as E5f.
i=0
for pair in door-lock:frontdoor_lock motion:motion_hall camera:cam_frontdoor \
            plug:plug_livingroom thermostat:thermostat_main; do
  c="${pair%%:*}"; sub=$(printf '%s' "$((i+1))" | tr '12345' 'abcde')
  add --id "E5${sub}" --zone device --tier 3 \
    --desc "Device event log (JSON lines) for ${c}" \
    --source "${c}:/state/events.log" \
    --stored "$CASE_DIR/E5/${c}-events.log" \
    --method "copy the device event log from the container" \
    --tool "docker cp" --tool-version "$(docker --version)" \
    --command "docker cp ${c}:/state/events.log ..." \
    --t-start "$T0" --t-end "$(ts)"
  i=$((i+1))
done
add --id E5f --zone device --tier 3 \
  --desc "Container filesystem export for the door lock (device-zone disk image equivalent)" \
  --source "door-lock container filesystem" \
  --stored "$CASE_DIR/E5/door-lock-fs.tar" \
  --method "export the container filesystem as a tar archive" \
  --tool "docker export" --tool-version "$(docker --version)" \
  --command "docker export door-lock -o door-lock-fs.tar" \
  --t-start "$T0" --t-end "$(ts)"

echo "== Seal the manifest =="
"${LEDGER[@]}" seal --manifest "$MANIFEST"

echo
echo "[✓] Acquisition complete. Manifest: $MANIFEST"
echo "[i] Verify any time with:  python3 scripts/verify.py --manifest $MANIFEST"
echo "[i] Or zero-dependency:    (cd $CASE_DIR && sha256sum -c hashes.sha256)"
