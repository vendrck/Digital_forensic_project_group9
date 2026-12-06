#!/usr/bin/env bash
# One-time setup: creates the Mosquitto password file and runtime directories.
# Affects only files under testbed/ and evidence/; runs one throwaway container.
# Credentials come from the shell environment, or from testbed/.env if it exists
# (create it with: cp .env.example .env).
set -euo pipefail
cd "$(dirname "$0")"

if [[ -f .env ]]; then set -a; source .env; set +a; fi
: "${LOCK_MQTT_USER:?set it in .env (cp .env.example .env)}"
: "${LOCK_MQTT_PASS:?}" "${HA_MQTT_USER:?}" "${HA_MQTT_PASS:?}"
: "${DEV_MQTT_USER:?shared device account; add it to .env}" "${DEV_MQTT_PASS:?}"

mkdir -p ../evidence/pcap mosquitto/data mosquitto/log homeassistant/config \
         attacker/loot \
         devices/door_lock/state devices/motion/state devices/camera/state \
         devices/plug/state devices/thermostat/state

# Build the password file inside the official image so the hash format matches.
# Three accounts: the lock, Home Assistant, and one shared account for the other devices.
docker run --rm \
  -e LOCK_MQTT_USER -e LOCK_MQTT_PASS -e HA_MQTT_USER -e HA_MQTT_PASS \
  -e DEV_MQTT_USER -e DEV_MQTT_PASS \
  -v "$PWD/mosquitto/config:/mosquitto/config:Z" eclipse-mosquitto:2.0.20 sh -c '
  rm -f /mosquitto/config/passwd &&
  touch /mosquitto/config/passwd && chmod 0700 /mosquitto/config/passwd &&
  mosquitto_passwd -b /mosquitto/config/passwd "$LOCK_MQTT_USER" "$LOCK_MQTT_PASS" &&
  mosquitto_passwd -b /mosquitto/config/passwd "$HA_MQTT_USER" "$HA_MQTT_PASS" &&
  mosquitto_passwd -b /mosquitto/config/passwd "$DEV_MQTT_USER" "$DEV_MQTT_PASS" &&
  chown 1883:1883 /mosquitto/config/passwd'

echo "Setup done. Start with: docker compose up -d --build"
