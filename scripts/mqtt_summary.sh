#!/usr/bin/env bash
# Summarise MQTT activity in a capture: CONNECT credentials, then PUBLISH messages.
# Read-only on the pcap; writes nothing unless you redirect the output.
# Usage: scripts/mqtt_summary.sh evidence/pcap/broker-*.pcap
set -euo pipefail
pcap="${1:?usage: $0 <capture.pcap>}"

echo "== SHA-256 =="
sha256sum "$pcap"

echo
echo "== MQTT CONNECT (cleartext credentials) =="
tshark -r "$pcap" -Y 'mqtt.msgtype == 1' -T fields -E header=y -E separator=$'\t' -E aggregator=' | ' \
  -e frame.time_utc -e ip.src -e eth.src -e mqtt.clientid -e mqtt.username -e mqtt.passwd

echo
echo "== MQTT PUBLISH =="
tshark -r "$pcap" -o mqtt.show_msg_as_text:TRUE -Y 'mqtt.msgtype == 3' -T fields -E header=y -E separator=$'\t' -E aggregator=' | ' \
  -e frame.time_utc -e ip.src -e ip.dst -e mqtt.retain -e mqtt.topic -e mqtt.msg_text
