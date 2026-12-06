#!/usr/bin/env bash
# Read an offline pcap and Suricata rules, and write eve.json and fast.log.
set -euo pipefail

usage() {
    printf 'Usage: %s PCAP [OUTPUT_DIR]\nDefault output directory: ./analysis-out\nSet SURICATA_CONFIG to use a different suricata.yaml.\n' "${0##*/}"
}

die() {
    printf '%s\n' "$*" >&2
    exit 1
}

case "${1:-}" in
    -h|--help) usage; exit 0 ;;
esac
if (( $# < 1 || $# > 2 )); then
    usage >&2
    exit 2
fi

[[ -f "$1" && -r "$1" ]] || die "Missing or unreadable pcap: $1"
command -v suricata >/dev/null 2>&1 ||
    die 'Suricata is missing. Install Suricata with MQTT support and put it on PATH.'

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
rules="$script_dir/suricata/scan-detect.rules"
[[ -f "$rules" && -r "$rules" ]] || die "Missing or unreadable rules: $rules"
config=${SURICATA_CONFIG:-/etc/suricata/suricata.yaml}
[[ -f "$config" && -r "$config" ]] ||
    die "Missing or unreadable Suricata configuration: $config. Set SURICATA_CONFIG."
pcap=$(realpath -- "$1")

# Output indices vary by installation. Use the indices from the loaded config.
# https://docs.suricata.io/en/suricata-8.0.8/command-line-options.html
dump=$(suricata -c "$config" --dump-config)
fast=$(awk '$1 ~ /^outputs\.[0-9]+\.fast$/ {print $1; exit}' <<< "$dump")
eve=$(awk '$1 ~ /^outputs\.[0-9]+\.eve-log$/ {print $1; exit}' <<< "$dump")
[[ -n "$fast" && -n "$eve" ]] ||
    die "Suricata configuration must define fast and eve-log output sections: $config"

rule_dir=$(sed -n 's/^default-rule-path = //p' <<< "$dump")
rule_dir=${rule_dir:-/var/lib/suricata/rules}
rule_flag=-S
while IFS= read -r pattern; do
    [[ "$pattern" = /* ]] || pattern="$rule_dir/$pattern"
    if [[ -f "$pattern" ]] || compgen -G "$pattern" >/dev/null; then
        rule_flag=-s
        break
    fi
done < <(sed -nE 's/^rule-files\.[0-9]+ = (.+)$/\1/p' <<< "$dump")

out_dir=${2:-./analysis-out}
umask 077
mkdir -p -- "$out_dir"
for name in eve.json fast.log; do
    dest="$out_dir/$name"
    [[ ! -e "$dest" && ! -L "$dest" ]] || die "Output already exists: $dest"
done
stage=$(mktemp -d -- "$out_dir/.suricata.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT

# Skip checksum validation for bridge capture offload artifacts.
TZ=UTC suricata -c "$config" -r "$pcap" -l "$stage" -k none \
    --init-errors-fatal "$rule_flag" "$rules" \
    --set 'app-layer.protocols.mqtt.enabled=yes' \
    --set "$fast.enabled=yes" --set "$fast.filename=fast.log" \
    --set "$eve.enabled=yes" --set "$eve.filename=eve.json" \
    --set "$eve.filetype=regular" --set "$eve.threaded=no"

for name in eve.json fast.log; do
    [[ -f "$stage/$name" ]] || die "Suricata did not produce $name."
done
for name in eve.json fast.log; do
    ln -T -- "$stage/$name" "$out_dir/$name"
done
