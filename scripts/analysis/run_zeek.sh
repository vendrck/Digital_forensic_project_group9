#!/usr/bin/env bash
# Read an offline pcap and write Zeek logs to the output directory.
set -euo pipefail

usage() {
    printf 'Usage: %s PCAP [OUTPUT_DIR]\nDefault output directory: ./analysis-out\n' "${0##*/}"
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
command -v zeek >/dev/null 2>&1 ||
    die 'Zeek is missing. Install Zeek and put its bin directory on PATH.'

pcap=$(realpath -- "$1")
out_dir=${2:-./analysis-out}
umask 077
mkdir -p -- "$out_dir"
stage=$(mktemp -d -- "$out_dir/.zeek.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT

# Bridge capture offload can make captured checksums appear invalid.
(cd -- "$stage" && TZ=UTC zeek -C -r "$pcap")

shopt -s nullglob
logs=("$stage"/*.log)
if (( ${#logs[@]} == 0 )); then
    printf 'Zeek completed without producing protocol logs for this pcap.\n' >&2
    exit 0
fi

for log in "${logs[@]}"; do
    dest="$out_dir/${log##*/}"
    [[ ! -e "$dest" && ! -L "$dest" ]] || die "Output already exists: $dest"
done
for log in "${logs[@]}"; do
    ln -T -- "$log" "$out_dir/${log##*/}"
done
