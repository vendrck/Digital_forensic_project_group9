#!/usr/bin/env python3
# Read an offline pcap with TShark and write one row per MQTT PDU to mqtt_events.csv.
import argparse
import csv
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation, ROUND_FLOOR
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


COLUMNS = (
    "ts_utc", "ip_src", "ip_dst", "eth_src", "mqtt_clientid", "mqtt_username",
    "mqtt_passwd", "mqtt_msgtype", "mqtt_topic", "mqtt_retain", "mqtt_payload",
)
MESSAGE_TYPES = (
    "RESERVED", "CONNECT", "CONNACK", "PUBLISH", "PUBACK", "PUBREC", "PUBREL",
    "PUBCOMP", "SUBSCRIBE", "SUBACK", "UNSUBSCRIBE", "UNSUBACK", "PINGREQ",
    "PINGRESP", "DISCONNECT", "AUTH",
)
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def field(tree, name):
    """Find a scalar field inside one protocol tree, including flag subtrees."""
    if isinstance(tree, dict):
        if name in tree:
            value = tree[name]
            while isinstance(value, list):
                value = value[0] if value else ""
            if isinstance(value, (str, int)):
                return str(value)
        children = tree.values()
    elif isinstance(tree, list):
        children = tree
    else:
        return None

    for child in children:
        value = field(child, name)
        if value is not None:
            return value
    return None


def timestamp(value):
    # Wireshark renders frame.time_epoch either as a numeric epoch (e.g. "1764...")
    # or, on some builds, as an ISO-8601 string with nanoseconds and a trailing Z
    # (e.g. "2026-12-06T09:13:25.920562000Z"). Handle both and normalise to a UTC
    # ISO string with microsecond precision.
    if "T" in value:
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        # truncate fractional seconds to 6 digits (nanoseconds -> microseconds)
        if "." in text:
            head, _, tail = text.partition(".")
            frac = ""
            off = ""
            for i, ch in enumerate(tail):
                if ch in "+-":
                    frac, off = tail[:i], tail[i:]
                    break
            else:
                frac = tail
            text = f"{head}.{frac[:6]}{off}"
        return datetime.fromisoformat(text).astimezone(timezone.utc)\
            .isoformat(timespec="microseconds")
    micros = (Decimal(value) * 1_000_000).to_integral_value(rounding=ROUND_FLOOR)
    return (EPOCH + timedelta(microseconds=int(micros))).isoformat(timespec="microseconds")


def payload_text(hex_value):
    if not hex_value:
        return ""
    raw = bytes.fromhex(hex_value.replace(":", ""))
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return "hex:" + raw.hex()
    if all(char.isprintable() or char in "\t\r\n" for char in decoded):
        return decoded
    return "hex:" + raw.hex()


def mqtt_rows(packets):
    clients = {}
    for packet in packets:
        layers = packet["_source"]["layers"]
        frame = layers.get("frame", {})
        network = layers.get("ip", layers.get("ipv6", {}))
        family = "ip" if "ip" in layers else "ipv6"
        stream = field(layers.get("tcp", {}), "tcp.stream")
        pdus = layers["mqtt"]
        if isinstance(pdus, dict):
            pdus = [pdus]

        for pdu in pdus:
            # Each tree represents one PDU. Optional fields stay with that PDU.
            value = field(pdu, "mqtt.msgtype")
            if value is None:
                continue
            number = int(value, 16 if value.lower().startswith("0x") else 10)
            kind = MESSAGE_TYPES[number] if 0 <= number < len(MESSAGE_TYPES) else value
            client_id = field(pdu, "mqtt.clientid") if kind == "CONNECT" else None
            if kind == "CONNECT" and stream is not None:
                clients[stream] = client_id or ""

            epoch = field(frame, "frame.time_epoch")
            if epoch is None:
                raise ValueError("TShark returned an MQTT packet without frame.time_epoch")

            retain = ""
            payload = ""
            if kind == "PUBLISH":
                flag = field(pdu, "mqtt.retain")
                if flag is not None:
                    retain = "1" if flag.lower() in {"1", "true", "yes"} else "0"
                payload = payload_text(field(pdu, "mqtt.msg"))
            yield (
                timestamp(epoch), field(network, f"{family}.src"),
                field(network, f"{family}.dst"),
                field(layers.get("eth", {}), "eth.src"),
                client_id if client_id is not None else clients.get(stream, ""),
                field(pdu, "mqtt.username") if kind == "CONNECT" else "",
                field(pdu, "mqtt.passwd") if kind == "CONNECT" else "",
                kind, field(pdu, "mqtt.topic") if kind == "PUBLISH" else "",
                retain, payload,
            )


def main():
    parser = argparse.ArgumentParser(
        description="Extract plaintext MQTT from a pcap. The private CSV contains credentials."
    )
    parser.add_argument("pcap", type=Path)
    parser.add_argument("--out-dir", type=Path, default=Path("analysis-out"))
    args = parser.parse_args()

    if not args.pcap.is_file() or not os.access(args.pcap, os.R_OK):
        parser.exit(1, f"Missing or unreadable pcap: {args.pcap}\n")
    tshark = shutil.which("tshark")
    if tshark is None:
        parser.exit(1, "TShark is missing. Install Wireshark's tshark package and put it on PATH.\n")

    # Preserve repeated MQTT trees as an array. Flat optional field arrays
    # cannot be aligned reliably when several kinds of PDU share a segment.
    # https://www.wireshark.org/docs/man-pages/tshark
    command = [
        tshark, "-n", "-2", "-r", str(args.pcap.resolve()),
        "-d", "tcp.port==1883,mqtt", "-o", "tcp.desegment_tcp_streams:TRUE",
        "-Y", "mqtt", "-T", "json", "--no-duplicate-keys",
        "-J", "frame eth ip ipv6 tcp mqtt",
    ]
    output = args.out_dir / "mqtt_events.csv"
    try:
        # TShark's filtered JSON is loaded in memory. Use a case-sized capture.
        result = subprocess.run(
            command, capture_output=True, encoding="utf-8", check=True
        )
        packets = json.loads(result.stdout)
        args.out_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=args.out_dir) as stage:
            private_csv = Path(stage) / output.name
            with private_csv.open(
                "x", encoding="utf-8", newline="",
                opener=None,
            ) if False else open(
                private_csv, "x", encoding="utf-8", newline="",
                opener=lambda path, flags: os.open(path, flags, 0o600),
            ) as handle:
                # Preserve evidence text verbatim. Import CSV cells as data.
                writer = csv.writer(handle)
                writer.writerow(COLUMNS)
                writer.writerows(mqtt_rows(packets))
            os.link(private_csv, output)
    except subprocess.CalledProcessError as exc:
        parser.exit(1, f"TShark failed ({exc.returncode}): {exc.stderr.strip()}\n")
    except (OSError, ValueError, TypeError, KeyError, InvalidOperation, OverflowError) as exc:
        parser.exit(1, f"MQTT extraction failed: {exc}\n")

    print(f"Wrote {output}")


if __name__ == "__main__":
    main()
