#!/usr/bin/env python3
# Read MQTT, HA, device, broker and IDS artifacts and write a unified timeline.csv.
import argparse
import csv
from datetime import datetime, timezone
from glob import glob
import json
from pathlib import Path
import re
import sys
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


COLUMNS = (
    "t_utc", "source", "zone", "actor", "action", "target", "host_ip",
    "client_id", "evidence_ref", "detail",
)
HA_IP = "172.28.0.20"
ATTACKER_IP = "172.28.0.66"
BROKER_IP = "172.28.0.10"
SUBNET = "172.28.0.0/24"
ZONES = {
    # The wire capture and IDS are network-zone; the broker LOG and the recorder DB are
    # hub-zone evidence (matching the manifest: E1 network, E3b/E4b hub). "mqtt" here is
    # the parsed packet capture (network); "mosquitto" is the broker log file (hub).
    "mqtt": "network", "ha": "hub", "device": "device",
    "mosquitto": "hub", "suricata": "network",
}
ARTIFACTS = {
    "mqtt": "mqtt_events.csv", "ha": "ha_states.csv", "device": "events.log",
    "broker": "mosquitto.log", "eve": "eve.json", "fast": "fast.log",
}
SET_TOPIC = re.compile(r"home/([^/]+)/set")
COMMAND = re.compile(r"[A-Z][A-Z0-9_-]*")
BROKER_LINE = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d):?\s+(.*)$")
BROKER_CLIENT = re.compile(r"^New client connected from (\S+) as (.*?) \(")
BROKER_DISCONNECT = re.compile(r"^Client (.+?) (?:disconnected|closed its connection)\b")
BROKER_PUBLISH = re.compile(
    r"^Received PUBLISH from (.*?)(?:,\s*|\s+)"
    r"\(d\d+,\s*q\d+,\s*r\d+,\s*m\d+,\s*'([^']*)'"
)
FAST_LINE = re.compile(
    r"^(?P<ts>\S+).*?\[\*\*\]\s+\[\d+:(?P<sid>\d+):\d+\]\s+"
    r"(?P<signature>.*?)\s+\[\*\*\].*?\{(?P<proto>[^}]+)\}\s+"
    r"(?P<src>\S+)\s+->\s+(?P<dst>\S+)\s*$"
)


def utc(value, naive_timezone=timezone.utc, fast=False):
    if fast:
        stamp = datetime.strptime(value, "%m/%d/%Y-%H:%M:%S.%f")
    else:
        value = value.strip()
        if value.endswith("Z"):
            value = value[:-1] + "+00:00"
        stamp = datetime.fromisoformat(value)
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=naive_timezone)
    return stamp.astimezone(timezone.utc).isoformat(timespec="microseconds")


def event(stamp, source, action, target, ref, *, host="", client="", actor="unknown", **detail):
    return {
        "t_utc": stamp, "source": source, "zone": ZONES[source], "actor": actor,
        "action": action, "target": target, "host_ip": host, "client_id": client,
        "evidence_ref": ref, "detail": json.dumps(detail, ensure_ascii=False, sort_keys=True),
    }


def csv_rows(path, required):
    with path.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle, strict=True)
        missing = set(required).difference(reader.fieldnames or ())
        if missing:
            raise ValueError(f"{path}: missing columns: {', '.join(sorted(missing))}")
        previous_line = reader.line_num
        for row in reader:
            ref = f"{path}:{previous_line + 1}"
            if None in row or any(row[key] is None for key in required):
                raise ValueError(f"{ref}: wrong number of CSV fields")
            yield ref, row
            previous_line = reader.line_num


def text_rows(path):
    with path.open(encoding="utf-8-sig") as handle:
        for number, line in enumerate(handle, 1):
            if line.strip():
                yield f"{path}:{number}", line.rstrip("\r\n")


def json_rows(path):
    for ref, line in text_rows(path):
        try:
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError("expected a JSON object")
        except ValueError as exc:
            raise ValueError(f"{ref}: {exc}") from exc
        yield ref, row


def mqtt_actor(src, client, action, ha_clients):
    # The known attacker address takes precedence over a claimed HA Client ID.
    # HA address or a recognized HA Client ID supports the owner inference.
    # An unrecognized origin for UNLOCK gets a low-confidence attacker label.
    if src == ATTACKER_IP:
        return "attacker", "testbed attacker IP"
    if src == HA_IP:
        return "owner", "Home Assistant IP"
    if client and client in ha_clients:
        return "owner", "recognized Home Assistant Client ID"
    if action == "UNLOCK":
        return "attacker", "unrecognized UNLOCK origin (low confidence)"
    return "unknown", "no attribution rule matched"


def read_mqtt(paths, configured_ha_clients):
    required = (
        "ts_utc", "ip_src", "ip_dst", "eth_src", "mqtt_clientid",
        "mqtt_msgtype", "mqtt_topic", "mqtt_retain", "mqtt_payload",
    )
    records = [(ref, row) for path in paths for ref, row in csv_rows(path, required)]
    ha_clients = set(configured_ha_clients)
    ha_clients.update(
        row["mqtt_clientid"] for _, row in records
        if row["ip_src"] == HA_IP and row["mqtt_msgtype"].upper() in {"1", "CONNECT"}
        and row["mqtt_clientid"]
    )

    for ref, row in records:
        try:
            stamp = utc(row["ts_utc"])
        except ValueError as exc:
            raise ValueError(f"{ref}: {exc}") from exc

        src, dst = row["ip_src"], row["ip_dst"]
        client, topic = row["mqtt_clientid"], row["mqtt_topic"]
        kind = row["mqtt_msgtype"].upper()
        kind = {"1": "CONNECT", "3": "PUBLISH"}.get(kind, kind)
        retain = row["mqtt_retain"].lower() in {"1", "true", "yes"}
        payload = row["mqtt_payload"]
        action, target = f"MQTT_{kind}", topic or dst
        detail = {"ip_dst": dst, "eth_src": row["eth_src"]}

        if kind == "PUBLISH":
            detail.update(topic=topic, retain=retain, payload=payload)
            set_topic = SET_TOPIC.fullmatch(topic)
            command = payload.strip().upper()
            if src == BROKER_IP:
                action = "MQTT_DELIVERY"
            elif dst == BROKER_IP and topic and retain and payload == "":
                action = "RETAIN_CLEAR"
            elif dst == BROKER_IP and set_topic and COMMAND.fullmatch(command):
                action, target = command, set_topic.group(1)

        if src == BROKER_IP:
            actor, basis = "broker", "testbed broker IP"
        else:
            actor, basis = mqtt_actor(src, client, action, ha_clients)
        # CONNECT credentials stay in mqtt_events.csv.
        yield event(stamp, "mqtt", action, target, ref, host=src, client=client,
                    actor=actor, attribution=basis, **detail)


def read_ha(path):
    for ref, row in csv_rows(path, ("ts_utc", "entity_id", "state", "old_state")):
        try:
            stamp = utc(row["ts_utc"])
        except ValueError as exc:
            raise ValueError(f"{ref}: {exc}") from exc
        # context_user_id is present only for state changes caused by an authenticated
        # HA user session (the owner). Its presence attributes the change to the owner;
        # its absence is consistent with an MQTT-driven change (the attacker). This is
        # the hub-zone discriminator between G0 (owner unlock) and G5 (attacker unlock).
        ctx = (row.get("context_user_id") or "").strip()
        if ctx:
            actor, basis = "owner", "HA state change carries an authenticated context_user_id"
        else:
            actor, basis = "unknown", "HA state change has no auth context (MQTT-driven or purged)"
        yield event(stamp, "ha", "HA_STATE", row["entity_id"], ref, host=HA_IP,
                    actor=actor, attribution=basis,
                    state=row["state"], old_state=row["old_state"], context_user_id=ctx)


def read_devices(path):
    for ref, row in json_rows(path):
        try:
            stamp = utc(row["ts"])
            target = row["device"].strip()
            name = row["event"].strip()
            if not target or not name:
                raise ValueError("device and event must be nonempty")
        except (KeyError, ValueError, AttributeError, TypeError) as exc:
            raise ValueError(f"{ref}: invalid device event: {exc}") from exc
        detail = {key: value for key, value in row.items() if key not in {"ts", "device", "event"}}
        yield event(stamp, "device", "DEVICE_" + name.upper(), target, ref,
                    host=row.get("host_ip") or row.get("ip") or "", record=detail)


def endpoint(value, has_port):
    if has_port:
        address, _, port = value.rpartition(":")
        if address and port.isdecimal():
            return address.strip("[]"), int(port)
    return value.strip("[]"), None


def read_broker(path, log_timezone):
    hosts = {}
    for ref, line in text_rows(path):
        match = BROKER_LINE.fullmatch(line)
        if match is None:
            raise ValueError(f"{ref}: expected a Mosquitto ISO timestamp and message")
        raw_stamp, message = match.groups()
        try:
            stamp = utc(raw_stamp, log_timezone)
        except ValueError as exc:
            raise ValueError(f"{ref}: {exc}") from exc

        action, client, host, target = "MQTT_BROKER_LOG", "", "", BROKER_IP
        connected = BROKER_CLIENT.match(message)
        disconnected = BROKER_DISCONNECT.match(message)
        published = BROKER_PUBLISH.match(message)
        if connected:
            address, client = connected.groups()
            host, _ = endpoint(address, has_port=True)
            hosts[client] = host
            action = "MQTT_BROKER_CONNECTED"
        elif published:
            client, target = published.groups()
            host = hosts.get(client, "")
            action = "MQTT_BROKER_PUBLISH"
        elif disconnected:
            client = disconnected.group(1)
            host = hosts.pop(client, "")
            action = "MQTT_BROKER_DISCONNECTED"

        lower = message.lower()
        if any(reason in lower for reason in ("not authorised", "not authorized", "bad username or password")):
            action = "MQTT_AUTH_FAILURE"

        actor = "attacker" if host == ATTACKER_IP else "unknown"
        yield event(stamp, "mosquitto", action, target, ref, host=host,
                    client=client, actor=actor, message=message)


def ids_alert(stamp, sid, signature, src, dst, sport, dport, ref):
    action, target = {
        1000001: ("SYN_SCAN", SUBNET),
        1000002: ("IDS_MQTT_CONNECT", BROKER_IP),
    }.get(sid, ("IDS_ALERT", dst))
    actor = "attacker" if src == ATTACKER_IP else "unknown"
    key = (stamp, sid, signature, src, dst, sport, dport)
    row = event(stamp, "suricata", action, target, ref, host=src, actor=actor,
                sid=sid, signature=signature, ip_dst=dst, src_port=sport, dst_port=dport)
    return key, row


def read_eve(path, log_timezone):
    for ref, row in json_rows(path):
        if row.get("event_type") != "alert":
            continue
        try:
            alert = row["alert"]
            yield ids_alert(
                utc(row["timestamp"], log_timezone), int(alert["signature_id"]),
                alert["signature"], row.get("src_ip", ""), row.get("dest_ip", ""),
                row.get("src_port"), row.get("dest_port"), ref,
            )
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise ValueError(f"{ref}: invalid EVE alert: {exc}") from exc


def read_fast(path, log_timezone):
    for ref, line in text_rows(path):
        match = FAST_LINE.fullmatch(line)
        if match is None:
            raise ValueError(f"{ref}: expected a Suricata fast.log alert")
        parts = match.groupdict()
        with_ports = parts["proto"].upper() in {"TCP", "UDP", "SCTP"}
        src, sport = endpoint(parts["src"], with_ports)
        dst, dport = endpoint(parts["dst"], with_ports)
        try:
            stamp = utc(parts["ts"], log_timezone, fast=True)
        except ValueError as exc:
            raise ValueError(f"{ref}: {exc}") from exc
        yield ids_alert(stamp, int(parts["sid"]), parts["signature"], src, dst, sport, dport, ref)


def input_paths(args):
    if args.evidence_dir is not None and not args.evidence_dir.is_dir():
        raise ValueError(f"Missing evidence directory: {args.evidence_dir}")

    roots = [args.out_dir]
    if args.evidence_dir is not None:
        roots.append(args.evidence_dir)
    elif not any(getattr(args, kind) for kind in ARTIFACTS) and Path("evidence").is_dir():
        roots.append(Path("evidence"))

    inputs = {}
    for kind, filename in ARTIFACTS.items():
        candidates = {}
        if getattr(args, kind):
            for pattern in getattr(args, kind):
                path = Path(pattern)
                matches = [path] if path.is_file() else [
                    Path(item) for item in glob(pattern, recursive=True) if Path(item).is_file()
                ]
                if not matches:
                    raise ValueError(f"Missing {kind} input or no files matched: {pattern}")
                for match in sorted(matches):
                    candidates.setdefault(match.resolve(), match)
        else:
            for root in roots:
                if root.is_dir():
                    for match in sorted(root.rglob(filename)):
                        if match.is_file():
                            candidates.setdefault(match.resolve(), match)
        inputs[kind] = list(candidates.values())

    if not any(inputs.values()):
        raise ValueError("No timeline input files found. Supply input paths or --evidence-dir.")
    return inputs


def main():
    parser = argparse.ArgumentParser(description="Merge case artifacts into a UTC timeline.")
    parser.add_argument("--evidence-dir", type=Path, help="Recursively discover standard artifact names")
    parser.add_argument("--out-dir", type=Path, default=Path("analysis-out"),
                        help="Output directory, also searched for derived artifacts")
    parser.add_argument("--log-timezone", default="UTC", metavar="IANA_ZONE",
                        help="Timezone of offset-free Mosquitto and Suricata timestamps (default UTC)")
    parser.add_argument("--ha-client-id", action="append", default=[],
                        help="Recognize this HA Client ID even without a captured CONNECT. Repeatable.")
    for kind, name in ARTIFACTS.items():
        parser.add_argument(f"--{kind}", action="append", metavar="PATH_OR_GLOB",
                            help=f"Input for {name}. Repeatable. Quote globs.")
    args = parser.parse_args()

    try:
        log_timezone = timezone.utc if args.log_timezone == "UTC" else ZoneInfo(args.log_timezone)
        csv.field_size_limit(sys.maxsize)
        inputs = input_paths(args)
        rows = list(read_mqtt(inputs["mqtt"], args.ha_client_id))
        for path in inputs["ha"]:
            rows.extend(read_ha(path))
        for path in inputs["device"]:
            rows.extend(read_devices(path))
        for path in inputs["broker"]:
            rows.extend(read_broker(path, log_timezone))

        eve_keys = set()
        for path in inputs["eve"]:
            for key, row in read_eve(path, log_timezone):
                eve_keys.add(key)
                rows.append(row)
        for path in inputs["fast"]:
            for key, row in read_fast(path, log_timezone):
                if key not in eve_keys:
                    rows.append(row)

        # Fixed UTC offset and microsecond width make lexical order chronological.
        rows.sort(key=lambda row: row["t_utc"])
        args.out_dir.mkdir(parents=True, exist_ok=True)
        output = args.out_dir / "timeline.csv"
        with output.open("x", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=COLUMNS)
            writer.writeheader()
            writer.writerows(rows)
    except (OSError, ValueError, csv.Error, ZoneInfoNotFoundError) as exc:
        parser.exit(1, f"Timeline build failed: {exc}\n")
    print(f"Wrote {len(rows)} events to {output}")


if __name__ == "__main__":
    main()
