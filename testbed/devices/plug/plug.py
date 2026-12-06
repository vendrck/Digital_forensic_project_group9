"""Simulated smart plug speaking MQTT.

- Announces itself to Home Assistant via MQTT discovery (switch).
- Publishes its state (retained) and a telemetry heartbeat with power draw.
- Obeys ON / OFF commands on its command topic.
- Keeps a local event log in /state/events.log (device-zone evidence).
"""

import json
import os
import random
import signal
import sys
import time
from datetime import datetime, timezone

import paho.mqtt.client as mqtt

HOST = os.environ.get("MQTT_HOST", "mosquitto")
PORT = int(os.environ.get("MQTT_PORT", "1883"))
USER = os.environ.get("MQTT_USER")
PASS = os.environ.get("MQTT_PASS")
DEVICE_ID = os.environ.get("DEVICE_ID", "plug_livingroom")
HEARTBEAT_S = int(os.environ.get("HEARTBEAT_S", "30"))

BASE = f"home/{DEVICE_ID}"
STATE_TOPIC = f"{BASE}/state"
COMMAND_TOPIC = f"{BASE}/set"
TELEMETRY_TOPIC = f"{BASE}/telemetry"
AVAIL_TOPIC = f"{BASE}/availability"
DISCOVERY_TOPIC = f"homeassistant/switch/{DEVICE_ID}/config"

LOG_PATH = "/state/events.log"

state = "OFF"


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def log_event(event: str, **fields) -> None:
    record = {"ts": now(), "device": DEVICE_ID, "event": event, **fields}
    line = json.dumps(record)
    print(line)
    try:
        os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
        with open(LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except OSError as exc:
        print(f"could not write event log: {exc}", file=sys.stderr)


def publish_discovery(client: mqtt.Client) -> None:
    config = {
        "name": "Living room plug",
        "unique_id": DEVICE_ID,
        "command_topic": COMMAND_TOPIC,
        "state_topic": STATE_TOPIC,
        "availability_topic": AVAIL_TOPIC,
        "payload_on": "ON",
        "payload_off": "OFF",
        "state_on": "ON",
        "state_off": "OFF",
        "device": {
            "identifiers": [DEVICE_ID],
            "name": "Living room plug",
            "manufacturer": "DF-Lab",
            "model": "SimPlug 1.0",
            "sw_version": "1.0.0",
        },
    }
    client.publish(DISCOVERY_TOPIC, json.dumps(config), qos=1, retain=True)


def publish_state(client: mqtt.Client) -> None:
    client.publish(STATE_TOPIC, state, qos=1, retain=True)


def on_connect(client, userdata, flags, reason_code, properties):
    if reason_code.is_failure:
        log_event("mqtt_connect_failed", reason=str(reason_code))
        return
    log_event("mqtt_connected", broker=HOST)
    client.publish(AVAIL_TOPIC, "online", qos=1, retain=True)
    publish_discovery(client)
    publish_state(client)
    client.subscribe(COMMAND_TOPIC, qos=1)


def on_message(client, userdata, msg):
    global state
    payload = msg.payload.decode("utf-8", errors="replace").strip().upper()
    if payload == "ON":
        state = "ON"
    elif payload == "OFF":
        state = "OFF"
    else:
        log_event("unknown_command", topic=msg.topic, payload=payload)
        return
    log_event("command_received", topic=msg.topic, command=payload, new_state=state)
    publish_state(client)


def main() -> None:
    if not USER or not PASS:
        sys.exit("MQTT_USER and MQTT_PASS must be set")

    client = mqtt.Client(
        mqtt.CallbackAPIVersion.VERSION2,
        client_id=f"{DEVICE_ID}-fw1.0.0",
    )
    client.username_pw_set(USER, PASS)
    client.will_set(AVAIL_TOPIC, "offline", qos=1, retain=True)
    client.on_connect = on_connect
    client.on_message = on_message

    def shutdown(*_):
        log_event("shutdown")
        client.publish(AVAIL_TOPIC, "offline", qos=1, retain=True)
        client.disconnect()
        sys.exit(0)

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)

    log_event("boot", state=state)
    while True:
        try:
            client.connect(HOST, PORT, keepalive=60)
            break
        except OSError as exc:
            log_event("broker_unreachable", error=str(exc))
            time.sleep(3)

    client.loop_start()
    while True:
        time.sleep(HEARTBEAT_S)
        power_w = round(random.uniform(38.0, 46.0), 1) if state == "ON" else 0.0
        telemetry = {"ts": now(), "state": state, "power_w": power_w, "rssi": -60}
        client.publish(TELEMETRY_TOPIC, json.dumps(telemetry), qos=0)


if __name__ == "__main__":
    main()
