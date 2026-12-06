"""Simulated thermostat speaking MQTT.

- Announces itself to Home Assistant via MQTT discovery (temperature sensor).
- Publishes its mode (retained) on the state topic and a telemetry heartbeat
  carrying the current temperature.
- Obeys HEAT / COOL / OFF mode commands on its command topic.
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
DEVICE_ID = os.environ.get("DEVICE_ID", "thermostat_main")
HEARTBEAT_S = int(os.environ.get("HEARTBEAT_S", "30"))

BASE = f"home/{DEVICE_ID}"
STATE_TOPIC = f"{BASE}/state"
COMMAND_TOPIC = f"{BASE}/set"
TELEMETRY_TOPIC = f"{BASE}/telemetry"
AVAIL_TOPIC = f"{BASE}/availability"
DISCOVERY_TOPIC = f"homeassistant/sensor/{DEVICE_ID}/config"

LOG_PATH = "/state/events.log"

mode = "HEAT"
temperature = 21.0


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
        "name": "Main thermostat temperature",
        "unique_id": DEVICE_ID,
        "state_topic": TELEMETRY_TOPIC,
        "value_template": "{{ value_json.temperature }}",
        "availability_topic": AVAIL_TOPIC,
        "device_class": "temperature",
        "unit_of_measurement": "°C",
        "device": {
            "identifiers": [DEVICE_ID],
            "name": "Main thermostat",
            "manufacturer": "DF-Lab",
            "model": "SimStat 1.0",
            "sw_version": "1.0.0",
        },
    }
    client.publish(DISCOVERY_TOPIC, json.dumps(config), qos=1, retain=True)


def publish_state(client: mqtt.Client) -> None:
    client.publish(STATE_TOPIC, mode, qos=1, retain=True)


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
    global mode
    payload = msg.payload.decode("utf-8", errors="replace").strip().upper()
    if payload in ("HEAT", "COOL", "OFF"):
        mode = payload
    else:
        log_event("unknown_command", topic=msg.topic, payload=payload)
        return
    log_event("command_received", topic=msg.topic, command=payload, new_mode=mode)
    publish_state(client)


def main() -> None:
    global temperature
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

    log_event("boot", mode=mode)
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
        temperature = round(min(max(temperature + random.uniform(-0.3, 0.3), 17.0), 26.0), 1)
        telemetry = {"ts": now(), "mode": mode, "temperature": temperature, "rssi": -57}
        client.publish(TELEMETRY_TOPIC, json.dumps(telemetry), qos=0)


if __name__ == "__main__":
    main()
