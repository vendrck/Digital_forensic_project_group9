"""Simulated front-door camera speaking MQTT.

- Announces itself to Home Assistant via MQTT discovery (a recording switch
  and a motion binary_sensor).
- Publishes motion events on home/<id>/event and a telemetry heartbeat.
- Obeys ENABLE / DISABLE commands on its command topic (DISABLE stops recording
  and motion events).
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
DEVICE_ID = os.environ.get("DEVICE_ID", "cam_frontdoor")
HEARTBEAT_S = int(os.environ.get("HEARTBEAT_S", "30"))

BASE = f"home/{DEVICE_ID}"
STATE_TOPIC = f"{BASE}/state"
COMMAND_TOPIC = f"{BASE}/set"
TELEMETRY_TOPIC = f"{BASE}/telemetry"
EVENT_TOPIC = f"{BASE}/event"
AVAIL_TOPIC = f"{BASE}/availability"
SWITCH_DISCOVERY_TOPIC = f"homeassistant/switch/{DEVICE_ID}/config"
MOTION_DISCOVERY_TOPIC = f"homeassistant/binary_sensor/{DEVICE_ID}_motion/config"

LOG_PATH = "/state/events.log"
FPS = 15

recording = True  # recording state: ON / OFF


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


def device_info() -> dict:
    return {
        "identifiers": [DEVICE_ID],
        "name": "Front door camera",
        "manufacturer": "DF-Lab",
        "model": "SimCam 1.0",
        "sw_version": "1.0.0",
    }


def publish_discovery(client: mqtt.Client) -> None:
    switch = {
        "name": "Front door recording",
        "unique_id": f"{DEVICE_ID}_recording",
        "command_topic": COMMAND_TOPIC,
        "state_topic": STATE_TOPIC,
        "availability_topic": AVAIL_TOPIC,
        "payload_on": "ENABLE",
        "payload_off": "DISABLE",
        "state_on": "ON",
        "state_off": "OFF",
        "device": device_info(),
    }
    motion = {
        "name": "Front door motion",
        "unique_id": f"{DEVICE_ID}_motion",
        "state_topic": EVENT_TOPIC,
        "value_template": "{{ 'ON' if value_json.motion else 'OFF' }}",
        "availability_topic": AVAIL_TOPIC,
        "device_class": "motion",
        "device": device_info(),
    }
    client.publish(SWITCH_DISCOVERY_TOPIC, json.dumps(switch), qos=1, retain=True)
    client.publish(MOTION_DISCOVERY_TOPIC, json.dumps(motion), qos=1, retain=True)


def publish_state(client: mqtt.Client) -> None:
    client.publish(STATE_TOPIC, "ON" if recording else "OFF", qos=1, retain=True)


def publish_event(client: mqtt.Client, motion: bool) -> None:
    payload = {"ts": now(), "motion": motion}
    client.publish(EVENT_TOPIC, json.dumps(payload), qos=1)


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
    global recording
    payload = msg.payload.decode("utf-8", errors="replace").strip().upper()
    if payload == "DISABLE":
        recording = False
    elif payload == "ENABLE":
        recording = True
    else:
        log_event("unknown_command", topic=msg.topic, payload=payload)
        return
    log_event("command_received", topic=msg.topic, command=payload, recording=recording)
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

    log_event("boot", recording=recording)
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
        if recording and random.random() < 0.3:
            log_event("motion_detected")
            publish_event(client, True)
            time.sleep(3)
            log_event("motion_cleared")
            publish_event(client, False)
        telemetry = {
            "ts": now(),
            "recording": recording,
            "fps": FPS if recording else 0,
            "rssi": -55,
        }
        client.publish(TELEMETRY_TOPIC, json.dumps(telemetry), qos=0)


if __name__ == "__main__":
    main()
