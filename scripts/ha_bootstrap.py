#!/usr/bin/env python3
"""Onboard a fresh Home Assistant instance and add the MQTT integration, headlessly.

Talks only to the local HA instance (default http://127.0.0.1:8123). Stdlib only.
Credentials are read from the environment (HA_OWNER_USER, HA_OWNER_PASS,
HA_MQTT_USER, HA_MQTT_PASS); nothing is hardcoded.

Usage:  python3 scripts/ha_bootstrap.py [--url http://127.0.0.1:8123]
"""

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


def request(method, url, data=None, token=None, form=False):
    headers = {}
    body = None
    if data is not None:
        if form:
            body = urllib.parse.urlencode(data).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        else:
            body = json.dumps(data).encode()
            headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw = resp.read()
        return json.loads(raw) if raw else {}


def env(name):
    value = os.environ.get(name)
    if not value:
        sys.exit(f"missing environment variable {name}")
    return value


def wait_for(url):
    for _ in range(90):
        try:
            request("GET", f"{url}/api/onboarding")
            return
        except urllib.error.HTTPError:
            # Any HTTP status (e.g. 404 on an already-onboarded instance) means the
            # server is up and answering; only a connection error means "not yet".
            return
        except (urllib.error.URLError, ConnectionError):
            time.sleep(2)
    sys.exit("Home Assistant did not come up in time")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://127.0.0.1:8123")
    parser.add_argument("--broker", default="mosquitto")
    args = parser.parse_args()
    url = args.url.rstrip("/")
    client_id = f"{url}/"

    wait_for(url)
    steps = {s["step"]: s["done"] for s in request("GET", f"{url}/api/onboarding")}
    if steps.get("user"):
        print("Already onboarded; log in through the UI to add MQTT if it is missing.")
        return

    auth = request("POST", f"{url}/api/onboarding/users", {
        "client_id": client_id,
        "name": "Investigator",
        "username": env("HA_OWNER_USER"),
        "password": env("HA_OWNER_PASS"),
        "language": "en",
    })
    token = request("POST", f"{url}/auth/token", {
        "grant_type": "authorization_code",
        "code": auth["auth_code"],
        "client_id": client_id,
    }, form=True)["access_token"]

    request("POST", f"{url}/api/onboarding/core_config", {}, token)
    request("POST", f"{url}/api/onboarding/analytics", {}, token)
    request("POST", f"{url}/api/onboarding/integration",
            {"client_id": client_id, "redirect_uri": f"{url}/?auth_callback=1"}, token)
    print("Onboarding complete.")

    flow = request("POST", f"{url}/api/config/config_entries/flow", {"handler": "mqtt"}, token)
    result = request("POST", f"{url}/api/config/config_entries/flow/{flow['flow_id']}", {
        "broker": args.broker,
        "port": 1883,
        "username": env("HA_MQTT_USER"),
        "password": env("HA_MQTT_PASS"),
    }, token)
    if result.get("type") != "create_entry":
        sys.exit(f"MQTT config flow did not finish: {json.dumps(result)}")
    print("MQTT integration added.")


if __name__ == "__main__":
    main()
