#!/usr/bin/env python3
"""Exit 0 if Home Assistant exposes a lock entity yet, else exit 1 (used by demo.sh).

Usage: _wait_lock.py <url> <owner_user> <owner_pass>
"""
import json
import sys
import urllib.parse
import urllib.request


def req(method, url, data=None, token=None, form=False):
    headers, body = {}, None
    if data is not None:
        if form:
            body = urllib.parse.urlencode(data).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        else:
            body = json.dumps(data).encode()
            headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    r = urllib.request.Request(url, data=body, headers=headers, method=method)
    with urllib.request.urlopen(r, timeout=15) as resp:
        raw = resp.read()
        return json.loads(raw) if raw else {}


def main():
    url, user, password = sys.argv[1].rstrip("/"), sys.argv[2], sys.argv[3]
    cid = url + "/"
    flow = req("POST", f"{url}/auth/login_flow", {
        "client_id": cid, "handler": ["homeassistant", None],
        "redirect_uri": f"{url}/?auth_callback=1"})
    res = req("POST", f"{url}/auth/login_flow/{flow['flow_id']}",
              {"client_id": cid, "username": user, "password": password})
    if res.get("type") != "create_entry":
        sys.exit(1)
    token = req("POST", f"{url}/auth/token", {
        "grant_type": "authorization_code", "code": res["result"],
        "client_id": cid}, form=True)["access_token"]
    states = req("GET", f"{url}/api/states", token=token)
    sys.exit(0 if any(s["entity_id"].startswith("lock.") for s in states) else 1)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit(1)
