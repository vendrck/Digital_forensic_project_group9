#!/usr/bin/env python3
"""Evidence ledger: build and maintain a sealed chain-of-custody manifest.

Implements docs/05 Part 1 (evidence-ledger-v1). Stdlib only.

Reads:  the stored original evidence files under the case directory.
Writes: <case>/manifest.json (source of truth) and <case>/hashes.sha256
        (zero-dependency `sha256sum -c` format). Paths in both are relative to
        the case directory so an examiner can verify with no scripts.

Subcommands:
  init     create the manifest case header
  add      hash+size a stored original, add/update its item, append custody
  checkout copy an original to a working dir and verify the copy before analysis
  seal     write manifest.json.sha256 (then commit it to timestamp the seal)
  custody  append a custody action to an item

All times are UTC RFC 3339 with a trailing Z.
"""

import argparse
import hashlib
import json
import os
import shutil
import sys
from datetime import datetime, timezone

CUSTODY_ACTIONS = {"acquired", "hashed", "copied", "verified",
                   "analysed", "transferred", "sealed"}


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load(manifest: str) -> dict:
    if os.path.exists(manifest):
        with open(manifest, encoding="utf-8") as fh:
            return json.load(fh)
    return {"case": {}, "items": []}


def save(manifest: str, data: dict) -> None:
    # Byte-stable serialisation so the seal is reproducible.
    with open(manifest, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
        fh.write("\n")


def find_item(data: dict, item_id: str):
    for it in data["items"]:
        if it["id"] == item_id:
            return it
    return None


def rel_to_case(case_dir: str, path: str) -> str:
    return os.path.relpath(path, case_dir)


# ---------------------------------------------------------------------------

def cmd_init(a):
    data = load(a.manifest)
    data["case"] = {
        "case_id": a.case_id,
        "title": a.title,
        "testbed_git_commit": a.git_commit,
        "incident_run_id": a.run_id,
        "timezone": "UTC; all t_* fields are RFC 3339 with trailing Z",
        "manifest_created_utc": now(),
        "manifest_schema": "evidence-ledger-v1",
    }
    data.setdefault("items", [])
    save(a.manifest, data)
    print(f"[ledger] initialised {a.manifest} for case {a.case_id}")


def cmd_add(a):
    case_dir = os.path.dirname(os.path.abspath(a.manifest))
    data = load(a.manifest)
    stored = a.stored
    if not os.path.isfile(stored):
        sys.exit(f"[ledger] stored original not found: {stored}")
    digest = sha256_file(stored)
    size = os.path.getsize(stored)
    stored_rel = rel_to_case(case_dir, stored)

    item = find_item(data, a.id)
    custody = [] if item is None else item.get("custody", [])
    custody.append({"t_utc": now(), "actor": a.collector, "action": "acquired",
                    "note": "stored original written", "to": stored_rel})
    custody.append({"t_utc": now(), "actor": a.collector, "action": "hashed",
                    "note": "sha256 recorded in manifest and hashes.sha256"})
    entry = {
        "id": a.id,
        "zone": a.zone,
        "description": a.desc,
        "source_path": a.source,
        "stored_original": stored_rel,
        "stored_working_copy": a.working or None,
        "acquisition": {
            "method": a.method,
            "tool": a.tool,
            "tool_version": a.tool_version,
            "command": a.command,
            "collector": a.collector,
            "host": a.host,
            "t_start_utc": a.t_start,
            "t_end_utc": a.t_end or now(),
            "volatility_tier": a.tier,
        },
        "sha256": digest,
        "size_bytes": size,
        "custody": custody,
    }
    if item is None:
        data["items"].append(entry)
    else:
        data["items"][data["items"].index(item)] = entry
    data["items"].sort(key=lambda x: x["id"])
    save(a.manifest, data)

    # Append to the flat hashes.sha256 (two spaces = binary mode, GNU format).
    hashes = os.path.join(case_dir, "hashes.sha256")
    lines = []
    if os.path.exists(hashes):
        lines = [ln for ln in open(hashes, encoding="utf-8").read().splitlines()
                 if ln and not ln.endswith(f"  {stored_rel}")]
    lines.append(f"{digest}  {stored_rel}")
    lines.sort(key=lambda ln: ln.split("  ", 1)[1])
    with open(hashes, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    print(f"[ledger] {a.id:4} {a.zone:7} tier{a.tier}  {size:>10} B  {digest[:16]}…  {stored_rel}")


def append_custody(case_dir: str, entry: dict) -> None:
    """Append a post-seal custody action to custody-log.json.

    Custody actions taken after the manifest is sealed (checkout, verify) are
    recorded here, NOT in the manifest, so the sealed manifest stays byte-for-byte
    identical to what the seal covers. The log references items by id.
    """
    path = os.path.join(case_dir, "custody-log.json")
    log = json.load(open(path, encoding="utf-8")) if os.path.exists(path) else []
    log.append(entry)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(log, fh, indent=2)
        fh.write("\n")


def cmd_checkout(a):
    case_dir = os.path.dirname(os.path.abspath(a.manifest))
    data = load(a.manifest)
    item = find_item(data, a.id)
    if item is None:
        sys.exit(f"[ledger] no such item {a.id}")
    original = os.path.join(case_dir, item["stored_original"])
    dest_dir = os.path.join(a.work_dir, a.id)
    os.makedirs(dest_dir, exist_ok=True)
    dest = os.path.join(dest_dir, os.path.basename(original))
    shutil.copy2(original, dest)
    if sha256_file(dest) != item["sha256"]:
        sys.exit(f"[ledger] FAIL working copy hash mismatch for {a.id}")
    append_custody(case_dir,
                   {"t_utc": now(), "item": a.id, "actor": a.actor, "action": "copied",
                    "note": "working copy created and verified against manifest hash",
                    "to": dest})
    print(f"[ledger] {a.id} checked out and verified -> {dest} (custody-log.json updated)")


def cmd_seal(a):
    with open(a.manifest, "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()
    with open(a.manifest + ".sha256", "w", encoding="utf-8") as fh:
        fh.write(f"{digest}  {os.path.basename(a.manifest)}\n")
    print(f"[ledger] sealed {a.manifest}  sha256={digest}")
    print("[ledger] commit it to timestamp the seal:")
    print(f'  git add -f {a.manifest} {a.manifest}.sha256 && git commit -m "seal evidence manifest"')


def cmd_custody(a):
    if a.action not in CUSTODY_ACTIONS:
        sys.exit(f"[ledger] action must be one of {sorted(CUSTODY_ACTIONS)}")
    case_dir = os.path.dirname(os.path.abspath(a.manifest))
    if find_item(load(a.manifest), a.id) is None:
        sys.exit(f"[ledger] no such item {a.id}")
    entry = {"t_utc": now(), "item": a.id, "actor": a.actor, "action": a.action}
    if a.note:
        entry["note"] = a.note
    append_custody(case_dir, entry)
    print(f"[ledger] {a.id} custody += {a.action} (custody-log.json)")


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    pi = sub.add_parser("init")
    pi.add_argument("--manifest", required=True)
    pi.add_argument("--case-id", required=True)
    pi.add_argument("--title", default="Burglary assisted by a compromised smart home")
    pi.add_argument("--run-id", default="")
    pi.add_argument("--git-commit", default="")
    pi.set_defaults(func=cmd_init)

    pa = sub.add_parser("add")
    pa.add_argument("--manifest", required=True)
    pa.add_argument("--id", required=True)
    pa.add_argument("--zone", required=True, choices=["network", "hub", "device", "mobile"])
    pa.add_argument("--desc", required=True)
    pa.add_argument("--source", required=True)
    pa.add_argument("--stored", required=True)
    pa.add_argument("--working", default="")
    pa.add_argument("--method", default="")
    pa.add_argument("--tool", default="")
    pa.add_argument("--tool-version", default="")
    pa.add_argument("--command", default="")
    pa.add_argument("--collector", required=True)
    pa.add_argument("--host", default="")
    pa.add_argument("--t-start", default="")
    pa.add_argument("--t-end", default="")
    pa.add_argument("--tier", type=int, required=True, choices=[1, 2, 3, 4])
    pa.set_defaults(func=cmd_add)

    pc = sub.add_parser("checkout")
    pc.add_argument("--manifest", required=True)
    pc.add_argument("--id", required=True)
    pc.add_argument("--work-dir", default="work")
    pc.add_argument("--actor", default="analysis-lead")
    pc.set_defaults(func=cmd_checkout)

    ps = sub.add_parser("seal")
    ps.add_argument("--manifest", required=True)
    ps.set_defaults(func=cmd_seal)

    pu = sub.add_parser("custody")
    pu.add_argument("--manifest", required=True)
    pu.add_argument("--id", required=True)
    pu.add_argument("--action", required=True)
    pu.add_argument("--actor", required=True)
    pu.add_argument("--note", default="")
    pu.set_defaults(func=cmd_custody)

    a = p.parse_args()
    a.func(a)


if __name__ == "__main__":
    main()
