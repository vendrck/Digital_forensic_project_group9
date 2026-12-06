#!/usr/bin/env python3
"""Verify an evidence package against its sealed manifest (docs/05 section 1.7).

Reads: <case>/manifest.json and the stored originals it lists.
Writes: nothing, unless --record is given (appends a 'verified' custody entry).

Checks, per item: the stored original exists, its sha256 and size match the manifest.
Also checks the manifest seal (manifest.json.sha256) and reports any files in the
case tree the manifest does not list. Exits non-zero if any hash/size/seal fails.

  python3 scripts/verify.py --manifest evidence/case/manifest.json
  python3 scripts/verify.py --manifest ... --demo-tamper E1   # one-byte tamper demo
"""

import argparse
import hashlib
import json
import os
import shutil
import sys
import tempfile
from datetime import datetime, timezone

# The recorder WAL/SHM sidecars and the auth store are now registered as their own
# manifest items (E4b-wal, E4b-shm, E4c), so they are hashed and verified rather than
# ignored. Only the ledger's own bookkeeping files are skipped by the unlisted-file scan.
IGNORE_NAMES = {"manifest.json", "manifest.json.sha256", "hashes.sha256",
                "ground-truth.json", "ground-truth.json.sha256",
                "reconstructed.json", "custody-log.json"}
IGNORE_SUFFIXES = ("-journal",)


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify(manifest_path, record=False):
    case_dir = os.path.dirname(os.path.abspath(manifest_path))
    with open(manifest_path, encoding="utf-8") as fh:
        data = json.load(fh)

    rows, ok = [], True
    listed = set()
    custody_entries = []
    for item in data["items"]:
        rel = item["stored_original"]
        listed.add(rel)
        path = os.path.join(case_dir, rel)
        if not os.path.isfile(path):
            rows.append((item["id"], "FAIL", "missing", rel, "")); ok = False; continue
        size = os.path.getsize(path)
        digest = sha256_file(path)
        if size != item["size_bytes"]:
            rows.append((item["id"], "FAIL", "size_bytes",
                         str(item["size_bytes"]), str(size))); ok = False
        elif digest != item["sha256"]:
            rows.append((item["id"], "FAIL", "sha256",
                         item["sha256"][:16] + "…", digest[:16] + "…")); ok = False
        else:
            rows.append((item["id"], "PASS", "sha256+size", rel, ""))
        if record:
            # Post-seal custody goes to custody-log.json, never into the sealed manifest.
            custody_entries.append(
                {"t_utc": now(), "item": item["id"], "actor": "verifier",
                 "action": "verified", "note": "PASS" if rows[-1][1] == "PASS" else "FAIL"})

    # Seal check.
    seal_path = manifest_path + ".sha256"
    seal_status = "ABSENT"
    if os.path.exists(seal_path):
        want = open(seal_path, encoding="utf-8").read().split()[0]
        got = hashlib.sha256(open(manifest_path, "rb").read()).hexdigest()
        if want == got:
            seal_status = "PASS"
        else:
            seal_status = "FAIL"; ok = False

    # Unlisted files (additions) — reported as a warning, not a failure.
    unlisted = []
    for root, _dirs, files in os.walk(case_dir):
        for name in files:
            full = os.path.join(root, name)
            rel = os.path.relpath(full, case_dir)
            if name in IGNORE_NAMES or name.endswith(IGNORE_SUFFIXES):
                continue
            if rel not in listed:
                unlisted.append(rel)

    # Report.
    print(f"{'ITEM':6} {'RESULT':6} {'FIELD':14} EXPECTED/PATH            OBSERVED")
    print("-" * 70)
    for iid, res, field, a, b in rows:
        print(f"{iid:6} {res:6} {field:14} {a:24} {b}")
    print("-" * 70)
    print(f"manifest seal: {seal_status}")
    if unlisted:
        print(f"WARNING: {len(unlisted)} file(s) in the case tree not listed in the manifest:")
        for u in sorted(unlisted):
            print(f"  + {u}")
    if record and custody_entries:
        log_path = os.path.join(case_dir, "custody-log.json")
        log = json.load(open(log_path, encoding="utf-8")) if os.path.exists(log_path) else []
        log.extend(custody_entries)
        with open(log_path, "w", encoding="utf-8") as fh:
            json.dump(log, fh, indent=2); fh.write("\n")
        print(f"(recorded {len(custody_entries)} verified actions in custody-log.json)")
    print("\n" + ("VERIFY: PASS" if ok else "VERIFY: FAIL"))
    return ok


def demo_tamper(manifest_path, item_id):
    case_dir = os.path.dirname(os.path.abspath(manifest_path))
    with open(manifest_path, encoding="utf-8") as fh:
        data = json.load(fh)
    item = next((it for it in data["items"] if it["id"] == item_id), None)
    if item is None:
        sys.exit(f"no such item {item_id}")
    original = os.path.join(case_dir, item["stored_original"])
    with tempfile.TemporaryDirectory() as tmp:
        copy = os.path.join(tmp, os.path.basename(original))
        shutil.copy2(original, copy)
        before = sha256_file(copy)
        size = os.path.getsize(copy)
        off = size // 2
        with open(copy, "r+b") as fh:
            fh.seek(off)
            b = fh.read(1)
            fh.seek(off)
            fh.write(bytes([b[0] ^ 0xFF]))      # flip one byte
        after = sha256_file(copy)
        print(f"Tamper demo on a throwaway copy of {item_id} ({item['stored_original']})")
        print(f"  size:           {size} bytes (unchanged by a 1-byte flip)")
        print(f"  original sha256: {before}")
        print(f"  flipped  sha256: {after}")
        print(f"  byte offset {off}: changed {b.hex()} -> {bytes([b[0]^0xFF]).hex()}")
        print()
        print(f"A verify against the manifest would report:")
        print(f"  {item_id}   FAIL   sha256   expected {item['sha256'][:16]}…  observed {after[:16]}…")
        print("\nOne changed byte changes the whole digest (avalanche); size alone would not catch it.")


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--manifest", required=True)
    p.add_argument("--record", action="store_true",
                   help="append a 'verified' custody entry to each item")
    p.add_argument("--demo-tamper", metavar="ITEM_ID",
                   help="run the one-byte tamper demonstration on a throwaway copy")
    a = p.parse_args()
    if a.demo_tamper:
        demo_tamper(a.manifest, a.demo_tamper)
        return
    sys.exit(0 if verify(a.manifest, a.record) else 1)


if __name__ == "__main__":
    main()
