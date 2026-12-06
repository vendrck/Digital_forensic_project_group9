#!/usr/bin/env python3
"""Score a blind reconstruction against the sealed ground truth (docs/05 Part 2).

Reads:  reconstructed.json (reconstructed-v1) and ground-truth.json (ground-truth-v1).
Writes: analysis-out/score.json and a readable report to stdout.

Matching rule (docs/05 2.4): a reconstructed event matches a ground-truth event when
action and target match (after alias normalisation) and the times are within a
tolerance window — ±5 s for events timed from the wire or a log, ±120 s for events an
analyst flags as db_only (only a recorder write-time is available). Actor is NOT part
of the match; it is scored separately as attribution accuracy, so the owner-vs-attacker
unlock pair is the decisive cell. Assignment is greedy by smallest time difference,
one-to-one. Stdlib only.
"""

import argparse
import hashlib
import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

TIGHT_S = 5.0
RELAXED_S = 120.0

ACTION_ALIAS = {
    "credential_capture": "credential_access",
    "brute_force": "credential_access",
}
TARGET_ALIAS = {
    "motion": "motion_hall", "motion_sensor": "motion_hall",
    "camera": "cam_frontdoor", "cam": "cam_frontdoor",
    "lock": "frontdoor_lock", "door_lock": "frontdoor_lock",
}


def na(action):
    return ACTION_ALIAS.get(action, action)


def nt(target):
    return TARGET_ALIAS.get(target, target)


def parse_t(s):
    s = s.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    d = datetime.fromisoformat(s)
    return d.replace(tzinfo=timezone.utc) if d.tzinfo is None else d.astimezone(timezone.utc)


def load_events(path):
    data = json.load(open(path, encoding="utf-8"))
    return data["events"] if isinstance(data, dict) else data


def verify_seal(gt_path):
    seal = Path(str(gt_path) + ".sha256")
    if not seal.exists():
        return "ABSENT"
    want = seal.read_text().split()[0]
    got = hashlib.sha256(Path(gt_path).read_bytes()).hexdigest()
    return "PASS" if want == got else "FAIL"


def match(gt, rc):
    """Greedy one-to-one assignment. Returns (pairs, unmatched_gt, unmatched_rc)."""
    cands = []
    for gi, g in enumerate(gt):
        for ri, r in enumerate(rc):
            if na(g["action"]) == na(r["action"]) and nt(g["target"]) == nt(r["target"]):
                # Relaxed window for events whose timestamp is not the true event time:
                # recorder DB write-times (db_only) and the scan (a sustained activity
                # whose IDS alert fires mid-scan, not at the ground-truth instant).
                coarse = r.get("db_only") or na(r["action"]) == "scan"
                tol = RELAXED_S if coarse else TIGHT_S
                dt = abs((parse_t(g["t_utc"]) - parse_t(r["t_utc"])).total_seconds())
                if dt <= tol:
                    cands.append((dt, gi, ri))
    cands.sort()
    used_g, used_r, pairs = set(), set(), []
    for dt, gi, ri in cands:
        if gi in used_g or ri in used_r:
            continue
        used_g.add(gi); used_r.add(ri); pairs.append((gi, ri, dt))
    unmatched_gt = [i for i in range(len(gt)) if i not in used_g]
    unmatched_rc = [i for i in range(len(rc)) if i not in used_r]
    return pairs, unmatched_gt, unmatched_rc


def rate(n, d):
    return round(n / d, 4) if d else None


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--reconstructed", type=Path, default=Path("analysis-out/reconstructed.json"))
    ap.add_argument("--ground-truth", type=Path, default=Path("evidence/case/ground-truth.json"))
    ap.add_argument("--out", type=Path, default=Path("analysis-out/score.json"))
    args = ap.parse_args()

    seal = verify_seal(args.ground_truth)
    if seal == "FAIL":
        sys.exit("ground-truth seal FAILED — refusing to score (was it edited after sealing?)")
    gt = load_events(args.ground_truth)
    rc = load_events(args.reconstructed)

    pairs, miss, spurious = match(gt, rc)
    tp, fp, fn = len(pairs), len(spurious), len(miss)
    precision, recall = rate(tp, tp + fp), rate(tp, tp + fn)
    f1 = rate(2 * (precision or 0) * (recall or 0), (precision or 0) + (recall or 0)) \
        if precision and recall else None

    # event-type confusion matrix (rows gt action, cols rc action + MISSED)
    actions = sorted({na(e["action"]) for e in gt} | {na(e["action"]) for e in rc})
    conf = {a: {b: 0 for b in actions} for a in actions}
    conf_missed = {a: 0 for a in actions}
    spurious_row = {a: 0 for a in actions}
    for gi, ri, _ in pairs:
        conf[na(gt[gi]["action"])][na(rc[ri]["action"])] += 1
    for gi in miss:
        conf_missed[na(gt[gi]["action"])] += 1
    for ri in spurious:
        spurious_row[na(rc[ri]["action"])] += 1

    # per-event correctness + attribution
    per_event, attr = [], {"owner": {"owner": 0, "attacker": 0, "other": 0},
                           "attacker": {"owner": 0, "attacker": 0, "other": 0}}
    for gi, ri, dt in pairs:
        g, r = gt[gi], rc[ri]
        g_actor, r_actor = g.get("actor"), r.get("actor")
        actor_ok = g_actor == r_actor
        if g_actor in attr:
            col = r_actor if r_actor in ("owner", "attacker") else "other"
            attr[g_actor][col] += 1
        g_src = g.get("src", {})
        r_src = r.get("src", {})
        fields, correct = 0, 0
        for k in ("ip", "mqtt_clientid", "clientid"):
            gv = g_src.get(k if k != "clientid" else "mqtt_clientid")
            rv = r_src.get(k if k != "mqtt_clientid" else "clientid")
            if k == "clientid" and "mqtt_clientid" in g_src:
                continue
            if gv not in (None, ""):
                fields += 1
                if str(gv) == str(rv):
                    correct += 1
        per_event.append({
            "gid": g.get("gid"), "rid": r.get("rid"), "action": na(g["action"]),
            "target": nt(g["target"]), "dt_s": round(dt, 3),
            "actor_expected": g_actor, "actor_reconstructed": r_actor,
            "actor_correct": actor_ok, "time_within_tight": dt <= TIGHT_S,
            "src_fields_correct": f"{correct}/{fields}",
        })

    attr_total = sum(sum(v.values()) for v in attr.values())
    attr_correct = attr["owner"]["owner"] + attr["attacker"]["attacker"]

    result = {
        "ground_truth_seal": seal,
        "counts": {"tp": tp, "fp": fp, "fn": fn,
                   "ground_truth_events": len(gt), "reconstructed_events": len(rc)},
        "detection": {"precision": precision, "recall": recall, "f1": f1},
        "confusion_matrix": {"actions": actions, "matrix": conf,
                             "missed": conf_missed, "spurious": spurious_row},
        "per_event": per_event,
        "attribution": {"matrix": attr, "accuracy": rate(attr_correct, attr_total),
                        "correct": attr_correct, "total": attr_total},
        "missed_events": [gt[i].get("gid") for i in miss],
        "spurious_events": [rc[i].get("rid") for i in spurious],
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2); fh.write("\n")

    # ---- readable report ----
    print(f"Ground-truth seal: {seal}")
    print(f"Detection:  TP={tp} FP={fp} FN={fn}   "
          f"precision={_pct(precision)} recall={_pct(recall)} F1={_pct(f1)}")
    print("\nEvent-type confusion (rows=ground truth, cols=reconstructed):")
    hdr = "  " + "".join(f"{a[:10]:>12}" for a in actions) + f"{'MISSED':>10}"
    print(hdr)
    for a in actions:
        line = f"{a[:14]:14}" + "".join(f"{conf[a][b]:>12}" for b in actions)
        print(line + f"{conf_missed[a]:>10}")
    print("SPURIOUS      " + "".join(f"{spurious_row[b]:>12}" for b in actions))
    print(f"\nAttribution (owner vs attacker) accuracy: "
          f"{_pct(result['attribution']['accuracy'])} "
          f"({attr_correct}/{attr_total})")
    print(f"{'':12}{'pred owner':>14}{'pred attacker':>16}{'other':>8}")
    for a in ("owner", "attacker"):
        print(f"{'actual '+a:12}{attr[a]['owner']:>14}{attr[a]['attacker']:>16}{attr[a]['other']:>8}")
    print("\nPer-event:")
    for pe in per_event:
        flag = "ok" if pe["actor_correct"] else "ACTOR-WRONG"
        print(f"  {pe['gid'] or '?':3}->{pe['rid'] or '?':4} {pe['action']:16} {pe['target']:22}"
              f" dt={pe['dt_s']:>6}s actor={pe['actor_reconstructed'] or '-':8} {flag}"
              f" src={pe['src_fields_correct']}")
    if result["missed_events"]:
        print("Missed:", ", ".join(x for x in result["missed_events"] if x))
    print(f"\nWrote {args.out}")


def _pct(v):
    return "n/a" if v is None else f"{v:.1%}"


if __name__ == "__main__":
    main()
