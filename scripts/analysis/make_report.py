#!/usr/bin/env python3
# Read timeline.csv, score.json and an evidence manifest and write a self-contained report.html.
import argparse
from collections import Counter
import csv
from html import escape
import json
from pathlib import Path
import sys


TIMELINE_COLUMNS = (
    "t_utc", "source", "zone", "actor", "action", "target", "host_ip",
    "client_id", "evidence_ref", "detail",
)
EVIDENCE_COLUMNS = ("id", "zone", "sha256")

PAGE_START = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Smart-home IoT forensic report</title>
<style>
  :root { color-scheme: light; color: #142334; background: #f3f6f9; }
  body { margin: 0; font: 16px/1.55 system-ui, sans-serif; }
  main { max-width: 94rem; margin: auto; padding: 2rem clamp(1rem, 4vw, 3rem); }
  h1, h2, h3 { line-height: 1.25; }
  section { background: white; padding: 1rem 1.25rem; margin: 1rem 0;
            border: 1px solid #ccd7e3; border-radius: .5rem; }
  .scroll { overflow: auto; }
  table { border-collapse: collapse; width: 100%; font-size: .9rem; }
  caption { text-align: left; font-weight: 650; margin: .75rem 0 .4rem; }
  th, td { padding: .45rem .6rem; border-bottom: 1px solid #d6e0eb;
           text-align: left; vertical-align: top; overflow-wrap: anywhere; }
  th { background: #e8eff7; }
  tbody tr:nth-child(even) { background: #f5f8fb; }
  .timeline { min-width: 75rem; }
  .timeline td:first-child { white-space: nowrap; }
  .timeline td:last-child { min-width: 16rem; white-space: pre-wrap; }
  .evidence td:last-child { font-family: ui-monospace, monospace; }
</style>
</head>
<body>
<main>
<h1>Smart-home IoT forensic report</h1>
"""

LIMITS = """<section>
<h2>What this does NOT prove</h2>
<ul>
<li>Attribution is a testbed inference from IP addresses and MQTT Client IDs.
Identifying the person who initiated a command requires independent account or access evidence.</li>
<li>An <code>UNLOCK</code> publish records a command. Establishing physical lock movement
requires independent device or physical evidence.</li>
<li>A zero-length retained publish records a deletion request. Establishing its effect
requires evidence of broker acceptance and retained state.</li>
<li>SYN bursts show scan-like traffic. Identifying the scanner software requires
additional evidence. Credential use and authentication failures leave open how the
credentials were acquired.</li>
<li>Event order and scoring depend on timestamp alignment, capture coverage,
and the scope of the supplied ground truth.</li>
</ul>
</section>
</main>
</body>
</html>
"""


def cell(value):
    return escape("" if value is None else str(value), quote=True)


def write_table(handle, caption, headers, rows, css_class=""):
    handle.write(f'<div class="scroll" tabindex="0" role="region" aria-label="{cell(caption)}">')
    handle.write(f'<table class="{cell(css_class)}"><caption>{cell(caption)}</caption>')
    handle.write("<thead><tr>")
    for name in headers:
        handle.write(f'<th scope="col">{cell(name)}</th>')
    handle.write("</tr></thead><tbody>\n")
    for row in rows:
        handle.write("<tr>")
        for value in row:
            handle.write(f"<td>{cell(value)}</td>")
        handle.write("</tr>\n")
    handle.write("</tbody></table></div>\n")


def load_json(path):
    with path.open(encoding="utf-8-sig") as handle:
        return json.load(handle)


def load_manifest(path):
    records = load_json(path)
    if isinstance(records, dict):
        for key in ("evidence", "items", "files", "artifacts"):
            if key in records:
                records = records[key]
                break
    if not isinstance(records, list):
        raise ValueError(f"{path}: expected an evidence array or an object containing one")
    for index, row in enumerate(records, 1):
        if not isinstance(row, dict) or not all(key in row for key in EVIDENCE_COLUMNS):
            raise ValueError(f"{path}: evidence item {index} requires id, zone and sha256")
    return records


def load_timeline(path):
    with path.open(encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle, strict=True)
        missing = set(TIMELINE_COLUMNS).difference(reader.fieldnames or ())
        if missing:
            raise ValueError(f"{path}: missing columns: {', '.join(sorted(missing))}")
        rows = []
        for row in reader:
            if None in row or any(row[key] is None for key in TIMELINE_COLUMNS):
                raise ValueError(f"{path}:{reader.line_num}: wrong number of CSV fields")
            rows.append(row)
        return rows


def percent(value):
    return "n/a" if value is None else f"{value:.1%}"


def metric_row(label, row):
    return (label, row["tp"], row["fp"], row["fn"],
            percent(row["precision"]), percent(row["recall"]))


def render(handle, timeline, scoring, evidence):
    source_counts = Counter(row["source"] for row in timeline)
    source_text = ", ".join(f"{name} ({count})" for name, count in sorted(source_counts.items()))
    time_range = (
        f'{min(row["t_utc"] for row in timeline)} to {max(row["t_utc"] for row in timeline)}'
        if timeline else "No timeline events"
    )

    handle.write(PAGE_START)
    handle.write("<section><h2>Summary</h2>")
    handle.write(f"<p>{len(timeline)} timeline events and {len(evidence)} evidence items.</p>")
    handle.write(f"<p>UTC range: {cell(time_range)}</p>")
    if source_text:
        handle.write(f"<p>Events by source: {cell(source_text)}</p>")
    unlocks = Counter(row["actor"] for row in timeline if row["action"] == "UNLOCK")
    if unlocks:
        labels = ", ".join(f"{actor or 'unknown'} ({count})" for actor, count in sorted(unlocks.items()))
        handle.write(f"<p>Inferred UNLOCK attribution: {cell(labels)}</p>")
    handle.write("</section>\n")

    handle.write("<section><h2>Evidence</h2>")
    write_table(handle, "Manifest entries", EVIDENCE_COLUMNS,
                ((row[key] for key in EVIDENCE_COLUMNS) for row in evidence), "evidence")
    handle.write("</section>\n")

    handle.write("<section><h2>Unified timeline</h2>")
    write_table(handle, "Events in UTC", TIMELINE_COLUMNS,
                ((row[key] for key in TIMELINE_COLUMNS) for row in timeline), "timeline")
    handle.write("</section>\n")

    det = scoring["detection"]
    counts = scoring["counts"]
    attribution = scoring["attribution"]
    handle.write("<section><h2>Blind-reconstruction scoring</h2>")
    handle.write(
        f"<p>Ground-truth seal: <strong>{cell(scoring.get('ground_truth_seal'))}</strong>. "
        f"Reconstructed {cell(counts['reconstructed_events'])} event claims against "
        f"{cell(counts['ground_truth_events'])} sealed ground-truth events.</p>"
    )
    handle.write(
        f"<p>Detection: TP={cell(counts['tp'])} FP={cell(counts['fp'])} "
        f"FN={cell(counts['fn'])} &mdash; precision {cell(percent(det['precision']))}, "
        f"recall {cell(percent(det['recall']))}, F1 {cell(percent(det['f1']))}.</p>"
    )
    # event-type confusion matrix
    cm = scoring["confusion_matrix"]
    acts = cm["actions"]
    conf_rows = []
    for a in acts:
        conf_rows.append([a] + [cm["matrix"][a][b] for b in acts] + [cm["missed"][a]])
    conf_rows.append(["SPURIOUS"] + [cm["spurious"][b] for b in acts] + [""])
    write_table(handle, "Event-type confusion (rows = ground truth, cols = reconstructed)",
                ["GT \\ Recon"] + acts + ["MISSED"], conf_rows)
    # attribution
    am = attribution["matrix"]
    handle.write(
        f"<p>Owner/attacker attribution accuracy: "
        f"{cell(percent(attribution['accuracy']))} "
        f"({cell(attribution['correct'])}/{cell(attribution['total'])} matched events). "
        f"This is the decisive owner-vs-attacker result.</p>"
    )
    write_table(handle, "Attribution confusion",
                ("Actual \\ Predicted", "owner", "attacker", "other"),
                ((actor, am[actor]["owner"], am[actor]["attacker"], am[actor]["other"])
                 for actor in ("owner", "attacker")))
    # per-event trace
    write_table(handle, "Per-event reconstruction",
                ("GID", "RID", "action", "target", "Δt (s)", "actor",
                 "actor ok?", "src fields"),
                ((pe.get("gid"), pe.get("rid"), pe["action"], pe["target"], pe["dt_s"],
                  pe["actor_reconstructed"], "yes" if pe["actor_correct"] else "NO",
                  pe["src_fields_correct"]) for pe in scoring["per_event"]))
    if scoring.get("missed_events"):
        handle.write(f"<p>Missed events: {cell(', '.join(x for x in scoring['missed_events'] if x))}</p>")
    handle.write("</section>\n")
    handle.write(LIMITS)


def main():
    parser = argparse.ArgumentParser(
        description="Create report.html from a manifest and the timeline and score in --out-dir."
    )
    parser.add_argument("manifest", type=Path, help="Evidence manifest JSON")
    parser.add_argument("--timeline", type=Path, help="Override the input timeline.csv")
    parser.add_argument("--score", type=Path, help="Override the input score.json")
    parser.add_argument("--out-dir", type=Path, default=Path("analysis-out"))
    args = parser.parse_args()

    try:
        csv.field_size_limit(sys.maxsize)
        timeline = load_timeline(args.timeline or args.out_dir / "timeline.csv")
        scoring = load_json(args.score or args.out_dir / "score.json")
        evidence = load_manifest(args.manifest)
        args.out_dir.mkdir(parents=True, exist_ok=True)
        output = args.out_dir / "report.html"
        with output.open("x", encoding="utf-8") as handle:
            try:
                render(handle, timeline, scoring, evidence)
            except (KeyError, TypeError, AttributeError, ValueError) as exc:
                raise ValueError(f"Invalid scoring data: {exc}") from exc
    except (OSError, ValueError, csv.Error) as exc:
        parser.exit(1, f"Report generation failed: {exc}\n")
    print(f"Wrote {output}")


if __name__ == "__main__":
    main()
