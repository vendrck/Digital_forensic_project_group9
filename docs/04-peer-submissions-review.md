# What Other Teams' Submissions Tell Us About the Requirements

*2026-12-06. Based on the text of 18 files from 11 groups in `../Other teams/` (IT4450E Digital Forensics, HUST). Figures, images and slide notes were not read.*

## What is confirmed and what is inferred

No file quotes a rubric, page limit, deadline or mandated citation style. The requirements below are **inferred from what teams produced**, not read from a course document. The only description of the assignment itself is Group 4's:

> "The assignment has two connected parts. The theory component covers fundamental concepts, the general model, spatial techniques and security. The implementation component requires working spatial-domain techniques and a defensible evaluation and comparison."

That matches our topic sheet (theory + case study with demonstration) and adds one expectation: the implementation must be **evaluated**, not just shown.

Other course-level signals:
- Course code IT4450E; title lines such as "IT4450E Digital Forensics — Group Project Report" (Group 10).
- Progress checkpoint around 16–23 Nov 2026; Group 2 notes "a specific submission deadline has not yet been agreed".
- Group 11 has items "pending lecturer confirmation", so the lecturer does give feedback on demo content.

## What teams hand in

| Item | Range seen | Our target |
|---|---|---|
| Report | 13–22 pages, 5,500–9,400 words (near-final) | ~18–22 pages |
| Slides | 7–30 slides | ~20 slides |
| Demo | Live app, one-command pipeline (Group 12), or lab walkthrough | Live run + recording |
| Language | English (one team wrote the report in Vietnamese) | English |
| Citations | IEEE numeric in most; one author-year | IEEE |
| Roles | Only Group 7 has a contribution table | Include one |

Typical near-final report structure (Group 10 Android, the most rigorous): Introduction → Background → Methodology → Results → Discussion (incl. corrections) → Conclusion → Appendices (inventory, reproduction commands, verification checklist).

## What the strongest submissions have in common

1. **SHA-256 on every artefact, originals kept, analysis on working copies**, with a custody record (all groups; Group 18 and Group 12 do it best).
2. **Timeline in UTC with the timezone stated**, and event time kept apart from ingestion time (Groups 2, 3, 10).
3. **Explicit limits**: a limitations list, a "What this does NOT prove" slide (Group 12), claim boundaries (Group 4), a corrections/retractions table (Group 10).
4. **Claim-to-evidence traceability**: every finding points to a source file, offset and hash (Groups 10, 18).
5. **Measured results, not just screenshots**: method comparisons with numbers (Group 10: 998 MB vs 174 MB), precision/recall on detection rules (Group 11).
6. **A control or negative result** (Group 10's control experiment; Group 12's "most useful result is negative").
7. **Reproducibility**: one-command demo producing a report (Group 12), reproduction commands and a verification checklist in an appendix (Group 10).

## Group 12 (IoT malware forensics): the overlap to avoid

The closest topic to ours. They analyse simulated IoT malware binaries plus the CUBE-MALIOT-2021 metadata dataset, with a six-stage pipeline over three evidence zones, a hash-chained ledger as chain of custody and a one-byte tamper demo. Their only framework citation is Stoyanova et al. 2020.

Our project differs in kind: a smart home with a **staged network intrusion**, investigated across network, hub and device evidence (plus a real ESP32). We should not present a malware pipeline. Our theory chapter should also cover far more frameworks than theirs (we compare ~10).

## Changes to our plan

| # | Change | Where |
|---|---|---|
| 1 | **Control run**: a legitimate unlock by the homeowner through the HA UI, so the analysis shows it can tell owner from attacker | Phase 3 incident script |
| 2 | **Blind analysis vs. ground truth**: the incident script writes a sealed ground-truth log; analysis is done without it, then compared (precision/recall of reconstructed events) | Phases 3–4 |
| 3 | **Evidence ledger + verify + tamper test**: manifest with hashes and custody entries, a verify script, a demo where one changed byte is detected | Phase 3 acquisition |
| 4 | **Numbers**: Suricata TP/FP on the attack steps, timeline coverage per source, what the cover-up removed vs. what survived per source | Phase 4 |
| 5 | **One-command demo** (`scripts/demo.sh`: reset → incident → acquire → analyse → HTML/CSV report) | Phase 5 |
| 6 | Report sections: claim-to-evidence table, "what this does not prove", limitations, appendix with reproduction commands and a verification checklist, roles table | Report |

## Still worth asking the lecturer

Report length, final deadline, whether a recorded demo is acceptable as backup, and whether a mandatory template exists. None of the peer submissions answers these.
