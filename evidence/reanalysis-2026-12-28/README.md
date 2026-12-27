# Re-analysis of the 26 December 2026 evidence

The sealed package from release `case-run-2026-12-26` was analysed again with the current
scripts, on 28 December 2026 local time (27 December, 19:34 UTC). No new incident was
staged, and the package verified before and after the analysis.

- `custody-log.json`: the released log plus ten new checkouts, one for each item the scripts
  read. The first two entries are the original ones from 26 December. The new checkouts were
  run by Claude for the project group, and the log says so.
- `reconstructed.json`, `score.json`: the output. It gives 915 timeline events, seven of
  seven events recovered, precision, recall and F1 of 1.00, and attribution 7/7.

The custody log sits outside the manifest seal, so adding entries does not affect the sealed
evidence. Suricata 7.0.3 was run locally in single-threaded mode instead of the Docker image
that `scripts/demo.sh` uses.
