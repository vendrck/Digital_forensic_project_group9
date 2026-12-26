# Handoff

Last updated: 2026-12-26.

## Where the project stands

The report (`docs/report/report.pdf`, `report.docx`) and slides (`docs/report/slides.pptx`)
are complete and rebuilt from the Markdown sources. Phases 1–4 of `PLAN.md` are done.
Phase 5 is done apart from the items under "Still open" below.

The case study was rerun from scratch on 2026-12-26 on a second machine, and the result
reproduced: all fifteen evidence items and the manifest seal verify, the ground-truth seal
verifies, and the reconstruction scores precision, recall and F1 of 1.00 with owner-vs-attacker
attribution 7/7. Chapter 6 and the slides now carry that run's values (915 timeline rows,
about 130 MB package, owner user context `ac81acb6...`, owner unlock about 8 s before the scan).

## What changed on 2026-12-26

- **Demo fixes (`scripts/demo.sh`).**
  - The reset, Suricata and Zeek containers now run with `--security-opt label=disable`.
    On an SELinux host they could not read the bind-mounted repo, and the failures were
    hidden by `|| true` and `>/dev/null`. The visible symptoms were "suricata step skipped"
    (recall 6/7) and, on a second run, an HTTP 404 from Home Assistant onboarding because
    the old HA state was never reset.
  - Zeek was invoked without the `zeek` binary name, so it had never actually run.
  - Suricata now runs with `--runmode single`. With several worker threads its threshold
    count (20 SYNs in 10 s) was non-deterministic, and in one trial the scan alert fired on
    an unrelated connection 13 s after the scan. Chapter 6 now mentions this.
- **Report build (`docs/report/build.sh`).** The LibreOffice Basic-macro route for filling
  the table of contents no longer works on LibreOffice 26.x, and a stale `report.pdf`
  hid the failure. It is replaced by `docs/report/docx_to_pdf.py` (Python-UNO, needs
  `libreoffice-pyuno`), and the old PDF is deleted before each build.
- **Citations.** Oriwoh [7] pp. 608–615 and Zia [12] Art. No. 55, pp. 1–7 were confirmed.
  The article numbers for Meffert [11] and Dorai [18] could not be confirmed (ACM DL and
  DBLP refuse scripted access), so they were replaced by the Crossref page ranges
  (pp. 1–11 and pp. 1–10). See `docs/06-verified-citations.md` §4.
- **Proofreading.** The slides now use the report's term "source categories" for network,
  hub and devices and keep "zone" for the 1-2-3 model; the cover-up is credited to both
  the broker log and the capture. "chapter N" is capitalised consistently.
- **README.** The recall wording now matches the report (1.00 with Suricata, 6/7 without),
  and the security notes warn that the capture contains the HA owner password.

## Evidence package

The sealed package from the 2026-12-26 run is published as the GitHub release
[`case-run-2026-12-26`](https://github.com/vendrck/Digital_forensic_project_group9/releases/tag/case-run-2026-12-26)
(`evidence-case-2026-12-26.zip`, 46 MB, SHA-256 `e34d22c7...00ee99`, also in the release
notes). The repository is public, and the capture inside contains the lab's HA owner
password in cleartext; the user accepted that, as it is a lab-only password. Locally the
package is at `evidence/case/` (git-ignored).

## Still open

1. **Record the backup demo** (owner: the user). Run `scripts/demo.sh`; one clean run
   takes about 6 minutes, most of it Home Assistant start-up.
2. **Rehearse the live demo** (owner: the team).
3. **Questions for the lecturer** (from `PLAN.md` §8): final deadline, report length,
   mandated citation style.
4. **Optional:** read the ACM DL pages for Meffert [11] and Dorai [18] and add the article
   numbers back if the IEEE style requires them.

The ESP32 is deliberately out of scope; it stays under future work in Chapter 7.

## How to run

```
# testbed/.env must exist (see README "Setup"). Agents may be blocked from writing it.
scripts/demo.sh                         # full run, about 6 minutes
bash docs/report/build.sh               # report.docx, report.pdf, slides.pptx
python3 scripts/verify.py --manifest evidence/case/manifest.json
```

## Gotchas

- The weak MQTT passwords in `testbed/.env` are part of the attack; do not change them.
- `scripts/demo.sh` resets the lab by default and deletes `evidence/case/`,
  `analysis-out/` and `work/`. Archive a package you want to keep before running it again.
- Each run produces new timestamps, hashes and user IDs. If you rerun and want the report
  to match the new package, update the run-specific values in Chapter 6 and the slides
  (listed under "Where the project stands").
