# Scoreboard

Written by `evals/compare/scoreboard.py`; do not edit by hand.

**Finish line: 2 of 7 bars met on reports Hecate has never seen.**

**Latest run: FIRST RUN.** Nothing earlier on these reports to compare with.

## Finish line

| Measure | Bar | Result | State |
|---|---|---|---|
| Parse and run in the lab | 100% | 58 of 61 (95%) | missed |
| Hunts using unknown fields | 0 | 0 | met |
| Quote is in the report and supports the hunt | at least 95% | 61 of 61 (100%) found; support not marked | not measured |
| Would run as is or after minor edits | at least 80% | 13 of 14 (93%) | met |
| Labelled behaviors covered | at least 60% |  | not measured |
| Labelled behaviors neither covered nor listed | 0 |  | not measured |
| Reports with nothing to hunt that get no hunts | 3 of 3 |  | not measured |

## Every run

A good hunt passes every automatic check, and a person would run it as is or after minor edits.
Each run is compared with the best earlier run on the same reports.

| Date | Version | Reports | Good hunts per report | Share that are good | Hunts | Gaps | Cost | Verdict | Note |
|---|---|---|---|---|---|---|---|---|---|
| 2026-12-30 | hecate-sonnet | 3 development | 2.0 | 29% | 21 | 6 | $2.85 | FIRST RUN | Step 5: the current path |
| 2026-12-30 | hecate-local | 3 development | 1.0 | 11% | 27 | 7 | $0.00 | NO CLEAR CHANGE | Step 5: the current path on the local model |
| 2026-12-30 | prompt | 3 development | 12.3 | 86% | 43 | 35 | $0.32 | FORWARD | Step 5: one short prompt |
| 2026-12-30 | report-hunts | 3 development | 10.9 | 93% | 35 | 26 | $0.35 | NO CLEAR CHANGE | Phase 2: report-hunts generator with checks and one repair |
| 2026-12-30 | report-hunts | 3 development | 13.3 | 100% | 40 | 22 | $0.35 | FORWARD | Precise events, exact names, quotes that fit; event.category added |
| 2026-12-30 | report-hunts | 3 unseen | 18.9 | 93% | 61 | 32 | $0.44 | FIRST RUN | First unseen reports: Linux, Windows and Microsoft 365 |
