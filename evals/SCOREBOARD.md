# Scoreboard

Written by `evals/compare/scoreboard.py`; do not edit by hand.

**Finish line: 5 of 7 bars met on reports Hecate has never seen.**

**Latest run: FIRST RUN.** Nothing earlier on these reports to compare with.

## Finish line

| Measure | Bar | Result | State |
|---|---|---|---|
| Parse and run in the lab | 100% | 37 of 37 (100%) | met |
| Hunts using unknown fields | 0 | 0 | met |
| Quote is in the report and supports the hunt | at least 95% | 37 of 37 (100%) found, 14 of 16 (88%) found and supported in sample | missed |
| Would run as is or after minor edits | at least 80% | 14 of 16 (88%) | met |
| Labelled behaviors covered | at least 60% | 52 of 80 (65%) | met |
| Behaviors neither covered nor listed, including those that cannot be hunted | 0 | 1 | missed |
| Reports with nothing to hunt that get no hunts | 3 of 3 | 3 of 3 (100%) | met |

## Every run

A good hunt passes every automatic check, and a person would run it as is or after minor edits.
Each run is compared with the best earlier run on the same reports.

| Date | Version | Prompt | Reports | Good hunts per report | Share that are good | Hunts | Gaps | Cost | Verdict | Note |
|---|---|---|---|---|---|---|---|---|---|---|
| 2026-12-30 | hecate-sonnet | unknown | 3 development | 2.0 | 29% | 21 | 6 | $2.85 | FIRST RUN | Step 5: the current path |
| 2026-12-30 | hecate-local | unknown | 3 development | 1.0 | 11% | 27 | 7 | $0.00 | NO CLEAR CHANGE | Step 5: the current path on the local model |
| 2026-12-30 | prompt | unknown | 3 development | 12.3 | 86% | 43 | 35 | $0.32 | FORWARD | Step 5: one short prompt |
| 2026-12-30 | report-hunts | unknown | 3 development | 10.9 | 93% | 35 | 26 | $0.35 | NO CLEAR CHANGE | Phase 2: report-hunts generator with checks and one repair |
| 2026-12-30 | report-hunts | unknown | 3 development | 13.3 | 100% | 40 | 22 | $0.35 | FORWARD | Precise events, exact names, quotes that fit; event.category added |
| 2026-12-30 | report-hunts | unknown | 3 unseen | 18.9 | 93% | 61 | 32 | $0.44 | FIRST RUN | First unseen reports: Linux, Windows and Microsoft 365 |
| 2026-12-31 | report-hunts | 0c22d1c0 | 1 development | 6.0 | 86% | 7 | 8 | $0.08 | FIRST RUN | Teams report again, with Microsoft cloud fields. Same report before: 4.0 good hunts, 100% good; no clear change |
| 2026-12-31 | report-hunts | c9aeebe2 | 5 unseen | 7.2 | 90% | 40 | 42 | $0.41 | FIRST RUN | Five new reports, after rewrites; tests and rewrites cost another $1.04. 3 hunts use process.code_signature.signed, which Elastic does not have |
| 2026-12-31 | report-hunts | 01f4dcf7 | 7 unseen | 9.9 | 96% | 72 | 53 | $0.70 | FIRST RUN | Seven new reports, two with nothing to hunt (both got no hunts), after rewrites; tests and rewrites cost another $1.80. Marks filled in by an agent and checked by chemch. 16 of 25 quotes marked as supporting the hunt |
| 2027-01-01 | report-hunts | a2ab4452 | 8 unseen | 4.7 | 95% | 39 | 55 | $0.63 | FIRST RUN | Eight new reports, three with nothing to hunt (all got no hunts); making test events and lab checks cost another $1.00. Marks and labels were drafted by agents and checked by chemch; coverage was scored by Claude. 2 of 32 behaviors were neither covered nor listed (published file hashes) |
| 2027-01-01 | report-hunts | 26594038 | 8 unseen | 6.1 | 92% | 53 | 70 | $0.67 | FIRST RUN | Eight new reports, three with nothing to hunt (one got a hunt); making test events and lab checks cost another $1.50. Marks and labels were drafted by agents and checked by chemch; coverage was scored by Claude, with close calls noted |
| 2027-01-02 | report-hunts | 560dee06 | 8 unseen | 4.0 | 88% | 37 | 52 | $0.53 | FIRST RUN | Eight new reports, three with nothing to hunt (all got no hunts); making test events and lab checks cost another $1.27. Labels were drafted by an agent and checked by chemch; marks were supplied by chemch; coverage was scored by Claude, with close calls noted |
