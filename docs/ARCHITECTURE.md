# Core architecture

Core (`hecate_agent`) is a Python library and Click CLI. Runner imports its API
in-process and uses the CLI where required. They must therefore resolve compatible
packages in the same runtime environment.

| Layer | Implementation |
| --- | --- |
| Source evidence and telemetry composition | `behavior_extraction.py` verifies passages, `behavior_composition.py` maps supported behaviors to queries and records gaps |
| Public report hunts | `report_hunts.py` checks queries and quotes and looks up the report lines behind each name, path and address, `report_events.py` prepares controls, Runner records review and lab outcomes |
| CLI and workflows | `hecate_agent/commands/`, `hecate_agent/cli.py` |
| Public in-process API | `hecate_agent/api.py` |
| Models, prompts and agents | `hecate_agent/agents/`, `hecate_agent/data/prompts/` |
| Grounding, parsing, Sigma and native queries | `hecate_agent/core/` |
| External intelligence enrichment | `hecate_agent/enrichment/` |
| Workspace knowledge and references | Workspace readers plus generic `hecate_agent/data/` defaults |
| Monitoring | `commands/monitor*.py`, reading workspace records |

`HECATE_WORKSPACE` selects enterprise knowledge and output storage. Workspace
configuration, hunt/research/query documents and operational databases belong to
that selected directory, not automatically to the source repository. Similarity
and catalog caches are disposable local state; source documents remain authoritative.

Generation validates structure, supported techniques, source claims and backend
syntax. These checks narrow errors but do not guarantee factual correctness,
verified field mappings, live ingestion or a fired alert. Review outputs and keep
simulation evidence separate from operational telemetry.

Runner owns feed polling, generation scheduling, active-hunt execution, approval
queues, BAS providers, Slack operations and external publication. Public supplies
shareable content. See the canonical [system architecture](https://github.com/Hecate-CTI/Hecate-Runner/blob/main/docs/ARCHITECTURE.md)
and [workspace setup](ONBOARDING.md).
