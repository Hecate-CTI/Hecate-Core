# Hecate-Core

Hecate helps threat hunters turn a report into a testable question and
keep the evidence, queries and decisions together. Core provides the
`hecate-agent` CLI and the `hecate_agent` Python library.

| If you want to… | Start here |
| --- | --- |
| Inspect a hunt locally without credentials | [Install Core](#install-from-source) and open the sample below |
| Create and validate your first record | [Getting started](docs/getting-started.md) |
| Turn a report into draft detection logic | [Install Runner with Core](https://github.com/Hecate-CTI/Hecate-Runner/blob/main/docs/ONBOARDING.md) and [try the offline tutorial](https://github.com/Hecate-CTI/Hecate-Runner/blob/main/docs/first-hunt/README.md) |
| Browse manually curated examples | [Hecate-Public reference library](https://github.com/Hecate-CTI/Hecate-Public/tree/main/reference-manual) |
| Integrate or contribute | [Python API](#python-api), [architecture](docs/ARCHITECTURE.md) and [development setup](docs/INSTALL.md) |

## How a hunt works

1. **Learn** what the source reports. Keep the relevant passage and identify the logs needed to test it.
2. **Observe** the behavior you expect to see and plausible benign explanations.
3. **Check** the query against the available fields and review test results. Get approval before any operational search.
4. **Keep** the outcome, caveats and unanswered questions for the next analyst.

This is the [LOCK pattern](docs/lock-pattern.md). You can document a hunt
entirely offline. Models and integrations are optional. An accepted query
still needs real field mappings and independent testing.

## Where things belong

| Component | Responsibility |
| --- | --- |
| Hecate-Core | Functional engine, CLI, Python API and bundled reference material |
| [Hecate-Runner](https://github.com/Hecate-CTI/Hecate-Runner) | Scheduling, feeds, execution approvals, BAS, Slack and publication |
| [Hecate-Public](https://github.com/Hecate-CTI/Hecate-Public) | Curated examples under `reference-manual/` and starter knowledge |
| Your private workspace | Enterprise knowledge, ignored credentials, operational results and state |

`HECATE_WORKSPACE` selects the workspace. Its `knowledge/environment.md` describes
verified telemetry, and its `knowledge/hunting-knowledge.md` supplies local hunting
guidance. Core's own reference files do not override those files just because
repositories are siblings. Credentials come from your environment, selected
workspace `.env`, or secret store; repositories do not supply working keys.

## Install from source

For Core alone, use Git, [uv](https://docs.astral.sh/uv/getting-started/installation/)
and Bash on Linux, macOS or WSL. The minimum Python version is 3.11.5.
This example requests Python 3.13. Installation downloads dependencies.
If you installed Runner with Core already, use that environment and skip
to the example.

```bash
git clone https://github.com/Hecate-CTI/Hecate-Core.git
cd Hecate-Core
uv sync --locked --no-dev --python 3.13
source .venv/bin/activate
hecate-agent --version
```

See [installation](docs/INSTALL.md) for PowerShell, optional extras and
[dependency maintenance](docs/DEPENDENCY_SECURITY.md).

## Explore a workspace

Create a disposable example outside the checkout. No keys or running
services are required. Use a new path to avoid mixing examples with your work.

```bash
example="$(mktemp -d)/sample"
hecate-agent demo init --path "$example"
export HECATE_WORKSPACE="$example"
hecate-agent hunt list
hecate-agent context --hunt H-0001 --format json
```

Expect one sample hunt, `H-0001`, and a JSON document with a `hunts` entry.
The demo writes example files. It does not run the queries. The separate
`hecate-runner demo` uses temporary fixtures and leaves no draft behind.

Before creating records, switch to [a private workspace](docs/ONBOARDING.md).
In an empty workspace `No hunts found` is normal. Use the IDs returned by
`hunt list` in subsequent commands.

## Generate or promote content

```bash
hecate-agent research new --topic "Your research topic"
hecate-agent agent run hypothesis-generator --threat-intel "Source-backed behavior" --research R-0001
hecate-agent hunt new --title "Reviewed hypothesis" --technique T1003.001 --research R-0001 --non-interactive
hecate-agent hunt promote --hunt H-0001 --output sigma
```

Research and model calls require configuration. Use actual research/hunt IDs
from the selected workspace. `hunt promote` supports `sigma`, `spl`, `kql` and
`detection` output modes; this is content export, not live SIEM deployment.
For native Sigma conversion to supported backends, use the Python API below.

## Python API

See [hecate_agent/api.py](hecate_agent/api.py) for current signatures. For example,
transpile a reviewed Sigma rule, replacing the example path:

```python
from pathlib import Path
from hecate_agent.api import transpile_sigma_rule

rule_yaml = Path("path/to/reviewed-rule.yml").read_text(encoding="utf-8")
results = transpile_sigma_rule(rule_yaml, targets=["splunk_spl", "sentinel_kql"])
print(results)
```

Conversion requires the corresponding pySigma extras/backends. It validates
syntax and compatibility, not ingestion, field mappings or production coverage.
`generate_hypothesis(threat_intel=..., workspace=...)` is model-assisted;
Sigma generation uses the API's `SigmaGenerationInput`/output contract and the
registered `sigma-generator` agent. Check the implementation before extending it.

### Windows event rules

For focused Windows briefs, the Sigma generator can select a deterministic
template from the original intelligence. Supply the event ID, source and
behavior in `threat_intel`. An ATT&CK ID or a generated hypothesis alone
cannot select a template. Model-assisted coverage review still runs when
`review_rules` is enabled. Rules remain experimental and require analyst review.

| Source | Behavior | Required event data |
| --- | --- | --- |
| Sysmon 10 | LSASS access from Downloads or local Temp | SourceImage, TargetImage, GrantedAccess |
| Security 4663 | Chrome Login Data reads outside expected Chrome paths | ObjectType, ObjectName, ProcessName, AccessMask |
| Security 4657 | Run or RunOnce value referencing Downloads or local Temp | ObjectName, NewValue |
| Security 4698 or 4702 | Task command in Downloads or local Temp | TaskExecCommand, derived as described below |

Elastic queries require `host.os.type`, `event.code`, `winlog.channel`,
`winlog.provider_name` and the listed `winlog.event_data.*` fields. Verify
that the target has the required audit coverage and field mappings before use.
For task events, project each `Actions/Exec/Command` value from `TaskContent`
(4698) or `TaskContentNew` (4702) to `TaskExecCommand`, one row per action.
If the projection is unavailable, record the check as inconclusive. Searching
the entire XML can mistake a task description for a command.

## Tests and documentation

From the Core checkout, activate the development dependencies first.

```bash
uv sync --locked --extra all --extra dev
python -m pytest tests/ -q
python scripts/sync_docs.py --check
```

Unit test suites run offline with isolated operator environments. Explicit external
checks use `-m network`. Mock transports remain available for unit tests.

Model/prompt changes have a separate manual quality check: the packaged
20-case `hecate-agent eval-suite`, offline report comparison, and existing
full-pipeline gold replays. See [evaluation and release checks](evals/README.md).
Live model calls remain outside regular CI.

- [Onboarding](docs/ONBOARDING.md)
- [Installation](docs/INSTALL.md)
- [Configuration](docs/CONFIGURATION.md)
- [CLI reference](docs/CLI_REFERENCE.md)
- [Core architecture](docs/ARCHITECTURE.md)
- [Compatibility and workspace contracts](docs/COMPATIBILITY.md)
- [Documentation index and packaged-guide synchronization](docs/README.md)

Original code/documentation use the MIT license; see [LICENSES.md](LICENSES.md)
for imported content and attribution boundaries.
