# Core onboarding

Core manages hunt records, research and query tools. Runner adds
orchestration and pack generation. Public offers reference material. Your
own workspace contains your records and private data.

## Choose your installation

- [Core only](INSTALL.md) for managing hunts, the CLI and Python API.
- [Core plus Runner](https://github.com/Hecate-CTI/Hecate-Runner/blob/main/docs/ONBOARDING.md) for reports, review packs and integrations. Use Runner's environment for both commands.
- [Reference library](https://github.com/Hecate-CTI/Hecate-Public/tree/main/reference-manual) for browsing curated examples on GitHub without installing anything.

## Inspect the sample offline

Activate your chosen environment. In Bash, create an isolated sample
and select it only for the next two commands.

```bash
example="$(mktemp -d)/sample"
hecate-agent demo init --path "$example"
HECATE_WORKSPACE="$example" hecate-agent hunt list
HECATE_WORKSPACE="$example" hecate-agent context --hunt H-0001 --format json
```

Expect one example hunt and its supporting files. These are illustrations.
The [Runner tutorial](https://github.com/Hecate-CTI/Hecate-Runner/blob/main/docs/first-hunt/README.md)
shows how fields affect generated queries using saved evidence.

## Start a private workspace

If you already selected a private workspace during Runner setup, keep it.
Otherwise choose a new directory outside your clones.

```bash
export HECATE_WORKSPACE="$HOME/hecate-workspace"
mkdir -p "$HECATE_WORKSPACE"
hecate-agent hunt list
```

An empty directory displays `No hunts found`. Follow
[Create your first hunt](getting-started.md#step-3-document-your-first-hunt-level-1)
to create a record and check its structure. In each new shell activate the
same environment and export the same workspace path. Confirm both with
`command -v hecate-agent` and `echo "$HECATE_WORKSPACE"`.

## What Core reads and writes

Export `HECATE_WORKSPACE` to an absolute directory before running commands. Core
uses its `knowledge/environment.md` and `knowledge/hunting-knowledge.md`; changing
cwd to the Core source checkout does not replace an explicit workspace. Selected
workspace content includes `hunts/`, `research/`, `queries/`, investigations and
runtime records. Core also ships generic reference/templates in package data.
These references are not evidence of enterprise telemetry coverage.

Both applications consume user-provided credentials. Use the ignored workspace
`.env`, process environment or a secret store. Existing environment values win;
a cwd `.env` is a developer override. A symlink is optional and never created
by installation. Restart long-running applications after configuration updates.

## Find existing work

Once you have records, use `hecate-agent hunt search "credential access"`,
`hecate-agent hunt stats` and `hecate-agent context --hunt H-0001 --format json`.
Replace the ID with one from your own list. Public stores manually reviewed
examples in `reference-manual/`. Its top-level hunt directory is intentionally empty.

## Add models only when needed

Configure `HECATE_LLM_PROVIDER`, `HECATE_LLM_MODEL` and provider credentials in the
selected workspace. Use `HECATE_LLM_BASE_URL` for the relevant endpoint. Research
web search has its own configuration. See [CONFIGURATION.md](CONFIGURATION.md).

```bash
hecate-agent research new --topic "Your source-backed topic"
hecate-agent agent run hypothesis-generator --threat-intel "Source-backed behavior" --research R-0001
hecate-agent hunt new --title "Reviewed hypothesis" --technique T1003.001 --research R-0001 --non-interactive
```

Review the generated output in the selected workspace. It is planning content;
synthetic matching, a promotion check or native query export does not prove live
coverage. To run existing catalog hunts without generating new ones, use Runner's
`sweep` workflow and a separately configured query provider. For production autonomous
nodes running 24/7 continuous threat intelligence intake, scheduled sweeps, and background
systemd services, follow [Runner background services](https://github.com/Hecate-CTI/Hecate-Runner/blob/main/docs/SERVICES.md).

## Tests and docs

```bash
# From Hecate-Core, with the development venv active
python -m pytest tests/ -q
python scripts/sync_docs.py --check
```

The default suite blocks operator dotenv files and unmocked external calls.
External-service checks require explicit `-m network` selection. See the
[documentation index](README.md) for canonical guides and package mirrors.
