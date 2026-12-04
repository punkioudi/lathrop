# Contributor Guide

## What belongs here

- **Collector work** (`system-catalog/scripts/`): a new probe, a new package
  format, a better purl attribution, a schema field.
- **Feed/matching work** (`vuln-list/scripts/`): a new feed, a version-space
  comparison, a scoring rule, report layout.
- **Prompt work** (`SKILL.md`): the steps the agent follows. `SKILL.md` is a
  contract — every step names the script that does the work.

## The rules a change has to keep

These come from how the pipeline is used on a real machine, and they are the
reason it is trustworthy:

1. **Scripts do the mechanical work, the model does the judgement.** Version
   comparison, scoring, deduplication and counting live in scripts. Never add a
   step that asks the model to compute one of those, and never ask it to "fix" a
   JSON file by hand — a failing script should fail loudly.
2. **Every fact carries provenance.** A finding needs a `source_url`; a
   dismissal needs a `source_url` and a reason; a version needs an `evidence`
   string. If you add a field, ask what proves it.
3. **Confidence is carried through to the report.** New matchers must label
   their confidence (`exact`, `cpe-*`, `name-only`, …) and `needs_verification`
   must reach the rendered report. Never merge tiers into one "vulnerable" flag.
4. **Absence is reported, not hidden.** New filters must route what they exclude
   into `unmapped`, `threats_not_applicable`, `threats_uncheckable`,
   `collection_gaps` or `dismissed`, not into the void.
5. **Read-only, allow-listed network, no new writes outside `data/`.** See
   SECURITY.md.
6. **The catalog is private.** Nothing under `data/` is ever committed; docs and
   fixtures use synthetic hostnames (`demo-server`) and synthetic IDs
   (`CVE-2099-*`, `GHSA-DEMO*`).

## Development setup

```bash
git clone https://github.com/<you>/security-skills.git
cd security-skills
make install          # symlink skills into ~/.agents/skills
make test             # offline smoke test, no root, no network
```

Python 3.9+ stdlib only. `jsonschema` and `PyYAML` are optional (used when
installed, with stdlib fallbacks) — keep it that way, the collector has to run on
a minimal server with no network.

## Testing changes

```bash
make test                     # end-to-end on tests/fixtures/
./tests/smoke.sh              # same thing, verbosely
```

- **New collector?** Run `system-catalog/scripts/collect.sh --out /tmp/c.json`
  then `scripts/validate.py /tmp/c.json system-catalog/schema/catalog.schema.json`,
  and add the new field to the schema.
- **New matcher / scorer?** Extend `tests/fixtures/` with a fixture that
  exercises it and add an assertion to `tests/smoke.sh`. Fixtures must be
  offline, deterministic, and free of real advisory data and real hostnames.
- **Report change?** Run the render step in `tests/smoke.sh` and read the
  generated `advisory.md`; the sections the report promises are asserted there.
- **Prompt change (`SKILL.md`)?** Run it once on a real machine and check the
  numbers in the chat summary against `data/*.json`. The summary must not
  contradict the files.

## Style

- Scripts: `python3`, stdlib, `argparse`, shebang `#!/usr/bin/env python3`,
  executable bit set, a docstring that states usage *and* what it must never do
  (e.g. "read-only, no network").
- Shell: `set -u`, no `set -e` where a collector is meant to keep going and
  record a gap instead of aborting.
- Output JSON is `indent=1`, arrays sorted, so diffs between runs stay readable.
- Prefer a recorded gap over a guess in every layer.

## Commit and PR conventions

- One behaviour per commit; the subject says which script and what changed:
  `match_threats: accept a bare ecosystem label in threat_eco()`.
- PR body: the problem, the change, how it is tested, and — for anything that
  touches the network, the filesystem, or privilege — an explicit note on which
  guarantee in SECURITY.md it preserves.
- Mention any output-format change; `data/*.json` is read by several scripts and
  by the agent, so a key rename is a multi-file change.
