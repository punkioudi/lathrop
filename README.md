# LATHROP — LLM Advisor To Harden Repositories On Premise

LATHROP tells you **which security updates your own machine actually needs**, and
nothing more. It is a pair of [Pi](https://pi.dev) agent skills: one lists what is
installed and reachable on the machine, the other checks that list against the
vulnerabilities being reported online right now, and hands you a short report you
can act on.

It never installs, updates, restarts, or reconfigures anything. It gives you an
advisory and you decide what to apply.

| Skill | Question it answers | Output |
|---|---|---|
| **`system-catalog`** | What is installed here, and what is reachable from the network? | `data/catalog.json` |
| **`vuln-list`** | Which of today's reported vulnerabilities apply here, and what do I update? | `data/advisory.md` |

## Install

Requires [pi coding agent](https://pi.dev/), Python 3.9+ (standard library only — `jsonschema` and `PyYAML` are used
when present, both have fallbacks) and a POSIX shell.

```bash
git clone https://github.com/punkioudi/lathrop.git
cd lathrop
make install        # symlinks both skills into ~/.agents/skills
make uninstall      # removes those symlinks
```

## Use it

Run the skills **on the machine you want checked**, a laptop, a home server, a
repository host.

1. Open Pi and ask, in plain words:

   > *Build a catalog of this server and tell me what I need to update.*

   Or force the first skill: `/skill:system-catalog`.

2. Pi builds the inventory, then asks you to run **one** privileged command in
   your own terminal — it cannot use root on your behalf, and this is the only
   step that needs it:

   ```bash
   sudo system-catalog/scripts/collect_as_root.sh --verify
   ```

3. Pi reads what that command wrote, fills in gaps from the evidence it collected,
   fetches the current threat feeds, and runs `vuln-list`.

4. You get `vuln-list/data/advisory.md`: what to update and why, what is reachable
   from the network with no fix published, what was checked and ruled out, and how
   far to trust the result. [`docs/SAMPLE_ADVISORY.md`](docs/SAMPLE_ADVISORY.md)
   is a full example, generated offline from synthetic data.


## Safety and privacy

- **Read-only.** Nothing is installed, updated, restarted, or reconfigured.
- **The inventory never leaves the machine.** Collectors run with no network
  access. The only outbound data is package **names and versions** (to OSV) and
  the **ecosystem list** (to GitHub Advisories).
- **Only known sites are contacted:** CISA KEV, `services.nvd.nist.gov`,
  `api.github.com`, `api.osv.dev`.
- Everything describing your machine is written under `data/`, mode `0600`, which
  git ignores. The CI pipeline fails if such a file is ever committed.

Details in [`docs/PRIVACY.md`](docs/PRIVACY.md) and [`SECURITY.md`](SECURITY.md).

## Try it without touching a machine

```bash
make test           # offline: real pipeline on synthetic fixtures, no root, no network
make lint           # python syntax, shellcheck, and the "no machine data committed" check
```

## Infrastructure setup and past trials

<!-- Self-hosting / runner setup, deployment notes, and the experiments that
     were tried and rejected. To be written. -->

## License

[MIT](LICENSE).
