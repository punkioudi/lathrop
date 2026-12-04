# Security Policy

## Scope

This policy covers the two skills in this repository: the collectors in
`system-catalog/` and the fetch/match/score/render scripts in `vuln-list/`.

It does **not** cover vulnerabilities found in the software the advisory reports
on. Those are the subject of the report, not of this repository — disclose them
to the vendor of the affected package.

## Reporting a vulnerability in these skills

Email the maintainer (open an issue only if you are comfortable doing so
publicly). Please include:

- which script, and the command line that triggered it
- what the skill did that it should not have (e.g. wrote to the system,
  contacted a host outside the allow-list, revealed inventory data)
- a minimal reproduction; a synthetic fixture under `tests/fixtures/` is ideal

Expected response: an acknowledgement within 14 days. Do not open a public issue
for a vulnerability that leaks inventory data from a running installation.

## The guarantees these skills are built to keep

Any change to this repository is expected to preserve them. A change that
weakens one is a security regression, even if it is more convenient.

1. **Read-only.** The skills never install, update, restart, enable, or
   reconfigure anything. `apt-cache policy` and `ss -tulpn` are queries against
   local state. `apt-get` appears in the codebase exactly once, as *text*
   rendered into the advisory for the user to run themselves; the skills never
   execute it. No script calls `systemctl`, `nft`, `iptables`, `ufw` to change
   state — the privileged collector only reads them (`nft list ruleset`,
   `iptables -S`, `ufw status`).
2. **Network allow-list.** Collectors: none. Advisory: CISA KEV,
   `services.nvd.nist.gov`, `api.github.com`, `api.osv.dev`, plus the agent's
   web-search tool in the research step. Outbound data is package *names and
   versions* (OSV) and the *ecosystem list* (GitHub). See `docs/PRIVACY.md`.
3. **One privileged command, run by the human.** `collect_as_root.sh` is the only
   code that runs as root, the user invokes it, and its artifacts are chmod
   `0600` and chowned back. It must stay that way: no setuid helper, no
   passwordless sudo requirement baked into a skill step.
4. **Evidence over inference.** A version is `null` and recorded as a gap, never
   guessed. A finding without a `source_url` is not recorded. A refuted finding
   needs evidence too. Scores, tiers and counts are produced by the scripts; the
   model is not permitted to recompute them.
5. **Local artifacts stay local.** Everything under `data/` is gitignored, and
   the report is forbidden from quoting sudoers rules, sshd config, or interface
   addresses beyond what a specific finding needs.

## Reviewing pull requests

Check the diff for: new outbound hosts, new writes outside `data/`, any command
that changes system state, any `data/` file that slipped into the commit, and any
prompt text in `SKILL.md` that would let the model fill a gap with a guess.
