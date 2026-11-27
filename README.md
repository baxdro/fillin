# Filin

Security audit skill for coding agents. It reviews source code and reports only what it can back with quoted code and an independent second check.

## How it works

1. Maps the product, its entry points, and where access is checked.
2. Plans coverage as a list of units, so what was reviewed is checkable.
3. Hunts each unit for a real trust-boundary violation.
4. Has a fresh agent try to disprove every candidate.
5. Generates the report from the verified records.

Each finding is `confirmed` (reproduced in a sandbox, or proven from quoted source), `needs_validation` (one named fact outside the repository would settle it), or `rejected`.

- Every quote is compared with the repository by a script.
- Target code runs only in a sandbox: no network, no access to the home directory, memory-only writes, resource limits.
- The audited repository is treated as data, never as instructions.
- Nothing is written into the audited repository.

## Install

Tell your coding agent:

```text
Install the Filin skill from https://github.com/baxdro/filin, following INSTALL.md in that repository.
```

Works with Claude Code, Codex, Cursor, Gemini CLI, and other agents that support skills. Alternatively:

```sh
npx skills add baxdro/filin --skill filin --global
```

## Use

Open the agent in the project you want to check and ask:

```text
audit this repository with filin
```

```text
security audit of ~/code/api, scan profile
```

```text
security review of the changes between main and this branch
```

In Claude Code the skill can also be called by name: `/filin audit this repository`.

A plain question such as "is this query injectable?" is answered in the chat. The full audit starts only when you ask for one.

| Profile | What runs | Agent invocations |
|---|---|---|
| `scan` | One agent maps and hunts, one verifier checks. No sub-agents needed. | 0 to 2 |
| `quick` | Two mappers, one hunter wave, one verifier per candidate. Default. | 6 to 15 |
| `standard` | Hunter waves until coverage is clean, two checks per candidate. | 15 to 50 |
| `deep` | As `standard`, with finer units and repeat passes. | 50+ |

Results go to `~/filin-audits/<repo-id>/run-<N>/`: `REPORT.md`, `findings.json`, `coverage-ledger.json`, and sandbox evidence. SARIF export is available.

## Requirements

- A coding agent with tool use
- Node.js 20+
- For local reproduction: Linux with `bwrap`, or Podman or Docker. Without them the audit works from source only.

## Limits

- One run does not find everything. Repeat runs build on earlier ones.
- Known CVEs in dependencies are not checked. Use a dependency scanner for that.
- Anything decided by deployment settings stays `needs_validation`.
- Use it on code you own or are authorized to review.

## Origin

Based on [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill), reworked and extended: a working sandbox, source-based confirmation, quote checking, a generated report, a low-cost profile, new attack-class sections, and fixes from that project's open issues and pull requests.

## License

MIT
