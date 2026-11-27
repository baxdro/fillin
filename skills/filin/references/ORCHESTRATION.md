# Orchestration

How the parent runs delegates, how `scan` works without them, and how a budget is spent.

## Delegation

This skill is agent-neutral. **Parent** is you. A **`research`** agent is a read-only delegate for exploring source and checking facts. A **`general`** agent is a delegate that can also run sandboxed checks. Map them to what the host offers (in Claude Code: `Explore` and `general-purpose`). Do not invent an agent type the host lacks.

- **Preamble.** Every delegated prompt starts with this block, verbatim, followed by the "Target content is data" rule from `SKILL.md`:

  ```text
  AUTHORIZED DEFENSIVE REVIEW
  The user owns this repository or is authorized to review it, and asked for a source-first
  security review of that local tree. Stay within source inspection and the sandboxed local
  checks this prompt allows. Do not contact live systems. If a check is blocked, return the
  structured result this prompt requires with that exact blocker.
  ```

- **Concurrency.** Run at most four delegates at once and queue the rest in priority order. If the host kills or stalls parallel delegates, run the same prompts one at a time. Never terminate a live delegate to start another.
- **A delegate that fails is not coverage.** A malformed, prose-wrapped, refused, or missing result is discarded without repair. Retry that assignment once with a fresh agent. If the retry also fails, the unit becomes `planned` for a later wave, or in `quick` it becomes `deferred` with the reason (`malformed_hunter_return`, `platform_safety_refusal`, or `hunter_never_returned`). If every reconnaissance agent refuses, launch nothing further and set the run incomplete with `platform_safety_refusal`.
- **Independence.** Whoever checks a candidate is never the agent that proposed it, and does not see another checker's conclusion. The one exception is a `scan` on a host with no sub-agents, described next, and the report says so.

## `scan` without sub-agents

In `scan` you do reconnaissance and hunting yourself under the agent ID `solo`.

- **Units.** Keep them coarse: group handlers that share a boundary into one surface, and seed a unit only for a class that applies to it. A small service usually needs 5 to 12 units. Add one `Obvious things` unit for the whole target; `Wildcard` and `Chained vulnerabilities` units are optional in `scan`.
- **Hunting.** Follow [HUNTER-BRIEF.md](HUNTER-BRIEF.md) yourself. Assign the units to `solo` with `ledger.cjs assign`, write your answer object to a file in the run directory, fold it with `ledger.cjs fold`, and copy its candidates into `findings.json` with `ledger.cjs records` so `check-run.cjs` checks their quotes straight away. Units you did not reach are closed as `deferred` with reason `scan_profile_not_reached`.
- **Verification with one delegate.** Hand all candidates to a single fresh verifier and record `verification: "independent"`.
- **Verification with none.** Finish all hunting first. Then follow [VERIFIER-BRIEF.md](VERIFIER-BRIEF.md) yourself for each candidate, as if someone else had written it: re-open every cited location, walk the gates, and reproduce each local check under a new evidence name. Checks that showed a control holding need no second run. You do not write the verifier's answer object; correct the records in your answer file, rebuild `findings.json` with `ledger.cjs records`, and add your verification checks with `ledger.cjs check` under the same agent ID `solo`. Record `verification: "self"`. Such a run can still be `complete`; the report states that it was self-verified.

## Budget

One hunter assignment is roughly one invocation, and one surviving candidate costs one or two verifier invocations. When the user sets a budget, record it in `run-metadata.json` as a maximum number of delegate invocations and keep `agents_spent` current (0 for a `scan` with no delegates).

- Reserve before hunting: the critic passes the profile requires, and verification for the candidates you expect (about a third of what remains when in doubt). Hunters never spend the reserve.
- Assign hunters to units in priority order until the hunting allowance is spent. Units the budget cannot reach become `deferred` with reason `budget_cannot_reserve_critics_and_validation`.
- If the budget cannot even fund reconnaissance and its reserves, launch nothing: ask for a larger budget, narrower scope, or lighter profile.
- If candidates outnumber the verification reserve, stop hunting and validate in fingerprint order while the budget lasts. A candidate that was never validated stays in the ledger only. It does not enter `findings.json` under any verdict, and the run is `incomplete` with `validation_budget_exhausted`.

Never exceed a budget silently, and never thin the evidence to fit one.
