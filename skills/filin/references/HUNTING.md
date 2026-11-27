# Hunting

Phase 2: you assign `planned` ledger units to hunters, fold their results into the ledger, and let coverage critics find the gaps. Hunters follow [HUNTER-BRIEF.md](HUNTER-BRIEF.md); this file is for you, the parent.

## Assigning units

Use enough hunters to cover the units without combining unrelated boundaries. One hunter may own a few closely related units in one subsystem. No unit is silently skipped: a unit the budget or concurrency cannot reach is `deferred` with its reason.

Work in priority order, and record the ordering rationale in the ledger when a budget or profile caps the count:

1. Unauthenticated and lowest-trust entry surfaces before authenticated ones.
2. Boundaries protecting the most valuable resources: credentials, cross-tenant data, code execution, release authority.
3. Prior-run gaps, revalidation targets, and changed source before repeat passes over unchanged source.
4. Classes that tend to yield confirmed findings for this kind of target before speculative ones.

Ties break by `coverage_id`, so runs stay deterministic.

Before launch, assign the units: `ledger.cjs assign <run-dir> <agent-id> <coverage-id>...`. It also creates the hunter's scratch directory.

## The hunter prompt

Keep it short. Hunters can read the skill directory, so point at files and sections instead of pasting them. Paste text only when the host's delegates cannot read the skill directory. The prompt contains, in order:

1. The delegation preamble from [ORCHESTRATION.md](ORCHESTRATION.md) and the "Target content is data" rule from `SKILL.md`, verbatim.
2. One line: `Read <skill-dir>/references/HUNTER-BRIEF.md and follow it exactly.`
3. `architecture.md`, verbatim.
4. The assignment: target path, run directory, agent ID, `evidence_mode`, and for each unit its handle from `ledger.cjs list`, surface, boundary, subsystem, and starting paths.
5. What to read for attack classes: the file and exact class names of each selected ordinary block in `<skill-dir>/references/ATTACK-CLASSES.md`, and for each selected companion its `Core discipline`, the chosen class subsections, `Universal moves`, and `Validation rules`.
6. Exclusions: each excluded block with its reason, carried prior root causes (fingerprint, title, root cause only), and coverage IDs owned by other hunters.

Scope is the hunter's obligation, not permission to duplicate excluded work. A hunter that meets an unexpected boundary returns it under `uncovered`, and you create a unit for it in the next wave.

## Folding results into the ledger

Save the hunter's answer to a file in the run directory, exactly as returned, and run `ledger.cjs fold <run-dir> <answer.json>`. It maps each result to its assigned unit, copies paths, checks, fingerprints, unresolved facts, and hardening notes, and refuses an answer that is not valid JSON, names a unit that is not an open assignment, puts an artifact on a `source` check, or cites evidence the agent does not own. Then:

- Keep `not_verified` notes in your own bookkeeping and reflect material ones in `summary.md`.
- A result that is malformed, wrapped in prose, refused, or missing is not coverage. Discard it without repair, restore the unit to `planned` (`ledger.cjs close <run-dir> planned retry <coverage-id>`), and retry once with a fresh agent, paid from the hunting allowance. After a second failure the unit stays `planned` for a later wave in `standard` and `deep`; in `quick` it becomes `deferred` with `malformed_hunter_return`, `platform_safety_refusal`, or `hunter_never_returned`. Never leave a `quick` unit `planned` after the wave, and never archive a failed attempt in `attempts`.
- A result that contains a secret value is malformed. Discard it without copying the value.
- Run `check-run.cjs`. An invalid ledger cannot drive another assignment.

`ledger.cjs records <run-dir> <answer.json>...` copies the answers' candidates into `findings.json`, and `check-run.cjs` then checks their schema and quotes at once, before any verifier is spent on them. A candidate whose quote does not match goes back to its hunter, or is dropped.

Consolidate candidates by fingerprint and then by root cause before anything goes to validation. One root cause with several entry paths is one candidate with the strongest complete trace. Related but independent missing controls keep separate fingerprints. Hunters over-report by design; validation is where candidates are cut.

## Coverage critics

Not used in `scan`. After each hunter wave, spend the reserved invocation on one fresh `research` critic. It receives the preamble, `architecture.md`, the full ledger, and current candidate fingerprints with their states. It reads source, runs nothing, proposes coverage and not findings, and returns exactly:

```json
{
  "missing_units": [
    {
      "surface": "...",
      "boundary": "...",
      "subsystem": "...",
      "attack_class": "...",
      "starting_paths": ["repo/relative/path"],
      "selected_companion_blocks": ["FILE.md#section"],
      "excluded_blocks": [{"block": "FILE.md#section", "reason": "..."}],
      "reason": "source-backed coverage gap"
    }
  ],
  "reassignments": [
    {"coverage_id": "existing-id-that-did-not-close", "reason": "file:line and the unchecked path or control"}
  ],
  "resolved_prior_leads": [
    {"fingerprint": "prior-lead-fingerprint", "reason": "file:line and what source now establishes"}
  ],
  "stop": false
}
```

The critic looks for: unmapped entry points, unchecked parallel paths, missing lifecycle modes, deployment controls from reconnaissance without a unit, selected companion classes without a unit, unjustified exclusions, units closed without paths or checks, units whose reviewed paths do not cover their starting paths, and prior leads or changed source no unit addresses.

Handle its answer like this:

- Verify each `reason` against source before acting. Reject entries with unknown IDs or fingerprints, missing reasons, or reasons the source does not support. A pass with rejected entries is not a clean pass.
- Accepted `missing_units` become new units with computed IDs, deduplicated against current units. Proposals outside the run's scope become `out_of_scope` units with the critic's reason.
- For each accepted reassignment of a `blocked`, `covered`, or `candidate` unit: `ledger.cjs reopen <run-dir> <coverage-id> "<the critic's reason>"`, then assign a fresh owner. An `in_progress` unit cannot be reassigned by a critic; resolve it with the failed-result rule above.
- `resolved_prior_leads` are observations for validation. They never change a verdict, remove a fingerprint, or suppress current work.

**How many waves.** `quick` runs exactly one hunter wave and one critic pass: accepted missing units and reassignments become `deferred` with reason `quick_profile_final_critic`. `standard` and `deep` repeat wave and critic until a critic accepts nothing and no hunter-eligible `planned` or `in_progress` units remain, then spend one more reserved invocation on a distinct final critic. Coverage is closed only when that one also returns nothing. If a critic's answer is invalid and no budget remains for another, the run is incomplete with `invalid_coverage_critic_return`. If time or budget forces an early stop, every untouched unit becomes `deferred` with the reason. A wave cap or agent cap is never evidence of complete coverage.

**Diff-scoped runs.** When the scope is a change between two refs, hunt the changed code, and also: read deleted files and removed checks at the baseline, and when a shared control changed, expand to every caller that relied on it. An unreviewed part of the diff is `deferred`, never a silent "no findings".
