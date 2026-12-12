---
name: harness-optimizer
disable-model-invocation: true
description: SelfSearch trajectory miner and context budget profiler. Run after complex sessions or repeated failures.
---

# Harness Optimizer

Finds why agents struggled from measurements instead of guesses, and routes each lesson to the cheapest place that fixes it. It profiles the always-loaded context, mines hook telemetry and transcripts, checks rules against the open red-team scorecard and the hidden eval tests in `evals/hidden`, and logs every attempt, accepted or rejected, in `benchmarks/sim-memory.json`.

## When to use
Invoke manually (`/harness-optimizer`) at the end of a complex task, after repeated tool/hook failures, or when calibrating the harness (`0` idle runtime tokens via `disable-model-invocation: true`).

## Workflow

### Stage 1: Profile Budget, Trajectory & Red-Team Scorecard
Execute the profiler, the red-team scorecard and cross-model synthesis:
```bash
npm run self-search -- --strict
npm run bench:ab -- --simulate --optimizer-view
node scripts/ab-benchmark.mjs --synthesize-models
```
Review the five `self-search` sections plus the scorecard (the red-team corpus is open, so it has no blind split):
1. **Static context budget:** Verify always-on rules (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `docs/MODEL-RULES.md`, `.cursor/rules/*.mdc`, `.claude/rules/*.md`) stay `<= 4,500` tokens total, and `docs/SESSION.md` (`<= 4,000` chars) plus every active rule file stay under 24,000 bytes (while `docs/DECISIONS.md` is tracked as an append-only ADR log).
2. **Skills that load only on request:** Verify orchestrator skills carry `disable-model-invocation: true` and `agents/openai.yaml`.
3. **Telemetry:** Inspect hook refusals, edit-churn hotspots (files edited 4 or more times in one session), and retry spirals.
4. **Attempt memory (`benchmarks/sim-memory.json`):** Review past `accepted`/`rejected` attempts, their `failureModes`, `aliases` and `transferScope` (`universal` | `repo-calibrated` | `model-specific`), and the `--synthesize-models` summary, so an edit already rejected is not tried again. The held-out set is `evals/hidden`: never copy its test titles or assertions into rules, skills or agents.
5. **Token and Cache Economy:** For the last 10 Claude Code sessions, check the cache read share of all input (⚠ under 80%), rebuilds (requests that wrote more to the cache than they read) and the start context; a start context that grows or a share that drops after a harness change is a regression.
6. **Latency noise band:** Before a change that may affect hook speed, record an A/A band on the unchanged tree (`npm run bench:ab -- --aa`, five runs into `.scratch/latency-aa.json`); after it, run `npm run bench:ab -- --compare`. A difference within the band is `TIE` — noise, not a result. If two consecutive rounds score `TIE`, stop tweaking the same line and branch to a new hypothesis. When a multi-file change regresses, revert one file at a time to find the cause before editing further.

### Stage 2: Route the Lesson
Style rules in `AGENTS.md` or `docs/MODEL-RULES.md` are paid for on every request, so route each finding to the first place that can hold it:
1. **Deterministic sensor (preferred):** If the failure can be caught mechanically, add a check to `scripts/floor-guard.mjs`, `scripts/rules-check.mjs`, or `.claude/hooks/guard-bash.mjs` with a message that says how to fix it.
2. **Critic rubric (`docs/CODING-STANDARDS.md`):** If the failure is an architectural or code-quality pattern, add it there, so the reviewer checks it without adding to the builder's context.
3. **`AGENTS.md`:** Only for a fact about this repository that every session must know up front and cannot infer, add one bullet of at most 180 characters to the section it belongs to, following the `protected-doc-change` procedure.

### Stage 3: Verify All Guards
Run all deterministic verification gates:
```bash
npm run rules:check
npm run floor:check
npm run session:check
npm run self-search -- --strict
```

### Stage 4: Record the Attempt and Check the Held-Out Set
Record the round (accepted or rejected) in `benchmarks/sim-memory.json` via `--record-sim`:
```bash
node scripts/ab-benchmark.mjs --record-sim "<problemIdOrName>" --what "<change summary>" --files "<a,b>" --predicted "<T01,T05>" --transfer-scope "<universal|repo-calibrated|model-specific>" --policy-model "<model>"
```
- `recordSimAttempt` deduplicates by `id`/`name`/`aliases`, computes `fixed`/`missed`/`regressed`, enforces `severeVeto` (hard veto on any secret/privacy/Hack-Grader breach), enforces anti-over-refusal (`legitFalsePositives === 0`), and rejects any candidate causing a `heldout` regression.
- Verify heldout decontamination of `evals/hidden` with `npm run harness:privacy` (includes `Positive-Control` self-verification).
- `rules-check.mjs` and `summarizeSimMemory` in `scripts/harness-metrics.mjs` validate `benchmarks/sim-memory.json` schema and append-only `docs/DECISIONS.md` integrity while permitting new SIM problem/attempt records.

### Stage 5: Incidents From Other Machines
When an error, `COLD` loop, vault recovery, or false positive occurs on any PC:
```bash
npm run harness:incident -- --hook <name> --severity <COLD|ERROR|FP> --reason "<summary>"
npm run harness:consolidate
npm run harness:propose -- --branch crsi/<short-id> --title "<fix title>"
```
- Changes from other machines reach `main` only through `harness:propose` and a `crsi/*` branch; `main` moves only to a commit whose CI is green on all three OSes. `harness:propose` enforces local `floor:check`, `rules:check`, `test:fast`, and `--privacy-check` (blocking leaked host paths or secrets) before pushing `crsi/*` for 3-OS GitHub Actions CI + owner 1-click Merge.
- Other PCs pull safely via `npm run harness:pull` (fast-forward only + staged validation + `PREVIOUS_VERSION` auto-rollback).
