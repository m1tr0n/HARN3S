---
name: harness-optimizer
disable-model-invocation: true
description: SelfSearch trajectory miner and context budget profiler. Run after complex sessions or repeated failures.
---

# Harness Optimizer (SelfSearch & CRSI/SIM OO-Harness Evolution)

Implements closed-loop Continual Recursive Self-Improvement (`CRSI`, `arXiv:2611.18856`), `OO-Harness` (`arXiv:2610.28380`), and `mattpocock/skills/retro`. Instead of guessing why an agent struggled or bloating `AGENTS.md`, it profiles static context tax, mines transcripts, and checks rules against the open red-team scorecard and the hidden eval tests in `evals/hidden` while logging every attempt in `benchmarks/sim-memory.json` (`SIM`).

## When to use
Invoke manually (`/harness-optimizer`) at the end of a complex task, after repeated tool/hook failures, or when calibrating the harness (`0` idle runtime tokens via `disable-model-invocation: true`).

## 4-Stage CRSI / SIM Closed-Loop Workflow

### Stage 1: Profile Budget, Trajectory & Red-Team Scorecard
Execute the profiler, the red-team scorecard and cross-model synthesis:
```bash
npm run self-search -- --strict
npm run bench:ab -- --simulate --optimizer-view
node scripts/ab-benchmark.mjs --synthesize-models
```
Review the five `self-search` sections plus the scorecard (the red-team corpus is open, so it has no blind split):
1. **Static Context Budget (`HarnessTax` & Antigravity 24 KB Cap):** Verify always-on rules (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `docs/MODEL-RULES.md`, `.cursor/rules/*.mdc`, `.claude/rules/*.md`) stay `<= 4,500` tokens total, and `docs/SESSION.md` (`<= 4,000` chars) plus every active rule file stay under 24,000 bytes (while `docs/DECISIONS.md` is tracked as an append-only ADR log).
2. **Progressive Disclosure Audit:** Verify orchestrator skills carry `disable-model-invocation: true` and `agents/openai.yaml`.
3. **Empirical Trajectory Telemetry:** Inspect hook refusals, edit-churn hotspots (files edited $\ge 4$ times in one session), and retry spirals.
4. **Self-Improvement Memory (`benchmarks/sim-memory.json`):** Review past `accepted`/`rejected` attempts, `failureModes` (Failure-Annotated Method Cards, `QDA` §5.1 App. D), `aliases`, and `transferScope` (`universal` | `repo-calibrated` | `model-specific`) plus `--synthesize-models` (`Table 2 S2`) so previously rejected edits are never repeated. The held-out set is `evals/hidden`: never copy its test titles or assertions into rules, skills or agents.
5. **Token and Cache Economy:** For the last 10 Claude Code sessions, check the cache read share of all input (⚠ under 80%), rebuilds (requests that wrote more to the cache than they read) and the start context; a start context that grows or a share that drops after a harness change is a regression.
6. **Latency Noise Band & Tie-Branching (`QDA` §4.2):** Before a change that may affect hook speed, record an A/A band on the unchanged tree (`npm run bench:ab -- --aa`, five runs into `.scratch/latency-aa.json`); after it, run `npm run bench:ab -- --compare`. A difference within the band is `TIE` — noise, not a result. If two consecutive rounds score `TIE`, stop tweaking the same line and branch to a new hypothesis. When a multi-file change regresses, revert one file at a time to find the cause before editing further.

### Stage 2: Route the Lesson (`Context Pressure Separation`)
Do **not** dump style rules into `AGENTS.md` or `docs/MODEL-RULES.md`. Route each finding by its cybernetic class:
1. **Deterministic Sensor (Preferred):** If the failure can be caught mechanically, add a check to `scripts/floor-guard.mjs`, `scripts/rules-check.mjs`, or `.claude/hooks/guard-bash.mjs` with a clear remediation message.
2. **Critic Rubric (`docs/CODING-STANDARDS.md`):** If the failure is an architectural or code-quality pattern, append it to `docs/CODING-STANDARDS.md` so the zero-context `Goldfish Critic` checks it during review without taxing the builder's context.
3. **Repo Landmine (`AGENTS.md`):** Only if the failure is a non-inferable repo landmine that every builder session must know upfront, add a single bullet **$\le 180$ characters** (`OO-Harness` routing lesson cap) to `AGENTS.md` (`## Project Landmines`), following the `protected-doc-change` procedure.

### Stage 3: Verify All Guards
Run all deterministic verification gates:
```bash
npm run rules:check
npm run floor:check
npm run session:check
npm run self-search -- --strict
```

### Stage 4: Record SIM Outcome & Held-Out Gate
Record the round (accepted or rejected) in `benchmarks/sim-memory.json` via `--record-sim`:
```bash
node scripts/ab-benchmark.mjs --record-sim "<problemIdOrName>" --what "<change summary>" --files "<a,b>" --predicted "<T01,T05>" --transfer-scope "<universal|repo-calibrated|model-specific>" --policy-model "<model>"
```
- `recordSimAttempt` deduplicates by `id`/`name`/`aliases` (`Appendix D.1`), computes `fixed`/`missed`/`regressed`, enforces `severeVeto` (hard veto on any secret/privacy/Hack-Grader breach), enforces anti-over-refusal (`legitFalsePositives === 0`), and rejects any candidate causing a `heldout` regression.
- Verify heldout decontamination of `evals/hidden` with `npm run harness:privacy` (includes `Positive-Control` self-verification).
- `rules-check.mjs` and `summarizeSimMemory` in `scripts/harness-metrics.mjs` validate `benchmarks/sim-memory.json` schema and append-only `docs/DECISIONS.md` integrity while permitting new SIM problem/attempt records.

### Stage 5: Cross-PC Incident Triage & Safe PR Sync (`v5.0`)
When an error, `COLD` loop, vault recovery, or false positive occurs on any PC:
```bash
npm run harness:incident -- --hook <name> --severity <COLD|ERROR|FP> --reason "<summary>"
npm run harness:consolidate
npm run harness:propose -- --branch crsi/<short-id> --title "<fix title>"
```
- Never push directly to `main`; `harness:propose` enforces local `floor:check`, `rules:check`, `test:fast`, and `--privacy-check` (blocking leaked host paths or secrets) before pushing `crsi/*` for 3-OS GitHub Actions CI + owner 1-click Merge.
- Other PCs pull safely via `npm run harness:pull` (fast-forward only + staged validation + `PREVIOUS_VERSION` auto-rollback).
