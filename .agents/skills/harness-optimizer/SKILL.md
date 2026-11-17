---
name: harness-optimizer
disable-model-invocation: true
description: SelfSearch trajectory miner and context budget profiler. Run after complex sessions or repeated failures.
---

# Harness Optimizer (SelfSearch & OO-Harness Evolution)

Implements closed-loop harness reflection (`AGENTS.md`, `arXiv:2610.28380 OO-Harness`, and `mattpocock/skills/retro`). Instead of guessing why an agent struggled or bloating `AGENTS.md` with verbose prose, it profiles static context tax and mines real session transcripts.

## When to use
Invoke manually (`/harness-optimizer`) at the end of a complex task, after repeated tool/hook failures, or when auditing context budget.

## 3-Stage Closed-Loop Workflow

### Stage 1: Run Static Context Budget & Trajectory Miner
Execute the zero-dependency profiler:
```bash
npm run self-search
```
(`node scripts/harness-metrics.mjs`)

Review the three sections of output:
1. **Static Context Budget (`HarnessTax` & Antigravity 24 KB Cap):** Verify that always-on static rules (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `docs/MODEL-RULES.md`, `.cursor/rules/*.mdc`, `.claude/rules/*.md`) stay `<= 1,100` tokens total, and that `docs/DECISIONS.md`, `docs/SESSION.md` (`<= 4,000` chars), and every individual rule file stay well under Antigravity's 24,000-byte limit.
2. **Progressive Disclosure Audit:** Verify orchestrator skills carry `disable-model-invocation: true` and `agents/openai.yaml`.
3. **Empirical Trajectory Telemetry:** Inspect hook refusals, edit-churn hotspots (files edited $\ge 4$ times in one session), and retry spirals.

### Stage 2: Route the Lesson (`Context Pressure Separation`)
Do **not** dump style rules into `AGENTS.md` or `docs/MODEL-RULES.md`. Route each finding by its cybernetic class:
1. **Deterministic Sensor (Preferred):** If the failure can be caught mechanically, add a check to `scripts/floor-guard.mjs`, `scripts/rules-check.ts`, or `.claude/hooks/guard-bash.mjs` with a clear remediation message.
2. **Critic Rubric (`docs/CODING-STANDARDS.md`):** If the failure is an architectural or code-quality pattern, append it to `docs/CODING-STANDARDS.md` so the zero-context `Goldfish Critic` checks it during review without taxing the builder's context.
3. **Repo Landmine (`AGENTS.md`):** Only if the failure is a non-inferable repo landmine that every builder session must know upfront, add a single bullet **$\le 180$ characters** (`OO-Harness` routing lesson cap) to `AGENTS.md` (`## Project Landmines`), following the `protected-doc-change` procedure.

### Stage 3: Verify All Guards
```bash
npm run rules:check
npm run floor:check
npm run session:check
```
