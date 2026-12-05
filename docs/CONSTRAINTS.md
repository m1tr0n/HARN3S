---
title: Quality & Security Constraints
status: active
enforced_by: scripts/rules-check.mjs
---

# Quality & Security Constraints (`CONSTRAINTS.md`)

Hard quantitative and structural invariants enforced mechanically by `scripts/rules-check.mjs`, `scripts/project-rules.mjs`, and `scripts/floor-guard.mjs`. Agents are strictly forbidden from weakening thresholds or silencing failing tests.

## 1. Zero Test Erosion
- Never add `skip`, `only`, `xfail`, `@ts-ignore`, `eslint-disable`, or early `exit(0)` in test suites.
- Fix root causes in implementation or tests instead of suppressing checks.

## 2. Security & Secret Perimeter
- Secrets (`.env`, private keys, tokens, cloud credentials) must never be read, printed, logged, or committed.
- All protected files in `docs/PROTECTED.txt` require owner approval plus a dated entry in `docs/DECISIONS.md`.
- Hook evaluation p95 latency budget: `<= 25ms` (`scripts/ab-benchmark.mjs --redteam`). Exception: a write to an existing module in `harness/global/` or `.claude/hooks/` runs the guard smoke check, about 1 s and at most 12 s (DECISIONS 2026-12-05).

## 3. Cognitive Context Budgets (Anti-Context-Rot)
- `docs/SESSION.md`: strictly `<= 4,000` characters (`## 🚫 Dead ends (ruled out)` `<= 600` chars).
- `docs/MODEL-RULES.md`: strictly `<= 2,000` words.
- `.agents/` instructions must never contain fragile hardcoded `line \d+` references or spelled-out numbers.
