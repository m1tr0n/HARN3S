---
title: Domain Glossary (Ubiquitous Language)
status: active
---

# Domain Glossary (Ubiquitous Language)

Canonical domain terms for code identifiers, documentation, tests, and agent prompts. Tailor this table to your project's approved specification (`PLAN.md` / `SPEC.md`).

| Prohibited Alias / Ambiguity | Canonical Project Term | Definition / Rule | Code / Module Owner |
| :--- | :--- | :--- | :--- |
| Ad-hoc shell regex match | `Universal OO-Harness` | Quote-aware recursive command & perimeter guard | `harness/global/core.mjs` |
| Silent test disable / skip | `Zero Suppression Floor` | Mechanical prohibition of skipped or weakened tests | `scripts/floor-guard.mjs` |
| Side-effecting guard check | `Pure CQS Query` (`decide`) | Side-effect-free decision returning verdict + `ruleId` | `.claude/hooks/guard-*.mjs` |
| Unverified context paste | `RLM Slicer` | Out-of-context TOC, search, and chunking for large files | `scripts/rlm-slice.mjs` |
| Repeated failed hypothesis | `Dead-End Compaction` | Ruled-out approaches preserved in `SESSION.md` & handoffs | `scripts/session-compact.mjs` |
| Lexical-only path check | `Canonical Symlink Perimeter` | `realpathSync` ancestor resolution for secret, brain, and write guards | `harness/global/path-perimeter.mjs` |
