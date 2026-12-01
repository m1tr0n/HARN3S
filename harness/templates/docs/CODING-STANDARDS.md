---
title: Engineering Standards & Goldfish Review Rubric
status: active
enforced_by: .agents/agents/argon-critic.md
---

# Engineering Standards (`CODING-STANDARDS.md`)

Review rubric for zero-context antagonistic audits (`.agents/agents/argon-critic.md`) without bloating `AGENTS.md`.

## 1. Deep Modules & Narrow Interfaces (`DESIGN-IT-TWICE`)
- Encapsulate complex parsing, state management, and domain rules inside deep modules with narrow public APIs.
- Compare at least two interface designs before implementing non-trivial modules; reject shallow pass-through wrappers.

## 2. Command-Query Separation (CQS) & `REFUSAL_RULES`
- Keep decision queries (`decide()`, `classifyCommandRefusal()`, `classifyWriteRefusal()`) pure and side-effect free.
- Isolate filesystem writes, audit appends, and process spawning inside explicit command wrappers (`evaluate()`, `handle()`).
- Encode every policy denial using canonical `REFUSAL_RULES` identifiers and clear remediation text.

## 3. Boundary Validation & Fail-Closed Security
- Validate all external inputs, CLI arguments, file paths, and structured payloads at module boundaries.
- Security guards fail closed on malformed or empty inputs; never leak secrets or host user paths into logs or commits.

## 4. Zero Suppression Floor
- Prohibited across all languages: `@ts-ignore`, `@ts-nocheck`, bare `@ts-expect-error`, `eslint-disable`, `biome-ignore`, `.skip` / `.only` / `.todo`, `pytest.skip`, `@pytest.mark.skip`, `@pytest.mark.xfail`, `pytest.importorskip`, `t.Skip`, `#[ignore]`, leftover `debugger` / `breakpoint()`, and early `exit(0)` inside tests.

## 5. Live Hook Atomicity
- Modules imported dynamically by `PreToolUse` / `PostToolUse` hooks (`harness/global/*.mjs`, `.claude/hooks/*.mjs`, `scripts/floor-guard.mjs`) must be updated atomically in a single `write_file(Overwrite: true)` call after reading the full file, never split across partial edits that could leave intermediate syntax errors during live tool execution.
