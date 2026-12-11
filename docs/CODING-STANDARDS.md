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
- A guard that loads another module or file refuses when it is missing or throws, and a test covers that branch.

## 3a. Growth Budget
- The harness removes apparatus freely and adds a check, hook, rule or note only with a measured gain or a closed gap named in the change; every addition costs hook time and context in every adopting project. A harness source file stays within 1,500 lines, and a larger one may not grow without a DECISIONS entry (`scripts/project-rules.mjs`).

## 4. Zero Suppression Floor
- Prohibited across all languages: `@ts-ignore`, `@ts-nocheck`, bare `@ts-expect-error`, `eslint-disable`, `biome-ignore`, `.skip` / `.only` / `.todo`, `pytest.skip`, `@pytest.mark.skip`, `@pytest.mark.xfail`, `pytest.importorskip`, `t.Skip`, `#[ignore]`, leftover `debugger` / `breakpoint()`, and early `exit(0)` inside tests.

## 5. Live Hook Edits
- Modules the hooks load (`harness/global/*.mjs`, `.claude/hooks/*.mjs`, `scripts/*.mjs`) must load after every single edit: add a new definition or import in one edit and its call in a second, never the call first. `guard-docs` refuses an edit after which the module would not parse (`WRITE_BREAKS_HOOK`), but a call to a name that does not exist yet still parses and locks the tools.
