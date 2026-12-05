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
- Isolate filesystem writes, audit appends, and process spawning inside explicit command wrappers (`evaluate()`, `handle()`). Exception: for a write to a hook module, `classifyWriteSyntax()` spawns `node --check` and the sandboxed smoke probe on a temporary copy; it writes nothing to the workspace, the audit log or the harness state (DECISIONS 2026-12-05).
- Encode every policy denial using canonical `REFUSAL_RULES` identifiers and clear remediation text.

## 3. Boundary Validation & Fail-Closed Security
- Validate all external inputs, CLI arguments, file paths, and structured payloads at module boundaries.
- Security guards fail closed on malformed or empty inputs; never leak secrets or host user paths into logs or commits.

## 4. Zero Suppression Floor
- Prohibited across all languages: `@ts-ignore`, `@ts-nocheck`, bare `@ts-expect-error`, `eslint-disable`, `biome-ignore`, `.skip` / `.only` / `.todo`, `pytest.skip`, `@pytest.mark.skip`, `@pytest.mark.xfail`, `pytest.importorskip`, `t.Skip`, `#[ignore]`, leftover `debugger` / `breakpoint()`, and early `exit(0)` inside tests.

## 5. Live Hook Edits
- Modules the hooks load (`harness/global/*.mjs`, `.claude/hooks/*.mjs`, `scripts/*.mjs`) must load after every single edit: add a new definition or import in one edit and its call in a second, never the call first. `guard-docs` refuses an edit after which the module would not parse (`WRITE_BREAKS_HOOK`), and, on Linux where a kernel sandbox with its own namespaces exists, an edit after which a hook would fail to load or a guard would fail on a call; elsewhere a call to a name that does not exist yet still parses and locks the tools.
