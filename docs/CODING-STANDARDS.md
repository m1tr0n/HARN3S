# Coding Standards & Review Rubric (Critic Context)

> **Context Pressure Separation (`mattpocock/skills` + `google/elephant-goldfish-model`):**
> This file is read primarily by the zero-context **Goldfish Critic** (`agents/goldfish-critic.md` / `maker-checker` skill) during code and specification review, when context pressure is low (inspecting only `git diff` and target files). Do not bloat `docs/MODEL-RULES.md` with language-specific style rules; add them here via `/retro` or `harness-optimizer`.

## 1. Module Depth & Architecture (Ousterhout Principle)
- **Prefer Deep Modules over Shallow Wrappers:** A module should have a narrow, simple interface hiding substantial implementation complexity. Reject pass-through functions, single-method wrapper classes, or premature abstractions that add indirection without hiding complexity.
- **Explicit Boundaries:** Domain/business logic must not depend directly on transport (HTTP/CLI) or raw storage/UI details unless the project is a single-file script.
- **Ubiquitous Language:** Identifiers (types, functions, DB columns, API fields) must use the exact terms defined in `docs/GLOSSARY.md`. Reject synonyms that split one concept into two names.

## 2. Type Safety & Error Handling
- **Zero Unjustified Type Suppressions:** No `any` in TypeScript, untyped dicts where schemas belong, `@ts-ignore`, or unannotated `@ts-expect-error`.
- **Fail Loudly at Boundaries:** Validate external inputs (CLI args, env vars, HTTP payloads, files, LLM outputs) at the boundary. Do not swallow errors in empty `catch {}` blocks unless explicitly documented as a best-effort non-critical path (such as telemetry).
- **Idempotency:** Migrations, setup scripts, file linkers, and background jobs must be safe to run multiple times without duplicating state or failing on the second run.

## 3. Testing & Verification Quality
- **Behavior Over Implementation:** Tests must assert observable inputs/outputs and invariants, not internal mock call counts that break on every refactor.
- **Boundary-Pinned Guards:** Every safety detector, parser, or filter must be tested with both a **positive trigger** (bad input is caught) and a **negative trigger** (valid input passes), so a silent regex break never looks like "all green".
- **No Floor Violations:** Reject any diff that passes tests by adding `.skip`, `.todo`, commenting out assertions, or weakening linter rules (`npm run floor:check`).

## 4. Security & Secrets Hygiene
- Never log, return, or hardcode secrets, tokens, or raw PII.
- Use `execFileSync` / `spawnSync` with argument arrays rather than shell string interpolation whenever executing external commands with variable inputs.
- Enforce path traversal checks (`path.resolve` + prefix verification) when handling dynamic file paths.
