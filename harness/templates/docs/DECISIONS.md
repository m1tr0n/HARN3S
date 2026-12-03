# Architectural Decisions

## {{DATE}} — Adopt Universal OO-Harness v5.5

- **Decision:** Adopted Universal OO-Harness v5.5 (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursor/rules/harness.mdc`, `.claude/hooks/*.mjs`, `harness/global/*.mjs`, `scripts/rules-check.mjs`, `scripts/project-rules.mjs`, `scripts/floor-guard.mjs`, `scripts/rlm-slice.mjs`, `scripts/adopt.mjs`, `docs/MODEL-RULES.md`, `docs/CODING-STANDARDS.md`, `docs/GLOSSARY.md`, `docs/CONSTRAINTS.md`, `docs/PROTECTED.txt`, `.agents/agents/*.md`, `.agents/skills/*`).
- **Why:** Enforces zero-trust execution guards, secret isolation, zero test erosion, RLM out-of-context file slicing, Dead-End Compaction, hook latency budgets, and quota-aware multi-shell orchestration across AI coding tools.
- **Rejected alternatives:** Relying solely on unguarded prompt instructions without deterministic hooks, `Floor Guard`, or protected specification checks.
- **Verified by:** `node scripts/rules-check.mjs`, `node scripts/floor-guard.mjs`, and `.claude/hooks/agy-adapter.mjs` refusal smoke test.
- **Status:** active.
