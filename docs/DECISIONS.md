# Decision Log

Append only. Format: date / decision / why / rejected alternatives / status.

## 2026-10-25 — Project initialization with agentic harness

- **Decision:** Initialized project with the universal agentic harness ported from zapka.kz.
- **Why:** Establish zero-trust guardrails, automated session continuity, and protected decision governance before project development starts.
- **Rejected alternatives:** Writing code without an agent harness (risks silent hallucinations, secret leaks, and uncoordinated architectural drift).
- **Status:** active.

## 2026-11-15 — Adapt harness for Ubuntu 24.04 Linux and Antigravity 2.0 tool names

- **Decision:** Updated `.agents/hooks.json`, `scripts/install-global-harness.mjs`, `.claude/hooks/agy-adapter.mjs`, `.claude/hooks/after-docs.mjs`, `package.json`, and `docs/PROTECTED.txt` to match Antigravity 2.0 tool names (`read_file`, `write_file`, `edit_file` with `args.Path` alongside legacy `view_file`/`write_to_file`/`replace_file_content` with `TargetFile`), enabled direct Node v24 TypeScript execution for `scripts/rules-check.ts` without requiring external `tsx`, added `.agents/hooks.json` and `.claude/hooks/agy-adapter.mjs` to `docs/PROTECTED.txt`, and wired Node v24 (`ELECTRON_RUN_AS_NODE=1`) into `~/.config/Antigravity/bin` and `~/.local/bin`.
- **Why:** On this Ubuntu 24.04 laptop, Antigravity 2.0 invokes `read_file`, `write_file`, and `edit_file` with `Path`, and ships bundled Node v24.22.0 inside `/snap/antigravity/current/opt/antigravity/antigravity`. Without matching the new tool names and `args.Path`, `guard-docs`, `guard-read`, and `after-docs` would not fire on Antigravity 2.0 file operations.
- **Rejected alternatives:** Leaving only legacy `write_to_file`/`view_file` matchers (leaves `write_file`/`edit_file`/`read_file` unguarded in Antigravity 2.0) or requiring global `tsx` installation before `rules:check` can run (Node v24 executes `.ts` natively).
- **Status:** active.

## 2026-11-15 — Upgrade to Universal Modular OO-Harness v2.0 (Clean legacy, 4-shell support, zero-dep scripts, Goldfish review)

- **Decision:** By owner decision (1-clean, 2-add, 3-replace, 4-implement), modernized `AGENTS.md`, `docs/MODEL-RULES.md`, `docs/PROTECTED.txt`, `scripts/rules-check.ts`, `.agents/hooks.json`, `.claude/hooks/agy-adapter.mjs`, `.claude/hooks/guard-docs.mjs`, `.claude/hooks/guard-bash.mjs`, `.claude/hooks/stop-checks.mjs`, `harness/global/agy-global.mjs`, `scripts/install-global-harness.mjs`, `scripts/link-agent-skills.mjs`, and `package.json`: (1) stripped all `zapka.kz`-specific legacy references from hooks and skills; (2) added 4-tool cross-compatibility across Claude Code, Google Antigravity 2.0 (`SessionStart` + `systemMessage`), OpenAI Codex CLI (`agents/openai.yaml` with `allow_implicit_invocation`), and Cursor (`.cursor/rules/harness.mdc`) plus `.githooks/pre-commit`; (3) replaced missing `.ts` scripts with zero-dependency `.mjs` utilities (`scripts/floor-guard.mjs`, `scripts/harness-metrics.mjs`, `scripts/session-compact.mjs`); (4) implemented Context Pressure Separation and the Elephant-Goldfish pattern via `docs/CODING-STANDARDS.md`, `docs/GLOSSARY.md`, `agents/goldfish-critic.md`, and skills `domain-grill` and `drift-report`.
- **Why:** Empirical findings from `OO-Harness` (`arXiv:2610.28380`), ETH Zurich (`arXiv:2602.11988`), and UC Berkeley `HarnessTax` show that lean base harnesses (<800 tokens) with progressive disclosure (`disable-model-invocation: true`), deterministic sensors (`Floor Guard`), and zero-context adversarial critics (`Goldfish`) outperform monolithic rules while cutting token overhead by up to 5x.
- **Rejected alternatives:** Keeping `zapka.kz` domain checks in the template (causes false refusals and confusion in new projects), relying on external TypeScript runners for core lifecycle scripts, or loading full coding standards into the builder's primary context window.
- **Status:** active.

## 2026-11-15 — Systems-level hardening (v3.0): recursive shell analyzer, in-process hook dispatch, atomic state IO, and self-protecting perimeter

- **Decision:** Refactored `harness/global/core.mjs`, `.claude/hooks/guard-bash.mjs`, `.claude/hooks/guard-docs.mjs`, `.claude/hooks/session-start.mjs`, `.claude/hooks/stop-checks.mjs`, `.claude/hooks/handoff.mjs`, `.claude/hooks/after-docs.mjs`, `.claude/hooks/agy-adapter.mjs`, `scripts/install-global-harness.mjs`, `scripts/rules-check.ts`, `docs/PROTECTED.txt`, and `package.json`, and added `tests/harness-v3.test.mjs`: (1) unified shell security analysis in `core.mjs` with recursive subshell/backtick/`bash -c`/`eval`/`xargs` extraction and `git` global flag normalization (`git -C`, `--no-pager`); (2) replaced non-atomic `writeFileSync` state mutations with POSIX-atomic temp-file + `fsyncSync` + `renameSync` (`writeAtomicJson`) to prevent race conditions and truncated reads across parallel subagents; (3) eliminated nested `spawnSync(process.execPath)` cold-start overhead in `agy-adapter.mjs` via direct in-process ESM dispatch; (4) closed the "Trust Handoff" flaw by adding `.claude/settings.json`, `.claude/hooks/guard-bash.mjs`, `.claude/hooks/guard-docs.mjs`, `.claude/hooks/stop-checks.mjs`, and `harness/global/core.mjs` to `docs/PROTECTED.txt`.
- **Why:** Systems audit identified nested Electron-as-Node process spawn overhead, non-atomic JSON state writes under parallel subagent execution, regex parser bypasses via command substitution (`$(...)`) and git flags (`git -C`), and unprotected guard scripts not listed in `docs/PROTECTED.txt`.
- **Rejected alternatives:** Keeping separate regex parsers in `core.mjs` and `guard-bash.mjs` (causes security drift and misses subshell/flag bypasses) or spawning nested Node/Electron child processes from `agy-adapter.mjs` on every tool call.
- **Status:** active.
