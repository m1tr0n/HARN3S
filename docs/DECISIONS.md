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
