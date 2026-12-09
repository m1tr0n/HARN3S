# Guide for coding agents

**Project stack:** {{STACK_SUMMARY}}

Code, identifiers, comments and commits are in English unless the owner says otherwise.

## Commands
- `{{TEST_COMMAND}}` — the project's tests.
- `node scripts/verify.mjs` — the harness checks for what changed: rules, session budget, Floor
  Guard, the `package.json` test script if there is one, and the red-team corpus when guards
  change. The Stop hook runs it on the final tree; `--full` checks everything.
- `node scripts/rlm-slice.mjs <file> --toc` — outline of a file too large to read whole.

## Map
- Project code and its owning modules: see `docs/GLOSSARY.md`.
- Harness: `.claude/hooks/` (hook entry points), `harness/global/` (refusal rules), `scripts/`
  (checks and the OS sandbox). A module the hooks load must load after every edit: add a new
  definition first and its call in a second edit.
- `docs/DECISIONS-INDEX.md` — one line per decision with the paths it names; grep it, then read
  the entry in `docs/DECISIONS.md` (append-only). Regenerate with `node scripts/decisions-index.mjs`.
- `docs/SESSION.md` — live handoff (≤ 4,000 chars); hooks inject it at session start, otherwise
  read it first. History: `docs/CHANGELOG.md`; failures: `docs/INCIDENTS.md`; later work:
  `docs/BACKLOG.md`.
- `docs/MODEL-RULES.md`, `docs/CONSTRAINTS.md`, `docs/CODING-STANDARDS.md`, `docs/GLOSSARY.md` —
  conflict order, quality bar and terms; read the one a change touches.
- Gemini / Antigravity sessions: model routing is in `.agents/rules/model-routing.md`.

## Rules the hooks enforce (a refusal is final — change approach instead of retrying)
- Secrets: `.env*`, API keys, tokens and private keys are never read, printed or committed, nor
  passed on a command line; tests use synthetic placeholders.
- Protected files (`docs/PROTECTED.txt`) change only with the owner's approval and a dated
  `docs/DECISIONS.md` entry naming them, written before the edit, and only through the file-edit
  tool, never the shell.
- Tests are never weakened: no `.skip`, `.only`, removed assertions or early exits in tests.
- Git: stage files by name; no force-push, `git reset --hard` or `--no-verify`.
- Some commands run in the OS sandbox (no network, no writes outside the workspace; `--timeout <ms>`
  up to 3,600,000 ms); the hook says when. `Permission denied` under `/tmp` or `~` then comes from
  the sandbox: split the command. One-off scripts and their output go in `.scratch/` (git-ignored,
  writable in the sandbox); on hosts without in-place command rewrite (Antigravity, Cursor, Codex),
  invoke `node scripts/sandbox-run.mjs --no-net-if-supported -- <cmd>` directly.

## Working with the owner
- Keep going while a step needs nothing from the owner. Ask only before irreversible or
  outward-facing actions (pushing to `main`, rewriting history), for protected-file approval,
  spending money, or a missing secret or decision — in one numbered list at the end of the turn.
- Blocked on the owner: write the blocker and the exact owner action under `⏸ Blocker` in
  `docs/SESSION.md` and end the turn; the Stop hook accepts that.
- Significant architecture decisions get an entry in `docs/DECISIONS.md`:
  `## YYYY-MM-DD — title`, then Decision, Why, Rejected alternatives, Verified by, Status.
- Before ending a session that changed state, update `docs/SESSION.md`.
