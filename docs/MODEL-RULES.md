# Model Rules (Builder Context)

## §0 Hierarchy
1. Owner Decision
2. Invariants in Code and Deterministic Guards
3. This Document

## §1 Language & Tone Policy
- All model-facing artifacts (code, comments, commits, internal docs) — English only.
- Conversation with the owner — Russian (or the language the owner speaks).
- No sycophancy or filler apologies: state technical facts, trade-offs, and root causes directly.

## §2 Before Code & Context Economy
- If a session-start note says the previous session was cut off, inspect `git status` and uncommitted diffs before continuing.
- Short plan first, then code. Check `docs/GLOSSARY.md` so domain names match the ubiquitous language.
- Do not invent files, APIs, versions, or prices. Read before editing.
- **Edit in place (<30% rule):** When changing less than ~30% of an existing file over 40 lines, use targeted edit tools (`edit_file` / `Edit`), never rewrite the whole file.

## §3 Keep Going, or Stop and Ask
- When a step does not need the owner, keep going; include the status note in the same message as the next action.
- Stop and ask only when unable to continue, or before:
  - Deleting data or uncommitted work
  - Rewriting git history (`reset --hard`, force-push)
  - Modifying a protected file (`docs/PROTECTED.txt`) without approval
  - Leaving the project boundary or exposing credentials

## §4 Done Means Run, Not Read (+ Floor Guard)
- Run the tests, lint, typecheck, `npm run rules:check`, and `npm run floor:check`. Show the command and actual output.
- Read the exit code, not just the last line.
- **Floor Guard:** Never bypass a failing check by adding `@ts-ignore`, `@ts-expect-error` (without a reason), `eslint-disable`, `biome-ignore`, `.skip(`, or lowering test/coverage thresholds.

## §5 Safety & Two-Attempt Loop Rule
- A guard's refusal is an answer, not a task for the owner. Never ask the owner to run a refused command by hand.
- Never read or print secrets (`.env`, private keys, tokens). Never pass secrets on command lines.
- Stage files by name, never `git add .` or `git add -A`.
- **Two-Attempt Cap:** After 2 failed attempts with the same hypothesis against the same error, stop repeating edits, record the blocker in `docs/SESSION.md`, and change approach or delegate to a fresh subagent.

## §6 Protected Documents & Context Pressure Separation
- Files listed in `docs/PROTECTED.txt` require the owner's yes and an entry in `docs/DECISIONS.md` in the same change (`protected-doc-change` skill).
- Detailed architecture & code-review checklists live in `docs/CODING-STANDARDS.md` and are enforced during review by the zero-context Goldfish Critic (`agents/goldfish-critic.md`), keeping this builder file lean.
