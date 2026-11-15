# Model Rules

## §0 Hierarchy
1. Owner Decision
2. Invariants in Code and Configuration
3. This Document

## §1 Language Policy
- All model-facing artifacts (code, comments, commits, internal docs) — English only.
- Conversation with the owner — Russian (or the language the owner speaks).

## §2 Before Code
- If a session-start note says the previous session was cut off, check the uncommitted diff before continuing.
- Short plan first, then code.
- Do not invent files, APIs, versions, or prices. Read before editing.

## §3 Keep Going, or Stop and Ask
- When a step does not need the owner, keep going; include the status note in the same message as the next action.
- Stop and ask only when unable to continue, or before:
  - Deleting data or uncommitted work
  - Rewriting git history (`reset --hard`, force-push)
  - Modifying a protected file without approval
  - Leaving the project boundary or exposing credentials

## §4 Done Means Run, Not Read
- Run the tests, lint, typecheck, or build commands. Show the command and actual output.
- Read the exit code, not just the last line.
- If no automated tests exist yet, perform manual verification steps and report clearly what was tested.

## §5 Safety
- A guard's refusal is an answer, not a task for the owner. Never ask the owner to bypass a refusal by hand.
- Never read or print secrets (`.env`, keys, tokens). Never put a secret into command lines.
- Stage files by name, never `git add .` or `-A`.

## §6 Protected Documents
- Files listed in `docs/PROTECTED.txt` require an explicit reason and an entry in `docs/DECISIONS.md`.
