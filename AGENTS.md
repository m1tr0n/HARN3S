# AGENTS.md

## Read first
1. `docs/MODEL-RULES.md` — operating rules and safety constraints (builder context)
2. `docs/DECISIONS.md` — architectural decisions log (append-only)
3. `docs/SESSION.md` — current state and where we left off
4. `docs/GLOSSARY.md` — ubiquitous domain language (read when domain terms appear)

Do not improvise process. Rules change only by owner decision + an entry in `docs/DECISIONS.md`.

## Hierarchy
1. The owner's explicit word in conversation
2. Code invariants and deterministic safety guards
3. Rules in this document

Do not reopen closed questions on your own initiative.

## Product invariants
- Add project-specific non-inferable invariants here as the stack is chosen.
- Destructive commands and secret reads are blocked by machine hooks, not model goodwill.
- Never commit secrets (`.env`, tokens, private keys, passwords).
- Idempotency required for migrations, CLI scripts, and background workers.
- Never silence checks (`@ts-ignore`, `eslint-disable`, `.skip`) to make a red gate green (`Floor Guard`).

## How to work
- Short plan first, then code. Do not expand scope.
- Extra ideas go into `docs/BACKLOG.md` as one line.
- Verify work by running real checks: tests, linter, typecheck, build, `npm run rules:check`.
- Verification is running the command, not reading it. Read the exit code, not the last line.
- Test first where a failure is silent.
- One hypothesis against one error — at most two attempts, then log in `docs/SESSION.md` and change approach.
- Do not silently rewrite protected documents (`docs/PROTECTED.txt`).

## Swarm, Context Firewalls & Goldfish Pattern
When delegating to subagents (`invoke_subagent` / `Agent` / `spawn_agent`):
1. **Context Firewall:** Delegate noisy file/log exploration to a read-only subagent that returns a concise (<500-token) summary so the main window stays clean.
2. **Compete & Compare:** Run parallel Explorer subagents in isolated workspaces (`workspace: "branch"` or `"share"`) for competing designs.
3. **30% Verification Budget Reserve:** Reserve at least 30% of subagent/token budget for independent verification before launching builders.
4. **Zero-Context Goldfish Critic:** Run `maker-checker` (`agents/goldfish-critic.md`) in a fresh context without parent conversation history, reading only the diff/spec and `docs/CODING-STANDARDS.md` (`Disprove-First`, `No Glazing`).
5. **SelfSearch (`harness-optimizer`):** After complex sessions, run `npm run self-search` to extract $\le 180$-char routing lessons or update `docs/CODING-STANDARDS.md`.

## Project Landmines (Failure-Log)
- Append 1-line rules here only when an agent actually trips on a non-inferable repo quirk.
