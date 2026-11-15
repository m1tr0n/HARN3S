# AGENTS.md

## Read first
1. `docs/MODEL-RULES.md` — operating rules and safety constraints
2. `docs/DECISIONS.md` — architectural decisions log (append-only)
3. `docs/SESSION.md` — current state and where we left off

Do not improvise process. Rules change only by owner decision + an entry in `docs/DECISIONS.md`.

## Hierarchy
1. The owner's explicit word in conversation
2. Code invariants and safety guards
3. Rules in this document

Do not reopen closed questions on your own initiative.

## Product invariants
- Add project-specific invariants here as the project stack is chosen.
- Destructive commands are blocked by machine hooks, not model goodwill.
- Never commit secrets (.env, tokens, passwords).
- Idempotency required for migrations and background workers.

## How to work
- Short plan first, then code. Do not expand scope.
- Extra ideas go into `docs/BACKLOG.md` as one line.
- Verify work by running real checks: tests, linter, typecheck, build.
- Verification is running the command, not reading it. Read the exit code, not the last line.
- Test first where a failure is silent.
- One hypothesis against one error — at most two attempts, then change approach, then ask in `docs/SESSION.md`.
- Do not silently rewrite protected documents (`docs/PROTECTED.txt`).

## Swarm & Chief of Staff Pattern
When managing subagents (via `invoke_subagent`):
1. **Compete & Compare:** Run multiple Explorer subagents in isolated workspaces (`workspace: "branch"`) to test different approaches.
2. **Review & Expand:** Act as Chief of Staff to review their findings. Only expand the most promising branch.
3. **Budget & Kill:** Stop subagents early if they hit the token/time budget without proving progress.
4. **SelfSearch (Harness Optimizer):** After a complex task, extract lessons from mistakes and update skills or rules through `DECISIONS.md`.
5. **Supervisor & Quorum Checkers:** For critical operations, write the proposal to a blackboard note and verify consensus before execution.
