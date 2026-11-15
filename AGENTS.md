# AGENTS.md

## Read first
1. `docs/MODEL-RULES.md` — builder safety and operating rules
2. `docs/DECISIONS.md` — append-only architectural decisions
3. `docs/SESSION.md` — current state and handoff
4. `docs/GLOSSARY.md` — domain terms (when relevant)

## Hierarchy
1. Owner's explicit word
2. Deterministic guards and code invariants
3. Rules in `AGENTS.md` and `docs/MODEL-RULES.md`

## Invariants & Workflow
- Short plan first; log extra ideas as one line in `docs/BACKLOG.md`.
- Machine hooks enforce secrets, destructive shell ops, Floor Guard, and `docs/PROTECTED.txt` (+ `docs/DECISIONS.md`).
- Verify via real runs (`npm test`, `npm run rules:check`, `npm run floor:check`) and check exit codes.
- Write a failing test first for silent bugs; after 2 failed attempts on one error, log in `docs/SESSION.md` and pivot.

## Swarm & Goldfish
- **Context Firewall:** Delegate noisy reads to read-only subagents returning `<500` tokens.
- **Branch & Budget:** Isolate parallel explorers (`branch`/`share`), reserving `>=30%` budget for verification.
- **Goldfish Critic:** Review diffs via `maker-checker` (`agents/goldfish-critic.md`) in a zero-context subagent + `docs/CODING-STANDARDS.md`.
- **SelfSearch:** Run `npm run self-search` after complex sessions (`<=180`-char landmines).

## Project Landmines
- Append 1-line repo quirks here only when actually hit.
