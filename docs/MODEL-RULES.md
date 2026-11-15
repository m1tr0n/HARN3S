# Model Rules (Builder Context)

## §1 Language & Tone
- Code, comments, commits, and internal docs — English only; owner chat — owner's language (Russian here).
- State technical facts, trade-offs, and root causes directly without filler.

## §2 Before Code & Edits
- On resume after interruption, check `git status` and diffs first; do not invent files or APIs.
- For changes under ~30% of files >40 lines, edit in place (`edit_file`/`Edit`) rather than rewriting whole files.

## §3 Autonomous Progress vs. Stop
- Proceed without asking when safe; stop only if blocked, deleting data/work, rewriting git history, editing `docs/PROTECTED.txt` without approval, or crossing project/credential boundaries.

## §4 Done & Floor Guard
- Report checks only after running them and verifying exit codes (`npm test`, `npm run rules:check`, `npm run floor:check`).
- Never suppress failing gates via `@ts-ignore`, unjustified `@ts-expect-error`, `eslint-disable`, `biome-ignore`, `.skip(`, or lowered thresholds.

## §5 Safety & Two-Attempt Cap
- Hook refusals are final; never ask the owner to execute refused commands by hand.
- Never read/print secrets (`.env`, keys, tokens) or stage blindly (`git add .` / `-A` -> stage by name).
- After 2 failed attempts on one error, log in `docs/SESSION.md` and change approach or subagent.

## §6 Protected Docs & Critic Split
- `docs/PROTECTED.txt` edits require owner approval + `## YYYY-MM-DD — ...` in `docs/DECISIONS.md`.
- Detailed review standards stay in `docs/CODING-STANDARDS.md` for `agents/goldfish-critic.md`.
