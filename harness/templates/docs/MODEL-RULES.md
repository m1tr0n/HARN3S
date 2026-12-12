# Model Rules
# Canonical file. Changes only via docs/DECISIONS.md.

The hooks enforce the hard rules in `AGENTS.md`; this file holds what they cannot: the order to
follow on a conflict, the edit and test habits, and the formats of the shared documents.

## 0. Order on conflict
1. The owner's latest decision in this conversation
2. Security and code invariants (`docs/CONSTRAINTS.md`)
3. `AGENTS.md`, the host entry file (`CLAUDE.md`, `GEMINI.md` with `.agents/rules/model-routing.md`) and this document
4. `docs/DECISIONS.md`
5. General practice

## 1. Settled questions
- Destructive commands, secret reads and unapproved writes to protected files are stopped by the
  hooks (`.claude/hooks/`, `.agents/hooks.json`, `zcode.json`), not by judgment.
- A malformed hook payload or a missing approval is a refusal (fail closed).
- A refusal is an answer: say what was refused and change approach; do not ask the owner to run
  the refused command by hand.

## 2. Edits
- When a change touches under about 30% of a file, edit it in place; rewrite only when that is
  genuinely simpler, and say so in one line.
- A module the hooks load (`harness/global/*`, `.claude/hooks/*`, `scripts/*`): add the new
  definition or import in one edit and the call in a second, so the file loads after each edit.
- Check an external API, path or schema in its source before relying on it.

## 3. Tests
- Every change to the behaviour of code (scripts, hooks, guards, libraries) starts with a test
  that fails for the expected reason. Documents, message wording, configuration and pure renames
  need none. If the code is already written, write the test next and see it fail on the version
  before the change.
- One hypothesis per failure. After two failed attempts at the same failure, change approach or
  record the dead end in `docs/SESSION.md`.

## 4. Decisions
Every significant architectural decision gets an append-only entry in `docs/DECISIONS.md`:
`## YYYY-MM-DD — title` with `**Decision:**`, `**Why:**`, `**Rejected alternatives:**`,
`**Verified by:**` and `**Status:**`. Committed entries are never rewritten or deleted. A pending
entry approves every protected path it names, so name only the paths the change edits. After a
new entry, run `node scripts/decisions-index.mjs`.

## 5. Session handoff
`docs/SESSION.md` stays under 4,000 characters and has these sections:
- `Updated: YYYY-MM-DD`
- `## ✅ Done`
- `## 🔄 In progress`
- `## ⏸ Blocker` (the Stop hook lets a turn end red once this names the cause and the owner action)
- `## ❌ Problem`
- `## Assumptions`
- `## 🚫 Dead ends (ruled out)` (optional, ≤ 600 characters)
- `## Next command for the owner`

History goes in `docs/CHANGELOG.md`, prevented failures in `docs/INCIDENTS.md`, later work in
`docs/BACKLOG.md`.

## Rule about rules
Keep this file under 2,000 words, readable in five minutes. A rule a hook enforces belongs in the
hook, not here.
