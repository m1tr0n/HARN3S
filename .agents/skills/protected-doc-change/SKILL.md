---
name: protected-doc-change
disable-model-invocation: true
description: Procedure for editing any file listed in docs/PROTECTED.txt and recording owner decisions in docs/DECISIONS.md.
---

# Changing a Protected Document

Core rules, safety guards, and the harness configuration itself are protected. The list is `docs/PROTECTED.txt`, and it includes itself and `scripts/rules-check.ts` so an agent cannot pass a failing check by editing the check or removing a path from the protected list (OWASP "excessive agency").

## The Rule (`MODEL-RULES §6`)

A file listed in `docs/PROTECTED.txt` changes only with:
1. **An explicit diff or proposal shown to the owner**,
2. **The owner's explicit yes**, and
3. **A dated entry in `docs/DECISIONS.md` in the same change.**

Two mechanical guards enforce step 3:
- **PreToolUse (`guard-docs.mjs`):** Blocks `Edit` / `Write` to any path in `docs/PROTECTED.txt` unless `git diff HEAD -- docs/DECISIONS.md` already contains a new dated heading (`+## YYYY-MM-DD — ...`) with `- **Decision:**`, `- **Why:**`, and `- **Status:**`.
- **PostToolUse / Pre-Commit (`scripts/rules-check.ts`):** Fails if any protected file is modified in the working tree without `docs/DECISIONS.md` also being modified.

## Required Entry Shape in `docs/DECISIONS.md`

Append only — never rewrite or delete an existing committed heading:

```markdown
## YYYY-MM-DD — short summary of the decision

- **Decision:** what is now true, in the present tense, naming the exact files touched.
- **Why:** the technical reason and empirical evidence.
- **Rejected alternatives:** what else was considered and why it was rejected.
- **Status:** active.
```

## Execution Order That Works

1. Read the target file and check `docs/DECISIONS.md` to confirm you are not reopening a closed decision without new external evidence.
2. Present the proposed change to the owner and wait for approval.
3. **Append the dated entry to `docs/DECISIONS.md` FIRST** (this unlocks `guard-docs.mjs`).
4. Apply the edit to the protected file(s).
5. Run `npm run rules:check` and confirm exit code `0`.
