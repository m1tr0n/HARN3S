---
name: protected-doc-change
description: The procedure for editing a file listed in docs/PROTECTED.txt, and for recording an owner decision in docs/DECISIONS.md. Use before touching AGENTS.md, MODEL-RULES.md, DECISIONS.md, any docs/0N-*.md specification, scripts/rules-check.ts or PROTECTED.txt itself, and whenever the owner settles a question that the code or the documents will now depend on.
---

# Changing a protected document

Specifications, rule checks and the harness itself are protected. The list is
`docs/PROTECTED.txt`, and it includes itself and `scripts/rules-check.ts` for a
stated reason: without those two lines, the cheapest way past a failing check is
to edit the check, or to delete a path from the list that tells the check what
to look at. That is OWASP's "excessive agency" — the system reaching the
mechanism that limits it.

## The rule

`MODEL-RULES §14`: a protected file changes only with **an explicit diff, the
owner's yes, and an entry in `docs/DECISIONS.md` in the same change**. The last
part is mechanical — `npm run rules:check` fails a commit that touches a
protected path without touching DECISIONS.md — and the first two are not. Do
not treat the mechanical part as the whole rule.

## Before you edit anything

1. **Read the section you are about to change**, not the file.
   `docs/INDEX.md` gives the line of every section; `docs/01-brief.md` is 78 KB
   and reading it whole to answer one question is the most expensive habit in
   this repository.
2. **Check whether the question is already closed.** Brief §25 lists what was
   rejected and §31 what was decided after v3 (`docs/INDEX.md` has their
   lines). Reopening
   one of those on your own initiative is forbidden, with one exception: the
   outside world changed — a price, a law, a vendor, a vulnerability. Then say
   `⚠️ Context changed: [what]` once, and the decision is still the owner's.
3. **Ask whether the document is wrong, or the code is.** A spec that lies about
   the build is worse than no spec, and both directions have happened here. The
   sixth review pass found the systems map still calling chat "не спроектировано"
   three days after it shipped.

## Showing the diff

The owner's yes has to be a yes to something specific. Show the exact lines, old
and new, and say in one sentence what changes for a reader who relies on that
document. Not a summary of your intent.

## Writing the DECISIONS entry

Append only. Never rewrite a committed entry — `rules:check` compares against
the base branch and will catch it, and the check exists because it once could
not (INCIDENTS #48).

The shape every entry carries, enforced mechanically:

```markdown
## YYYY-MM-DD — one line that says what changed

- **Decision:** what is now true, in the present tense, naming the files.
- **Why:** the reason, with the evidence. A measurement beats an argument.
- **Rejected alternatives:** what else was considered and what each would cost.
- **Status:** active. (Or: reversed, with a pointer to the entry that reversed it.)
```

Two more lines worth adding when they apply: **Supersedes**, naming the earlier
entry this replaces, and **Reversible**, saying honestly whether it is — a
`policyVersion` already written to a `ConsentRecord` is not.

An entry is one decision. Do not bundle.

## The order that works

1. Read the section. Confirm the question is open.
2. Draft the diff and the DECISIONS entry together.
3. Put both to the owner. Wait.
4. On a yes: edit the protected file and append the entry **in the same
   change**, then `npm run rules:check` before committing.
5. On a no: nothing is edited, and the reasoning goes to `docs/BACKLOG.md` as
   one line so the next session does not re-derive it.

## When the owner decides something in conversation

That is the commonest case and it does not always look like a document change.
«Убери показ почты», «делай (б)», «оставим как есть» — each is a decision the
code will now depend on, and `MODEL-RULES §12` says every significant decision
gets an entry. Write it while the reasoning is still in front of you, attribute
it to the owner's own words, and record what was investigated before acting —
the entry is what stops the next session re-opening the question from scratch.

## The one thing not to do

Do not edit a protected document to make a check pass. If `rules:check` is red
because a document is now wrong, the document may well need to change — but that
is a decision with a diff and a yes, not a fix. The checker being editable is
precisely why it is on the list.
