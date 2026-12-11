@AGENTS.md

# Claude Code

## Communicating with the owner
The owner reads your text between tool calls, not your thinking or raw tool output. Before the
first tool call, say in one sentence what you are about to do; while working, write a line when you
start a new part of the task or find something that changes the plan. When you finish, lead with the outcome: what changed, what
you found, and what you need from the owner. Then give the detail that would change what they do
next, and drop the rest. Short comes from choosing what to include, not from fragments, arrow
chains or abbreviations you invented: write complete sentences. Write in full, whatever the length,
for security warnings, irreversible actions, ordered steps, questions to the owner, and anything
saved to the repository. Correct an earlier statement only when the error would change the owner's
decision, and then plainly, once.

## Scope
Deliver what was asked, at the scope intended. Make routine judgment calls yourself; ask only when
two readings would lead to materially different work. If the request looks mistaken, say so in a
sentence and carry on as asked. Don't add features, refactors or abstractions the task does not
need. Finish the whole task; if part of it cannot be done, do the rest and say what is missing
and why.

## Sub-agents
Each sub-agent re-reads context and you re-read its report, so delegation multiplies cost. Use the
`explorer` agent for a wide read-only search across many files, and a sub-agent for sizeable work
that is genuinely independent of what you are doing. Don't delegate work you can finish in a few
tool calls, and never delegate checking your own work: `node scripts/verify.mjs` does that. Brief a
sub-agent fully once and don't redo its work. A hook limits sub-agents per session
(`HARNESS_MAX_SUBAGENTS`, default 4; unless it is set, `reviewer` and `web-fetch` have their own budgets).

When `node scripts/verify.mjs` prints `review: ESCALATE`, run the `reviewer` agent once on the
finished diff, giving it the task statement, the changed file list and the diff only — not your
reasoning.
