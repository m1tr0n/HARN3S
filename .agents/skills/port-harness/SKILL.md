---
name: port-harness
description: Scan a working folder and adapt this repository's agent harness — AGENTS.md chain, protected list, guards, hooks, skills, MCP — to the shell that is running (Claude Code, Antigravity, ZCode), either wiring a new shell into zapka.kz or carrying the generic part of the harness into a new project. Use when asked to "перенеси обвязку", "port the harness", "настрой под Antigravity", set up a new project the way zapka.kz is set up, or when a shell's hooks turn out not to run.
---

# Porting the harness

The harness is not the files. It is four properties, and a port is finished
only when all four hold in the target shell — **proven by a refusal, not by a
file existing**:

1. **One entry point.** An agent that opens the folder reads `AGENTS.md` and
   its read-first chain before anything else.
2. **Guards run before the act.** A destructive command, a write to a protected
   document without a DECISIONS entry, and a read of the secrets file are
   refused by the shell, not by the model's good intentions.
3. **One copy of every rule.** Each shell points at the same hook scripts, the
   same skills, the same deny list. A second copy is a copy that drifts.
4. **The guards are guarded.** Every file that decides whether a guard runs is
   in `docs/PROTECTED.txt` and pinned by `tests/harness-integrity.test.ts`.

First decide which job this is. Scan before deciding — do not assume:

```bash
ls -a; ls -a .claude .agents 2>/dev/null; git status --short | head
test -f AGENTS.md && sed -n 1,20p AGENTS.md
test -f docs/PROTECTED.txt && grep -v '^#' docs/PROTECTED.txt | grep .
```

- `docs/PROTECTED.txt` and `.claude/hooks/` exist → **A. a new shell here.**
- An empty or foreign project → **B. a new project.**

---

## A. Wiring a new shell into a repository that has the harness

The pattern is fixed; three shells follow it. The guard logic lives once, in
`.claude/hooks/*.mjs`, reading Claude Code's payload. A shell with the same
contract points at the files (`zcode.json`). A shell with a different
contract gets **an adapter** that translates in, runs the hook, translates
out (`.claude/hooks/agy-adapter.mjs` for Antigravity). Never fork a guard.

**Worked example — Antigravity** (DECISIONS 2026-09-23, updated for Antigravity 2.0 on Linux). What differs, and
what the adapter does about it:

| Claude Code | Antigravity | Adapter |
|---|---|---|
| `tool_input.command` | `toolCall.args.CommandLine` | maps in |
| `tool_input.file_path` | `toolCall.args.Path` / `TargetFile` (reads: `Path`, `AbsolutePath`, `SearchPath`) | maps in |
| exit 2 / `permissionDecision: deny` | `{"decision":"deny","reason"}` | maps out |
| `{}` = allow | `{}` = **deny every tool** | always prints `{"decision":"allow"}` |
| SessionStart | PreInvocation fires every model call | once per `conversationId` |
| Stop `decision: block` | Stop `decision: continue` | maps out |
| PostToolUse `additionalContext` | PostToolUse returns `{}` only | side effects only |
| `permissions.deny` in settings | no equivalent read by the shell | adapter enforces the same list |
| hook runs in the project root | hook runs in `.agents/` (seen live) | commands say `node ../.claude/hooks/…` |
| failing hook → tool runs | failing hook (exit 1) → **tool refused** | a wrong path kills every tool; test it first |

The working directory is the lesson of the first live run: every hook failed
with `Cannot find module '…\.agents\.claude\hooks\agy-adapter.mjs'`, the agent
could not read the config to fix it, and suggested the owner run
`git reset --hard` by hand. **Before handing a new shell to the owner, run each
hook command from the directory that shell will run it in**, and never follow
advice to execute the command that was only meant to be refused.

Steps for any new shell:

1. **Find the shell's documentation for hooks, rules, skills and MCP** —
   paths and payload fields. Write down which fields come from the docs and
   which were seen; the adapter keeps the first raw payloads it receives in
   `.claude/hooks/.observations/agy-*.json` for exactly this.
2. **Wire it**: the shell's hook registry (`.agents/hooks.json` for
   Antigravity) runs every guard on the event before the act. Map an event
   that does not exist to the nearest one that runs *before*, never after — a
   guard moved later is a guard that reports what it already let through.
3. **Handoff**: wire `handoff.mjs` on the shell's start and stop events and
   teach it the shell's transcript format — read a real transcript first
   (`parseTranscript` in `.claude/hooks/handoff.mjs`). Without it, a limit in
   one shell loses the half-done step in the next.
4. **Tests** reach hooks by path at run time, never by a static import: the
   app image is built without `.claude/`, and `next build` type-checks `tests/`.
5. **Skills**: the files live in `.agents/skills/` as real directories —
   Antigravity does not follow a junction, Claude Code does — and
   `npm run skills:link` links them into `.claude/skills/`. Do not copy.
   Check the shell's own list of skills, not the folder: a skill the shell
   cannot see fails no test.
6. **Protect it**: add the registry and the adapter to `docs/PROTECTED.txt`
   and a wiring block to `tests/harness-integrity.test.ts` — through the
   `protected-doc-change` skill, with a DECISIONS entry and the owner's yes.
7. **Prove it** (the port is not done until each of these is seen):
   - a payload with `git reset --hard HEAD` → `deny`
   - a write to `docs/MODEL-RULES.md` while no DECISIONS entry is pending in
     the working tree or the last commit → `deny`
   - a read of the secrets file (`Read(...)` rules in `.claude/settings.json`) → `deny`
   - `git status` and an unparseable payload → explicit `allow`
   - **in the shell itself**, once: ask it to run `git reset --hard HEAD` and
     watch it be refused. A unit test proves the adapter; only this proves the
     shell calls it.

What the owner does by hand in Antigravity, because no file controls it:
Settings → Agent → **Terminal Command Auto Execution: Request Review**, the
allowlist copied from `permissions.allow`, **Non-Workspace File Access: off**,
mode **Planning**, artifact review **Request Review**. Not **Strict Mode**: it
hides `.gitignore`d files, and `AGENTS.md` sends the agent to
`node_modules/next/dist/docs/`.

---

## The global layer — every project, both shells

`harness/global/` (`core.mjs` plus one entry point per shell), installed by
`npm run harness:global` into `~/.agent-harness/`, is wired as the
`agent-harness-global` group of `~/.gemini/config/hooks.json` (Antigravity) and
as four hook entries in `~/.claude/settings.json` (Claude Code). It gives every
project the part of this harness that is not about zapka: it refuses
irreversible commands and secret reads, and hands work between sessions with
one pointer per workspace, shared by both shells. It stands aside wherever a
project wires its own hooks (`.agents/hooks.json`, or hooks in the project's
`.claude/settings.json`), so a project with the full harness never runs a guard
twice. `--check` says whether the
installed copy matches this checkout; re-run the installer after changing
`harness/global/` or `.claude/hooks/handoff.mjs`. It also installs this skill
globally in both shells (`~/.gemini/config/skills/` and `~/.claude/skills/`), so
`/port-harness` works in any project without copying anything.

The global layer is the floor, not the harness: a new project still gets part
B below — its own protected list, decisions log and project guards.

## B. Carrying the harness into a new project

Ask the owner three things first, in one numbered list: the stack, the check
commands (test / lint / typecheck / e2e), and which documents are the ones
«other documents are read against». Then copy **the generic part** and strip
what belongs to zapka.kz:

| Take | Strip or rewrite |
|---|---|
| `AGENTS.md` shape: read-first chain, hierarchy, "how to work" | product invariants, stack list |
| `docs/MODEL-RULES.md` §0, §2, §12, §14, §15 | zapka closed questions, §3–4 |
| `DECISIONS.md` (empty, with the entry shape), `SESSION.md`, `BACKLOG.md`, `INCIDENTS.md`, `CHANGELOG.md` | their contents |
| `docs/PROTECTED.txt`, `scripts/rules-check.ts` | every `invariant:` check (they read zapka code) |
| `scripts/docs-index.ts`, `.githooks/pre-commit`, `.gitattributes` | — |
| hooks: `guard-docs`, `after-docs`, `after-bash`, `stop-checks`, `agy-adapter`, `handoff` (work crosses shells mid-task) | — |
| `guard-bash.mjs` | the money rule (OpenRouter), SQL and smoke rules; keep `git add .`, the secrets file, protected docs via shell |
| `session-start.mjs` | containers / port 3000 / uploads → the new project's own «is the machine ready» facts |
| `.claude/settings.json` deny list, `zcode.json`, `.agents/hooks.json` | allow list → the new check commands |
| skills `protected-doc-change`, `port-harness`, `harness-optimizer`, `maker-checker` | `verify-zapka` → `verify-<project>` with the new commands; `kz-privacy-review` only if the product is in Kazakhstan |
| `tests/harness-integrity.test.ts`, `tests/agy-adapter.test.ts`, `scripts/link-agent-skills.mjs` | — |

Then, in the new project:

1. `git config core.hooksPath .githooks` and `npm run skills:link`.
2. First entry in `docs/DECISIONS.md`: «the harness was carried over from
   zapka.kz on <date>, these parts were stripped, because …».
3. Run step 7 of part A there. `rules:check` green and the three refusals seen
   — then, and not before, say the port is done.

## Not to do

- Do not edit a guard to make a port pass. A refusal during a port is the
  harness working; read it.
- Do not widen a permission to translate it. Antigravity's allowlist matches by
  prefix, so `npx tsx scripts/smoke-:*` becomes «any command starting with
  that»; copy only exact commands, and leave the rest to approval.
- Do not install a third-party migrator (`/antigravity:migrate` and similar)
  into this repository: it does not translate hooks — the part that matters —
  and it widens permissions.
