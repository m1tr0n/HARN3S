# Agent-Native Project Adoption Protocol (`ADOPT.md`)

Use this two-phase protocol when onboarding `H-RN3S` (Universal OO-Harness v5.5) into any new or existing repository (`Python`, `Node.js`, `Go`, `Rust`, `Flutter`, or generic) across **Antigravity 2.0**, **Claude Code**, **OpenAI Codex CLI**, **ZCode**, and **Cursor**.

**Requirements:** Node.js 24+ on `PATH` for the agent host; Claude Code v2.1.314 or later (the guards use the `Monitor` matcher and `"onFailure": "block"`). Pre-tool guards fail closed: if `node` or a guard cannot start, the tool call is blocked, not allowed.

---

## Step 1: Mechanical Install on New or Existing PC (1 Command)

If `~/.agent-harness/repo` is not cloned yet on this machine (interactive Git Credential Manager is enabled by default):

```bash
git clone https://github.com/m1tr0n/HARN3S.git ~/.agent-harness/repo
```

Run `adopt.mjs` targeting the user's project directory (pass `--bootstrap-global` to wire global `~/.agent-harness` hooks in the same step):

```bash
node ~/.agent-harness/repo/scripts/adopt.mjs --target . --bootstrap-global
```

What `adopt.mjs` does deterministically (zero external dependencies):
- Auto-detects the project stack (`python`, `node`, `go`, `rust`, `flutter`, `generic`) and locates existing plans/specs (`PLAN.md`, `SPEC.md`, `README.md`, `docs/*.md`).
- Initializes `.git` (`main`) and `.githooks` if absent.
- Installs `harness/global/*.mjs`, `.claude/hooks/*.mjs`, `scripts/*.mjs` (including `verify.mjs`, which the Stop hook runs, and `decisions-index.mjs`), the Claude Code agents `.claude/agents/explorer.md` and `reviewer.md`, universal `.agents/skills/*`, and `.agents/rules/model-routing.md` (Gemini/Antigravity routing, named by `GEMINI.md`; Claude Code does not load it).
- Builds `docs/DECISIONS-INDEX.md` from the project's `docs/DECISIONS.md`. The generated CI keeps the project's own test command. For a Python, Go, Rust or Flutter project, adoption also writes `scripts/verify.config.json` (`{"test": ["pytest"]}` and the like, protected), so `verify.mjs` and the Stop hook run the project's tests; a Node project keeps its `package.json` test script.
- Scaffolds missing governance docs and subagents from `harness/templates/` with today's date (`YYYY-MM-DD`) **without overwriting existing domain docs**; safely merges missing harness scripts into an existing `package.json` without touching existing dependencies or scripts.
- Links skills, runs the `agy-adapter.mjs` refusal smoke test, runs `rules-check.mjs`, and prints the JSON **Agent Tailoring Manifest**.

**Re-adopting or porting into a project that already has the harness** (`adopt.mjs` again, or `node scripts/harness-sync.mjs --apply-project .`):
- The installed version (`harness/global/VERSION`) is compared with the source; an older or unversioned source is refused unless the owner passes `--allow-downgrade`.
- Every harness file whose content changes is first copied to `.harness-backup/<timestamp>/` (listed as `backupDir` in the manifest; `.harness-backup/` is git-ignored).
- `adopt.mjs` does **not** write an approval entry into `docs/DECISIONS.md`. It prints the entry as `decisionDraft`, naming the replaced paths; the owner reviews the diff and adds it.
- Both scripts run inside the harness sandbox when an agent starts them (protected files are read-only there), so replacing harness files in an adopted project is an owner step.

---

## Step 2: Tailor to the User's Project Plan (AI Agent Phase)

Read the discovered plan/spec files listed in `discoveredSpecs` (`PLAN.md`, `SPEC.md`, `README.md`, etc. — use `node scripts/rlm-slice.mjs <file> --toc` if oversized) and tailor these **five** files to the project's concrete domain:

1. **`AGENTS.md`** — Update the project stack, the test command (`pytest`, `npm test`, `go test ./...`, etc.) and the project map; keep it a map, not a rulebook — rules the hooks enforce stay in the hooks.
2. **`docs/GLOSSARY.md`** — Populate canonical project terms, prohibited aliases/ambiguities, and owning modules.
3. **`docs/CONSTRAINTS.md`** — Set project-specific quality, security, and performance thresholds.
4. **`scripts/project-rules.mjs`** — Add mechanical domain checks inside `createProjectChecks(ctx)` (zero external dependencies).
5. **`.agents/agents/argon-critic.md` & `.agents/agents/flash-worker.md`** — Add project-specific audit lenses and builder constraints while preserving `Anti-Rationalization Table` and `CLAIM -> EXTRACT -> DOUBT -> RECONCILE -> STOP`.

Then append a brief architectural decision entry to `docs/DECISIONS.md` and populate active tasks in `docs/SESSION.md`.

---

## Step 3: Verify Readiness

Run the zero-dependency verification suite and confirm exit code `0`:

```bash
node scripts/rules-check.mjs
node scripts/ab-benchmark.mjs --redteam
node scripts/floor-guard.mjs
```

**What the owner still has to set up** (the hooks cannot do it from inside; see `docs/AUDIT-2026-12-03.md`, "Принятые риски"):
- `git config core.hooksPath .githooks` in every clone, or the pre-commit checks never run (`session-start` warns when it is missing).
- Server-side branch protection with CI as a required check and no force-push to `main`. Without it CI only reports; on a private repository this may need a paid plan.
- For an untrusted or uncensored model: a container or VM without secrets, an egress allowlist (reference set-up and checks: `docs/EGRESS.md`), and read-only harness files. Hooks run with the agent's rights, do not see `WebFetch`/MCP traffic, and let trusted test runners (`npm test`, `pytest`, `make`, …) execute project code unsandboxed — unless you set `HARNESS_STRICT_EXEC=1` in the environment the agent host starts with (not in the agent's shell, which cannot change it). Then package-manager scripts and installs, `npx`, test runners, `make`, `cargo`/`go` builds and `pip`/`uv`/`poetry` installs run in the OS sandbox with network off where supported; a lone install command (`npm ci`, `pip install`, …) gets network to the package registries only (Linux user+network namespaces or macOS Seatbelt; DECISIONS fix 18). The install may write its own dependency directory (`node_modules`, `target`, `.dart_tool`, created when missing; an existing `.venv`; DECISIONS fix 20), nothing else: commit the lockfile (the project root takes no new files) and create the `.venv` before a `pip`/`uv`/`poetry` install. Tests that write outside the workspace and its temp directory fail too: in this repository's own `npm test`, a few tests of the sandbox itself, which create folders directly in `/tmp` and `/var/tmp`, fail inside it.
- Cursor and Codex: `.cursor/hooks.json` and `.codex/hooks.json` run the guards through `.claude/hooks/host-adapter.mjs`. Codex skips new or changed hooks until you trust them with `/hooks`. Codex was run live only on Linux with a local mock model (0.179, 2026-12-22): it refused protected edits and ran `node -e` in the sandbox. Before 0.145 a command that needs the sandbox is refused with a rerun recipe instead. Cursor has not been run against a live host yet. Check once that `git reset --hard` is refused before relying on either.
