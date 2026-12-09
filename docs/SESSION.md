# Session State

Updated: 2026-12-09

## ✅ Done
- Audit 2026-12-03 fixes 1–20, Opus 5.5 plan phases 1A, 1B and 2, article review steps 1–3, billed on/off evals: history in CHANGELOG, decisions in DECISIONS.
- External audit 2026-12-07 waves 1–2 + LKG fallback write guard (281c080, ad2242c, 68547a5; CI green on 3 OSes).
- Optimization Wave 1 (2026-12-09): model-controlled `--timeout` in `sandbox-run.mjs` + `guard-bash` forwarding, direct sandbox hint in `AGENTS.md`, opt-in procedural skills (`disable-model-invocation: true` on all 10 skills), `--model`/`--effort` in `evals/run.mjs`.
- Optimization Wave 2 (2026-12-09): V8 compile cache in `~/.agent-harness/compile-cache`, private `~/.agent-harness/cache/` capability & git-config caching, parallel `verify.mjs` with process-group cleanup, 180 s Stop budget on Antigravity/ZCode, `agy-adapter`/`host-adapter` latency probes.
- Optimization Wave 3 (2026-12-09): private `/run` bind-mount (`AF_UNIX` isolation) + `libc.capset(0)` drop enabling `--net-registry` without Landlock, cross-host `guard-agent` (`invoke_subagent` batch counting, Cursor `subagentStart`, Codex, ZCode), and silent deterministic `.claude/hooks/guard-mcp.mjs`.
- Optimization Wave 4 (2026-12-09): LF-normalized SHA-256 `"digests"` in `skills-lock.json` (rule #21, 21/21 rules), zero-dependency CycloneDX 1.5 SBOM (`scripts/generate-sbom.mjs`), and SHA-pinned `.github/workflows/nightly-security.yml` (`zizmor`, `gitleaks`, `trivy`, SLSA/SBOM attestations).

## 🔄 In progress
- Repository is public as `m1tr0n/HARN3S` with the `main` ruleset. `main` takes only commits with green `verify` on 3 OSes: push the branch, wait for CI, then fast-forward `main`. `origin` here still names the old URL (GitHub redirects; the harness refuses `git remote set-url`).
- Branch `claude/smoke-check-hosts-179650177012007` stays: the harness refuses remote deletes; it holds only f5eb2f8, already reverted.
- Owner steps: live check of Cursor/Codex hooks (F12); live check on Antigravity of the agent tool names, the `jetski` brain path and that hooks start in the repository root (`.agents/hooks.json` now names `.claude/hooks/...`); `git config core.hooksPath .githooks` in each other clone.
- Owner decisions: F37 remainder; a plan for the self-lock limit; billed evals (BACKLOG).

## ⏸ Blocker
- None.

## ❌ Problem
- No open critical finding.

## Assumptions
- Claude Code hook semantics taken from code.claude.com/docs/en/hooks (quoted in the report).
- No Windows/macOS/Antigravity/Cursor/Codex/Flutter in this container: Windows/macOS are checked only in CI; the rest is simulated or marked unverified.

## 🚫 Dead ends (ruled out)
- `Permission denied` in `/tmp`: the sandbox (`node -e`, scripts outside the repo). Split calls.
- Reading `~/.agent-harness` is refused by design.
- Guard editing its own checks: definition first, then the call. Locked anyway: the owner runs `git checkout <commit> -- <file>` in their own terminal.
- A path named in a pending DECISIONS entry counts as approval: name only the paths you change.
- Run checks with `npm test` / `npm run verify`.
- `/goal` with a condition that needs the owner loops until Claude Code's cap of 9: give it only conditions the agent can meet alone.

## Next command for the owner
`npm run verify -- --full`
