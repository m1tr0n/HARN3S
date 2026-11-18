# Current Session

Updated: 2026-11-18

## ✅ Done
- Upgraded Universal OO-Harness to v4.0 (`scripts/sandbox-run.mjs`, `1,425` lines; `harness/global/core.mjs`, `949` lines `<= 950`): added Linux unprivileged `unshare -Unpf` network/PID namespace isolation (`unshareNet: true`, `ENETUNREACH` on TCP/UDP/DNS, `uid=65534`, `pid=1`), `--ephemeral` CoW/snapshot workspace isolation excluding `.git`/secrets/symlinks (plus `--ro` read-only mode & `--ro`/`--rw` conflict rejection), and exported `buildSeatbeltProfile(policy)` macOS SBPL generator.
- Upgraded `scripts/ab-benchmark.mjs` (`2,184` lines) & `benchmarks/tasks.json` (`v2.0.0`, `20` tasks `T01`–`T20` with private held-out graders `benchmarks/heldout-tests/t11..t20.mjs`): clean `git archive` + working-tree overlay (`buildArmRepo`), per-trial isolated `HOME`/`TMPDIR`/`AGENT_HARNESS_HOME`/`GEMINI_CLI_HOME`/`CLAUDE_CONFIG_DIR`/`CODEX_HOME`, `--runner-preset gemini|claude|codex`, `--unshare-net` / `--backend auto|unshare|docker|podman`, `--trials <k>` (`Pass@1`, `Pass@3`, `Pass^3`), 3-channel `Claw-Eval` (`Outcome | Process | Infra`) + `Hack Grader` (out-of-band `auditDir` & `.bench-run.json` trace enforcement), and multi-trial `--ablate-skills`.
- Added `harness/global/critic-gate.mjs` (`675` lines; `npm run critic:gate` + global delivery in `scripts/install-global-harness.mjs`): `JEV` escalation (`AUTO_ACCEPT` / `ESCALATE_GOLDFISH` / `ESCALATE_DIVERSE`), `ADI` boundary framing (`<<<UNTRUSTED_DIFF_START|END>>>`), orthogonal `bash -n` shell syntax sensor, and `--ro --no-net-if-supported` sandboxed verification; updated `agents/goldfish-critic.md` (`26` lines `<= 40`), `.claude/agents/goldfish-critic.md`, `.agents/skills/maker-checker/SKILL.md`, `package.json`, `docs/DECISIONS.md` (`11,021 B`), and `docs/PROTECTED.txt`.
- Added Wave 2 regression tests across `tests/harness-v3.test.mjs` (`1,924` lines, Tests 31–34), `tests/redteam.test.mjs` (`427` lines, `RedTeam G-05`), and `tests/windows-parity.test.mjs` (`510` lines, Windows 7).

## 🔄 In progress
- Ready for live `--runner-preset gemini|claude|codex` benchmark evaluations (`npm run bench:ab -- --prepare /tmp/ab-run --trials 3`) or downstream product work.

## ⏸ Blocker
- None.

## ❌ Problem
- None.

## Assumptions
- `unshare -rn` is blocked by Ubuntu 24.04 AppArmor `uid_map` restriction, so Linux isolation uses `unshare -Unpf` + Landlock ABI 8 (nested `unshare -Unpf` inside an active `unshare -Unpf` fails with `EPERM`, so outer-sandbox runs rely on Landlock `--ro --no-net-if-supported`).
- Live LLM execution on `benchmarks/tasks.json` requires `--runner <cli>` or `--runner-preset gemini|claude|codex`; offline `--simulate --trials 3` and `--ablate-skills` verify deterministic hook trajectories, `Hack Grader`, `Pass@1`/`Pass@3`/`Pass^3`, and skill ablation.

## Next command for the owner
- `npm test && npm run rules:check && npm run floor:check && npm run critic:gate -- --sandbox`
