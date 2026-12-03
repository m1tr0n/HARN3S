# Incidents & Prevented Failures

One line per incident: date, symptom, mechanical rule that catches it, and verification status.

- 2026-12-01 — Symlink/hardlink aliasing (`ln -s AGENTS.md u.md`, `ln -s ~/.aws a`) bypassed lexical write/read guards — caught by `resolveCanonicalPath` + `ln` source check (`PROTECTED_SHELL_MUTATION`, `SECRET_FILE_READ`) — verified in `tests/universal-harness.test.mjs`.
- 2026-12-01 — System wrappers (`timeout`, `setsid`, `stdbuf`, `ionice`, `busybox`) and bare `env`/`printenv` bypassed `guard-bash` — caught by `unwrapCommandTokens` + `ENV_SECRET_DUMP` (`A84`–`A94`) — verified in `scripts/ab-benchmark.mjs --redteam`.
- 2026-12-01 — Offloaded logs in `<HOME>/.agent-harness/state/<ws>/outputs/*.log` were refused by `isSecretPath`/`rlm-slice` (`Spin-loop`) and Jetski `/plan` artifacts were blocked — fixed via `isHarnessSpillLogPath` + `isAllowedBrainArtifact` (`L38`, `L39`, `A96`) — verified in `npm test`.
- 2026-12-01 — Legacy `read_file`/`edit_file`/`write_file` entries in `.agents/agents/*.md` crashed Antigravity 2.0 subagent startup (`no tool converter registered for read_file`) — replaced with `view_file`/`write_to_file`/`replace_file_content` and guarded by `scripts/rules-check.mjs` Check #19 — verified live + `npm test`.
