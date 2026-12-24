# Hook events across hosts

Which harness hooks each supported agent runs, read from its hook config file by `hostCoverage()` in
`harness/global/host-events.mjs` (DECISIONS "One hook event schema for other agents"). That module is the one
table of host events, the Claude Code event each stands for, and the tool names of each kind; a test keeps this
matrix, the table and the config files in step.

| Host | Config file | Host events used | Claude Code event |
|---|---|---|---|
| Claude Code | `.claude/settings.json` | `SessionStart`, `PreToolUse`, `PostToolUse`, `Stop` | the same |
| Antigravity | `.agents/hooks.json` | `PreInvocation`, `PreToolUse`, `PostToolUse`, `Stop` | `PreInvocation` = `SessionStart` |
| Cursor | `.cursor/hooks.json` | `beforeShellExecution`, `beforeReadFile`, `preToolUse` | all `PreToolUse` |
| Codex | `.codex/hooks.json` | `PreToolUse` | `PreToolUse` |

## Coverage

<!-- coverage:start -->
| Harness hook | Claude Code event | claude | antigravity | cursor | codex |
|---|---|---|---|---|---|
| `session-start` | SessionStart | yes | yes | — | — |
| `guard-bash` | PreToolUse | yes | yes | yes | yes |
| `guard-docs` | PreToolUse | yes | yes | yes | yes |
| `guard-read` | PreToolUse | yes | yes | yes | yes |
| `guard-agent` | PreToolUse | yes | — | — | — |
| `after-docs` | PostToolUse | yes | yes | — | — |
| `after-bash` | PostToolUse | yes | yes | — | — |
| `stop-checks` | Stop | yes | yes | — | — |
| `handoff` | SessionStart, Stop | yes | yes | — | — |
<!-- coverage:end -->

## Gaps

- Cursor and Codex run only the three pre-tool guards: no start note, no checks after an edit or a command, and no
  verify at Stop. Only Codex's `PreToolUse` is checked live (0.179.0, 2026-12-22); the other events are not wired
  because they are not (owner step F12); a guessed event name would look like coverage that does not exist.
- Codex sends the text of an edit in `tool_input.command` and reports a shell `apply_patch <<'EOF'` twice, as a
  shell call and as an edit. It runs the command a hook returns from 0.144.5; 0.124.0 and 0.128.0 ignore it.
- Antigravity has no sub-agent hook, so `guard-agent`'s sub-agent budget applies only in Claude Code.
- Changing a host's events or tool names: change the table and the config file together; the test fails on either
  alone.
