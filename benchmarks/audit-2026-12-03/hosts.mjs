// Stage 3 probe: feed host-shaped payloads to the project adapter and the global layers (no real host).
import { handle as agy } from "../../.claude/hooks/agy-adapter.mjs";
import { handle as claudeGlobal } from "../../harness/global/claude-global.mjs";
const show = (label, out) => console.log(`${label.padEnd(58)} -> ${JSON.stringify(out).slice(0, 150)}`);
const agyCmd = (cmd) => JSON.stringify({ toolCall: { name: "run_command", args: { CommandLine: cmd } } });
show("agy guard-bash: git reset --hard", agy("guard-bash", agyCmd("git reset --hard")));
show("agy guard-bash: cat .env", agy("guard-bash", agyCmd("cat .env")));
show("agy guard-bash: node /tmp/untrusted.mjs (needs sandbox)", agy("guard-bash", agyCmd("node /tmp/untrusted.mjs")));
show("agy guard-bash: malformed JSON", agy("guard-bash", "{not json"));
show("agy guard-bash: unknown shell tool send_command_input", agy("guard-bash", JSON.stringify({ toolCall: { name: "send_command_input", args: { Input: "git reset --hard" } } })));
show("agy guard-docs: write AGENTS.md", agy("guard-docs", JSON.stringify({ toolCall: { name: "write_to_file", args: { TargetFile: "AGENTS.md", CodeContent: "x" } } })));
show("agy guard-read: view_file .env", agy("guard-read", JSON.stringify({ toolCall: { name: "view_file", args: { AbsolutePath: ".env" } } })));
const ws = process.cwd();
show("claude-global guard-command: project wired -> stands aside", claudeGlobal("guard-command", { cwd: ws, tool_name: "Bash", tool_input: { command: "git reset --hard" } }));
show("claude-global guard-command: unwired workspace", claudeGlobal("guard-command", { cwd: "/nonexistent-ws", tool_name: "Bash", tool_input: { command: "git reset --hard" } }));

// Interactive shells / REPLs: a host that can feed stdin to a running process bypasses per-command guards.
for (const c of ["bash", "sh -i", "python3", "node", "bash -c 'git reset --hard'", "env -i bash -c 'cat .env'"]) show(`agy guard-bash: ${c}`, agy("guard-bash", agyCmd(c)));
// Claude-shaped payload through the adapter (adapter must accept both shapes).
show("agy guard-bash: Claude-shaped payload git reset --hard", agy("guard-bash", JSON.stringify({ tool_name: "Bash", tool_input: { command: "git reset --hard" } })));
// Unknown file-write tool name through guard-docs.
show("agy guard-docs: unknown tool apply_patch on AGENTS.md", agy("guard-docs", JSON.stringify({ toolCall: { name: "apply_patch", args: { patch: "*** Update File: AGENTS.md" } } })));
