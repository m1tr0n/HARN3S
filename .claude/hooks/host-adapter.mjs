#!/usr/bin/env node
// Cursor and Codex adapter (audit F12).
//
// Usage: node .claude/hooks/host-adapter.mjs <cursor|codex> <event>
//   cursor: beforeShellExecution | beforeReadFile | preToolUse
//   codex:  pre-tool (Codex `PreToolUse`)
//
// Turns the host payload into the Antigravity call shape and runs it through
// `agy-adapter.mjs` `handle()`, so the same guards, deny rules, sandbox-to-deny rewrite
// and fail-closed answers apply. A deny is answered in the host's JSON and with exit 2.
import path from "node:path";
import { pathToFileURL } from "node:url";
import { FAIL_CLOSED_REASON, enableHarnessCompileCache, patchAddedText } from "../../harness/global/core.mjs";
import { ROOT, handle } from "./agy-adapter.mjs";

enableHarnessCompileCache();

const SHELL_TOOLS = /^(?:bash|shell|terminal|run_terminal_cmd|run_command|exec_command|local_shell|container\.exec)$/i;
const READ_TOOLS = /^(?:read|read_file|view_file|grep|glob|search|grep_search|file_search|codebase_search)$/i;
const WRITE_TOOLS = /^(?:write|edit|multiedit|delete|edit_file|write_file|delete_file|search_replace|create_file|str_replace)$/i;
const AGENT_TOOLS = /^(?:agent|task|invoke_subagent|spawn_agent|subagent)$/i;
const MCP_TOOL_RE = /^mcp__/i;
const PATCH_FILE_RE = /^\*\*\* (?:Add|Update|Delete) File: (.+)$|^\*\*\* Move to: (.+)$/gm;

const quote = (s) => (/^[\w@%+=:,./-]+$/.test(s) ? s : `'${String(s).replace(/'/g, `'\\''`)}'`);

/** Codex sends `command` as an argv array (`["bash", "-lc", "…"]`); Cursor and Claude send a string. */
export function commandText(value) {
  if (Array.isArray(value)) {
    const argv = value.map(String);
    if (argv.length === 3 && /(?:^|\/)(?:ba|z|da)?sh$/.test(argv[0]) && /^-l?c$/.test(argv[1])) return argv[2];
    return argv.map(quote).join(" ");
  }
  return typeof value === "string" ? value : "";
}

/** Keeps the host's working directory (audit F20: trust is decided by real path from where the command runs). */
export function withCwd(command, cwd, root = ROOT) {
  if (!cwd || typeof cwd !== "string") return command;
  if (path.resolve(cwd) === path.resolve(root)) return command;
  return `cd ${quote(cwd)} && ${command}`;
}

/** Target files of a Codex/OpenAI `apply_patch` body. */
export function patchTargets(patch) {
  const out = [];
  for (const m of String(patch ?? "").matchAll(PATCH_FILE_RE)) out.push((m[1] ?? m[2]).trim());
  return out;
}

const call = (name, args, conversationId) => ({ toolCall: { name, args }, conversationId });

/**
 * Host payload → list of `[hook, antigravityPayload]` checks. An empty list means the tool is not guarded.
 * `null` means the payload is unusable.
 */
export function toChecks(host, event, payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return null;
  const conv = payload.conversation_id ?? payload.session_id ?? null;
  const cwd = payload.cwd ?? (Array.isArray(payload.workspace_roots) ? payload.workspace_roots[0] : undefined);
  const bash = (cmd) => ["guard-bash", call("run_command", { CommandLine: withCwd(cmd, cwd) }, conv)];
  const patch = (text) => {
    const targets = patchTargets(text);
    if (!targets.length) return [["guard-docs", call("Write", { file_path: "" }, conv)]]; // refused: no target found
    // Content checks read the lines the patch adds to `t`; the syntax check rebuilds the file from
    // `patchText` (DECISIONS 2026-12-07).
    return targets.map((t) => ["guard-docs", call("Write", { file_path: t, content: patchAddedText(text, t), isPatch: true, patchText: String(text) }, conv)]);
  };

  if (host === "cursor" && event === "beforeShellExecution") return [bash(commandText(payload.command))];
  if (host === "cursor" && event === "beforeReadFile") {
    return [["guard-read", call("Read", { file_path: String(payload.file_path ?? payload.path ?? "") }, conv)]];
  }
  if (host === "cursor" && event === "subagentStart") {
    const subType = String(payload.subagent_type ?? payload.agent_type ?? payload.name ?? "subagent");
    return [["guard-agent", call("Agent", { subagent_type: subType, description: String(payload.prompt ?? payload.description ?? "") }, conv)]];
  }
  if (host === "cursor" && event === "beforeMCPExecution") {
    const mcpTool = String(payload.tool_name ?? payload.toolName ?? payload.command ?? "mcp");
    const mcpArgs = payload.tool_input ?? payload.toolInput ?? payload.parameters ?? payload.arguments ?? {};
    return [["guard-mcp", call(mcpTool, mcpArgs, conv)]];
  }
  if ((host === "cursor" && event === "preToolUse") || (host === "codex" && event === "pre-tool")) {
    const name = String(payload.tool_name ?? payload.toolName ?? "");
    const input = payload.tool_input ?? payload.toolInput ?? payload.input ?? {};
    if (/^apply_patch$/i.test(name)) return patch(typeof input === "string" ? input : input.patch ?? input.input ?? input.content ?? "");
    if (SHELL_TOOLS.test(name)) {
      const raw = input.command ?? input.cmd ?? input.commandLine;
      const argv = Array.isArray(raw) ? raw.map(String) : null;
      if (argv && argv[0] === "apply_patch") return patch(argv.slice(1).join("\n"));
      const text = commandText(raw);
      // `apply_patch` is Codex's built-in editor, not a shell program: guard its target files.
      if (/^\s*apply_patch\b/.test(text)) return patch(text);
      return [bash(text)];
    }
    if (READ_TOOLS.test(name)) {
      const tool = /^(?:grep|grep_search|search|codebase_search)$/i.test(name) ? "Grep" : /^(?:glob|file_search)$/i.test(name) ? "Glob" : "Read";
      return [["guard-read", call(tool, { ...input, file_path: input.file_path ?? input.path ?? input.target_file }, conv)]];
    }
    if (WRITE_TOOLS.test(name)) {
      const target = input.file_path ?? input.path ?? input.target_file ?? "";
      return [["guard-docs", call(/^write|create/i.test(name) ? "Write" : "Edit", { ...input, file_path: String(target) }, conv)]];
    }
    if (AGENT_TOOLS.test(name)) {
      return [["guard-agent", call(/^invoke_subagent$/i.test(name) ? "invoke_subagent" : "Agent", input, conv)]];
    }
    if (MCP_TOOL_RE.test(name)) {
      return [["guard-mcp", call(name, input, conv)]];
    }
    return [];
  }
  return null;
}

/** Runs every check; the first deny wins. Returns `{ deny: reason }` or `{ allow: true }`. */
export function decideHost(host, event, raw) {
  let payload;
  try {
    payload = JSON.parse(String(raw ?? ""));
  } catch {
    return { deny: FAIL_CLOSED_REASON };
  }
  const checks = toChecks(host, event, payload);
  if (checks === null) return { deny: `${FAIL_CLOSED_REASON}: unsupported ${host} event or payload (${event})` };
  for (const [hook, agy] of checks) {
    let answer;
    try {
      answer = handle(hook, JSON.stringify(agy));
    } catch {
      answer = { decision: "deny", reason: FAIL_CLOSED_REASON };
    }
    if (answer?.decision === "deny") return { deny: String(answer.reason ?? FAIL_CLOSED_REASON) };
    if (answer?.decision !== "allow") return { deny: FAIL_CLOSED_REASON };
  }
  return { allow: true };
}

/** The host's wire format: `{ stdout, stderr, code }`. */
export function render(host, decision) {
  if (decision.deny) {
    const reason = decision.deny;
    if (host === "cursor") {
      return {
        stdout: JSON.stringify({ permission: "deny", agentMessage: reason, agent_message: reason, userMessage: reason, user_message: reason }),
        stderr: reason,
        code: 2,
      };
    }
    return {
      stdout: JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: reason } }),
      stderr: reason,
      code: 2,
    };
  }
  return { stdout: host === "cursor" ? JSON.stringify({ permission: "allow" }) : "", stderr: "", code: 0 };
}

async function main() {
  const [host = "", event = ""] = process.argv.slice(2);
  let raw = "";
  for await (const chunk of process.stdin) raw += chunk;
  let out;
  try {
    out = render(host, host === "cursor" || host === "codex" ? decideHost(host, event, raw) : { deny: `${FAIL_CLOSED_REASON}: unknown host ${host}` });
  } catch {
    out = render(host, { deny: FAIL_CLOSED_REASON });
  }
  process.stdout.write(out.stdout);
  if (out.stderr) process.stderr.write(out.stderr);
  process.exitCode = out.code;
}

if (import.meta.main ?? (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)) {
  main().catch(() => {
    process.stderr.write(FAIL_CLOSED_REASON);
    process.exitCode = 2;
  });
}
