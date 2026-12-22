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
// A Codex that runs the command a hook returns gets the sandboxed command instead of a deny.
import { closeSync, openSync, readSync, realpathSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { appendHookAudit } from "../../harness/global/audit.mjs";
import { FAIL_CLOSED_REASON, patchAddedText, reasonFor } from "../../harness/global/core.mjs";
import { toolKind } from "../../harness/global/host-events.mjs";
import { visitCommand } from "../../harness/global/shell-parser.mjs";
import { ROOT, handle } from "./agy-adapter.mjs";

const PATCH_FILE_RE = /^\*\*\* (?:Add|Update|Delete) File: (.+)$|^\*\*\* Move to: (.+)$/gm;
// One header line as Codex 0.128, 0.144 and 0.179 read it: trimmed, then exactly one space before the name.
const PATCH_HEAD_RE = /^(\*\*\* (?:(?:Add|Update|Delete) File|Move to): )([^]+)$/;
const SPACE_RE = /[\s\u0085]/; // Codex also trims U+0085, which JavaScript's `trim` keeps
// `apply_patch <<'EOF'` alone or after `cd dir &&`: the shell form Codex turns into an edit.
const PATCH_SHELL_RE = /^\s*(?:cd[ \t]+('[^'\n]*'|"[^"$`\\\n]*"|[^\s'"$`\\;&|<>(){}*?[\]~#!-][^\s'"$`\\;&|<>(){}*?[\]~#!]*)[ \t]*&&\s*)?apply_?patch[ \t]*<<[ \t]*(['"])([\w.-]+)\2[ \t\r]*\n/;
const PATCH_BIN_RE = /(?:^|[\\/])apply_?patch(?:\.(?:exe|bat|cmd))?$/i;
const PATCH_FORM_WHY = "this command runs `apply_patch` in a form whose files the harness cannot check; send one patch per call through the apply_patch tool, or as `apply_patch <<'EOF'` … `EOF` with nothing after it (`cd dir &&` may come first)";

// Codex 0.124 and 0.128 ignore a hook's `updatedInput` and run the original command; 0.144.5 and later run the
// replacement (live runs, DECISIONS 2026-12-22). A session's first line, which names the version, is about 22 KB.
const CODEX_REWRITE_MINOR = 145;
const SESSION_HEAD_BYTES = 256 * 1024;

const quote = (s) => (/^[\w@%+=:,./-]+$/.test(s) ? s : `'${String(s).replace(/'/g, `'\\''`)}'`);
const realDir = (p) => { try { return realpathSync(p); } catch { return path.resolve(p); } };

/** `name`, resolved from `base`, as the guards read it: relative to the repository root, or absolute outside it. */
function fromRoot(name, base) {
  const abs = path.resolve(base, name.replace(/^~(?=$|[\\/])/, () => os.homedir())); // Codex 0.128 expands `~`
  const rel = [ROOT, realDir(ROOT)].map((r) => path.relative(r, abs)).find((r) => r && !r.startsWith("..") && !path.isAbsolute(r));
  return rel ? rel.split(path.sep).join("/") : abs;
}

/** Folders a patch's names may count from: Codex joins paths as written, its `apply_patch` program follows links. */
function patchFolders(cwd, dir = ".") {
  const from = path.resolve(ROOT, typeof cwd === "string" ? cwd : "."), to = path.resolve(from, dir);
  return [...new Set([to, realDir(to), realDir(path.resolve(realDir(from), dir))])];
}

/** `line` without the white space around it, in linear time: a pattern anchored at the end retries every inner run. */
function trimLine(line) {
  let from = 0, to = line.length;
  while (from < to && SPACE_RE.test(line[from])) from++;
  while (to > from && SPACE_RE.test(line[to - 1])) to--;
  return line.slice(from, to);
}

/** The patch with the names in its headers resolved from `base`, or null when a name holds a control character. */
function patchFrom(text, base) {
  const lines = text.split("\n");
  let update = false; // inside an Update section an indented line is file text, not a header
  for (let i = 0; i < lines.length; i++) {
    const m = update && !lines[i].startsWith("***") ? null : PATCH_HEAD_RE.exec(trimLine(lines[i]));
    if (!m) continue;
    if (/[\p{Cc}\u2028\u2029]/u.test(m[2])) return null;
    lines[i] = m[1] + fromRoot(m[2], base);
    update = /^\*\*\* (?:Update|Move)/.test(m[1]);
  }
  return lines.join("\n");
}

/**
 * Whether a shell command runs `apply_patch` anywhere: Codex puts a program of that name on the command path, and
 * its own binary takes that role and others (a file helper) with a `--codex-run-as-…` flag.
 */
function runsApplyPatch(text) {
  let found = false;
  visitCommand(text, {
    envMap: new Map(), envUnresolved: new Map(),
    onPart: ({ tokens, unwrapped }) => {
      found ||= tokens.some((t) => t.startsWith("--codex-run-as-")) || tokens.slice(0, unwrapped.argOffset).some((t) => PATCH_BIN_RE.test(t));
    },
  });
  return found;
}

/** `{ dir, body }` of a shell call that is one `apply_patch` heredoc and nothing else, or null. */
export function patchInShell(text) {
  const m = PATCH_SHELL_RE.exec(text);
  if (!m) return null;
  const lines = text.slice(m[0].length).split("\n"), end = lines.findIndex((l) => l.trim() === m[3]);
  if (end < 0 || lines.slice(end + 1).some((l) => l.trim())) return null;
  return { dir: (m[1] ?? "").replace(/^(['"])(.*)\1$/, "$2"), body: lines.slice(0, end).join("\n") };
}

/** Whether this Codex session runs the command a hook returns; anything unknown is a no. */
export function codexRunsRewrite(payload, platform = process.platform) {
  if (platform === "win32" || typeof payload?.tool_input?.command !== "string") return false;
  if (typeof payload.cwd !== "string" || !payload.cwd || typeof payload.transcript_path !== "string") return false;
  let fd = null;
  try {
    fd = openSync(payload.transcript_path, "r");
    const buf = Buffer.alloc(SESSION_HEAD_BYTES);
    const meta = JSON.parse(buf.toString("utf8", 0, readSync(fd, buf, 0, buf.length, 0)).split("\n", 1)[0]);
    const m = meta?.type === "session_meta" ? /^(\d+)\.(\d+)\.\d+/.exec(meta.payload?.cli_version) : null;
    return Boolean(m) && (Number(m[1]) > 0 || Number(m[2]) >= CODEX_REWRITE_MINOR);
  } catch {
    return false;
  } finally {
    if (fd !== null) try { closeSync(fd); } catch {}
  }
}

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
 * Host payload → list of `[hook, antigravityPayload]` checks. An empty list means the tool is not guarded
 * (as in Claude Code: web, MCP and other tools have no harness hook). `null` means the payload is unusable.
 */
export function toChecks(host, event, payload) {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return null;
  const conv = payload.conversation_id ?? payload.session_id ?? null;
  const cwd = payload.cwd ?? (Array.isArray(payload.workspace_roots) ? payload.workspace_roots[0] : undefined);
  const bash = (cmd) => ["guard-bash", call("run_command", { CommandLine: withCwd(cmd, cwd) }, conv)];
  const patch = (text, dir) => patchFolders(host === "codex" ? cwd : ROOT, dir).flatMap((base) => {
    const patchText = patchFrom(String(text), base), targets = patchTargets(patchText);
    if (!targets.length) return [["guard-docs", call("Write", { file_path: "" }, conv)]]; // refused: no target found
    // Content checks read the lines the patch adds to `t`; the syntax check rebuilds the file from
    // `patchText` (DECISIONS 2026-12-07).
    return targets.map((t) => ["guard-docs", call("Write", { file_path: t, content: patchAddedText(patchText, t), isPatch: true, patchText }, conv)]);
  });

  if (host === "cursor" && event === "beforeShellExecution") return [bash(commandText(payload.command))];
  if (host === "cursor" && event === "beforeReadFile") {
    return [["guard-read", call("Read", { file_path: String(payload.file_path ?? payload.path ?? "") }, conv)]];
  }
  if ((host === "cursor" && event === "preToolUse") || (host === "codex" && event === "pre-tool")) {
    const name = String(payload.tool_name ?? payload.toolName ?? "");
    const input = payload.tool_input ?? payload.toolInput ?? payload.input ?? {};
    // Tool kinds come from the shared table (DECISIONS "One hook event schema for other agents").
    const kind = toolKind(host, name);
    if (kind === "patch") return patch(typeof input === "string" ? input : input.patch ?? input.input ?? input.content ?? input.command ?? "");
    if (kind === "shell") {
      const raw = input.command ?? input.cmd ?? input.commandLine;
      const argv = Array.isArray(raw) ? raw.map(String) : null;
      if (argv?.length === 2 && PATCH_BIN_RE.test(argv[0])) return patch(argv[1]);
      const text = commandText(raw), whole = patchInShell(text);
      if (whole) return patch(whole.body, whole.dir);
      return [runsApplyPatch(text) ? ["refuse", PATCH_FORM_WHY] : bash(text)];
    }
    if (kind === "read") {
      const tool = /^(?:grep|grep_search|search|codebase_search)$/i.test(name) ? "Grep" : /^(?:glob|file_search)$/i.test(name) ? "Glob" : "Read";
      return [["guard-read", call(tool, { ...input, file_path: input.file_path ?? input.path ?? input.target_file }, conv)]];
    }
    if (kind === "write") {
      const target = input.file_path ?? input.path ?? input.target_file ?? "";
      return [["guard-docs", call(/^write|create/i.test(name) ? "Write" : "Edit", { ...input, file_path: String(target) }, conv)]];
    }
    return [];
  }
  return null;
}

/**
 * Runs every check; the first deny wins. Returns `{ deny: reason }`, `{ allow: true }` or, for a Codex that runs
 * it, `{ rewrite: toolInput, note }`: the same call with its command wrapped in the sandbox.
 */
export function decideHost(host, event, raw) {
  let payload;
  try {
    payload = JSON.parse(String(raw ?? ""));
  } catch {
    return { deny: FAIL_CLOSED_REASON };
  }
  const checks = toChecks(host, event, payload);
  if (checks === null) return { deny: `${FAIL_CLOSED_REASON}: unsupported ${host} event or payload (${event})` };
  const rewrite = host === "codex" && checks.length === 1 && checks[0][0] === "guard-bash" && codexRunsRewrite(payload);
  for (const [hook, agy] of checks) {
    if (hook === "refuse") {
      try { appendHookAudit({ session: payload.session_id ?? payload.conversation_id, shell: host, hook: "guard-bash", tool: payload.tool_name, decision: "deny", reason: agy }, ROOT); } catch {}
      return { deny: reasonFor(agy) };
    }
    let answer;
    try {
      answer = handle(hook, JSON.stringify(agy), { rewrite });
    } catch {
      answer = { decision: "deny", reason: FAIL_CLOSED_REASON };
    }
    if (rewrite && answer?.decision === "sandbox" && typeof answer.command === "string") {
      // The wrapper names its script from the repository root, and Codex runs the command in the payload's folder.
      return { rewrite: { ...payload.tool_input, command: withCwd(answer.command, ROOT, payload.cwd) }, note: answer.note };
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
  if (decision.rewrite) {
    const hookSpecificOutput = { hookEventName: "PreToolUse", permissionDecision: "allow", updatedInput: decision.rewrite, additionalContext: decision.note };
    return { stdout: JSON.stringify({ hookSpecificOutput }), stderr: "", code: 0 };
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
