#!/usr/bin/env node
// PreToolUse guard for Read|Grep|Glob in Claude Code and Antigravity (`guard-read`).
// Blocks reading secret files (`isSecretName`: `.env*` except examples, private keys,
// `.npmrc`, `.netrc`, `*.pem`, `*.key`) and paths listed in `.claude/settings.json`
// `permissions.deny` `Read(...)`.
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { FAIL_CLOSED_REASON, SECRET_READ, extractReadCandidates, isSecretName, reasonFor } from "../../harness/global/core.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_ROOT = process.env.CLAUDE_PROJECT_DIR || path.resolve(HERE, "..", "..");

const denyOutput = (reason) => ({
  hookSpecificOutput: {
    hookEventName: "PreToolUse",
    permissionDecision: "deny",
    permissionDecisionReason: reason,
  },
});

function loadReadDenyRules(root) {
  try {
    const settings = JSON.parse(readFileSync(path.join(root, ".claude", "settings.json"), "utf8"));
    const deny = settings?.permissions?.deny ?? [];
    return deny
      .filter((r) => r.startsWith("Read(") && r.endsWith(")"))
      .map((r) => r.slice(5, -1).replace(/^\.\//, ""));
  } catch {
    return [];
  }
}

export function checkReadPaths(candidates, root = DEFAULT_ROOT) {
  const deniedList = loadReadDenyRules(root).map((d) => d.toLowerCase());
  for (const val of candidates) {
    if (typeof val !== "string" || !val.trim()) continue;
    const norm = val.replace(/\\/g, "/");
    if (isSecretName(norm)) return path.posix.basename(norm);
    try {
      const rel = path.relative(root, path.resolve(root, norm)).split(path.sep).join("/");
      const hit = deniedList.find((d) => rel.toLowerCase() === d);
      if (hit) return hit;
    } catch {}
  }
  return null;
}

export function evaluate(payload = {}, root = DEFAULT_ROOT) {
  const input = payload?.tool_input ?? payload?.toolCall?.args ?? {};
  const toolName = String(payload?.tool_name ?? payload?.toolCall?.name ?? "");
  const candidates = extractReadCandidates(toolName, input);
  const hit = checkReadPaths(candidates, root);
  if (!hit) return { status: 0, output: {} };

  return {
    status: 0,
    output: denyOutput(`${reasonFor(`${hit} — ${SECRET_READ}`)}`),
  };
}

function failClosed() {
  process.stdout.write(JSON.stringify(denyOutput(FAIL_CLOSED_REASON)));
  process.stderr.write(FAIL_CLOSED_REASON);
  process.exitCode = 2;
}

async function main() {
  let raw = "";
  for await (const chunk of process.stdin) raw += chunk;
  try {
    if (!raw.trim()) {
      failClosed();
      return;
    }
    const payload = JSON.parse(raw);
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
      failClosed();
      return;
    }
    const { output } = evaluate(payload);
    process.stdout.write(JSON.stringify(output));
  } catch {
    failClosed();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(failClosed);
}
