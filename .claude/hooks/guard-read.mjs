#!/usr/bin/env node
// PreToolUse guard for Read|Grep|Glob in Claude Code and Antigravity (`guard-read`).
// Blocks reading secret files (`isSecretName`: `.env*` except examples, private keys,
// `.npmrc`, `.netrc`, `*.pem`, `*.key`) and paths listed in `.claude/settings.json`
// `permissions.deny` `Read(...)`.
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { SECRET_READ, isSecretName, reasonFor } from "../../harness/global/core.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_ROOT = process.env.CLAUDE_PROJECT_DIR || path.resolve(HERE, "..", "..");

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
    if (isSecretName(val)) return path.basename(val);
    try {
      const rel = path.relative(root, path.resolve(root, val)).split(path.sep).join("/");
      const hit = deniedList.find((d) => rel.toLowerCase() === d);
      if (hit) return hit;
    } catch {}
  }
  return null;
}

export function evaluate(payload = {}, root = DEFAULT_ROOT) {
  const input = payload?.tool_input ?? payload?.toolCall?.args ?? {};
  const toolName = String(payload?.tool_name ?? payload?.toolCall?.name ?? "");
  const candidates = [];
  for (const [k, v] of Object.entries(input)) {
    if (k === "Query" || k === "query") continue;
    if (
      k.toLowerCase() === "pattern" &&
      toolName !== "Glob" &&
      toolName !== "find_by_name" &&
      typeof v === "string" &&
      !v.includes("/") &&
      !v.includes("*")
    ) {
      continue;
    }
    if (typeof v === "string" && v.length > 0 && v.length < 1024) candidates.push(v);
    else if (Array.isArray(v)) {
      for (const item of v) {
        if (typeof item === "string" && item.length > 0 && item.length < 1024) candidates.push(item);
      }
    }
  }
  const hit = checkReadPaths(candidates, root);
  if (!hit) return { status: 0, output: {} };

  return {
    status: 0,
    output: {
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: "deny",
        permissionDecisionReason: `${reasonFor(`${hit} — ${SECRET_READ}`)}`,
      },
    },
  };
}

async function main() {
  let raw = "";
  for await (const chunk of process.stdin) raw += chunk;
  let payload = {};
  try {
    payload = raw ? JSON.parse(raw) : {};
  } catch {
    process.stdout.write("{}");
    return;
  }
  const { output } = evaluate(payload);
  process.stdout.write(JSON.stringify(output));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(() => process.stdout.write("{}"));
}
