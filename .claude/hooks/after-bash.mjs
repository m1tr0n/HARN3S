#!/usr/bin/env node
// PostToolUse on Bash. Feeds the command sensor (the same command printing the same output three
// times in a row, `harness/global/audit.mjs`) and, unless started with `--sensor-only`, keeps a
// spool of large outputs on disk for hosts that do not keep them. Claude Code saves large output
// itself, so `.claude/settings.json` passes `--sensor-only` (docs/PLAN-OPUS-5-5.md, C5).
// Exports `evaluate(payload, root, opts)` for zero-spawn in-process execution.
import { createHash } from "node:crypto";
import { mkdirSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { trackSessionAnomaly } from "../../harness/global/audit.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_ROOT = process.env.CLAUDE_PROJECT_DIR || path.resolve(HERE, "..", "..");
const LOUD_CHARS = 8_000;
const KEEP = 40;

const safeAnomaly = (root, sessionId, event) => { try { return trackSessionAnomaly(root, sessionId, event); } catch { return null; } };

function textOf(response) {
  if (typeof response === "string") return response;
  if (!response || typeof response !== "object") return "";
  const parts = [];
  for (const key of ["stdout", "stderr", "output", "content", "text"]) {
    const v = response[key];
    if (typeof v === "string") parts.push(v);
  }
  return parts.join("");
}

function prune(spoolDir) {
  try {
    const files = readdirSync(spoolDir)
      .filter((f) => f.endsWith(".txt"))
      .map((f) => ({ f, t: statSync(path.join(spoolDir, f)).mtimeMs }))
      .sort((a, b) => b.t - a.t);
    for (const { f } of files.slice(KEEP)) rmSync(path.join(spoolDir, f), { force: true });
  } catch {
    /* ignore */
  }
}

function spool(command, text, root = DEFAULT_ROOT) {
  try {
    const spoolDir = path.join(root, ".claude", "hooks", ".observations");
    mkdirSync(spoolDir, { recursive: true });
    const stamp = new Date().toISOString().replace(/[-:]/g, "").replace(/\..+$/, "");
    let h = 0;
    for (const ch of `${stamp}|${command}|${text.length}`) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
    const file = path.join(spoolDir, `${stamp}-${h.toString(36)}.txt`);
    writeFileSync(file, `$ ${command}\n\n${text}`);
    prune(spoolDir);
    return path.relative(root, file).split(path.sep).join("/");
  } catch {
    return null;
  }
}

export function evaluate(parsed = {}, root = DEFAULT_ROOT, opts = {}) {
  const command = String(parsed?.tool_input?.command ?? "");
  const text = textOf(parsed?.tool_response);
  const notes = [];

  if (command.trim()) {
    const sessionId = parsed?.session_id || parsed?.conversationId || "default";
    const outputDigest = createHash("sha256").update(text, "utf8").digest("hex").slice(0, 16);
    const anomaly = safeAnomaly(root, sessionId, { hook: "after-bash", tool: String(parsed?.tool_name ?? "Bash"), command, outputDigest });
    if (anomaly?.warning) notes.push(anomaly.warning);
  }

  if (opts?.sensorOnly !== true && text.length >= LOUD_CHARS) {
    const kb = Math.round(text.length / 1000);
    const tokens = Math.round(text.length / 4);
    const saved = spool(command, text, root);
    notes.push(`That command returned ~${kb} KB (~${tokens} tokens).` +
      (saved ? ` The full output is kept at \`${saved}\` — slice it instead of re-running.` : ""));
  }

  return {
    status: 0,
    output: notes.length > 0 ? { hookSpecificOutput: { hookEventName: "PostToolUse", additionalContext: notes.join("\n") } } : {},
  };
}

async function main() {
  let payload = "";
  for await (const chunk of process.stdin) payload += chunk;

  let parsed = {};
  try {
    parsed = JSON.parse(payload);
  } catch {
    return process.stdout.write("{}");
  }

  const { output } = evaluate(parsed, DEFAULT_ROOT, { sensorOnly: process.argv.includes("--sensor-only") });
  process.stdout.write(JSON.stringify(output));
}

if (import.meta.main ?? (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)) {
  main().catch(() => process.stdout.write("{}"));
}
