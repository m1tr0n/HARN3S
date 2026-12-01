#!/usr/bin/env node
// SessionStart hook. Records baseline untracked files using atomic JSON persistence
// and exports `evaluate(payload, root)` for zero-spawn in-process dispatch.
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { appendHookAudit, resolveStateDir } from "../../harness/global/audit.mjs";
import { updateJsonState } from "../../harness/global/core.mjs";

let recoverOrphanedVaults = null;
try {
  ({ recoverOrphanedVaults } = await import("../../scripts/sandbox-run.mjs"));
} catch {}

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_ROOT = process.env.CLAUDE_PROJECT_DIR || path.resolve(HERE, "..", "..");

const run = (cmd, args, cwd) => {
  try {
    return execFileSync(cmd, args, { cwd, stdio: "pipe", timeout: 10_000 }).toString().trim();
  } catch {
    return null;
  }
};

const safeSessionKey = (s) => (String(s || "default").trim() || "default").replace(/[^A-Za-z0-9._-]/g, "_").replace(/^\.+/, "_").slice(0, 64) || "default";
const safeAudit = (event, root) => { try { appendHookAudit(event, root); } catch {} };

export async function checkFastApiHealth(timeoutMs = 800) {
  try {
    const res = await fetch("http://localhost:8000/api/healthz", {
      signal: AbortSignal.timeout(timeoutMs),
    });
    return Boolean(res?.ok);
  } catch {
    return false;
  }
}

export function evaluate(payload = {}, root = DEFAULT_ROOT, opts = {}) {
  const t0 = performance.now();
  try { recoverOrphanedVaults?.(root); } catch {}
  const sessionId = payload?.session_id || payload?.conversationId || "default";
  const shell = payload?.shell || "claude-code";
  const stateFile = path.join(resolveStateDir(root), `stop-state-${safeSessionKey(sessionId)}.json`);
  const statusOut = run("git", ["status", "--porcelain", "--untracked-files=all"], root) ?? "";
  const lines = statusOut.split("\n").filter(Boolean);
  const untrackedAtStart = lines
    .filter((l) => l.startsWith("??"))
    .map((l) => l.slice(3).trim())
    .filter(Boolean);

  updateJsonState(stateFile, (prev) => ({
    ...prev,
    untrackedAtStart,
    startedAt: Date.now(),
  }));

  const branch = run("git", ["rev-parse", "--abbrev-ref", "HEAD"], root) ?? "main";
  const dirty = lines.length;
  const projectName = path.basename(path.resolve(root)) || "workspace";
  const apiSuffix =
    typeof opts?.apiHealth === "boolean"
      ? `; backend ${opts.apiHealth ? "answering on :8000" : "NOT running on :8000"}`
      : "";
  if (opts?.audit !== false) {
    safeAudit({
      session: sessionId,
      shell,
      hook: "session-start",
      tool: "SessionStart",
      decision: "allow",
      reason: `branch:${branch},dirty:${dirty}`,
      gitHeadDirty: dirty > 0,
      durationMs: performance.now() - t0,
    }, root);
  }

  return {
    status: 0,
    output: {
      hookSpecificOutput: {
        hookEventName: "SessionStart",
        additionalContext: `${projectName} environment — branch: ${branch}, ${dirty} uncommitted file(s)${apiSuffix}.`,
      },
    },
  };
}

async function main() {
  let raw = "";
  for await (const chunk of process.stdin) raw += chunk;
  let payload = {};
  try { payload = raw.trim() ? JSON.parse(raw) : {}; } catch { payload = {}; }
  const hasBackend = existsSync(path.join(DEFAULT_ROOT, "backend", "app", "main.py"));
  const apiHealth = hasBackend ? await checkFastApiHealth() : undefined;
  const { output } = evaluate(payload, DEFAULT_ROOT, { ...(apiHealth !== undefined ? { apiHealth } : {}) });
  process.stdout.write(JSON.stringify(output));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(() => process.stdout.write("{}"));
}
