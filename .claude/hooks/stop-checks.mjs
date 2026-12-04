#!/usr/bin/env node
// Stop hook. Verifies untracked files, runs Floor Guard in-process (zero child node spawn),
// and tracks consecutive failures via atomic JSON state (Two-Attempt Loop Detector).
import { execFileSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { appendHookAudit, resolveStateDir } from "../../harness/global/audit.mjs";
import { readJsonSafe, updateJsonState } from "../../harness/global/core.mjs";

let scanDiff = null;
let scanUntrackedFiles = null;
let floorLoadError = null;
try {
  ({ scanDiff, scanUntrackedFiles } = await import("../../scripts/floor-guard.mjs"));
} catch (err) {
  floorLoadError = err instanceof Error ? err.message : String(err);
}

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_ROOT = process.env.CLAUDE_PROJECT_DIR || path.resolve(HERE, "..", "..");

const run = (cmd, args, cwd) => {
  try {
    return execFileSync(cmd, args, { cwd, stdio: "pipe", timeout: 10_000, maxBuffer: 64 * 1024 * 1024 }).toString().trim();
  } catch {
    return null;
  }
};

const safeSessionKey = (s) => (String(s || "default").trim() || "default").replace(/[^A-Za-z0-9._-]/g, "_").replace(/^\.+/, "_").slice(0, 64) || "default";
const safeAudit = (event, root) => { try { appendHookAudit(event, root); } catch {} };

export function evaluate(payload = {}, root = DEFAULT_ROOT, opts = {}) {
  const t0 = performance.now();
  const sessionId = payload?.session_id || payload?.conversationId || "default";
  const shell = payload?.shell || "claude-code";
  const stateFile = path.join(resolveStateDir(root), `stop-state-${safeSessionKey(sessionId)}.json`);
  const previous = readJsonSafe(stateFile, {});

  const statusOut = run("git", ["status", "--porcelain", "--untracked-files=all"], root) ?? "";
  const untrackedNow = statusOut
    .split("\n")
    .filter((l) => l.startsWith("??"))
    .map((l) => l.slice(3).trim())
    .filter(Boolean);

  const startSet = new Set(previous.untrackedAtStart || []);
  const leftBehind = untrackedNow.filter((p) => !startSet.has(p));

  const messages = [];
  if (leftBehind.length > 0) {
    messages.push(`New untracked files left: ${leftBehind.slice(0, 5).join(", ")}${leftBehind.length > 5 ? "..." : ""}`);
  }

  // Run Floor Guard in-process against current git diff AND untracked code files
  let floorFailure = null;
  let violations = [];
  if (floorLoadError || !scanDiff || !scanUntrackedFiles) {
    floorFailure = `Floor Guard module failed to load (${floorLoadError || "missing exports"})`;
    messages.push(floorFailure);
  } else {
    const diff = run("git", ["diff", "HEAD", "--unified=0", "--no-color"], root) ?? "";
    violations = [...scanDiff(diff), ...scanUntrackedFiles(root)];
    if (violations.length > 0) {
      floorFailure =
        "Floor Guard failed — reward-hacking / check suppression detected:\n" +
        violations.map((v) => `  • ${v.file} [${v.rule}]: ${v.message}`).join("\n");
      messages.push(floorFailure);
    }
  }

  // Deterministic Two-Attempt Loop Detector (MODEL-RULES §5)
  const failureSig = floorFailure
    ? (floorLoadError || !scanDiff || !scanUntrackedFiles
        ? "floor:load-error"
        : `floor:${violations.map((v) => `${v.file}:${v.rule}`).join(",")}`)
    : null;
  const repeatCount = failureSig && previous.lastFailureSig === failureSig ? (previous.repeatCount || 1) + 1 : failureSig ? 1 : 0;
  updateJsonState(stateFile, (prev) => ({ ...prev, lastFailureSig: failureSig, repeatCount }));

  if (repeatCount >= 2) {
    messages.push(
      "LOOP DETECTOR (MODEL-RULES §5): 2 consecutive stops hit the same check failure. Stop repeating the same hypothesis, record the blocker in docs/SESSION.md, and change approach."
    );
  }

  if (opts?.audit !== false) {
    const decision = floorFailure ? "deny" : leftBehind.length > 0 ? "warn" : "allow";
    safeAudit({
      session: sessionId,
      shell,
      hook: "stop-checks",
      tool: "Stop",
      decision,
      reason: messages.join("; ").slice(0, 120),
      gitHeadDirty: statusOut.length > 0,
      durationMs: performance.now() - t0,
    }, root);
  }

  // Claude Code feeds a Stop hook's additionalContext back to the model and continues the
  // turn, so nothing goes there (an unconditional "Session clean." looped 9x per turn).
  // Warnings reach the owner via systemMessage; only a Floor Guard failure blocks, and a
  // repeated failure while stop_hook_active stops blocking instead of looping.
  const stopHookActive = payload?.stop_hook_active === true;
  const block = Boolean(floorFailure) && !(stopHookActive && repeatCount >= 2);
  const text = messages.join("\n");
  return {
    status: 0,
    output: block ? { decision: "block", reason: text } : text ? { systemMessage: text } : {},
  };
}

async function main() {
  let raw = "";
  for await (const chunk of process.stdin) raw += chunk;
  let payload = {};
  try { payload = raw.trim() ? JSON.parse(raw) : {}; } catch { payload = {}; }
  const { output } = evaluate(payload);
  process.stdout.write(JSON.stringify(output));
}

if (import.meta.main ?? (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)) {
  main().catch(() => process.stdout.write("{}"));
}
