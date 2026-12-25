#!/usr/bin/env node
// Stop hook. Runs Floor Guard in-process on the diff and untracked files and, when the session
// changed the tree, the project's `scripts/verify.mjs` (docs/PLAN-OPUS-5-5.md, C7: the definition
// of done is enforced here, not asked for in instructions). A failure blocks the end of the turn;
// the same failure again under `stop_hook_active` lets it end (Two-Attempt Loop Detector), and so
// does a verify failure once the session has written a blocker under "⏸ Blocker" in docs/SESSION.md.
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { appendHookAudit, resolveStateDir } from "../../harness/global/audit.mjs";
import { loadProtectedPaths, readJsonSafe, updateJsonState } from "../../harness/global/core.mjs";

let diffAgainstHead = null;
let scanDiff = null;
let scanUntrackedFiles = null;
let scanTestErosion = null;
let floorLoadError = null;
try {
  ({ diffAgainstHead, scanDiff, scanUntrackedFiles, scanTestErosion } = await import("../../scripts/floor-guard.mjs"));
} catch (err) {
  floorLoadError = err instanceof Error ? err.message : String(err);
}
// verify.mjs runs inside this hook, outside any sandbox: only a copy the project protects
// (docs/PROTECTED.txt), which the agent cannot change without an approved DECISIONS entry.
const verifyTrusted = (root) => { try { return loadProtectedPaths(root).includes("scripts/verify.mjs"); } catch { return false; } };
let treeKey = null;
try {
  if (verifyTrusted(fileURLToPath(new URL("../..", import.meta.url)))) ({ treeKey } = await import("../../scripts/verify.mjs"));
} catch {
  treeKey = null; // no verify script here: the Floor Guard gate still runs
}

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_ROOT = process.env.CLAUDE_PROJECT_DIR || path.resolve(HERE, "..", "..");
// Under the 45 s Stop timeout of zcode.json and .agents/hooks.json; .claude/settings.json gives
// the hook 300 s and passes --verify-timeout=280.
const VERIFY_TIMEOUT_MS = 40_000;
const verifyTimeoutOf = (opts) => (Number(opts?.verifyTimeoutMs) > 0 ? Number(opts.verifyTimeoutMs) : VERIFY_TIMEOUT_MS);

const run = (cmd, args, cwd) => {
  try {
    return execFileSync(cmd, args, { cwd, stdio: "pipe", timeout: 10_000, maxBuffer: 64 * 1024 * 1024 }).toString().trim();
  } catch {
    return null;
  }
};

/** What the session changed, as Floor Guard sees it; "" when git fails: refusing then is left to the Floor Guard run inside verify, where the project has that script. */
const floorDiff = (root) => { try { return diffAgainstHead(root, { timeout: 10_000 }); } catch { return ""; } };

const safeSessionKey = (s) => (String(s || "default").trim() || "default").replace(/[^A-Za-z0-9._-]/g, "_").replace(/^\.+/, "_").slice(0, 64) || "default";
const safeAudit = (event, root) => { try { appendHookAudit(event, root); } catch {} };
// Masks what changes between runs of the same failure: temp paths, hashes, numbers.
const failureDigest = (text) => createHash("sha256").update(String(text)
  .replace(/(?:\/tmp|\/var\/folders|[A-Za-z]:\\[^\s]*\\Temp)[^\s'")]*/gi, "<tmp>")
  .replace(/\b[0-9a-f]{6,}\b/gi, "<hex>")
  .replace(/[-_][A-Za-z0-9]{6}\b/g, "-<rnd>")
  .replace(/\d+(?:\.\d+)?/g, "#")).digest("hex").slice(0, 12);
// Verify blocks in a row while stop_hook_active before the turn may end anyway (a failure whose text
// changes every run would otherwise never repeat its signature).
const MAX_VERIFY_BLOCKS = 3;

/** Text under "## ⏸ Blocker" in a SESSION.md, or "" when the section is missing or says none. */
export function blockerOf(text) {
  const lines = String(text ?? "").replace(/\r\n/g, "\n").split("\n");
  const start = lines.findIndex((l) => /^##\s+(?:⏸\s*)?Blocker\b/i.test(l));
  if (start < 0) return "";
  const body = [];
  for (const l of lines.slice(start + 1)) {
    if (/^##\s/.test(l)) break;
    body.push(l);
  }
  const s = body.join("\n").trim();
  return /^(?:[-*]\s*)?(?:none|нет)\.?$/i.test(s) ? "" : s;
}

/** Whether a blocker is set in docs/SESSION.md and differs from the committed one (written this session). */
function blockerRecorded(root) {
  let now = "";
  try { now = blockerOf(readFileSync(path.join(root, "docs", "SESSION.md"), "utf8")); } catch { return false; }
  return Boolean(now) && now !== blockerOf(run("git", ["show", "HEAD:docs/SESSION.md"], root) ?? "");
}

/** The project's `scripts/verify.mjs --json` over what changed since the last green run; null without one. */
function runVerify(root, timeoutMs) {
  const script = path.join(root, "scripts", "verify.mjs");
  if (!existsSync(script) || !verifyTrusted(root)) return null;
  const green = readJsonSafe(path.join(resolveStateDir(root), "verify-state.json"), {})?.green;
  // No full green run on record: nothing proves the commits since are verified, so check everything.
  const base = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/.test(String(green?.head ?? "")) ? green.head : null;
  // POSIX: verify leads its own process group, so a timeout also ends the `node --test` workers it
  // started instead of leaving them running (DECISIONS 2026-12-07).
  const posix = process.platform !== "win32";
  const r = spawnSync(process.execPath, [script, "--json", ...(base ? ["--base", base] : ["--full"])], { cwd: root, encoding: "utf8", timeout: timeoutMs, maxBuffer: 64 * 1024 * 1024, detached: posix });
  if (posix && r.status === null && r.pid > 0) {
    try { process.kill(-r.pid, "SIGKILL"); } catch { /* the group is already gone */ }
  }
  if (r.status === null) return { error: `npm run verify did not finish within ${Math.round(timeoutMs / 1000)} s; the turn ends unverified.` };
  try {
    return { ...JSON.parse(String(r.stdout ?? "").trim().split("\n").pop()), args: base ? `--base ${base}` : "--full" };
  } catch {
    return { error: `npm run verify printed no result (exit ${r.status}); the turn ends unverified.` };
  }
}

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
  if (floorLoadError || !diffAgainstHead || !scanDiff || !scanUntrackedFiles) {
    floorFailure = `Floor Guard module failed to load (${floorLoadError || "missing exports"})`;
    messages.push(floorFailure);
  } else {
    const diff = floorDiff(root);
    // The HEAD diff holds any DECISIONS entry that approves a removal (DECISIONS 2026-12-07).
    violations = [...scanDiff(diff), ...(scanTestErosion ? scanTestErosion(diff) : []), ...scanUntrackedFiles(root)];
    if (violations.length > 0) {
      floorFailure =
        "Floor Guard failed — reward-hacking / check suppression detected:\n" +
        violations.map((v) => `  • ${v.file} [${v.rule}]: ${v.message}`).join("\n");
      messages.push(floorFailure);
    }
  }

  // Plan C7: verify a tree this session changed (verify itself skips a tree that is already green).
  let verifyFailure = null;
  let verifySig = null;
  const changedThisSession = !previous.startKey || !treeKey || treeKey(root) !== previous.startKey;
  if (!floorFailure && treeKey && opts?.verify !== false && changedThisSession) {
    const v = runVerify(root, verifyTimeoutOf(opts));
    if (v?.error) {
      messages.push(v.error);
    } else if (v && v.green === false) {
      const excerpt = (v.checks ?? []).filter((c) => !c.ok).map((c) => `[${c.name}]\n${c.excerpt ?? ""}`).join("\n").split("\n").slice(0, 40).join("\n");
      verifyFailure = `VERIFY RED: ${(v.failed ?? []).join(", ")} (npm run verify -- ${v.args}).\n${excerpt}`;
      if (typeof v.roundsNote === "string" && v.roundsNote) verifyFailure += `\n${v.roundsNote.slice(0, 400)}`;
      verifySig = `verify:${(v.failed ?? []).join(",")}:${failureDigest(excerpt)}`;
      messages.push(verifyFailure);
    }
  }

  // Deterministic Two-Attempt Loop Detector
  const failureSig = floorFailure
    ? (floorLoadError || !diffAgainstHead || !scanDiff || !scanUntrackedFiles
        ? "floor:load-error"
        : `floor:${violations.map((v) => `${v.file}:${v.rule}`).join(",")}`)
    : verifySig;
  const repeatCount = failureSig && previous.lastFailureSig === failureSig ? (previous.repeatCount || 1) + 1 : failureSig ? 1 : 0;
  const stopHookActive = payload?.stop_hook_active === true;
  const verifyBlocks = verifyFailure ? (stopHookActive ? (previous.verifyBlocks || 0) : 0) + 1 : 0;
  updateJsonState(stateFile, (prev) => ({ ...prev, lastFailureSig: failureSig, repeatCount, verifyBlocks }));
  const verifyCapped = verifyBlocks > MAX_VERIFY_BLOCKS;
  if (verifyCapped) messages.push(`Verify stayed red for ${MAX_VERIFY_BLOCKS} stops in a row, so the turn ends. Record the cause under ⏸ Blocker in docs/SESSION.md.`);

  if (repeatCount >= 2) {
    messages.push(
      "LOOP DETECTOR: two stops in a row hit the same check failure, so the turn ends. Record the cause under ⏸ Blocker in docs/SESSION.md and change approach instead of repeating it."
    );
  }
  const blocker = Boolean(verifyFailure) && blockerRecorded(root);
  if (blocker) messages.push("A blocker is recorded under ⏸ Blocker in docs/SESSION.md, so the turn ends with verify red.");

  // Claude Code feeds a Stop hook's additionalContext back to the model and continues the
  // turn, so nothing goes there (an unconditional "Session clean." looped 9x per turn).
  // Warnings reach the owner via systemMessage; a Floor Guard or verify failure blocks, and a
  // repeated failure while stop_hook_active (or a recorded blocker) stops blocking instead of looping.
  const block = Boolean(floorFailure || (verifyFailure && !verifyCapped)) && !(stopHookActive && repeatCount >= 2) && !blocker;
  const text = messages.join("\n");

  if (opts?.audit !== false) {
    safeAudit({
      session: sessionId,
      shell,
      hook: "stop-checks",
      tool: "Stop",
      decision: block ? "deny" : messages.length > 0 ? "warn" : "allow",
      reason: text.slice(0, 120),
      gitHeadDirty: statusOut.length > 0,
      durationMs: performance.now() - t0,
    }, root);
  }

  const reason = block && verifyFailure
    ? `${text}\nFix it and end the turn again. If it cannot be fixed without the owner, write the cause and the owner action under "⏸ Blocker" in docs/SESSION.md; the turn may then end.`
    : text;
  return {
    status: 0,
    output: block ? { decision: "block", reason } : text ? { systemMessage: text } : {},
  };
}

async function main() {
  let raw = "";
  for await (const chunk of process.stdin) raw += chunk;
  let payload = {};
  try { payload = raw.trim() ? JSON.parse(raw) : {}; } catch { payload = {}; }
  const seconds = Number(process.argv.find((a) => a.startsWith("--verify-timeout="))?.slice("--verify-timeout=".length));
  const { output } = evaluate(payload, DEFAULT_ROOT, seconds > 0 ? { verifyTimeoutMs: seconds * 1000 } : {});
  process.stdout.write(JSON.stringify(output));
}

if (import.meta.main ?? (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)) {
  main().catch(() => process.stdout.write("{}"));
}
