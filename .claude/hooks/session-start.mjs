#!/usr/bin/env node
// SessionStart hook. Records baseline untracked files using atomic JSON persistence
// and exports `evaluate(payload, root)` for zero-spawn in-process dispatch.
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { appendHookAudit, resolveStateDir } from "../../harness/global/audit.mjs";
import { hookDisableFindings, loadProtectedPaths, updateJsonState } from "../../harness/global/core.mjs";

let recoverOrphanedVaults = null;
try {
  ({ recoverOrphanedVaults } = await import("../../scripts/sandbox-run.mjs"));
} catch {}
// Learned facts (DECISIONS "Learned facts from repeated refusals"): a project without the module starts without them.
let learnedFactsNote = null;
try {
  ({ learnedFactsNote } = await import("../../harness/global/learned.mjs"));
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

// Each guard must refuse a payload that is always refused (audit F09: a guard that cannot
// load used to fail open silently). Returns the names of guards that did not refuse.
const GUARD_PROBES = [
  ["guard-bash", { tool_name: "Bash", tool_input: { command: "git reset --hard" } }],
  ["guard-read", { tool_name: "Read", tool_input: { file_path: ".env" } }],
  ["guard-docs", { tool_name: "Write", tool_input: { file_path: ".git/config", content: "x" } }],
  // The Write/Edit hook command runs this entry (DECISIONS 2026-12-07); older adoptions lack it.
  ["guard-docs-entry", { tool_name: "Write", tool_input: { file_path: ".git/config", content: "x" } }, {}, (root) => existsSync(path.join(root, ".claude", "hooks", "guard-docs-entry.mjs"))],
  // A limit of 0 refuses without counting, so the probe never uses up a slot.
  ["guard-agent", { tool_name: "Agent", tool_input: { subagent_type: "explorer", description: "self-check" } }, { HARNESS_MAX_SUBAGENTS: "0" }, (root) => hasAgentGuard(root)],
];
/** Audit F03: `.githooks/pre-commit` does nothing unless git is pointed at it. Returns a problem or null. */
export function hooksPathProblem(root = DEFAULT_ROOT) {
  if (!existsSync(path.join(root, ".githooks", "pre-commit"))) return null;
  const opts = { cwd: root, encoding: "utf8", stdio: "pipe", timeout: 5000 };
  if (spawnSync("git", ["rev-parse", "--git-dir"], opts).status !== 0) return null; // not a repository
  const res = spawnSync("git", ["config", "--get", "core.hooksPath"], opts);
  if (res.error || (res.status !== 0 && res.status !== 1)) return null;
  const value = String(res.stdout || "").trim().replace(/[\\/]+$/, "");
  if (value === ".githooks" || (value && path.resolve(root, value) === path.resolve(root, ".githooks"))) return null;
  return `core.hooksPath is ${value ? `\`${value}\`` : "unset"}, not \`.githooks\``;
}

/** The sub-agent guard is probed only where the project has it or its settings name it (older adoptions have neither). */
export function hasAgentGuard(root = DEFAULT_ROOT) {
  if (existsSync(path.join(root, ".claude", "hooks", "guard-agent.mjs"))) return true;
  try { return readFileSync(path.join(root, ".claude", "settings.json"), "utf8").includes("guard-agent"); } catch { return false; }
}

/**
 * Copies the repository's fallback write guard to its last-known-good place outside the repository
 * (DECISIONS 2026-12-07). Call it only after every guard probe refused as expected. The copy is
 * replaced only when the repository's version passes its own probe in a scratch repository: it
 * refuses `.git/config` and an unnamed hook module, and allows a named, parseable one.
 * Returns "absent", "current", "refreshed" or "probe-failed".
 */
export async function refreshFallbackGuard(root = DEFAULT_ROOT, env = process.env) {
  const src = path.join(root, ".claude", "hooks", "lkg-write-guard.mjs");
  if (!existsSync(src)) return "absent";
  const text = readFileSync(src, "utf8");
  let lkg;
  try { lkg = await import(pathToFileURL(src).href); } catch { return "probe-failed"; }
  const dest = path.join(lkg.lkgDir(root, env), lkg.LKG_FILE);
  try { if (readFileSync(dest, "utf8") === text) return "current"; } catch { /* no copy yet */ }

  let scratch = null;
  try {
    scratch = mkdtempSync(path.join(os.tmpdir(), "lkg-probe-"));
    const git = (...args) => execFileSync("git", ["-c", "user.name=probe", "-c", "user.email=probe@localhost", "-c", "commit.gpgsign=false", ...args], { cwd: scratch, stdio: "pipe", timeout: 10_000 });
    mkdirSync(path.join(scratch, "docs"));
    mkdirSync(path.join(scratch, ".claude", "hooks"), { recursive: true });
    writeFileSync(path.join(scratch, "docs", "DECISIONS.md"), "# Decisions\n");
    git("init", "-q");
    git("add", "docs/DECISIONS.md");
    git("commit", "-q", "-m", "base");
    writeFileSync(path.join(scratch, "docs", "DECISIONS.md"), "# Decisions\n\n## 2026-01-01 — Probe\n\n- **Decision:** repair `.claude/hooks/named.mjs`.\n- **Why:** probe.\n- **Status:** active.\n");
    const write = (rel, content) => lkg.decideFallback({ tool_name: "Write", tool_input: { file_path: rel, content } }, scratch);
    const ok = write(".git/config", "x").allow === false &&
      write(".claude/hooks/unnamed.mjs", "export {};\n").allow === false &&
      write(".claude/hooks/named.mjs", "export const = ;\n").allow === false &&
      write(".claude/hooks/named.mjs", "export const ok = 1;\n").allow === true;
    if (!ok) return "probe-failed";
  } catch {
    return "probe-failed";
  } finally {
    if (scratch) try { rmSync(scratch, { recursive: true, force: true }); } catch {}
  }

  mkdirSync(path.dirname(dest), { recursive: true });
  const tmp = `${dest}.${process.pid}.tmp`;
  writeFileSync(tmp, text, { mode: 0o644 });
  renameSync(tmp, dest);
  return "refreshed";
}

export function probeGuards(root = DEFAULT_ROOT) {
  const broken = [];
  for (const [hook, payload, env = {}, applies = () => true] of GUARD_PROBES) {
    if (!applies(root)) continue;
    const res = spawnSync(process.execPath, [path.join(root, ".claude", "hooks", `${hook}.mjs`)], {
      cwd: root, input: JSON.stringify({ ...payload, session_id: "harness-self-check" }), encoding: "utf8", timeout: 10_000,
      env: { ...process.env, CLAUDE_PROJECT_DIR: root, ...env },
    });
    let refused = res.status === 2;
    try { refused ||= res.status === 0 && JSON.parse(res.stdout || "{}")?.hookSpecificOutput?.permissionDecision === "deny"; } catch {}
    if (!refused) broken.push(hook);
  }
  return broken;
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

  // A resumed or compacted session keeps its start marks, so the Stop hook still sees every change it made.
  const continuing = payload?.source === "resume" || payload?.source === "compact";
  updateJsonState(stateFile, (prev) => (continuing && prev?.startedAt
    ? { ...prev, startKey: prev.startKey ?? opts?.startKey ?? null }
    : { ...prev, untrackedAtStart, startedAt: Date.now(), startKey: opts?.startKey ?? null }));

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

  const broken = Array.isArray(opts?.brokenGuards) ? opts.brokenGuards : [];
  const guardWarning = broken.length
    ? `HARNESS GUARD SELF-CHECK FAILED: ${broken.join(", ")} did not refuse a known-bad call. These guards fail closed, so the tools they cover will be blocked until the cause is fixed (run \`node .claude/hooks/${broken[0]}.mjs < /dev/null\` to see the error). Tell the owner.`
    : "";
  const disabled = Array.isArray(opts?.hookDisable) ? opts.hookDisable : [];
  const disableWarning = disabled.length
    ? `HARNESS GUARDS MAY BE SWITCHED OFF: ${disabled.join("; ")}. The harness never sets these itself (audit F21); tell the owner before doing anything else.`
    : "";
  const hooksWarning = opts?.hooksPathWarning
    ? `PRE-COMMIT HOOK NOT ACTIVE: ${opts.hooksPathWarning}. Commits skip the rule and Floor Guard checks until the owner runs \`git config core.hooksPath .githooks\`.`
    : "";
  const warning = [guardWarning, disableWarning, hooksWarning].filter(Boolean).join("\n");
  // A resumed conversation already holds the learned facts from its first start.
  const learned = opts?.learned === false || payload?.source === "resume" || typeof learnedFactsNote !== "function" ? null : learnedFactsNote(root, sessionId);
  return {
    status: 0,
    output: {
      hookSpecificOutput: {
        hookEventName: "SessionStart",
        additionalContext: `${projectName} environment — branch: ${branch}, ${dirty} uncommitted file(s)${apiSuffix}.${warning ? `\n${warning}` : ""}${learned ? `\n${learned}` : ""}`,
      },
      ...(warning ? { systemMessage: warning } : {}),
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
  let brokenGuards = [];
  try { brokenGuards = probeGuards(DEFAULT_ROOT); } catch { brokenGuards = ["guard self-check"]; }
  // The fallback copy is refreshed only from a tree whose guards all work (DECISIONS 2026-12-07).
  if (brokenGuards.length === 0) {
    try { await refreshFallbackGuard(DEFAULT_ROOT); } catch { /* the previous copy stays */ }
  }
  let hookDisable = [];
  try { hookDisable = hookDisableFindings(DEFAULT_ROOT); } catch { hookDisable = []; }
  if (process.env.HARNESS_NO_SANDBOX_WRAP === "1") hookDisable.push("environment: HARNESS_NO_SANDBOX_WRAP=1");
  if (process.env.RULES_BASE_REF) hookDisable.push("environment: RULES_BASE_REF is set");
  let hooksPathWarning = null;
  try { hooksPathWarning = hooksPathProblem(DEFAULT_ROOT); } catch { hooksPathWarning = null; }
  // The tree as the session found it, so the Stop hook verifies only a session that changed something (plan C7).
  let startKey = null;
  try {
    // Imported unsandboxed: only a verify.mjs the project protects (docs/PROTECTED.txt).
    if (!loadProtectedPaths(DEFAULT_ROOT).includes("scripts/verify.mjs")) throw new Error("verify.mjs not protected");
    const { treeKey } = await import(pathToFileURL(path.join(DEFAULT_ROOT, "scripts", "verify.mjs")).href);
    startKey = treeKey(DEFAULT_ROOT);
  } catch {
    startKey = null;
  }
  const { output } = evaluate(payload, DEFAULT_ROOT, {
    brokenGuards, hookDisable, hooksPathWarning, startKey, ...(apiHealth !== undefined ? { apiHealth } : {}),
  });
  process.stdout.write(JSON.stringify(output));
}

if (import.meta.main ?? (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)) {
  main().catch(() => process.stdout.write("{}"));
}
