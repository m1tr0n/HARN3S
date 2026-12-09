#!/usr/bin/env node
// `npm run verify`: the definition of done (docs/PLAN-OPUS-5-5.md, change C6).
//
// Chooses the checks from the paths changed since a base commit (HEAD by default): documents get
// the rule and session checks; any other file adds Floor Guard and the tests; guards, core, hooks,
// the sandbox and hook wiring add the red-team corpus. A green run is recorded under a content hash
// of the working tree in the harness state directory, outside the workspace, so an agent cannot
// forge it; the same tree is not checked twice. Prints one line per check and ends with
// `VERIFY GREEN <key>` and the critic-gate route (`review: …`), or with `VERIFY RED: <checks>`.
//
//   node scripts/verify.mjs [--full] [--base <ref>] [--no-cache] [--json]
//
// Exit codes: 0 green, 1 red, 2 usage error.
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, readFileSync, readlinkSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { readJsonSafe, writeAtomicJson } from "../harness/global/core.mjs";
import { resolveStateDir } from "../harness/global/audit.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_ROOT = path.resolve(HERE, "..");

export const LEVELS = Object.freeze(["docs", "code", "guards"]);

const GUARD_PATHS = [
  /^harness\/global\/[^/]+\.mjs$/i,
  /^\.claude\/hooks\/[^/]+\.mjs$/i,
  /^scripts\/(?:sandbox-run|floor-guard|rules-check|project-rules|verify)\.mjs$/i,
  /^(?:\.claude\/settings(?:\.local)?\.json|zcode\.json|\.agents\/hooks\.json|\.cursor\/hooks\.json|\.codex\/hooks\.json)$/i,
  /^docs\/PROTECTED\.txt$/i,
  /^benchmarks\//i,
  /^\.githooks\//i,
];

/** Check level a changed path needs: 0 documents, 1 code, 2 guards and hook wiring. */
export function levelOf(rel) {
  const p = String(rel ?? "").replace(/\\/g, "/").replace(/^\.\//, "");
  if (GUARD_PATHS.some((re) => re.test(p))) return 2;
  if (/\.(?:md|txt)$/i.test(p)) return 0;
  return 1;
}

// `trusted`: a harness script listed in docs/PROTECTED.txt. Any other check runs code the agent can
// edit without approval (the test script, `benchmarks/`), so under HARNESS_STRICT_EXEC=1 it runs in
// the OS sandbox: the Stop hook starts verify outside the sandbox and must not run that code bare.
export const CHECKS = Object.freeze([
  { name: "rules", level: 0, script: "scripts/rules-check.mjs", args: [], trusted: true },
  { name: "session", level: 0, script: "scripts/session-compact.mjs", args: ["--check"], trusted: true },
  { name: "floor", level: 1, script: "scripts/floor-guard.mjs", args: [], trusted: true },
  { name: "tests", level: 1, packageScript: "test" },
  { name: "redteam", level: 2, script: "scripts/ab-benchmark.mjs", args: ["--redteam"], trusted: true },
  { name: "probes", level: 2, script: "benchmarks/audit-2026-12-03/redteam.mjs", args: ["--all"] },
]);

function git(root, args, input) {
  const r = spawnSync("git", args, { cwd: root, encoding: "utf8", input, maxBuffer: 64 * 1024 * 1024, timeout: 30_000 });
  return r.status === 0 ? r.stdout : null;
}

const splitZ = (s) => String(s ?? "").split("\0").filter(Boolean);

/** Commit id for `ref`, or null when it does not name a commit. */
export function resolveCommit(root, ref) {
  if (!/^[\w./^~@{}-]+$/.test(String(ref ?? "")) || String(ref).startsWith("-")) return null;
  const out = git(root, ["rev-parse", "--verify", "--quiet", `${ref}^{commit}`]);
  return out ? out.trim() : null;
}

/** Paths that differ between the commit `base` and the working tree, untracked files included; null without git. */
export function changedPaths(root, base) {
  // --no-renames: a rename lists its old path too, so moving a guard file out of place keeps its level.
  const diff = git(root, ["diff", "--name-only", "--no-renames", "-z", base, "--"]);
  const untracked = git(root, ["ls-files", "--others", "--exclude-standard", "-z"]);
  if (diff === null || untracked === null) return null;
  return [...new Set([...splitZ(diff), ...splitZ(untracked)])].sort();
}

/**
 * Content hash of the working tree as git sees it (tracked and untracked, not ignored files).
 * It depends on file contents only, so committing a verified tree keeps its key. Null without git.
 * Ignored files (dependencies, build output) are not in it: after a change only there, a cached
 * green run still counts; `--no-cache` checks again.
 */
export function treeKey(root) {
  const ls = git(root, ["ls-files", "-s", "-z"]);
  const dirty = git(root, ["diff", "--name-only", "-z"]);
  const untracked = git(root, ["ls-files", "--others", "--exclude-standard", "-z"]);
  if (ls === null || dirty === null || untracked === null) return null;
  const entries = new Map();
  for (const rec of splitZ(ls)) {
    const tab = rec.indexOf("\t");
    if (tab > 0) entries.set(rec.slice(tab + 1), rec.slice(0, tab).split(" ")[1]);
  }
  const rehash = [];
  for (const rel of new Set([...splitZ(dirty), ...splitZ(untracked)])) {
    let st = null;
    try { st = lstatSync(path.join(root, rel)); } catch {}
    if (!st) entries.delete(rel);
    else if (st.isSymbolicLink()) entries.set(rel, `link:${readlinkSync(path.join(root, rel))}`);
    else if (st.isFile()) rehash.push(rel);
  }
  if (rehash.length > 0) {
    const out = git(root, ["hash-object", "--stdin-paths"], `${rehash.join("\n")}\n`);
    if (out === null) return null;
    const shas = out.trim().split(/\r?\n/);
    if (shas.length !== rehash.length) return null;
    rehash.forEach((rel, i) => entries.set(rel, shas[i]));
  }
  const h = createHash("sha256");
  for (const rel of [...entries.keys()].sort()) h.update(`${rel}\0${entries.get(rel)}\n`);
  return h.digest("hex").slice(0, 16);
}

export const stateFile = (root) => path.join(resolveStateDir(root), "verify-state.json");

/** Last recorded runs: `{ green: {key, level, head, at, checks}, last: {key, level, head, at, green, failed} }`. */
export const readVerifyState = (root) => readJsonSafe(stateFile(root), {});

function recordRun(root, result) {
  try {
    const file = stateFile(root);
    mkdirSync(path.dirname(file), { recursive: true });
    const prev = readJsonSafe(file, {});
    const at = new Date().toISOString();
    const head = git(root, ["rev-parse", "--verify", "--quiet", "HEAD"])?.trim() || null;
    const last = { key: result.key, level: result.level, head, at, green: result.green, failed: result.failed };
    // green.head is the base the Stop hook diffs from: only a level-2 run checked everything up to
    // HEAD, so a narrower green run keeps the earlier base (else a commit then a docs-only run would
    // move the base past unverified code).
    const green = result.green && result.key
      ? { key: result.key, level: result.level, head: result.level >= 2 ? head : prev.green?.head ?? null, at, checks: result.checks.map((c) => c.name) }
      : prev.green ?? null;
    writeAtomicJson(file, { ...prev, green, last });
    return true;
  } catch {
    return false; // read-only home (the agent's sandbox): no record, no cache
  }
}

/** The test argv from `scripts/verify.config.json` (protected in adopted projects), or null. */
export function configuredTestCommand(root) {
  try {
    const argv = JSON.parse(readFileSync(path.join(root, "scripts", "verify.config.json"), "utf8"))?.test;
    return Array.isArray(argv) && argv.length > 0 && argv.every((a) => typeof a === "string" && a !== "") ? argv : null;
  } catch {
    return null;
  }
}

/** Checks for a level, without the ones this repository does not have. */
export function planChecks(root, level) {
  let scripts = {};
  try { scripts = JSON.parse(readFileSync(path.join(root, "package.json"), "utf8"))?.scripts ?? {}; } catch {}
  // The config only fills in for a missing package.json test script: it never replaces one, so an
  // agent-written config cannot swap a Node project's tests for a command that always passes.
  const hasScript = typeof scripts.test === "string";
  const configPresent = !hasScript && existsSync(path.join(root, "scripts", "verify.config.json"));
  const testArgv = configPresent ? configuredTestCommand(root) : null;
  return CHECKS.filter((c) => c.level <= level && (c.packageScript ? hasScript || configPresent : existsSync(path.join(root, c.script))))
    .map((c) => (c.packageScript && configPresent ? { ...c, argv: testArgv, invalidConfig: !testArgv } : c));
}

/** The file a runner name resolves to on PATH (or as a path), or null. */
function resolveRunner(name, root) {
  if (name.includes("/") || name.includes("\\")) return existsSync(path.resolve(root, name)) ? path.resolve(root, name) : null;
  const exts = process.platform === "win32" ? [".exe", ".com", ".cmd", ".bat", ""] : [""];
  for (const dir of (process.env.PATH ?? "").split(path.delimiter)) {
    for (const ext of exts) if (dir && existsSync(path.join(dir, name + ext))) return path.join(dir, name + ext);
  }
  return null;
}
const onPath = (name, root) => resolveRunner(name, root) !== null;

/** argv as spawned: a Windows `.cmd`/`.bat` runner found on PATH (never in the project) needs cmd.exe. */
function spawnArgv(argv, root) {
  if (process.platform !== "win32") return argv;
  const file = resolveRunner(argv[0], root);
  return file && /\.(?:cmd|bat)$/i.test(file) ? ["cmd.exe", "/d", "/c", ...argv] : argv;
}

/** The failing part of a check's output: `not ok` blocks of a TAP run, otherwise the last lines. */
export function failureExcerpt(text, maxLines = 40) {
  const lines = String(text ?? "").replace(/\r\n/g, "\n").trimEnd().split("\n");
  const clip = (l) => (l.length > 300 ? `${l.slice(0, 300)}…` : l);
  const picked = [];
  lines.forEach((l, i) => {
    if (/^\s*not ok \d+/.test(l)) picked.push(...lines.slice(i, i + 12));
  });
  return (picked.length > 0 ? picked : lines.slice(-maxLines)).slice(0, maxLines).map(clip).join("\n");
}

function spawnProcessAsync(cmd, args, { cwd, env, timeoutMs }) {
  return new Promise((resolve) => {
    const posix = process.platform !== "win32";
    const MAX_STREAM_CHARS = 8 * 1024 * 1024;
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    let settled = false;
    const finish = (res) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      resolve(res);
    };
    let child;
    try {
      child = spawn(cmd, args, { cwd, env, stdio: ["ignore", "pipe", "pipe"], detached: posix });
    } catch (error) {
      finish({ status: null, stdout: "", stderr: "", error });
      return;
    }
    const timer = timeoutMs > 0
      ? setTimeout(() => {
          timedOut = true;
          if (posix && child.pid > 0) {
            try { process.kill(-child.pid, "SIGKILL"); } catch {}
          } else if (child.pid > 0) {
            try { spawnSync("taskkill", ["/PID", String(child.pid), "/T", "/F"], { stdio: "ignore", timeout: 5000 }); } catch {}
          }
          try { child.kill("SIGKILL"); } catch {}
        }, timeoutMs)
      : null;
    child.stdout?.setEncoding("utf8");
    child.stderr?.setEncoding("utf8");
    child.stdout?.on("data", (chunk) => {
      if (stdout.length < MAX_STREAM_CHARS) stdout += chunk;
    });
    child.stderr?.on("data", (chunk) => {
      if (stderr.length < MAX_STREAM_CHARS) stderr += chunk;
    });
    child.on("error", (error) => finish({ status: null, stdout, stderr, error }));
    child.on("close", (code) => {
      const error = timedOut ? Object.assign(new Error(`check timed out after ${timeoutMs} ms`), { code: "ETIMEDOUT" }) : null;
      finish({ status: timedOut ? null : code, stdout, stderr, ...(error ? { error } : {}) });
    });
  });
}

async function runCheck(root, check, timeoutMs) {
  const t0 = Date.now();
  if (check.invalidConfig) {
    return { name: check.name, ok: false, ms: 0, excerpt: 'scripts/verify.config.json is not {"test": ["<runner>", "<arg>", ...]}: no tests ran.' };
  }
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  // Strict exec decides the sandbox below; the checks themselves test the guards in the default mode.
  delete env.HARNESS_STRICT_EXEC;
  const argv = check.argv ? spawnArgv(check.argv, root) : check.packageScript ? [process.execPath, "--run", check.packageScript] : [process.execPath, check.script, ...check.args];
  let res;
  if (check.trusted !== true && process.env.HARNESS_STRICT_EXEC === "1") {
    // Project code runs in the OS sandbox under strict exec, as it would from the agent's shell.
    const { runInSandbox } = await import(pathToFileURL(path.join(HERE, "sandbox-run.mjs")).href);
    res = runInSandbox(argv, { root, noNetIfSupported: true, env, timeout: timeoutMs, noTruncate: true });
  } else {
    res = await spawnProcessAsync(argv[0], argv.slice(1), { cwd: root, env, timeoutMs });
  }
  const ok = res.status === 0;
  const missing = check.argv && !ok && (res.error?.code === "ENOENT" || !onPath(check.argv[0], root)) ? `\ntest command not found: ${check.argv[0]} (set in scripts/verify.config.json)` : "";
  const out = `${res.stdout ?? ""}${res.stderr ? `\n${res.stderr}` : ""}${res.error ? `\n${res.error.message}` : ""}${missing}`;
  return { name: check.name, ok, ms: Date.now() - t0, excerpt: ok ? "" : failureExcerpt(out) };
}

async function reviewRoute(root) {
  try {
    const { evaluateCriticGate } = await import(pathToFileURL(path.join(root, "harness", "global", "critic-gate.mjs")).href);
    const r = evaluateCriticGate({ root });
    return { decision: r.decision, reasons: r.reasons ?? [] };
  } catch (err) {
    return { decision: "UNAVAILABLE", reasons: [err instanceof Error ? err.message : String(err)] };
  }
}

/** Runs the checks for what changed since `base` and records the result. */
export async function runVerify(root = DEFAULT_ROOT, { full = false, base = "HEAD", cache = true, timeoutMs = 600_000 } = {}) {
  const wsRoot = path.resolve(root);
  const baseCommit = full ? null : resolveCommit(wsRoot, base);
  const changed = baseCommit ? changedPaths(wsRoot, baseCommit) : null;
  const level = full || changed === null ? 2 : Math.max(0, ...changed.map(levelOf));
  const key = treeKey(wsRoot);
  const checks = planChecks(wsRoot, level);
  const result = { green: false, cached: false, key, level, profile: LEVELS[level], base: full ? "full" : base, changed: changed?.length ?? null, checks: [], failed: [], review: null };
  const prior = readVerifyState(wsRoot).green;
  if (cache && !full && key && prior?.key === key && prior.level >= level) {
    return { ...result, green: true, cached: true, cachedAt: prior.at, checks: checks.map((c) => ({ name: c.name, ok: true, ms: 0, excerpt: "" })), review: await reviewRoute(wsRoot) };
  }
  const strict = process.env.HARNESS_STRICT_EXEC === "1";
  const byName = new Map();
  const parallel = checks.filter((c) => c.name !== "redteam" && !(strict && c.trusted !== true));
  const serialSandboxed = strict ? checks.filter((c) => c.name !== "redteam" && c.trusted !== true) : [];
  const latencyIsolated = checks.filter((c) => c.name === "redteam");
  await Promise.all([
    ...parallel.map(async (c) => { byName.set(c.name, await runCheck(wsRoot, c, timeoutMs)); }),
    (async () => {
      for (const c of serialSandboxed) byName.set(c.name, await runCheck(wsRoot, c, timeoutMs));
    })(),
  ]);
  for (const c of latencyIsolated) byName.set(c.name, await runCheck(wsRoot, c, timeoutMs));
  result.checks = checks.map((c) => byName.get(c.name));
  result.failed = result.checks.filter((c) => !c.ok).map((c) => c.name);
  result.green = result.failed.length === 0;
  if (result.green) result.review = await reviewRoute(wsRoot);
  recordRun(wsRoot, result);
  return result;
}

export function formatResult(r) {
  const lines = [];
  const scope = r.base === "full" ? "full run" : `${r.changed ?? "?"} changed path(s) since ${r.base}`;
  lines.push(`verify: ${r.profile} (${scope}); checks: ${r.checks.map((c) => c.name).join(", ") || "none"}`);
  if (!r.cached) {
    for (const c of r.checks) {
      lines.push(`${c.ok ? "ok  " : "FAIL"}  ${c.name.padEnd(8)} ${(c.ms / 1000).toFixed(1)}s`);
      if (!c.ok && c.excerpt) lines.push(...c.excerpt.split("\n").map((l) => `      | ${l}`));
    }
  }
  if (r.green) {
    lines.push(`VERIFY GREEN ${r.key ?? "(no key)"} (${r.profile}${r.cached ? `, cached ${r.cachedAt}` : ""})`);
    if (r.review) {
      const reasons = r.review.reasons.map((s) => (s.length > 140 ? `${s.slice(0, 140)}…` : s));
      const shown = reasons.slice(0, 3).join("; ") + (reasons.length > 3 ? `; +${reasons.length - 3} more` : "");
      lines.push(`review: ${r.review.decision}${shown ? ` — ${shown}` : ""}`);
    }
  } else {
    lines.push(`VERIFY RED: ${r.failed.join(", ")}`);
  }
  return lines.join("\n");
}

export function parseArgs(argv) {
  const opts = { full: false, base: "HEAD", cache: true, json: false };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--full") opts.full = true;
    else if (a === "--changed") opts.full = false;
    else if (a === "--no-cache") opts.cache = false;
    else if (a === "--json") opts.json = true;
    else if (a === "--base") {
      opts.base = argv[i + 1];
      i += 1;
      if (!opts.base || opts.base.startsWith("-")) return { error: "--base needs a git ref" };
    } else if (a === "-h" || a === "--help") return { help: true };
    else return { error: `unknown argument: ${a}` };
  }
  return opts;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help || opts.error) {
    if (opts.error) process.stderr.write(`verify: ${opts.error}\n`);
    process.stderr.write("usage: node scripts/verify.mjs [--full] [--base <ref>] [--no-cache] [--json]\n");
    process.exit(opts.help ? 0 : 2);
  }
  if (!opts.full && !resolveCommit(DEFAULT_ROOT, opts.base)) {
    process.stderr.write(`verify: ${opts.base} is not a commit here; checking everything\n`);
  }
  const r = await runVerify(DEFAULT_ROOT, opts);
  process.stdout.write(`${opts.json ? JSON.stringify(r) : formatResult(r)}\n`);
  process.exitCode = r.green ? 0 : 1;
}

if (import.meta.main ?? (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)) {
  main().catch((err) => {
    process.stderr.write(`verify: ${err instanceof Error ? err.stack : String(err)}\n`);
    process.exitCode = 1;
  });
}
