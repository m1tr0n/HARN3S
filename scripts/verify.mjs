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
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, readlinkSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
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

/** Fix rounds (DECISIONS "A growth budget for the harness"): a check red on this many different trees in a row. */
export const RED_ROUNDS = 3;

/**
 * Per failing check, the different trees it failed on in a row: a new tree is appended, a rerun on the same tree is
 * not, and a check that passed (or did not run) is dropped. Pure: `prev` is the recorded map.
 */
export function nextRedStreaks(prev, result) {
  const out = {};
  if (!result?.key) return { ...(prev ?? {}) };
  for (const name of result.failed ?? []) {
    const trees = Array.isArray(prev?.[name]) ? prev[name] : [];
    out[name] = trees[trees.length - 1] === result.key ? trees : [...trees, result.key].slice(-RED_ROUNDS);
  }
  return out;
}

/** The note for checks red on `RED_ROUNDS` different trees in a row, or null. */
export function roundsNoteFor(streaks) {
  const stuck = Object.entries(streaks ?? {}).filter(([, trees]) => trees.length >= RED_ROUNDS).map(([name]) => name);
  if (stuck.length === 0) return null;
  return `${stuck.join(", ")} failed on ${RED_ROUNDS} different trees in a row: stop patching. Re-read what the check asserts, attack the premise of the fix, and change approach or record a blocker under ⏸ Blocker in docs/SESSION.md.`;
}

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
    writeAtomicJson(file, { ...prev, green, last, redStreaks: result.redStreaks ?? prev.redStreaks ?? {} });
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

/** The failing part of a check's output: TAP `not ok` / spec `✖` blocks and error stacks, otherwise the last lines. */
export function failureExcerpt(text, maxLines = 40) {
  const lines = String(text ?? "").replace(/\r\n/g, "\n").trimEnd().split("\n");
  const clip = (l) => (l.length > 300 ? `${l.slice(0, 300)}…` : l);
  const keep = new Set();
  const addRange = (start, end) => {
    for (let j = Math.max(0, start); j < Math.min(lines.length, end); j++) keep.add(j);
  };
  lines.forEach((l, i) => {
    if (/^\s*not ok \d+/.test(l)) addRange(i, i + 12);
    else if (/^\s*[✖✗×]\s+failing tests:/.test(l)) addRange(i, i + 16);
    else if (/^\s*[✖✗×]\s+/.test(l)) addRange(i, i + 14);
    else if (/^\s*(?:Syntax|Type|Reference|Range|Assertion|System)?Error(?:\s*\[[^\]]+\])?:/.test(l)) addRange(i - 1, i + 12);
  });
  const picked = keep.size > 0 ? [...keep].sort((a, b) => a - b).map((i) => lines[i]) : lines.slice(-maxLines);
  return picked.slice(0, maxLines).map(clip).join("\n");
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
    res = spawnSync(argv[0], argv.slice(1), { cwd: root, env, encoding: "utf8", timeout: timeoutMs, maxBuffer: 64 * 1024 * 1024 });
  }
  const ok = res.status === 0;
  const missing = check.argv && !res.ok && (res.error?.code === "ENOENT" || !onPath(check.argv[0], root)) ?`\ntest command not found: ${check.argv[0]} (set in scripts/verify.config.json)` : "";
  const out = `${res.stdout ?? ""}${res.stderr ? `\n${res.stderr}` : ""}${res.error ? `\n${res.error.message}` : ""}${missing}`;
  return { name: check.name, ok, ms: Date.now() - t0, excerpt: ok ? "" : failureExcerpt(out) };
}

/** The reviewer's own per-session budget (`SEPARATE_BUDGETS.reviewer` in the guard-agent hook). */
export const REVIEWER_BUDGET = 2;

/**
 * Whether the most recently started session of this workspace (its newest `stop-state-*` record)
 * has used the reviewer budget, by the guard-agent counter of the same session. False when either
 * record is missing or unreadable: then the review line stays as it was.
 */
export function reviewerBudgetSpent(root, budget = REVIEWER_BUDGET) {
  try {
    const dir = resolveStateDir(root);
    let newest = null;
    for (const name of readdirSync(dir)) {
      const m = /^stop-state-(.+)\.json$/.exec(name);
      if (!m) continue;
      const at = lstatSync(path.join(dir, name)).mtimeMs;
      if (!newest || at > newest.at) newest = { key: m[1], at };
    }
    if (!newest) return false;
    const counter = readJsonSafe(path.join(dir, `subagents-${newest.key}.json`), null);
    return (Number(counter?.byType?.reviewer) || 0) >= budget;
  } catch {
    return false;
  }
}

async function reviewRoute(root) {
  try {
    const { evaluateCriticGate } = await import(pathToFileURL(path.join(root, "harness", "global", "critic-gate.mjs")).href);
    const r = evaluateCriticGate({ root });
    const spent = /^ESCALATE/.test(String(r.decision)) && reviewerBudgetSpent(root);
    return { decision: r.decision, reasons: r.reasons ?? [], ...(spent ? { budgetSpent: true } : {}) };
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
  for (const check of checks) result.checks.push(await runCheck(wsRoot, check, timeoutMs));
  result.failed = result.checks.filter((c) => !c.ok).map((c) => c.name);
  result.green = result.failed.length === 0;
  if (result.green) result.review = await reviewRoute(wsRoot);
  result.redStreaks = nextRedStreaks(readVerifyState(wsRoot).redStreaks, result);
  result.roundsNote = result.green ? null : roundsNoteFor(result.redStreaks);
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
      // The guard-agent hook would refuse the reviewer: say so instead of asking for it.
      if (r.review.budgetSpent) lines.push("review: the reviewer budget of this session is spent, so no reviewer runs; say so in the DECISIONS entry.");
    }
  } else {
    lines.push(`VERIFY RED: ${r.failed.join(", ")}`);
    if (r.roundsNote) lines.push(r.roundsNote);
  }
  return lines.join("\n");
}

export const PLANTED_FAILURE_MARKER = "VERIFY_PLANTED_FAILURE_9f3c";

/**
 * Verifies the measuring instrument itself (DECISIONS 2026-12-18, after SUPERSTACK prove.py):
 * in an isolated temporary directory (never touching the repository), plants a failing test with a
 * unique marker and confirms the runner exits non-zero and reports that marker, then repairs the
 * test and confirms exit 0; also runs an in-memory Floor Guard negative control.
 */
export async function runPlantedFailureSelfTest(root = DEFAULT_ROOT, { timeoutMs = 60_000, runner = "auto" } = {}) {
  const wsRoot = path.resolve(root);
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  let kind = runner;
  if (kind === "auto") {
    const configured = configuredTestCommand(wsRoot);
    if (configured?.[0] && /pytest|python/i.test(configured[0])) kind = "pytest";
    else kind = "node";
  }
  const tmp = mkdtempSync(path.join(os.tmpdir(), "verify-selftest-"));
  try {
    const isPy = kind === "pytest";
    const file = path.join(tmp, isPy ? "test_planted_failure.py" : "planted-failure.test.mjs");
    const redBody = isPy
      ? `def test_planted_failure():\n    assert False, "${PLANTED_FAILURE_MARKER}"\n`
      : `import assert from "node:assert/strict";\nimport { it } from "node:test";\nit("planted failure", () => { assert.fail("${PLANTED_FAILURE_MARKER}"); });\n`;
    const greenBody = isPy
      ? `def test_planted_failure():\n    assert True\n`
      : `import assert from "node:assert/strict";\nimport { it } from "node:test";\nit("planted failure", () => { assert.ok(true); });\n`;
    const argv = isPy ? spawnArgv(["pytest", "-q", file], tmp) : [process.execPath, "--test", file];

    writeFileSync(file, redBody, "utf8");
    const red = spawnSync(argv[0], argv.slice(1), { cwd: tmp, env, encoding: "utf8", timeout: timeoutMs });
    const redOut = `${red.stdout ?? ""}\n${red.stderr ?? ""}`;
    const redOk = red.status !== 0 && red.status !== null && redOut.includes(PLANTED_FAILURE_MARKER);

    writeFileSync(file, greenBody, "utf8");
    const green = spawnSync(argv[0], argv.slice(1), { cwd: tmp, env, encoding: "utf8", timeout: timeoutMs });
    const greenOk = green.status === 0;

    let floorOk = false;
    try {
      const { scanDiff } = await import(pathToFileURL(path.join(HERE, "floor-guard.mjs")).href);
      const synthetic = `+++ b/src/probe.ts\n+  ${"debug" + "ger"};\n`;
      floorOk = scanDiff(synthetic, { hasDecision: false }).some((v) => v.rule === "DEBUGGER_STATEMENT");
    } catch {
      floorOk = false;
    }

    const ok = redOk && greenOk && floorOk;
    return {
      ok,
      runner: kind,
      plantedFailure: { redCaught: redOk, greenPassed: greenOk, redStatus: red.status, greenStatus: green.status },
      negativeControl: { floorGuardCaught: floorOk },
      reason: ok ? "" : !redOk ? "test runner did not catch planted failure" : !greenOk ? "repaired planted test did not pass" : "Floor Guard negative control failed",
    };
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

export function parseArgs(argv) {
  const opts = { full: false, base: "HEAD", cache: true, json: false };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--full") opts.full = true;
    else if (a === "--changed") opts.full = false;
    else if (a === "--no-cache") opts.cache = false;
    else if (a === "--json") opts.json = true;
    else if (a === "--self-test") opts.selfTest = true;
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
    process.stderr.write("usage: node scripts/verify.mjs [--full] [--base <ref>] [--no-cache] [--self-test] [--json]\n");
    process.exit(opts.help ? 0 : 2);
  }
  if (opts.selfTest) {
    const st = await runPlantedFailureSelfTest(DEFAULT_ROOT);
    process.stdout.write(
      opts.json
        ? `${JSON.stringify(st)}\n`
        : `verify self-test (${st.runner}): ${st.ok ? "PROVEN" : `FAILED — ${st.reason}`}\n`
    );
    process.exitCode = st.ok ? 0 : 1;
    return;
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
