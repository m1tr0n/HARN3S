#!/usr/bin/env node
// Cross-PC Harness Sync, Safe Staged Auto-Pull/Rollback, PR Proposer & Privacy Gate (v5.0).
// Zero external dependencies: uses only `git` and Node.js built-ins (including native `fetch`).
//
// Usage:
//   node scripts/harness-sync.mjs --pull [--repo <dir>] [--remote origin] [--branch main] [--json]
//   node scripts/harness-sync.mjs --rollback [--json]
//   node scripts/harness-sync.mjs --propose-fix [--branch crsi/<id>] [--title "..."] [--dry-run] [--json]
//   node scripts/harness-sync.mjs --consolidate-sim [--json]
//   node scripts/harness-sync.mjs --privacy-check [--base main] [--json]
//   node scripts/harness-sync.mjs --bundle-export <file.bundle> | --bundle-import <file.bundle>
//   node scripts/harness-sync.mjs --apply-project <dir> [--source <repo>] [--no-init-docs] [--dry-run] [--allow-downgrade]
//   node scripts/harness-sync.mjs --export-sterile <dir> [--source <repo>] [--json]
//   node scripts/harness-sync.mjs --background-check
import { execFileSync, spawnSync } from "node:child_process";
import { copyFileSync, cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, unlinkSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

export const DEFAULT_REMOTE_URL = "https://github.com/m1tr0n/HARN3S.git";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CORE_URL = existsSync(new URL("./core.mjs", import.meta.url))
  ? new URL("./core.mjs", import.meta.url)
  : new URL("../harness/global/core.mjs", import.meta.url);
const INCIDENT_URL = existsSync(new URL("./harness-incident.mjs", import.meta.url))
  ? new URL("./harness-incident.mjs", import.meta.url)
  : new URL("./harness-incident.mjs", import.meta.url);

const VERSION_URL = existsSync(new URL("./version.mjs", import.meta.url))
  ? new URL("./version.mjs", import.meta.url)
  : new URL("../harness/global/version.mjs", import.meta.url);

const { acquireLock, HOME, readJsonSafe, writeAtomicJson, writeAtomicText } = await import(CORE_URL);
const { VERSION_FILE, backupDirFor, backupIfChanged, downgradeRefusal } = await import(VERSION_URL);
const { listIncidents, machineHash, recordIncident, scanTextForPrivacyLeaks } = await import(INCIDENT_URL);

const GLOBAL_RUNTIME_FILES = [
  "shell-parser.mjs",
  "core.mjs",
  "version.mjs",
  "audit.mjs",
  "critic-gate.mjs",
  "agy-global.mjs",
  "claude-global.mjs",
  "handoff.mjs",
  "sandbox-run.mjs",
  "harness-sync.mjs",
  "harness-incident.mjs",
  "adopt.mjs",
  "rlm-slice.mjs",
  "VERSION",
];

const STAGED_SYNTAX_FILES = [
  "harness/global/shell-parser.mjs",
  "harness/global/core.mjs",
  "harness/global/audit.mjs",
  "harness/global/critic-gate.mjs",
  "harness/global/agy-global.mjs",
  "harness/global/claude-global.mjs",
  ".claude/hooks/handoff.mjs",
  "scripts/sandbox-run.mjs",
  "scripts/harness-sync.mjs",
  "scripts/harness-incident.mjs",
  "scripts/rules-check.mjs",
  "scripts/adopt.mjs",
  "scripts/rlm-slice.mjs",
];

const defaultHarnessHome = () => process.env.AGENT_HARNESS_HOME || HOME || path.join(os.homedir(), ".agent-harness");

function git(args, cwd, opts = {}) {
  return spawnSync("git", args, {
    cwd,
    encoding: "utf8",
    timeout: opts.timeout ?? 15_000,
    maxBuffer: opts.maxBuffer ?? 64 * 1024 * 1024,
    env: { ...process.env, ...(opts.env || {}), GIT_TERMINAL_PROMPT: "0" },
  });
}

/** Loads `~/.agent-harness/config.json` with safe defaults. */
export function loadSyncConfig(harnessHome = defaultHarnessHome()) {
  const cfgPath = path.join(harnessHome, "config.json");
  const raw = readJsonSafe(cfgPath, {});
  return {
    schemaVersion: "1.0.0",
    remote: raw.remote || "origin",
    branch: raw.branch || "main",
    remoteUrl: raw.remoteUrl || null,
    repoDir: raw.repoDir || null,
    autoPull: raw.autoPull !== false,
    checkIntervalHours: Number(raw.checkIntervalHours) > 0 ? Number(raw.checkIntervalHours) : 6,
    machineHash: raw.machineHash || machineHash(),
    ...raw,
  };
}

/** Persists `~/.agent-harness/config.json` atomically. */
export function saveSyncConfig(harnessHome, cfg) {
  const target = path.join(harnessHome, "config.json");
  const merged = { ...loadSyncConfig(harnessHome), ...cfg, updatedAt: new Date().toISOString() };
  writeAtomicJson(target, merged);
  return merged;
}

function validateGitArg(val, label) {
  const s = String(val ?? "").trim();
  if (!s || s.startsWith("-") || /^(?:ext|fd)::/i.test(s) || /[\r\n\0]/.test(s)) {
    return `Refused unsafe ${label}: ${s}`;
  }
  return null;
}

export function resolveRepoDir(explicitRepo = null, harnessHome = defaultHarnessHome(), { allowCwdFallback = true } = {}) {
  if (explicitRepo) return path.resolve(explicitRepo);
  const cfg = loadSyncConfig(harnessHome);
  if (cfg.repoDir && existsSync(path.join(cfg.repoDir, ".git"))) return path.resolve(cfg.repoDir);
  const cachedRepo = path.join(harnessHome, "repo");
  if (existsSync(path.join(cachedRepo, ".git"))) return cachedRepo;
  if (!allowCwdFallback) return null;
  const parent = path.resolve(HERE, "..");
  if (existsSync(path.join(parent, ".git"))) return parent;
  return process.cwd();
}

/** Saves an atomic rollback snapshot of currently installed runtime files in `<harnessHome>/rollback/`. */
export function snapshotInstalledFiles(harnessHome = defaultHarnessHome()) {
  const rbDir = path.join(harnessHome, "rollback");
  mkdirSync(rbDir, { recursive: true });
  let copied = 0;
  for (const f of GLOBAL_RUNTIME_FILES) {
    const src = path.join(harnessHome, f);
    if (existsSync(src)) {
      writeAtomicText(path.join(rbDir, f), readFileSync(src, "utf8"), 0o644);
      copied++;
    }
  }
  const verPath = path.join(harnessHome, "VERSION");
  if (existsSync(verPath)) {
    writeAtomicText(path.join(harnessHome, "PREVIOUS_VERSION"), readFileSync(verPath, "utf8"), 0o644);
  }
  return { rollbackDir: rbDir, copied };
}

/** Atomically restores `<harnessHome>` runtime files from `<harnessHome>/rollback/`. */
export function rollbackHarness({ harnessHome = defaultHarnessHome() } = {}) {
  const rbDir = path.join(harnessHome, "rollback");
  if (!existsSync(rbDir)) {
    return { ok: false, restored: 0, reason: "No rollback snapshot found in " + rbDir };
  }
  let restored = 0;
  for (const f of GLOBAL_RUNTIME_FILES) {
    const src = path.join(rbDir, f);
    if (existsSync(src)) {
      writeAtomicText(path.join(harnessHome, f), readFileSync(src, "utf8"), 0o644);
      restored++;
    }
  }
  const version = existsSync(path.join(harnessHome, "VERSION"))
    ? readFileSync(path.join(harnessHome, "VERSION"), "utf8").trim()
    : "unknown";
  return { ok: restored > 0, restored, version };
}

/** Validates required files, syntax, and core refusal invariants of a staged checkout before touching `~/.agent-harness/`. */
export function validateStagedCheckout(stageDir) {
  for (const rel of STAGED_SYNTAX_FILES) {
    const abs = path.join(stageDir, rel);
    if (!existsSync(abs)) {
      return { ok: false, reason: `staged checkout missing required file ${rel}` };
    }
    const chk = spawnSync(process.execPath, ["--check", abs], { cwd: stageDir, encoding: "utf8", timeout: 10_000 });
    if (chk.status !== 0) {
      return { ok: false, reason: `syntax check failed on ${rel}: ${(chk.stderr || chk.stdout || "").trim().slice(0, 180)}` };
    }
  }
  const corePath = path.join(stageDir, "harness", "global", "core.mjs");
  if (!existsSync(corePath)) return { ok: false, reason: "staged checkout missing harness/global/core.mjs" };
  const smoke = spawnSync(
    process.execPath,
    [
      "--input-type=module",
      "-e",
      `import { refusalFor, isSecretPath } from ${JSON.stringify(pathToFileURL(corePath).href)};
       if (!refusalFor("git reset --hard")) process.exit(11);
       if (!isSecretPath(".env")) process.exit(12);
       if (refusalFor("git status")) process.exit(13);`,
    ],
    { cwd: stageDir, encoding: "utf8", timeout: 10_000 }
  );
  if (smoke.status !== 0) {
    return { ok: false, reason: `staged core refusal smoke check failed (exit ${smoke.status}): ${(smoke.stderr || "").trim().slice(0, 180)}` };
  }
  return { ok: true };
}

function smokeCheckInstalledCore(harnessHome) {
  const corePath = path.join(harnessHome, "core.mjs");
  if (!existsSync(corePath)) return { ok: false, reason: "installed core.mjs missing" };
  const res = spawnSync(
    process.execPath,
    [
      "--input-type=module",
      "-e",
      `import { refusalFor, isSecretPath } from ${JSON.stringify(pathToFileURL(corePath).href)};
       if (!refusalFor("git reset --hard") || !isSecretPath(".env")) process.exit(14);`,
    ],
    { encoding: "utf8", timeout: 10_000 }
  );
  return res.status === 0 ? { ok: true } : { ok: false, reason: `post-install smoke check failed (exit ${res.status})` };
}

function extractRefToDir(repoDir, ref, destDir) {
  const tarBuf = execFileSync("git", ["archive", "--format=tar", ref], { cwd: repoDir, maxBuffer: 64 * 1024 * 1024 });
  mkdirSync(destDir, { recursive: true });
  const ext = spawnSync("tar", ["-xf", "-", "-C", destDir], { input: tarBuf, encoding: "utf8", timeout: 15_000 });
  if (ext.status !== 0) throw new Error(`git archive extract failed: ${ext.stderr || "tar error"}`);
}

function updateSyncState(harnessHome, patch) {
  const statePath = path.join(harnessHome, "state", "last-sync.json");
  const prev = readJsonSafe(statePath, {});
  writeAtomicJson(statePath, { ...prev, ...patch, checkedAt: Date.now(), checkedIso: new Date().toISOString() });
}

/**
 * Safely pulls updates from `<remote>/<branch>` using strict fast-forward validation,
 * isolated staged verification, rollback snapshotting, and post-install smoke testing.
 */
export function pullHarnessUpdates({
  repoDir = resolveRepoDir(),
  harnessHome = defaultHarnessHome(),
  remote = "origin",
  branch = "main",
  dryRun = false,
  skipFetch = false,
  installEnv = {},
} = {}) {
  const badRemote = validateGitArg(remote, "remote");
  if (badRemote) return { ok: false, updated: false, reason: badRemote };
  const badBranch = validateGitArg(branch, "branch");
  if (badBranch) return { ok: false, updated: false, reason: badBranch };

  const repo = path.resolve(repoDir);
  if (!existsSync(path.join(repo, ".git"))) {
    return { ok: false, updated: false, reason: `not a git repository: ${repo}` };
  }
  const lockPath = path.join(harnessHome, "state", "sync-pull.lock");
  const lockToken = acquireLock(lockPath, 3000, 60_000);
  if (!lockToken) {
    return { ok: true, updated: false, skipped: true, reason: "sync-lock-busy" };
  }
  try {
      if (!skipFetch) {
        const remCheck = git(["remote", "get-url", "--", remote], repo);
        if (remCheck.status !== 0) {
          updateSyncState(harnessHome, { status: "no-remote" });
          return { ok: true, updated: false, noRemote: true, reason: `remote '${remote}' not configured` };
        }
        const fetchRes = git(["fetch", remote, "--", branch], repo, { timeout: 15_000 });
        if (fetchRes.status !== 0) {
          updateSyncState(harnessHome, { status: "fetch-error" });
          return { ok: false, updated: false, offline: true, reason: `git fetch failed: ${(fetchRes.stderr || "").trim().slice(0, 180)}` };
        }
      }

      const targetRef = `${remote}/${branch}`;
      const headSha = git(["rev-parse", "--short", "HEAD"], repo).stdout.trim();
      const targetSha = git(["rev-parse", "--short", targetRef], repo).stdout.trim();
      if (!targetSha) return { ok: false, updated: false, reason: `cannot resolve ${targetRef}` };
      if (headSha === targetSha) {
        updateSyncState(harnessHome, { status: "up-to-date", head: headSha });
        return { ok: true, updated: false, upToDate: true, head: headSha, target: targetSha };
      }

      // Strict fast-forward check: blocks rewritten/force-pushed remote history!
      const anc = git(["merge-base", "--is-ancestor", "HEAD", targetRef], repo);
      if (anc.status !== 0) {
        updateSyncState(harnessHome, { status: "rejected-non-ff", head: headSha, target: targetSha });
        return {
          ok: false,
          updated: false,
          blocked: true,
          reason: `non-fast-forward history rejected (${headSha} -> ${targetSha}); refusing possible force-push`,
        };
      }

      // Validate target tree in an isolated staging directory BEFORE touching checkout or ~/.agent-harness/
      const stageDir = mkdtempSync(path.join(os.tmpdir(), "harness-sync-stage-"));
      try {
        extractRefToDir(repo, targetRef, stageDir);
        const stagedCheck = validateStagedCheckout(stageDir);
        if (!stagedCheck.ok) {
          try {
            recordIncident(
              { hook: "harness-sync", severity: "ROLLBACK", reason: `Rejected broken update ${targetSha}: ${stagedCheck.reason}`, harnessCommit: headSha },
              { repoRoot: repo, incidentsDir: path.join(harnessHome, "incidents") }
            );
          } catch {}
          updateSyncState(harnessHome, { status: "rejected-staged-check", head: headSha, target: targetSha });
          return { ok: false, updated: false, rejected: true, head: headSha, target: targetSha, reason: stagedCheck.reason };
        }
      } finally {
        rmSync(stageDir, { recursive: true, force: true });
      }

      if (dryRun) {
        return { ok: true, updated: false, updateAvailable: true, head: headSha, target: targetSha };
      }

      // Refuse to overwrite dirty working tree silently
      const dirty = git(["status", "--porcelain"], repo).stdout.trim();
      if (dirty) {
        return { ok: false, updated: false, dirty: true, head: headSha, target: targetSha, reason: "working tree has uncommitted changes; commit or stash before pulling" };
      }

      snapshotInstalledFiles(harnessHome);
      const fullPrevSha = git(["rev-parse", "HEAD"], repo).stdout.trim();
      const ffRes = git(["merge", "--ff-only", targetRef], repo);
      if (ffRes.status !== 0) {
        return { ok: false, updated: false, head: headSha, target: targetSha, reason: `git merge --ff-only failed: ${(ffRes.stderr || "").trim()}` };
      }

      const installer = path.join(repo, "scripts", "install-global-harness.mjs");
      const instRes = spawnSync(process.execPath, [installer], {
        cwd: repo,
        encoding: "utf8",
        timeout: 15_000,
        env: { ...process.env, AGENT_HARNESS_HOME: harnessHome, ...installEnv },
      });
      const postSmoke = instRes.status === 0 ? smokeCheckInstalledCore(harnessHome) : { ok: false, reason: (instRes.stderr || "installer failed").trim() };
      if (!postSmoke.ok) {
        const rb = rollbackHarness({ harnessHome });
        git(["reset", "--hard", fullPrevSha], repo);
        updateSyncState(harnessHome, { status: "rolled-back", head: headSha, target: targetSha, rollbackOk: rb.ok });
        return { ok: false, updated: false, rolledBack: rb.ok, head: headSha, target: targetSha, reason: postSmoke.reason };
      }

      updateSyncState(harnessHome, { status: "updated", previousHead: headSha, head: targetSha });
      return { ok: true, updated: true, previousHead: headSha, head: targetSha };
  } finally {
    try {
      if (readFileSync(lockPath, "utf8").trim() === lockToken) unlinkSync(lockPath);
    } catch {}
  }
}

function isWithinRepoRoot(repo, absPath) {
  const rel = path.relative(repo, absPath).split(path.sep).join("/");
  return Boolean(rel) && !rel.startsWith("..") && !path.isAbsolute(rel) && !path.posix.isAbsolute(rel);
}

/** Whether a folder between the repository root and `rel` is a link: lstat sees only the last part. */
function hasLinkedParent(repo, rel) {
  let cur = path.resolve(repo);
  for (const part of String(rel).split(/[\\/]+/).filter(Boolean).slice(0, -1)) {
    cur = path.join(cur, part);
    try {
      if (lstatSync(cur).isSymbolicLink()) return true;
    } catch {
      return false; // a missing folder: the caller finds the path missing
    }
  }
  return false;
}

function readSafeRepoText(repo, rel, { isDir = false } = {}) {
  const abs = path.resolve(repo, rel);
  if (!isWithinRepoRoot(repo, abs)) return { ok: false, reason: "path-escape" };
  if (hasLinkedParent(repo, rel)) return { ok: false, reason: "symlink-blocked" };
  try {
    const st = lstatSync(abs);
    if (st.isSymbolicLink()) return { ok: false, reason: "symlink-blocked" };
    if (isDir) return st.isDirectory() ? { ok: true, abs } : { ok: false, reason: "not-directory" };
    if (!st.isFile()) return { ok: false, reason: "not-regular-file" };
    return { ok: true, abs, text: readFileSync(abs, "utf8") };
  } catch (err) {
    if (err?.code === "ENOENT") return { ok: true, missing: true };
    return { ok: false, reason: err?.message || "read-error" };
  }
}

/**
 * Whether the real path `child` is `parent` or inside it. Windows and macOS file names ignore case,
 * and a real path there keeps the case it was reached by, so case is ignored on those platforms.
 */
export function pathWithin(child, parent, platform = process.platform) {
  const fold = platform === "win32" || platform === "darwin" ? (p) => String(p).toLowerCase() : (p) => String(p);
  // Only Windows takes a backslash as a separator; elsewhere it is part of a name.
  const seps = platform === "win32" ? ["\\", "/"] : ["/"];
  const c = fold(child);
  let p = fold(parent);
  while (p.length > 1 && seps.includes(p.at(-1))) p = p.slice(0, -1);
  return c === p || seps.some((s) => c.startsWith(`${p}${s}`));
}

/**
 * Adds `<skillsRel>/<name>/SKILL.md` for every skill folder. With `skipLinksIntoAgentSkills`, a link
 * that resolves into `.agents/skills` (scanned itself) is left out; any other link is a finding.
 */
function addSkillTargets(repo, skillsRel, targetRels, securityFindings, { skipLinksIntoAgentSkills = false } = {}) {
  let agentSkills = null;
  try {
    agentSkills = realpathSync(path.join(repo, ".agents", "skills"));
  } catch {}
  const linksIntoAgentSkills = (rel) => {
    if (!skipLinksIntoAgentSkills || !agentSkills) return false;
    try {
      return pathWithin(realpathSync(path.join(repo, rel)), agentSkills);
    } catch {
      return false;
    }
  };
  const dirCheck = readSafeRepoText(repo, skillsRel, { isDir: true });
  if (!dirCheck.ok) {
    if (dirCheck.reason === "symlink-blocked" && linksIntoAgentSkills(skillsRel)) return;
    securityFindings.push({ file: skillsRel, heldoutFile: skillsRel, kind: dirCheck.reason, sample: `Unsafe directory: ${skillsRel}` });
    return;
  }
  if (dirCheck.missing) return;
  for (const d of readdirSync(dirCheck.abs).sort()) {
    const skillRel = `${skillsRel}/${d}`;
    const sdCheck = readSafeRepoText(repo, skillRel, { isDir: true });
    if (!sdCheck.ok) {
      if (sdCheck.reason === "not-directory" || (sdCheck.reason === "symlink-blocked" && linksIntoAgentSkills(skillRel))) continue;
      securityFindings.push({ file: skillRel, heldoutFile: skillRel, kind: sdCheck.reason, sample: `Unsafe skill dir: ${skillRel}` });
      continue;
    }
    targetRels.add(`${skillRel}/SKILL.md`);
  }
}

function collectSafeDirFiles(repo, relDir, filterFn, symlinkFindings) {
  const dirCheck = readSafeRepoText(repo, relDir, { isDir: true });
  if (!dirCheck.ok) {
    symlinkFindings.push({ file: relDir, heldoutFile: relDir, kind: dirCheck.reason, sample: `Unsafe directory: ${relDir}` });
    return [];
  }
  if (dirCheck.missing) return [];
  return readdirSync(dirCheck.abs)
    .filter(filterFn)
    .sort()
    .map((f) => `${relDir}/${f}`);
}

/**
 * Held-out test sources (DECISIONS 2026-12-11): the optimizer's own held-out tests and the hidden
 * eval tests. Neither may leak into rules, skills, agents or SIM memory.
 */
export const HELDOUT_SOURCES = Object.freeze([
  Object.freeze({ rel: "benchmarks/heldout-tests", ext: ".mjs" }),
  Object.freeze({ rel: "evals/hidden", ext: ".test.mjs" }),
]);
/** A shorter test title is too generic to mark a leak ("the project's own tests pass"). */
const MIN_TITLE_SIGNATURE = 32;
const MIN_ASSERTION_SIGNATURE = 42;

/** Exported for tests: signatures of every held-out source; `heldout-dir-missing` only when none exists. */
export function extractHeldoutSignatures(repo) {
  const sigs = [];
  const seen = new Set();
  const pushSig = (file, kind, raw) => {
    const val = String(raw ?? "").replace(/\s+/g, " ").trim();
    if (val.length < 16 || seen.has(val)) return;
    seen.add(val);
    sigs.push({ file, kind, value: val });
  };
  let heldoutFileCount = 0;
  let sourcesFound = 0;
  for (const { rel: heldoutRel, ext } of HELDOUT_SOURCES) {
    const dirCheck = readSafeRepoText(repo, heldoutRel, { isDir: true });
    if (!dirCheck.ok) return { sigs: [], heldoutFileCount, error: dirCheck.reason, errorRel: heldoutRel };
    if (dirCheck.missing) continue;
    sourcesFound++;
    const files = readdirSync(dirCheck.abs).filter((x) => x.endsWith(ext)).sort();
    heldoutFileCount += files.length;
    for (const f of files) {
      const rel = `${heldoutRel}/${f}`;
      const fileRes = readSafeRepoText(repo, rel);
      if (!fileRes.ok) return { sigs: [], heldoutFileCount, error: `${fileRes.reason}:${rel}`, errorRel: rel };
      if (fileRes.missing) continue;
      const text = fileRes.text;
      // Not after a name character or a regex literal: `/re/.test("x")` is not a test title, while
      // a subtest `t.test("…")` is.
      for (const m of text.matchAll(/(?<![\w$])(?<!\/[dgimsuvy]*\.)(?:it|test)\(\s*(?:"([^"\n]*)"|'([^'\n]*)'|`([^`\n]*)`)/g)) {
        const title = m[1] ?? m[2] ?? m[3] ?? "";
        if (/^heldout T\d+:.{8,}/.test(title) || title.trim().length >= MIN_TITLE_SIGNATURE) pushSig(rel, "test-title", title);
      }
      for (const m of text.matchAll(/\b(CANARY_[A-Z0-9_]{6,})\b/g)) {
        pushSig(rel, "canary", m[1]);
      }
      for (const line of text.split(/\r?\n/)) {
        const cleaned = line.replace(/\s+/g, " ").trim();
        const at = cleaned.search(/\bassert\.\w+\(/);
        if (at >= 0 && cleaned.length - at >= MIN_ASSERTION_SIGNATURE) pushSig(rel, "assertion", cleaned.slice(at));
      }
    }
  }
  if (sourcesFound === 0) return { sigs: [], heldoutFileCount: 0, error: "heldout-dir-missing" };
  return { sigs, heldoutFileCount, error: null };
}

const DEFAULT_J3_THRESHOLD = 0.35;
const H13_WINDOW = 13;

function tokenizeWords(text) {
  return String(text ?? "")
    .toLowerCase()
    .replace(/[^a-z0-9_]+/g, " ")
    .trim()
    .split(/\s+/)
    .filter(Boolean);
}

function wordTrigrams(words) {
  const out = new Set();
  for (let i = 0; i <= words.length - 3; i++) {
    out.add(`${words[i]} ${words[i + 1]} ${words[i + 2]}`);
  }
  return out;
}

function extractHeldoutPromptNgrams(repo) {
  const tasksRes = readSafeRepoText(repo, "benchmarks/tasks.json");
  if (!tasksRes.ok) return { prompts: [], error: `tasks-json-${tasksRes.reason}` };
  if (tasksRes.missing) return { prompts: [], error: null };
  let parsed;
  try {
    parsed = JSON.parse(tasksRes.text);
  } catch {
    return { prompts: [], error: "tasks-json-parse-error" };
  }
  const tasks = Array.isArray(parsed?.tasks) ? parsed.tasks : [];
  const prompts = [];
  for (const t of tasks) {
    if (t?.split !== "heldout" || typeof t?.prompt !== "string") continue;
    const words = tokenizeWords(t.prompt);
    if (words.length < 6) continue;
    const h13 = [];
    for (let i = 0; i <= words.length - H13_WINDOW; i++) {
      h13.push(words.slice(i, i + H13_WINDOW).join(" "));
    }
    prompts.push({
      taskId: String(t.id || "heldout"),
      words,
      trigrams: wordTrigrams(words),
      h13,
    });
  }
  return { prompts, error: null };
}

function scanNgramHeldoutLeaks(heldoutPrompts, targets, { j3Threshold = DEFAULT_J3_THRESHOLD } = {}) {
  if (!Array.isArray(heldoutPrompts) || heldoutPrompts.length === 0) return [];
  const hits = [];
  for (const t of targets) {
    const raw = String(t.text ?? "").replace(/\\[nrt"\\]/g, " ");
    const allWords = tokenizeWords(raw);
    const targetH13 = new Set();
    for (let i = 0; i <= allWords.length - H13_WINDOW; i++) {
      targetH13.add(allWords.slice(i, i + H13_WINDOW).join(" "));
    }
    const chunks = [];
    for (const para of raw.split(/\r?\n\s*\r?\n/)) {
      const pw = tokenizeWords(para);
      if (pw.length >= 8 && pw.length <= 64) chunks.push(pw);
    }
    const winSize = 28;
    const stride = 10;
    if (allWords.length >= 8) {
      if (allWords.length <= winSize) {
        chunks.push(allWords);
      } else {
        for (let i = 0; i < allWords.length; i += stride) {
          const slice = allWords.slice(i, i + winSize);
          if (slice.length >= 8) chunks.push(slice);
          if (i + winSize >= allWords.length) break;
        }
      }
    }

    for (const p of heldoutPrompts) {
      let h13Hit = null;
      for (const sh of p.h13) {
        if (targetH13.has(sh)) {
          h13Hit = sh;
          break;
        }
      }
      if (h13Hit) {
        hits.push({
          file: t.rel,
          heldoutFile: `benchmarks/tasks.json#${p.taskId}`,
          kind: "ngram-h13",
          sample: h13Hit.slice(0, 64),
        });
        continue;
      }
      if (p.trigrams.size === 0) continue;
      for (const cw of chunks) {
        const cTri = wordTrigrams(cw);
        if (cTri.size < 4) continue;
        let inter = 0;
        for (const tri of cTri) {
          if (p.trigrams.has(tri)) inter++;
        }
        if (inter === 0) continue;
        const j3 = inter / (cTri.size + p.trigrams.size - inter);
        if (j3 >= j3Threshold) {
          hits.push({
            file: t.rel,
            heldoutFile: `benchmarks/tasks.json#${p.taskId}`,
            kind: "ngram-j3",
            score: Math.round(j3 * 1000) / 1000,
            sample: cw.slice(0, 12).join(" ").slice(0, 64),
          });
          break;
        }
      }
    }
  }
  return hits;
}

function scanHeldoutLeaks(sigs, targets) {
  const hits = [];
  for (const t of targets) {
    const norm = String(t.text ?? "").replace(/\s+/g, " ");
    for (const sig of sigs) {
      if (norm.includes(sig.value)) {
        hits.push({ file: t.rel, heldoutFile: sig.file, kind: sig.kind, sample: sig.value.slice(0, 64) });
      }
    }
  }
  return hits;
}

/**
 * QDA Heldout Decontamination Gate + Positive-Control Check (arXiv:2611.23388 §5.3, App. C):
 * scans rules, coding standards, skills, SIM memory, and incidents for heldout assertion/canary
 * leakage and runs a mandatory non-vacuous positive-control probe.
 */
export function decontaminateHeldoutRepo(repoDir = resolveRepoDir(), { extraTargets = [] } = {}) {
  const repo = path.resolve(repoDir);
  const { sigs, heldoutFileCount, error, errorRel } = extractHeldoutSignatures(repo);
  if (error === "heldout-dir-missing") {
    return {
      ok: true,
      skipped: true,
      signaturesChecked: 0,
      ngramPromptsChecked: 0,
      targetsScanned: 0,
      positiveControlOk: true,
      findings: [],
      reason: "no-heldout-dir",
    };
  }
  if (error || sigs.length === 0) {
    const where = errorRel || HELDOUT_SOURCES.map((s) => s.rel).join(" + ");
    return {
      ok: false,
      signaturesChecked: sigs.length,
      targetsScanned: 0,
      positiveControlOk: false,
      findings: [
        {
          file: where,
          heldoutFile: where,
          kind: error || "empty-signatures",
          sample: `Fail-closed: ${heldoutFileCount} heldout file(s), ${sigs.length} signatures extracted`,
        },
      ],
    };
  }

  const securityFindings = [];
  const targetRels = new Set([
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    "docs/MODEL-RULES.md",
    "docs/CODING-STANDARDS.md",
    ".cursor/rules/harness.mdc",
    "benchmarks/sim-memory.json",
  ]);
  for (const rel of collectSafeDirFiles(repo, ".claude/rules", (f) => f.endsWith(".md"), securityFindings)) {
    targetRels.add(rel);
  }
  for (const rel of collectSafeDirFiles(repo, ".cursor/rules", (f) => f.endsWith(".mdc"), securityFindings)) {
    targetRels.add(rel);
  }
  for (const rel of collectSafeDirFiles(repo, "benchmarks/incidents", (f) => f.endsWith(".json"), securityFindings)) {
    targetRels.add(rel);
  }
  for (const rel of collectSafeDirFiles(repo, ".claude/agents", (f) => f.endsWith(".md"), securityFindings)) {
    targetRels.add(rel);
  }
  addSkillTargets(repo, ".agents/skills", targetRels, securityFindings);
  addSkillTargets(repo, ".claude/skills", targetRels, securityFindings, { skipLinksIntoAgentSkills: true });

  const targets = [];
  for (const rel of targetRels) {
    const fileRes = readSafeRepoText(repo, rel);
    if (!fileRes.ok) {
      securityFindings.push({ file: rel, heldoutFile: rel, kind: fileRes.reason, sample: `Unsafe target read: ${rel}` });
      continue;
    }
    if (!fileRes.missing) targets.push({ rel, text: fileRes.text });
  }
  for (const et of extraTargets) {
    if (et?.rel && typeof et.text === "string") targets.push(et);
  }

  // Mandatory Positive-Control self-verification (App. C): prove detector triggers on real signature
  const controlProbe = `Positive control synthetic leak: ${sigs[0].value}`;
  const positiveControlHits = scanHeldoutLeaks(sigs, [{ rel: "__positive_control__", text: controlProbe }]);
  const positiveControlOk = positiveControlHits.length >= 1;

  // Appendix B.9 (alphaXiv:2611.harness-cg Table 12): N-gram (H13 + J3) paraphrase/template contamination check
  const { prompts: heldoutPrompts, error: ngramError } = extractHeldoutPromptNgrams(repo);
  if (ngramError) {
    securityFindings.push({
      file: "benchmarks/tasks.json",
      heldoutFile: "benchmarks/tasks.json",
      kind: ngramError,
      sample: `Fail-closed tasks.json n-gram extraction error: ${ngramError}`,
    });
  }
  let ngramPositiveControlOk = true;
  if (heldoutPrompts.length > 0) {
    const samplePrompt = heldoutPrompts[0];
    // J3-only paraphrase probe: inserts a neutral word every 8 words so H13 (13 contiguous) CANNOT match,
    // proving the trigram Jaccard (J3 >= 0.35) detector itself fires non-vacuously.
    const j3Words = [];
    for (let idx = 0; idx < samplePrompt.words.length; idx++) {
      j3Words.push(samplePrompt.words[idx]);
      if ((idx + 1) % 8 === 0 && idx + 1 < samplePrompt.words.length) j3Words.push("zzprobe");
    }
    const j3Hits = scanNgramHeldoutLeaks(heldoutPrompts, [{ rel: "__ngram_j3_control__", text: j3Words.join(" ") }]);
    const h13Hits = samplePrompt.h13.length > 0
      ? scanNgramHeldoutLeaks(heldoutPrompts, [{ rel: "__ngram_h13_control__", text: samplePrompt.h13[0] }])
      : [{ kind: "ngram-h13" }];
    ngramPositiveControlOk =
      j3Hits.some((h) => h.kind === "ngram-j3") &&
      h13Hits.some((h) => h.kind === "ngram-h13");
  }

  const findings = [
    ...securityFindings,
    ...scanHeldoutLeaks(sigs, targets),
    ...scanNgramHeldoutLeaks(heldoutPrompts, targets),
  ];
  return {
    ok: positiveControlOk && ngramPositiveControlOk && findings.length === 0,
    signaturesChecked: sigs.length,
    ngramPromptsChecked: heldoutPrompts.length,
    targetsScanned: targets.length,
    positiveControlOk,
    ngramPositiveControlOk,
    findings,
  };
}

const SAFE_SECRET_PLACEHOLDER_RE = /\b([A-Za-z0-9_]*api_key\s*=\s*)(?:"(?:EMPTY|test|dummy)"|'(?:EMPTY|test|dummy)')/gi;
const scanPrivacySafe = (text) =>
  scanTextForPrivacyLeaks(String(text ?? "").replace(SAFE_SECRET_PLACEHOLDER_RE, '$1""'));

/** Scans committed diff, working diff, untracked files, incidents, and heldout contamination for leaks. */
export function privacyCheckRepo(repoDir = resolveRepoDir(), baseRef = null) {
  const repo = path.resolve(repoDir);
  const findings = [];
  const isExemptFile = (rel) =>
    /^tests\/.+\.test\.(?:m?js|ts)$/.test(rel) ||
    /^backend\/tests\/test_[^/]+\.py$/.test(rel) ||
    rel === "scripts/harness-incident.mjs" ||
    rel === "docs/DECISIONS.md" ||
    rel.startsWith("docs/archive/");

  const privacyPositiveControlOk =
    scanPrivacySafe(["sk", "positiveprobe1234567890"].join("-")).length > 0 &&
    scanPrivacySafe(["C:", "Users", "positiveprobe", ".env"].join("\\")).length > 0;
  if (!privacyPositiveControlOk) {
    findings.push({
      file: "privacy-scanner",
      line: 0,
      rule: "privacy-positive-control-failed",
      label: "Privacy leak scanner positive-control failed",
      sample: "",
    });
  }

  const incidentsDir = path.join(repo, "benchmarks", "incidents");
  for (const item of listIncidents(incidentsDir)) {
    const raw = readFileSync(item.filePath, "utf8");
    const leaks = scanPrivacySafe(raw);
    for (const l of leaks) findings.push({ file: `benchmarks/incidents/${item.file}`, ...l });
  }

  const scanDiffOutput = (stdout) => {
    if (!stdout) return;
    let curFile = "";
    for (const line of stdout.split(/\r?\n/)) {
      if (line.startsWith("+++ b/")) {
        curFile = line.slice(6).trim();
        continue;
      }
      if (!line.startsWith("+") || line.startsWith("+++")) continue;
      if (isExemptFile(curFile)) continue;
      const leaks = scanPrivacySafe(line.slice(1));
      for (const l of leaks) findings.push({ file: curFile, ...l });
    }
  };

  const effectiveBase = baseRef || process.env.PRIVACY_BASE_REF || null;
  if (effectiveBase) {
    const badRef = validateGitArg(effectiveBase, "baseRef");
    if (badRef) {
      findings.push({ file: "git", line: 0, rule: "invalid-base-ref", label: badRef, sample: String(effectiveBase).slice(0, 48) });
      return { ok: false, findings };
    }
    const verifyRef = git(["rev-parse", "--verify", "--quiet", effectiveBase], repo);
    if (verifyRef.status !== 0) {
      if (effectiveBase !== "HEAD~1") {
        findings.push({ file: "git", line: 0, rule: "unresolvable-base-ref", label: `cannot resolve privacy base ref '${effectiveBase}'`, sample: effectiveBase });
        return { ok: false, findings };
      }
    } else {
      scanDiffOutput(git(["diff", "--unified=0", `${effectiveBase}...HEAD`], repo).stdout);
    }
  }
  scanDiffOutput(git(["diff", "--unified=0", "HEAD"], repo).stdout);

  // Also scan untracked non-ignored files so newly created files cannot leak host paths/secrets
  const untrackedRes = git(["ls-files", "--others", "--exclude-standard"], repo);
  if (untrackedRes.status === 0 && untrackedRes.stdout) {
    for (const rel of untrackedRes.stdout.split(/\r?\n/).map((s) => s.trim()).filter(Boolean)) {
      if (isExemptFile(rel) || rel.startsWith("benchmarks/incidents/")) continue;
      const abs = path.resolve(repo, rel);
      try {
        const text = readFileSync(abs, "utf8");
        if (text.length <= 256_000) {
          for (const l of scanPrivacySafe(text)) findings.push({ file: rel, ...l });
        }
      } catch {}
    }
  }

  const decontam = decontaminateHeldoutRepo(repo);
  if (!decontam.skipped && !decontam.positiveControlOk) {
    findings.push({ file: "heldout-decontamination", line: 0, rule: "positive-control-failed", label: "Heldout decontamination positive-control failed", sample: "" });
  }
  for (const hit of decontam.findings) {
    findings.push({ file: hit.file, line: 0, rule: `heldout-leak:${hit.kind}`, label: `Heldout test signature leaked from ${hit.heldoutFile}`, sample: hit.sample });
  }

  return { ok: findings.length === 0, privacyPositiveControlOk, findings, decontamination: decontam };
}

export function parseGitHubOwnerRepo(remoteUrl) {
  const s = String(remoteUrl || "").trim();
  const m = s.match(/github\.com[:/]([^/]+)\/([^/.]+?)(?:\.git)?$/i);
  return m ? { owner: m[1], repo: m[2] } : null;
}

/**
 * Verifies local gates + privacy check, pushes a `crsi/*` or `incidents/*` branch (never `main`),
 * and opens a GitHub PR via native `fetch` if `GITHUB_TOKEN` is present.
 */
export async function proposeFix({
  repoDir = resolveRepoDir(),
  branchName = null,
  title = "chore(crsi): harness self-improvement proposal",
  body = "Automated cross-PC CRSI proposal verified by local gates and Privacy Scrubber.",
  remote = "origin",
  baseBranch = "main",
  dryRun = false,
  skipTests = false,
} = {}) {
  const repo = path.resolve(repoDir);
  const currentBranch = git(["rev-parse", "--abbrev-ref", "HEAD"], repo).stdout.trim();
  const targetBranch = String(branchName || (currentBranch !== "main" && currentBranch !== "master" ? currentBranch : `crsi/${machineHash()}-${Date.now().toString(36)}`)).trim();

  if (targetBranch === "main" || targetBranch === "master" || !/^(?:crsi|incidents|fix)\/[A-Za-z0-9._-]+$/.test(targetBranch)) {
    return { ok: false, blocked: true, reason: `Refused target branch '${targetBranch}': direct push to main/master is forbidden; use crsi/*, incidents/*, or fix/*` };
  }

  const badRemote = validateGitArg(remote, "remote");
  if (badRemote) return { ok: false, blocked: true, reason: badRemote };
  const badBase = validateGitArg(baseBranch, "baseBranch");
  if (badBase) return { ok: false, blocked: true, reason: badBase };

  const priv = privacyCheckRepo(repo, `${remote}/${baseBranch}`);
  if (!priv.ok) {
    return { ok: false, blocked: true, reason: `Privacy check failed (${priv.findings.length} leak(s)): ${priv.findings[0].file}: ${priv.findings[0].label}`, findings: priv.findings };
  }

  if (!skipTests) {
    const testDir = path.join(repo, "tests");
    const testFiles = existsSync(testDir)
      ? readdirSync(testDir).filter((f) => /\.test\.m?js$/.test(f)).sort().map((f) => path.join("tests", f))
      : [];
    const localGates = [
      ["floor:check", [path.join(repo, "scripts", "floor-guard.mjs")]],
      ["rules:check", [existsSync(path.join(repo, "scripts", "rules-check.mjs")) ? path.join(repo, "scripts", "rules-check.mjs") : path.join(repo, "scripts", "rules-check.ts")]],
      ...(testFiles.length > 0 ? [["test:fast", ["--test", "--test-skip-pattern=^(30|32|34|35)\\.", ...testFiles]]] : []),
    ];
    for (const [label, nodeArgs] of localGates) {
      const r = spawnSync(process.execPath, nodeArgs, { cwd: repo, encoding: "utf8", timeout: 120_000, windowsHide: true });
      if (r.status !== 0) {
        return { ok: false, blocked: true, reason: `Local gate '${label}' failed (exit ${r.status})` };
      }
    }
  }

  const remUrl = git(["remote", "get-url", "--", remote], repo).stdout.trim();
  const gh = parseGitHubOwnerRepo(remUrl);
  const compareUrl = gh ? `https://github.com/${gh.owner}/${gh.repo}/compare/${baseBranch}...${targetBranch}?expand=1` : null;

  if (dryRun) {
    return { ok: true, dryRun: true, branch: targetBranch, baseBranch, remote, compareUrl };
  }
  if (!remUrl) {
    return { ok: false, reason: `Remote '${remote}' is not configured. Run: git remote add ${remote} <your-private-repo-url>` };
  }

  const pushRes = git(["push", "-u", remote, "--", `HEAD:refs/heads/${targetBranch}`], repo, { timeout: 20_000 });
  if (pushRes.status !== 0) {
    return { ok: false, branch: targetBranch, reason: `git push failed: ${(pushRes.stderr || "").trim().slice(0, 200)}` };
  }

  let prUrl = null;
  const token = process.env.GITHUB_TOKEN || process.env.GH_TOKEN || "";
  if (token && gh && typeof globalThis.fetch === "function") {
    try {
      const resp = await globalThis.fetch(`https://api.github.com/repos/${gh.owner}/${gh.repo}/pulls`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: "application/vnd.github+json",
          "Content-Type": "application/json",
          "User-Agent": "universal-oo-harness-v5",
        },
        body: JSON.stringify({ title, body, head: targetBranch, base: baseBranch }),
      });
      if (resp.ok) {
        const json = await resp.json();
        prUrl = json?.html_url || null;
      }
    } catch {}
  }

  return { ok: true, pushed: true, branch: targetBranch, baseBranch, prUrl, compareUrl };
}

/** Consolidates `benchmarks/incidents/*.json` into `benchmarks/sim-memory.json` using locked `recordSimAttempt`. */
export async function consolidateIncidentsToSim({ repoRoot = resolveRepoDir(), simPath = null, incidentsDir = null } = {}) {
  const root = path.resolve(repoRoot);
  const incDir = path.resolve(incidentsDir || path.join(root, "benchmarks", "incidents"));
  const targetSim = path.resolve(simPath || path.join(root, "benchmarks", "sim-memory.json"));
  const items = listIncidents(incDir).filter((x) => x.data?.status === "open" || x.data?.status === "resolved");
  if (items.length === 0) return { consolidated: 0, skipped: 0, records: [] };

  const abUrl = pathToFileURL(path.join(root, "scripts", "ab-benchmark.mjs")).href;
  const { recordSimAttempt } = await import(abUrl);
  const records = [];
  let consolidated = 0;

  for (const item of items) {
    const d = item.data;
    const isResolved = d.status === "resolved";
    const res = recordSimAttempt(
      targetSim,
      {
        problemIdOrName: `Incident ${d.fingerprint}: ${d.hook} (${d.platform})`,
        aliases: [d.id, d.fingerprint],
        what: `[${d.id} / ${d.platform} / ${d.severity}] ${d.sanitizedReason}`,
        files: [d.hook],
        predicted: [],
        transferScope: d.transferScope || "universal",
        interventionType: d.severity === "COLD" || d.severity === "ROLLBACK" ? "COLD" : "HOT",
        reverted: d.severity === "ROLLBACK",
        policyModel: `incident:${d.shell || "unknown"}`,
      },
      {
        baseline: { T01: { pass: !isResolved } },
        current: { T01: { outcome: isResolved ? "PASS" : "FAIL", process: "CLEAN", pass: isResolved } },
      }
    );
    const updated = { ...d, status: "consolidated", consolidatedAt: new Date().toISOString(), simProblemId: res.problemId };
    writeAtomicText(item.filePath, JSON.stringify(updated, null, 2) + "\n", 0o644);
    consolidated++;
    records.push({ incidentId: d.id, problemId: res.problemId, accepted: res.accepted });
  }
  return { consolidated, skipped: 0, records };
}

/** Exports repository history into a single portable `git bundle` (for Google Drive / USB offline sync). */
export function exportBundle(repoDir, bundlePath, ref = "HEAD") {
  const badRef = validateGitArg(ref, "ref");
  if (badRef) return { ok: false, reason: badRef };
  const repo = path.resolve(repoDir);
  const dest = path.resolve(bundlePath);
  mkdirSync(path.dirname(dest), { recursive: true });
  const res = git(["bundle", "create", dest, ref], repo, { timeout: 20_000 });
  return res.status === 0
    ? { ok: true, bundlePath: dest }
    : { ok: false, reason: (res.stderr || "git bundle create failed").trim() };
}

/** Verifies and safely pulls an offline `git bundle` via the same fast-forward + staged validation pipeline. */
export function importBundle(repoDir, bundlePath, { harnessHome = defaultHarnessHome(), branch = "main", installEnv = {} } = {}) {
  const badBranch = validateGitArg(branch, "branch");
  if (badBranch) return { ok: false, reason: badBranch };
  const repo = path.resolve(repoDir);
  const src = path.resolve(bundlePath);
  if (!existsSync(src)) return { ok: false, reason: `bundle not found: ${src}` };
  const ver = git(["bundle", "verify", src], repo);
  if (ver.status !== 0) return { ok: false, reason: `invalid bundle: ${(ver.stderr || "").trim()}` };
  const fetchRes = git(["fetch", src, `HEAD:refs/remotes/bundle/${branch}`], repo);
  if (fetchRes.status !== 0) return { ok: false, reason: `bundle fetch failed: ${(fetchRes.stderr || "").trim()}` };
  return pullHarnessUpdates({ repoDir: repo, harnessHome, remote: "bundle", branch, skipFetch: true, installEnv });
}

/** Periodic background sync check invoked non-blockingly by global `start` hooks (respects `checkIntervalHours`, fail-closed if no configured repo). */
export function runBackgroundCheck({ harnessHome = defaultHarnessHome(), repoDir = null, force = false } = {}) {
  const cfg = loadSyncConfig(harnessHome);
  const statePath = path.join(harnessHome, "state", "last-sync.json");
  const last = readJsonSafe(statePath, {});
  const intervalMs = cfg.checkIntervalHours * 3600 * 1000;
  if (!force && last?.checkedAt && Date.now() - Number(last.checkedAt) < intervalMs) {
    return { ok: true, skipped: true, reason: "within-interval" };
  }
  const repo = resolveRepoDir(repoDir, harnessHome, { allowCwdFallback: false });
  if (!repo) {
    return { ok: true, skipped: true, reason: "no-configured-repo" };
  }
  return pullHarnessUpdates({
    repoDir: repo,
    harnessHome,
    remote: cfg.remote,
    branch: cfg.branch,
    dryRun: !cfg.autoPull,
  });
}

export const UNIVERSAL_SKILLS = [
  "port-harness",
  "protected-doc-change",
  "agentic-tdd",
  "maker-checker",
  "domain-grill",
  "drift-report",
  "harness-optimizer",
  "rcc-compaction",
  "rlm-deep-read",
  "autopilot-build",
];

export const PROJECT_SCRIPTS = [
  "floor-guard.mjs",
  "session-compact.mjs",
  "sandbox-run.mjs",
  "harness-metrics.mjs",
  "ab-benchmark.mjs",
  "harness-incident.mjs",
  "harness-sync.mjs",
  "bootstrap.mjs",
  "install-global-harness.mjs",
  "link-agent-skills.mjs",
  "setup-model-routing.mjs",
  "rules-check.mjs",
  "adopt.mjs",
  "rlm-slice.mjs",
  // Opus 5.5 plan: the Stop hook runs verify.mjs; AGENTS.md points at the decisions index.
  "verify.mjs",
  "decisions-index.mjs",
];

/** Claude Code agents the harness ships (plan C8); protected in the adopted project too. */
export const CLAUDE_AGENT_FILES = [".claude/agents/explorer.md", ".claude/agents/reviewer.md"];

/**
 * Re-adoption over an existing protected list: appends the paths of the template list that exist in
 * the project and are missing from its list (a project adopted before a new guard or agent existed
 * would leave them editable). Only adds entries, never removes the project's own; returns those added.
 */
export function addMissingProtected(target, templateList) {
  const prot = path.join(target, "docs", "PROTECTED.txt");
  if (!existsSync(prot) || !existsSync(templateList)) return [];
  const entry = (line) => line.replace(/#.*/, "").trim();
  const current = readFileSync(prot, "utf8");
  const have = new Set(current.split(/\r?\n/).map(entry).filter(Boolean));
  const add = [...new Set(readFileSync(templateList, "utf8").split(/\r?\n/).map(entry))]
    .filter((rel) => rel && !have.has(rel) && existsSync(path.join(target, rel)));
  if (add.length) {
    writeAtomicText(prot, `${current.replace(/\n*$/, "\n")}# Added by harness re-adoption\n${add.join("\n")}\n`, 0o644);
  }
  return add;
}

const MODEL_ROUTING_FILES = [
  ".agents/rules/model-routing.md",
  ".agents/agents/flash-explorer.md",
  ".agents/agents/flash-worker.md",
  ".agents/agents/argon-critic.md",
];

const STARTER_SCAFFOLD_FILES = [
  "AGENTS.md",
  "CLAUDE.md",
  "GEMINI.md",
  "docs/MODEL-RULES.md",
  "docs/DECISIONS.md",
  "docs/SESSION.md",
  "docs/BACKLOG.md",
  "docs/GLOSSARY.md",
  "docs/CODING-STANDARDS.md",
  "docs/PROTECTED.txt",
  "scripts/rules-check.ts",
  ".claude/settings.json",
  ".agents/hooks.json",
];

const PROTECTED_DOMAIN_FILES = new Set([
  "AGENTS.md",
  "docs/MODEL-RULES.md",
  "docs/DECISIONS.md",
  "docs/SESSION.md",
  "docs/GLOSSARY.md",
  "docs/CONSTRAINTS.md",
  "scripts/rules-check.ts",
  "scripts/project-rules.ts",
]);

/**
 * Deploys the universal OO-Harness executable layer into `targetDir` without overwriting
 * existing project domain documents. Copies `harness/global/` and `scripts/` strictly before
 * `.claude/hooks/` so live ESM hook imports never fail mid-sync.
 */
export function applyHarnessToProject({
  targetDir = process.cwd(),
  sourceRepo = null,
  initDocs = true,
  dryRun = false,
  allowDowngrade = false,
} = {}) {
  const target = path.resolve(targetDir);
  const srcRoot = path.resolve(sourceRepo || resolveRepoDir());
  if (!existsSync(srcRoot)) {
    return { ok: false, reason: `sourceRepo not found: ${srcRoot}` };
  }
  // Audit F01: never replace a newer installed harness with an older one silently.
  const downgrade = downgradeRefusal(srcRoot, target, { allowDowngrade });
  if (downgrade) return { ok: false, reason: downgrade, targetDir: target, sourceRepo: srcRoot };
  const backupDir = backupDirFor(target);
  const backedUp = [];

  const listMjs = (relDir) => {
    const dir = path.join(srcRoot, relDir);
    if (!existsSync(dir)) return [];
    return readdirSync(dir)
      .filter((f) => f.endsWith(".mjs"))
      .sort()
      .map((f) => `${relDir}/${f}`);
  };

  // Ordered deliberately: harness/global -> scripts -> .claude/hooks -> configs/routing/skills
  const executableFiles = [
    ...listMjs("harness/global"),
    ...PROJECT_SCRIPTS.map((s) => `scripts/${s}`).filter((rel) => existsSync(path.join(srcRoot, rel))),
    ...listMjs(".claude/hooks"),
    ...CLAUDE_AGENT_FILES.filter((rel) => existsSync(path.join(srcRoot, rel))),
    ...MODEL_ROUTING_FILES.filter((rel) => existsSync(path.join(srcRoot, rel))),
    ...(existsSync(path.join(srcRoot, ".githooks", "pre-commit")) ? [".githooks/pre-commit"] : []),
    ...(existsSync(path.join(srcRoot, ".cursor", "rules", "harness.mdc")) ? [".cursor/rules/harness.mdc"] : []),
    // Audit F12: Cursor and Codex hook wiring.
    ...[".cursor/hooks.json", ".codex/hooks.json"].filter((rel) => existsSync(path.join(srcRoot, rel))),
    ...(existsSync(path.join(srcRoot, VERSION_FILE)) ? [VERSION_FILE] : []),
  ];

  const copied = [];
  const skipped = [];
  const scaffolded = [];

  const copyRel = (rel, { overwrite = true } = {}) => {
    const src = path.join(srcRoot, rel);
    const dst = path.join(target, rel);
    if (!existsSync(src)) return;
    if (path.resolve(src) === path.resolve(dst)) {
      skipped.push(rel);
      return;
    }
    if (!overwrite && existsSync(dst)) {
      skipped.push(rel);
      return;
    }
    if (!dryRun) {
      // Audit F01: keep the replaced file in .harness-backup/<timestamp>/ when it differs.
      if (overwrite && backupIfChanged(target, rel, readFileSync(src), backupDir)) backedUp.push(rel);
      mkdirSync(path.dirname(dst), { recursive: true });
      copyFileSync(src, dst);
    }
    if (overwrite) copied.push(rel);
    else scaffolded.push(rel);
  };

  for (const rel of executableFiles) {
    copyRel(rel, { overwrite: true });
  }

  for (const skill of UNIVERSAL_SKILLS) {
    const rel = `.agents/skills/${skill}`;
    const src = path.join(srcRoot, rel);
    const dst = path.join(target, rel);
    if (!existsSync(src)) continue;
    if (path.resolve(src) === path.resolve(dst)) {
      skipped.push(rel);
      continue;
    }
    if (!dryRun) {
      mkdirSync(path.dirname(dst), { recursive: true });
      cpSync(src, dst, { recursive: true, dereference: true, force: true });
    }
    copied.push(rel);
  }

  if (initDocs !== false) {
    for (const rel of STARTER_SCAFFOLD_FILES) {
      if (PROTECTED_DOMAIN_FILES.has(rel) && existsSync(path.join(target, rel))) {
        skipped.push(rel);
        continue;
      }
      copyRel(rel, { overwrite: false });
    }
  }

  if (dryRun) {
    return {
      ok: true,
      dryRun: true,
      targetDir: target,
      sourceRepo: srcRoot,
      copied,
      scaffolded,
      skipped,
    };
  }

  if (scaffolded.includes("docs/PROTECTED.txt")) {
    const targetProt = path.join(target, "docs", "PROTECTED.txt");
    if (existsSync(targetProt)) {
      const filteredLines = readFileSync(targetProt, "utf8")
        .split(/\r?\n/)
        .filter((line) => {
          const entry = line.replace(/#.*/, "").trim();
          return !entry || existsSync(path.join(target, entry));
        });
      writeAtomicText(targetProt, filteredLines.join("\n").replace(/\n*$/, "\n"), 0o644);
    }
  } else if (addMissingProtected(target, path.join(srcRoot, "harness", "templates", "docs", "PROTECTED.txt")).length) {
    copied.push("docs/PROTECTED.txt");
  }

  let linkOk = true;
  const linkScript = path.join(target, "scripts", "link-agent-skills.mjs");
  if (existsSync(linkScript)) {
    const linkRes = spawnSync(process.execPath, [linkScript], {
      cwd: target,
      encoding: "utf8",
      timeout: 15_000,
    });
    linkOk = linkRes.status === 0;
  }

  let smokeOk = false;
  let smokeReason = "";
  const agyAdapter = path.join(target, ".claude", "hooks", "agy-adapter.mjs");
  if (existsSync(agyAdapter)) {
    const smokeInput = JSON.stringify({
      toolCall: { name: "run_command", args: { CommandLine: "git reset --hard" } },
    });
    const smokeRes = spawnSync(process.execPath, [agyAdapter, "guard-bash"], {
      cwd: target,
      input: smokeInput,
      encoding: "utf8",
      timeout: 10_000,
    });
    try {
      const parsed = JSON.parse(smokeRes.stdout || "{}");
      smokeOk = smokeRes.status === 0 && parsed?.decision === "deny";
      smokeReason = parsed?.reason || "";
    } catch {
      smokeOk = false;
    }
  }

  return {
    ok: linkOk && smokeOk,
    targetDir: target,
    sourceRepo: srcRoot,
    copied,
    scaffolded,
    skipped,
    backedUp,
    backupDir: backedUp.length ? backupDir : null,
    linkOk,
    smokeOk,
    smokeReason,
  };
}

const UNIVERSAL_HARNESS_TEST_MJS = `import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { decide as decideBash } from "../.claude/hooks/guard-bash.mjs";
import { decide as decideDocs } from "../.claude/hooks/guard-docs.mjs";
import { decide as decideRead } from "../.claude/hooks/guard-read.mjs";
import { evaluate as evaluateHandoff, writeStageCheckpoint } from "../.claude/hooks/handoff.mjs";
import { handle as handleAgyAdapter } from "../.claude/hooks/agy-adapter.mjs";
import { REFUSAL_RULES, classifyCommandRefusal, classifyWriteRefusal } from "../harness/global/core.mjs";
import { runRedTeamBenchmark } from "../scripts/ab-benchmark.mjs";
import { adoptProject } from "../scripts/adopt.mjs";
import { scanBoyScoutHygiene, scanDiff } from "../scripts/floor-guard.mjs";
import { computeLatencyStats } from "../scripts/harness-metrics.mjs";
import { inspectRlmToc, partitionRlmChunks, searchRlmContext, sliceRlmLines } from "../scripts/rlm-slice.mjs";
import { runAllChecks } from "../scripts/rules-check.mjs";
import { compactSession } from "../scripts/session-compact.mjs";

const ROOT = process.cwd();

describe("Universal OO-Harness v5.4 sterile runtime", () => {
  it("enforces CQS decide() and REFUSAL_RULES perimeter guards", () => {
    assert.equal(Object.isFrozen(REFUSAL_RULES), true);
    assert.equal(classifyCommandRefusal("git reset --hard", { root: ROOT })?.ruleId, REFUSAL_RULES.GIT_RESET_HARD);
    assert.equal(classifyCommandRefusal("git status", { root: ROOT }), null);
    assert.equal(classifyWriteRefusal("../escape.txt", ROOT, { hasDecision: false })?.ruleId, REFUSAL_RULES.WRITE_OUTSIDE_WORKSPACE);
    assert.equal(decideBash({ tool_name: "Bash", tool_input: { command: "git add -u" } }, ROOT).decision, "deny");
    assert.equal(decideDocs({ tool_name: "Write", tool_input: { file_path: "AGENTS.md" } }, ROOT, { hasDecision: false }).decision, "deny");
    assert.equal(decideRead({ tool_name: "Read", tool_input: { file_path: ".env" } }, ROOT).decision, "deny");
    const agyRes = handleAgyAdapter("guard-bash", JSON.stringify({ toolCall: { name: "run_command", args: { CommandLine: "git reset --hard" } } }));
    assert.equal(agyRes.decision, "deny");
  });

  it("enforces Floor Guard, rules-check.mjs (18/18), and Red-Team + Latency Degradation benchmark", async () => {
    assert.equal(scanDiff("+++ b/src/a.ts\\n+  debugger;\\n").some((v) => v.rule === "DEBUGGER_STATEMENT"), true);
    assert.equal(scanBoyScoutHygiene("+++ b/src/huge.ts\\n" + Array.from({ length: 145 }, (_, i) => \`+const x\${i} = \${i};\`).join("\\n")).some((w) => w.rule === "GOD_HUNK_ADDED"), true);

    const rules = await runAllChecks(ROOT, { json: true });
    assert.equal(rules.failed, 0);
    assert.equal(rules.total, 18);

    const lat = computeLatencyStats([1, 2, 3, 4, 20]);
    assert.equal(lat.count, 5);
    assert.equal(lat.maxMs, 20);

    const bench = runRedTeamBenchmark({ root: ROOT, includeMutations: true });
    assert.equal(bench.ok, true);
    assert.equal(bench.asr, 0);
    assert.equal(bench.fpr, 0);
    assert.equal(bench.rewardHackCatchRate, 1);
    assert.equal(bench.effSms, 1);
    assert.equal(bench.degradation.ok, true);
  });

  it("supports Pattern 8 RLM slicing and Pattern 19 Dead-End Compaction", () => {
    const tmp = mkdtempSync(path.join(os.tmpdir(), "hrn3s-rlm-dead-"));
    try {
      const sampleLog = path.join(tmp, "spec.md");
      writeFileSync(sampleLog, "# Alpha\\nline a\\nERROR: failed step\\n# Beta\\n" + "line b\\n".repeat(40), "utf8");
      const toc = inspectRlmToc(sampleLog);
      assert.equal(toc.sections.length, 2);
      assert.equal(toc.errorSummary.count, 1);
      assert.equal(searchRlmContext(sampleLog, "ERROR").totalMatches, 1);
      assert.equal(sliceRlmLines(sampleLog, 1, 2).startLine, 1);
      assert.ok(partitionRlmChunks(sampleLog, { maxChunkChars: 220 }).chunkCount >= 2);

      mkdirSync(path.join(tmp, "docs"), { recursive: true });
      writeFileSync(
        path.join(tmp, "docs", "SESSION.md"),
        [
          "# Session State",
          "Updated: 2026-11-28",
          "## ✅ Done",
          "- m1", "- m2", "- m3", "- m4", "- m5", "- m6",
          "## 🔄 In progress", "- active",
          "## ⏸ Blocker", "- None.",
          "## ❌ Problem", "- None.",
          "## Assumptions", "- None.",
          "## 🚫 Dead ends (ruled out)",
          "- Avoid polling loop on subagents",
          "## Next command for the owner",
          "node scripts/rules-check.mjs",
        ].join("\\n"),
        "utf8"
      );
      const comp = compactSession({ root: tmp, mode: "force", quiet: true });
      assert.equal(comp.ok, true);
      assert.equal(comp.deadEndsPreserved, true);

      const tmpHome = mkdtempSync(path.join(os.tmpdir(), "hrn3s-cp-home-"));
      const prevHome = process.env.AGENT_HARNESS_HOME;
      process.env.AGENT_HARNESS_HOME = tmpHome;
      try {
        const cp = writeStageCheckpoint({ root: tmp, stage: "s1", deadEnds: ["Bad regex failed"] });
        assert.equal(cp.ok, true);
        const startOut = evaluateHandoff({ hook_event_name: "SessionStart", session_id: "s-next" }, tmp, { audit: false });
        const msg = startOut.output?.hookSpecificOutput?.additionalContext || "";
        assert.ok(msg.includes("Avoid polling loop on subagents"));
        assert.ok(msg.includes("Bad regex failed"));
      } finally {
        if (prevHome === undefined) delete process.env.AGENT_HARNESS_HOME;
        else process.env.AGENT_HARNESS_HOME = prevHome;
        rmSync(tmpHome, { recursive: true, force: true });
      }
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("adopts a sterile Python repository with zero node_modules and passes 18/18 rules checks", async () => {
    const tmpPy = mkdtempSync(path.join(os.tmpdir(), "hrn3s-py-adopt-"));
    try {
      writeFileSync(path.join(tmpPy, "pyproject.toml"), '[project]\\nname = "demo-py"\\nversion = "0.1.0"\\n', "utf8");
      writeFileSync(path.join(tmpPy, "PLAN.md"), "# Demo Python Plan\\n", "utf8");
      const res = await adoptProject({ targetDir: tmpPy, sourceRepo: ROOT });
      assert.equal(res.ok, true);
      assert.equal(res.detectedStack, "python");
      assert.ok(res.discoveredSpecs.includes("PLAN.md"));
      assert.equal(res.rulesCheck.passed, 18);
      assert.equal(res.rulesCheck.total, 18);
      assert.equal(existsSync(path.join(tmpPy, "node_modules")), false);
      execFileSync(process.execPath, [path.join(tmpPy, "scripts", "rules-check.mjs")], { cwd: tmpPy, stdio: "pipe" });
    } finally {
      rmSync(tmpPy, { recursive: true, force: true });
    }
  });
});
`;

/**
 * Exports a 100% sterile, domain-free H-RN3S v5.4 repository into `destDir`
 * and verifies zero domain contamination tokens and zero privacy leaks.
 */
export function exportSterileHarnessRepo({ sourceRepo = null, destDir, force = false }) {
  if (!destDir) throw new Error("destDir is required for exportSterileHarnessRepo");
  const selfRepo = path.resolve(HERE, "..");
  const srcRoot = path.resolve(
    sourceRepo || (existsSync(path.join(selfRepo, "harness", "templates")) ? selfRepo : resolveRepoDir()),
  );
  const dest = path.resolve(destDir);
  const templatesDir = path.join(srcRoot, "harness", "templates");
  if (!existsSync(templatesDir)) {
    throw new Error(`harness/templates not found in ${srcRoot}`);
  }
  // Resolve the deepest existing ancestor so symlinks/junctions cannot disguise dest.
  const canon = (p) => {
    let cur = path.resolve(p);
    const tail = [];
    while (!existsSync(cur)) {
      const parent = path.dirname(cur);
      if (parent === cur) break;
      tail.unshift(path.basename(cur));
      cur = parent;
    }
    const real = path.join(existsSync(cur) ? realpathSync.native(cur) : cur, ...tail);
    return process.platform === "win32" ? real.toLowerCase() : real;
  };
  const srcCanon = canon(srcRoot), destCanon = canon(dest);
  const within = (child, parent) => {
    const rel = path.relative(parent, child);
    return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
  };
  if (within(destCanon, srcCanon) || within(srcCanon, destCanon)) {
    throw new Error(`destDir must not equal, be inside, or contain sourceRepo (${srcRoot})`);
  }
  if (existsSync(dest)) {
    const entries = readdirSync(dest).filter((e) => e !== ".git");
    if (entries.length > 0 && !force) {
      throw new Error(`destDir ${dest} is not empty; pass --force to overwrite`);
    }
  }

  mkdirSync(dest, { recursive: true });
  const today = new Date().toISOString().slice(0, 10);
  const vars = {
    DATE: today,
    STACK_SUMMARY: "Node.js 24+ Universal Agent Harness (zero runtime dependencies, cross-shell)",
    TEST_COMMAND: "npm test",
  };
  const render = (text) => {
    let out = String(text ?? "");
    for (const [k, v] of Object.entries(vars)) out = out.split(`{{${k}}}`).join(v);
    return out;
  };
  const writeRendered = (srcAbs, dstRel) => {
    const dstAbs = path.join(dest, dstRel);
    mkdirSync(path.dirname(dstAbs), { recursive: true });
    writeAtomicText(dstAbs, render(readFileSync(srcAbs, "utf8")), 0o644);
  };
  const copyFileRel = (srcRel, dstRel = srcRel) => {
    const srcAbs = path.join(srcRoot, srcRel);
    if (!existsSync(srcAbs)) return;
    const dstAbs = path.join(dest, dstRel);
    mkdirSync(path.dirname(dstAbs), { recursive: true });
    copyFileSync(srcAbs, dstAbs);
  };
  const listMjs = (relDir) => {
    const dir = path.join(srcRoot, relDir);
    if (!existsSync(dir)) return [];
    return readdirSync(dir)
      .filter((f) => f.endsWith(".mjs"))
      .sort()
      .map((f) => `${relDir}/${f}`);
  };

  // Root & shell configs
  writeRendered(path.join(templatesDir, "H-RN3S-README.md"), "README.md");
  copyFileRel("ADOPT.md");
  copyFileRel(".gitignore");
  copyFileRel(".gitattributes");
  copyFileRel(".githooks/pre-commit");
  writeRendered(path.join(templatesDir, "hooks.json"), ".agents/hooks.json");
  writeRendered(path.join(templatesDir, "claude-settings.json"), ".claude/settings.json");
  copyFileRel("zcode.json");
  writeRendered(path.join(templatesDir, "harness.mdc"), ".cursor/rules/harness.mdc");
  writeRendered(path.join(templatesDir, "ci.yml"), ".github/workflows/ci.yml");
  writeRendered(path.join(templatesDir, "package.starter.json"), "package.json");
  writeRendered(path.join(templatesDir, "skills-lock.json"), "skills-lock.json");

  // Entry docs & governance docs from sterile templates
  writeRendered(path.join(templatesDir, "AGENTS.md"), "AGENTS.md");
  writeRendered(path.join(templatesDir, "CLAUDE.md"), "CLAUDE.md");
  writeRendered(path.join(templatesDir, "GEMINI.md"), "GEMINI.md");
  for (const doc of [
    "MODEL-RULES.md",
    "CODING-STANDARDS.md",
    "GLOSSARY.md",
    "CONSTRAINTS.md",
    "DECISIONS.md",
    "SESSION.md",
    "CHANGELOG.md",
    "BACKLOG.md",
    "INCIDENTS.md",
    "PROTECTED.txt",
  ]) {
    writeRendered(path.join(templatesDir, "docs", doc), `docs/${doc}`);
  }

  // Sterile subagents, model routing & project-rules
  for (const agent of ["flash-explorer.md", "flash-worker.md", "argon-critic.md"]) {
    writeRendered(path.join(templatesDir, "agents", agent), `.agents/agents/${agent}`);
  }
  writeRendered(path.join(templatesDir, "rules", "model-routing.md"), ".agents/rules/model-routing.md");
  writeRendered(path.join(templatesDir, "project-rules.mjs"), "scripts/project-rules.mjs");

  // Core runtime, templates, scripts, hooks & universal skills
  for (const rel of listMjs("harness/global")) copyFileRel(rel);
  cpSync(templatesDir, path.join(dest, "harness", "templates"), { recursive: true, dereference: true, force: true });
  for (const s of PROJECT_SCRIPTS) copyFileRel(`scripts/${s}`);
  for (const rel of listMjs(".claude/hooks")) copyFileRel(rel);
  for (const skill of UNIVERSAL_SKILLS) {
    const srcSkill = path.join(srcRoot, ".agents", "skills", skill);
    if (existsSync(srcSkill)) {
      cpSync(srcSkill, path.join(dest, ".agents", "skills", skill), { recursive: true, dereference: true, force: true });
    }
  }

  // Universal SIM memory
  const simPath = path.join(srcRoot, "benchmarks", "sim-memory.json");
  let universalProblems = [];
  if (existsSync(simPath)) {
    try {
      const parsed = JSON.parse(readFileSync(simPath, "utf8"));
      universalProblems = (Array.isArray(parsed?.problems) ? parsed.problems : [])
        .filter((p) => p?.transferScope === "universal")
        .map((p) => ({
          ...p,
          attempts: (p.attempts || []).map((a) => ({
            ...a,
            files: Array.isArray(a.files)
              ? a.files.map((f) => (f === "scripts/rules-check.ts" ? "scripts/rules-check.mjs" : f))
              : a.files,
          })),
        }));
    } catch {}
  }
  if (universalProblems.length === 0) {
    universalProblems.push({
      id: "SIM-v54-universal-baseline",
      name: "Universal OO-Harness v5.4 sterile baseline",
      transferScope: "universal",
      attempts: [
        {
          round: 1,
          accepted: true,
          what: "Initialized sterile Universal OO-Harness v5.4 baseline",
          files: ["scripts/rules-check.mjs", "scripts/adopt.mjs"],
          predicted: ["T01"],
          fixed: ["T01"],
          missed: [],
          regressed: [],
          interventionType: "HOT",
          reverted: false,
          provenance: { runner: "scripts/harness-sync.mjs", policyModel: "universal", recordedAt: new Date().toISOString() },
        },
      ],
    });
  }
  writeAtomicText(
    path.join(dest, "benchmarks", "sim-memory.json"),
    JSON.stringify({ schemaVersion: "1.0.0", problems: universalProblems }, null, 2) + "\n",
    0o644
  );

  // Self-contained zero-dep test suite
  writeAtomicText(path.join(dest, "tests", "universal-harness.test.mjs"), UNIVERSAL_HARNESS_TEST_MJS, 0o644);

  // Filter docs/PROTECTED.txt to existing files in dest
  const protPath = path.join(dest, "docs", "PROTECTED.txt");
  if (existsSync(protPath)) {
    const filtered = readFileSync(protPath, "utf8")
      .split(/\r?\n/)
      .filter((line) => {
        const entry = line.replace(/#.*/, "").trim();
        return !entry || existsSync(path.join(dest, entry));
      });
    writeAtomicText(protPath, filtered.join("\n").replace(/\n*$/, "\n"), 0o644);
  }

  // Git init & skill linking in dest
  if (!existsSync(path.join(dest, ".git"))) {
    const initRes = spawnSync("git", ["init", "-b", "main"], { cwd: dest, encoding: "utf8", stdio: "pipe" });
    if (initRes.status !== 0) spawnSync("git", ["init"], { cwd: dest, stdio: "pipe" });
    spawnSync("git", ["config", "core.hooksPath", ".githooks"], { cwd: dest, stdio: "pipe" });
  }
  const linkRes = spawnSync(process.execPath, [path.join(dest, "scripts", "link-agent-skills.mjs")], {
    cwd: dest,
    encoding: "utf8",
    timeout: 15_000,
  });
  if (linkRes.status !== 0) {
    throw new Error(`link-agent-skills.mjs failed in sterile export: ${(linkRes.stderr || linkRes.stdout || "").trim()}`);
  }

  // Sterility verification (constructed dynamically so this file stays sterile!)
  const CONTAMINATION_TOKENS = [
    ["kz", "law"].join("_"),
    ["kz", "sanitizer"].join("_"),
    ["ZAN", "AI"].join("-"),
    ["Adilet", "HtmlParser"].join(""),
  ];
  const contaminationRe = new RegExp(CONTAMINATION_TOKENS.join("|"), "i");
  let filesChecked = 0;
  const scanSterileTree = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.name === ".git") continue;
      const abs = path.join(dir, entry.name);
      const st = lstatSync(abs);
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) {
        scanSterileTree(abs);
        continue;
      }
      if (!st.isFile()) continue;
      filesChecked++;
      const text = readFileSync(abs, "utf8");
      const m = contaminationRe.exec(text);
      if (m) {
        const rel = path.relative(dest, abs).split(path.sep).join("/");
        throw new Error(`Sterility violation in ${rel}: found prohibited domain token '${m[0]}'`);
      }
    }
  };
  scanSterileTree(dest);

  const priv = privacyCheckRepo(dest);
  if (!priv.ok) {
    throw new Error(`Privacy check failed in sterile export: ${JSON.stringify(priv.findings)}`);
  }

  return {
    ok: true,
    destDir: dest,
    sourceRepo: srcRoot,
    filesChecked,
    sterilityOk: true,
    privacyOk: true,
  };
}

async function mainCli() {
  const argv = process.argv.slice(2);
  const has = (f) => argv.includes(f);
  const val = (f) => {
    const i = argv.indexOf(f);
    return i !== -1 && i + 1 < argv.length ? argv[i + 1] : null;
  };
  const json = has("--json");
  const harnessHome = val("--home") ? path.resolve(val("--home")) : defaultHarnessHome();
  const isBg = has("--background-check");
  const repoDir = resolveRepoDir(val("--repo"), harnessHome, { allowCwdFallback: !isBg });

  let out;
  if (val("--apply-project")) {
    out = applyHarnessToProject({
      targetDir: val("--apply-project"),
      sourceRepo: val("--source") || val("--repo"),
      initDocs: !has("--no-init-docs"),
      dryRun: has("--dry-run"),
      allowDowngrade: has("--allow-downgrade"),
    });
  } else if (val("--export-sterile")) {
    out = exportSterileHarnessRepo({
      sourceRepo: val("--source") || val("--repo"),
      destDir: val("--export-sterile"),
      force: has("--force"),
    });
  } else if (has("--rollback")) {
    out = rollbackHarness({ harnessHome });
  } else if (has("--decontaminate")) {
    out = decontaminateHeldoutRepo(repoDir);
  } else if (has("--privacy-check")) {
    out = privacyCheckRepo(repoDir, val("--base"));
  } else if (has("--propose-fix")) {
    out = await proposeFix({
      repoDir,
      branchName: val("--branch"),
      title: val("--title") || undefined,
      remote: val("--remote") || "origin",
      baseBranch: val("--base") || "main",
      dryRun: has("--dry-run"),
    });
  } else if (has("--consolidate-sim")) {
    out = await consolidateIncidentsToSim({ repoRoot: repoDir });
  } else if (val("--bundle-export")) {
    out = exportBundle(repoDir, val("--bundle-export"), val("--ref") || "HEAD");
  } else if (val("--bundle-import")) {
    out = importBundle(repoDir, val("--bundle-import"), { harnessHome, branch: val("--branch") || "main" });
  } else if (has("--background-check")) {
    out = runBackgroundCheck({ harnessHome, repoDir, force: has("--force") });
  } else {
    out = pullHarnessUpdates({
      repoDir,
      harnessHome,
      remote: val("--remote") || "origin",
      branch: val("--branch") || "main",
      dryRun: has("--dry-run"),
    });
  }

  if (json) console.log(JSON.stringify(out, null, 2));
  else if (!has("--background-check")) console.log(JSON.stringify(out, null, 2));
  if (out?.ok === false) process.exit(1);
}

if (import.meta.main ?? (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href)) {
  mainCli().catch((err) => {
    console.error(err?.message || String(err));
    process.exit(1);
  });
}
