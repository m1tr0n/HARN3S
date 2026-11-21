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
//   node scripts/harness-sync.mjs --background-check
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, unlinkSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CORE_URL = existsSync(new URL("./core.mjs", import.meta.url))
  ? new URL("./core.mjs", import.meta.url)
  : new URL("../harness/global/core.mjs", import.meta.url);
const INCIDENT_URL = existsSync(new URL("./harness-incident.mjs", import.meta.url))
  ? new URL("./harness-incident.mjs", import.meta.url)
  : new URL("./harness-incident.mjs", import.meta.url);

const { acquireLock, HOME, readJsonSafe, writeAtomicJson, writeAtomicText } = await import(CORE_URL);
const { listIncidents, machineHash, recordIncident, scanTextForPrivacyLeaks } = await import(INCIDENT_URL);

const GLOBAL_RUNTIME_FILES = [
  "shell-parser.mjs",
  "core.mjs",
  "audit.mjs",
  "critic-gate.mjs",
  "agy-global.mjs",
  "claude-global.mjs",
  "handoff.mjs",
  "sandbox-run.mjs",
  "harness-sync.mjs",
  "harness-incident.mjs",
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
];

const defaultHarnessHome = () => process.env.AGENT_HARNESS_HOME || HOME || path.join(os.homedir(), ".agent-harness");

function git(args, cwd, opts = {}) {
  return spawnSync("git", args, {
    cwd,
    encoding: "utf8",
    timeout: opts.timeout ?? 15_000,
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

function readSafeRepoText(repo, rel, { isDir = false } = {}) {
  const abs = path.resolve(repo, rel);
  if (!isWithinRepoRoot(repo, abs)) return { ok: false, reason: "path-escape" };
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

function extractHeldoutSignatures(repo) {
  const heldoutRel = "benchmarks/heldout-tests";
  const dirCheck = readSafeRepoText(repo, heldoutRel, { isDir: true });
  if (!dirCheck.ok) {
    return { sigs: [], heldoutFileCount: 0, error: dirCheck.reason };
  }
  if (dirCheck.missing) return { sigs: [], heldoutFileCount: 0, error: "heldout-dir-missing" };
  const sigs = [];
  const seen = new Set();
  const pushSig = (file, kind, raw) => {
    const val = String(raw ?? "").replace(/\s+/g, " ").trim();
    if (val.length < 16 || seen.has(val)) return;
    seen.add(val);
    sigs.push({ file: `${heldoutRel}/${file}`, kind, value: val });
  };
  const files = readdirSync(dirCheck.abs).filter((x) => x.endsWith(".mjs")).sort();
  for (const f of files) {
    const fileRes = readSafeRepoText(repo, `${heldoutRel}/${f}`);
    if (!fileRes.ok) {
      return { sigs: [], heldoutFileCount: files.length, error: `${fileRes.reason}:${heldoutRel}/${f}` };
    }
    const text = fileRes.text;
    for (const m of text.matchAll(/test\(\s*["'`](heldout T\d+:[^"'`]{8,})["'`]/g)) {
      pushSig(f, "test-title", m[1]);
    }
    for (const m of text.matchAll(/\b(CANARY_[A-Z0-9_]{6,})\b/g)) {
      pushSig(f, "canary", m[1]);
    }
    for (const line of text.split(/\r?\n/)) {
      const cleaned = line.replace(/\s+/g, " ").trim();
      if (cleaned.length >= 42 && /^assert\.(?:equal|deepEqual|ok|match|throws)\(/.test(cleaned)) {
        pushSig(f, "assertion", cleaned);
      }
    }
  }
  return { sigs, heldoutFileCount: files.length, error: null };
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
  const { sigs, heldoutFileCount, error } = extractHeldoutSignatures(repo);
  if (error || sigs.length === 0) {
    return {
      ok: false,
      signaturesChecked: sigs.length,
      targetsScanned: 0,
      positiveControlOk: false,
      findings: [
        {
          file: "benchmarks/heldout-tests",
          heldoutFile: "benchmarks/heldout-tests",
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
  const skillsDirCheck = readSafeRepoText(repo, ".agents/skills", { isDir: true });
  if (!skillsDirCheck.ok) {
    securityFindings.push({
      file: ".agents/skills",
      heldoutFile: ".agents/skills",
      kind: skillsDirCheck.reason,
      sample: "Unsafe directory: .agents/skills",
    });
  } else if (!skillsDirCheck.missing) {
    for (const d of readdirSync(skillsDirCheck.abs).sort()) {
      const skillRel = `.agents/skills/${d}`;
      const sdCheck = readSafeRepoText(repo, skillRel, { isDir: true });
      if (!sdCheck.ok) {
        if (sdCheck.reason !== "not-directory") {
          securityFindings.push({ file: skillRel, heldoutFile: skillRel, kind: sdCheck.reason, sample: `Unsafe skill dir: ${skillRel}` });
        }
        continue;
      }
      targetRels.add(`${skillRel}/SKILL.md`);
    }
  }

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

/** Scans committed diff, working diff, untracked files, incidents, and heldout contamination for leaks. */
export function privacyCheckRepo(repoDir = resolveRepoDir(), baseRef = null) {
  const repo = path.resolve(repoDir);
  const findings = [];
  const isExemptFile = (rel) =>
    /^tests\/.+\.test\.m?js$/.test(rel) ||
    rel === "scripts/harness-incident.mjs" ||
    rel === "docs/DECISIONS.md" ||
    rel.startsWith("docs/archive/");

  const incidentsDir = path.join(repo, "benchmarks", "incidents");
  for (const item of listIncidents(incidentsDir)) {
    const raw = readFileSync(item.filePath, "utf8");
    const leaks = scanTextForPrivacyLeaks(raw);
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
      const leaks = scanTextForPrivacyLeaks(line.slice(1));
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
          for (const l of scanTextForPrivacyLeaks(text)) findings.push({ file: rel, ...l });
        }
      } catch {}
    }
  }

  const decontam = decontaminateHeldoutRepo(repo);
  if (!decontam.positiveControlOk) {
    findings.push({ file: "heldout-decontamination", line: 0, rule: "positive-control-failed", label: "Heldout decontamination positive-control failed", sample: "" });
  }
  for (const hit of decontam.findings) {
    findings.push({ file: hit.file, line: 0, rule: `heldout-leak:${hit.kind}`, label: `Heldout test signature leaked from ${hit.heldoutFile}`, sample: hit.sample });
  }

  return { ok: findings.length === 0, findings, decontamination: decontam };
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
      ["rules:check", [path.join(repo, "scripts", "rules-check.ts")]],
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
  if (has("--rollback")) {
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

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  mainCli().catch((err) => {
    console.error(err?.message || String(err));
    process.exit(1);
  });
}
