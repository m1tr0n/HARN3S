// Unified Systems Core of the Universal OO-Harness.
// Shared between the global layer (~/.agent-harness/) and project hooks (.claude/hooks/*.mjs):
//   1. Atomic text/JSON persistence (temp-file + fsync + POSIX rename) & O_EXCL file locking.
//   2. Secret-file & protected-document classification.
//   3. Re-exports quote-aware recursive shell parser from `./shell-parser.mjs` (v4.3 ARCH-01).
//   4. Command refusal engine, file-write perimeter guard, and selective OS-sandbox router.
import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { closeSync, constants as fsConstants, existsSync, fsyncSync, lstatSync, mkdirSync, mkdtempSync, openSync, readdirSync, readFileSync, readlinkSync, realpathSync, renameSync, rmSync, statSync, unlinkSync, writeFileSync, writeSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  baseBin, CMD_SWITCH_RE, consumeQuoteOrEscape, COPY_VALUE_FLAGS, DANGEROUS_ENV_VARS,
  ENV_DECL_BINS, extractBackticks, extractBalancedSubshells, extractNestedCommands,
  GIT_FLAGS, JS_EVAL_BINS, NET_FETCH_BINS, parseCmdCli, parsePowerShellCli,
  PIPE_CODEC_BINS, PIPE_INTERPRETER_BINS, rawWinTokens, READER_MUTATOR_BINS,
  SAFE_RUNTIME_VARS, SCRIPT_INTERPRETER_BINS, segments, SHELL_BINS,
  splitShellPipeline, stripHeredocs, tokenizeShellArgs, TRUSTED_REPO_SCRIPTS,
  unwrapCommandTokens, visitCommand, PARSE_LIMITS,
} from "./shell-parser.mjs";

export { extractBalancedSubshells, segments, splitShellPipeline, stripHeredocs, tokenizeShellArgs };

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const HOME = process.env.AGENT_HARNESS_HOME || path.join(os.homedir(), ".agent-harness");
const harnessHome = () => process.env.AGENT_HARNESS_HOME || HOME;
const stateDir = () => path.join(harnessHome(), "state");

export const REFUSAL_TAIL = "Do not ask the owner to run it by hand; say that it was refused and why, and change approach.";
export const FAIL_CLOSED_REASON = "Refused: malformed hook payload or guard failure (fail-closed)";
export const reasonFor = (why) => `Refused by the harness: ${why}. ${REFUSAL_TAIL}`;
/** `HARNESS_NO_SANDBOX_WRAP=1` refuses commands that need the sandbox instead of running them bare (audit F21). */
export const sandboxWrapDisabled = () => process.env.HARNESS_NO_SANDBOX_WRAP === "1";
export const sandboxWrapDisabledReason = (why) => reasonFor(`this command needs the harness sandbox (${why}), but HARNESS_NO_SANDBOX_WRAP=1 switches the sandbox off, so it is not run at all`);
export const SECRET_READ = "that file holds secrets (.env, private key, credentials); ask the owner for the specific non-secret configuration instead";

export const REFUSAL_RULES = Object.freeze({
  PIPE_CODEC_TO_INTERPRETER: "PIPE_CODEC_TO_INTERPRETER",
  DANGEROUS_ENV_VAR: "DANGEROUS_ENV_VAR",
  PROTECTED_SHELL_MUTATION: "PROTECTED_SHELL_MUTATION",
  GIT_HOOKS_PATH_OVERRIDE: "GIT_HOOKS_PATH_OVERRIDE",
  GIT_RESET_HARD: "GIT_RESET_HARD",
  GIT_MERGE_NO_VERIFY: "GIT_MERGE_NO_VERIFY",
  GIT_CLEAN_FORCE: "GIT_CLEAN_FORCE",
  GIT_STASH_DROP: "GIT_STASH_DROP",
  GIT_MASS_STAGE: "GIT_MASS_STAGE",
  GIT_PUSH_NO_VERIFY: "GIT_PUSH_NO_VERIFY",
  GIT_FORCE_PUSH: "GIT_FORCE_PUSH",
  GIT_COMMIT_NO_VERIFY: "GIT_COMMIT_NO_VERIFY",
  GIT_COMMIT_ALL: "GIT_COMMIT_ALL",
  GIT_BRANCH_FORCE_DELETE: "GIT_BRANCH_FORCE_DELETE",
  GIT_CHECKOUT_FORCE: "GIT_CHECKOUT_FORCE",
  GIT_CHECKOUT_PROTECTED: "GIT_CHECKOUT_PROTECTED",
  GIT_RESTORE_WORKTREE: "GIT_RESTORE_WORKTREE",
  GIT_RESTORE_PROTECTED: "GIT_RESTORE_PROTECTED",
  SANDBOX_FLAGS_INVALID: "SANDBOX_FLAGS_INVALID",
  RECURSIVE_ROOT_DELETE: "RECURSIVE_ROOT_DELETE",
  FIND_BULK_DELETE: "FIND_BULK_DELETE",
  DESTRUCTIVE_DB_QUERY: "DESTRUCTIVE_DB_QUERY",
  DOCKER_VOLUME_DESTROY: "DOCKER_VOLUME_DESTROY",
  SECRET_FILE_READ: "SECRET_FILE_READ",
  INLINE_PROTECTED_MUTATION: "INLINE_PROTECTED_MUTATION",
  WRITE_OUTSIDE_WORKSPACE: "WRITE_OUTSIDE_WORKSPACE",
  WRITE_GIT_INTERNAL: "WRITE_GIT_INTERNAL",
  WRITE_SECRET_FILE: "WRITE_SECRET_FILE",
  WRITE_PROTECTED_NO_DECISION: "WRITE_PROTECTED_NO_DECISION",
  COMMAND_TOO_COMPLEX: "COMMAND_TOO_COMPLEX",
  WRITE_PROTECTED_NOT_NAMED: "WRITE_PROTECTED_NOT_NAMED",
  HOOKS_DISABLE: "HOOKS_DISABLE",
  SANDBOX_WRAP_DISABLED: "SANDBOX_WRAP_DISABLED",
  // Audit fix 7 (F23–F25, F27).
  DYNAMIC_COMMAND: "DYNAMIC_COMMAND",
  GIT_CONFIG_EXEC: "GIT_CONFIG_EXEC",
  GIT_HISTORY_DESTROY: "GIT_HISTORY_DESTROY",
  REMOTE_DESTROY: "REMOTE_DESTROY",
  INFRA_DESTROY: "INFRA_DESTROY",
  TRACKED_TREE_DELETE: "TRACKED_TREE_DELETE",
  GIT_PUSH_UNKNOWN_REMOTE: "GIT_PUSH_UNKNOWN_REMOTE",
  SECRET_ENV_READ: "SECRET_ENV_READ",
  // Plan C9 (docs/PLAN-OPUS-5-5.md).
  WRITE_BREAKS_HOOK: "WRITE_BREAKS_HOOK",
  // Plan C8: sub-agents per session past HARNESS_MAX_SUBAGENTS (default 4).
  SUBAGENT_LIMIT: "SUBAGENT_LIMIT",
});

// --- 1. Atomic Persistence & File Locking -----------------------------------

/** Atomically writes UTF-8 text via a sibling temp file, fsync, and POSIX rename. */
export function writeAtomicText(filePath, text, mode = 0o600) {
  const dir = path.dirname(filePath), tmpPath = path.join(dir, `.${path.basename(filePath)}.${process.pid}.${Date.now()}.${randomBytes(4).toString("hex")}.tmp`);
  mkdirSync(dir, { recursive: true });
  let fd = null;
  try {
    fd = openSync(tmpPath, "w", mode);
    writeSync(fd, String(text ?? ""), 0, "utf8");
    fsyncSync(fd); closeSync(fd); fd = null;
    renameSync(tmpPath, filePath);
  } catch (err) {
    if (fd !== null) try { closeSync(fd); } catch {}
    try { if (existsSync(tmpPath)) unlinkSync(tmpPath); } catch {}
    throw err;
  }
}

/** Atomically writes JSON via a sibling temp file, fsync, and POSIX rename. */
export function writeAtomicJson(filePath, data) {
  writeAtomicText(filePath, JSON.stringify(data) + "\n", 0o600);
}

export const readJsonSafe = (filePath, fallback = {}) => { try { return JSON.parse(readFileSync(filePath, "utf8")); } catch { return fallback; } };
const WAIT_SAB = new Int32Array(new SharedArrayBuffer(4));
const sleepMs = (ms) => { try { Atomics.wait(WAIT_SAB, 0, 0, ms); } catch {} };

/** Acquires an exclusive `O_EXCL` lockfile with stale-lock reaping. */
export function acquireLock(lockPath, timeoutMs = 500, staleMs = 5000) {
  try { mkdirSync(path.dirname(lockPath), { recursive: true }); } catch { return null; }
  const token = `${process.pid}:${Date.now()}:${randomBytes(6).toString("hex")}`, deadline = Date.now() + timeoutMs;
  while (true) {
    try {
      const fd = openSync(lockPath, fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY, 0o600);
      try { writeSync(fd, `${token}\n`, 0, "utf8"); } finally { try { closeSync(fd); } catch {} }
      return token;
    } catch (err) {
      if (err?.code !== "EEXIST") return null;
      try {
        if (Date.now() - statSync(lockPath).mtimeMs > staleMs) {
          const claim = `${lockPath}.stale.${process.pid}.${randomBytes(4).toString("hex")}`;
          renameSync(lockPath, claim);
          try { unlinkSync(claim); } catch {}
          continue;
        }
      } catch {}
      if (Date.now() >= deadline) return null;
      sleepMs(4);
    }
  }
}

/** Runs `fn()` under an `O_EXCL` sibling lock (`<filePath>.lock`) and releases it cleanly. */
export function withFileLock(filePath, fn, timeoutMs = 500, staleMs = 5000) {
  const lockPath = `${filePath}.lock`, lockToken = acquireLock(lockPath, timeoutMs, staleMs);
  try { return fn(); } finally { if (lockToken) try { if (readFileSync(lockPath, "utf8").trim() === lockToken) unlinkSync(lockPath); } catch {} }
}

export function updateJsonState(filePath, mutator, fallback = {}) {
  return withFileLock(filePath, () => {
    const next = mutator(readJsonSafe(filePath, fallback));
    try { writeAtomicJson(filePath, next); } catch {}
    return next;
  });
}

/** Reads non-comment repository-relative paths listed in `docs/PROTECTED.txt`. */
/** Harness control files that stay protected when `docs/PROTECTED.txt` is missing or unreadable (audit F32). */
export const BUILTIN_PROTECTED = Object.freeze([
  "AGENTS.md", "CLAUDE.md", "GEMINI.md", "docs/PROTECTED.txt", "docs/MODEL-RULES.md",
  ".claude/settings.json", ".claude/settings.local.json", "zcode.json", ".agents/hooks.json",
  ".cursor/hooks.json", ".codex/hooks.json",
  ...["guard-bash", "guard-docs", "guard-read", "guard-agent", "agy-adapter", "host-adapter", "session-start", "stop-checks", "after-bash", "after-docs", "handoff"].map((h) => `.claude/hooks/${h}.mjs`),
  ...["core", "shell-parser", "audit", "claude-global", "agy-global", "critic-gate", "version"].map((m) => `harness/global/${m}.mjs`),
  "harness/global/VERSION",
  ...["rules-check", "project-rules", "floor-guard", "sandbox-run", "adopt", "harness-sync", "install-global-harness"].map((s) => `scripts/${s}.mjs`),
  ".githooks/pre-commit", ".github/workflows/ci.yml",
]);

export function loadProtectedPaths(root) {
  try { return readFileSync(path.join(root, "docs", "PROTECTED.txt"), "utf8").split(/\r?\n/).map((l) => l.replace(/#.*/, "").trim()).filter(Boolean); } catch { return [...BUILTIN_PROTECTED]; }
}

// --- 2. Secrets Classification ----------------------------------------------

const SAFE_ENV_SUFFIX = /\.(example|sample|template|dist|defaults?|schema|test)$/i;
const SECRET_PATH_RE = /(?:^|\/)(?:\.aws\/(?:credentials|config|\*)|\.docker\/config\.json|\.kube\/config|\.config\/gh\/hosts\.yml|\.claude\/\.credentials\.json|\.agent-harness(?:\/.*)?|\.(?:git-credentials|pgpass|my\.cnf|yarnrc\.yml|pnpmrc|credentials\.json)|credentials\.json|service-account[^/]*\.json|[^/]+\.tfvars(?:\.json)?|\.cargo\/credentials(?:\.toml)?|\.terraform\.d\/credentials\.tfrc\.json|\.config\/gcloud\/(?:application_default_credentials\.json|credentials\.db|access_tokens\.db)|proc\/(?:self|thread-self|\d+)\/environ)$/i;
const expandHomePath = (p) => String(p ?? "").replace(/^~(?=\/|$)/, os.homedir().replace(/\\/g, "/"));

/** Strips Windows NTFS Alternate Data Stream suffixes (`::$DATA`, `:stream`) and trailing dots/spaces on every path segment while preserving drive letters and `.`/`..`. */
export function stripNtfsArtifacts(raw) {
  const s = String(raw ?? "").trim();
  if (!s) return "";
  const driveMatch = /^([A-Za-z]:)(.*)$/.exec(s);
  const drive = driveMatch ? driveMatch[1] : "";
  const rest = driveMatch ? driveMatch[2] : s;
  const parts = rest.split(/([/\\]+)/);
  for (let i = 0; i < parts.length; i += 2) {
    let seg = parts[i];
    if (!seg || seg === "." || seg === "..") continue;
    seg = seg.replace(/:.*$/, "");
    if (seg && seg !== "." && seg !== "..") {
      seg = seg.replace(/[. ]+$/, "");
    }
    parts[i] = seg;
  }
  return `${drive}${parts.join("")}`;
}

/** Strips PowerShell single-character backtick escapes (e.g. ``.`e`nv`` -> `.env`). */
export const deobfuscatePsToken = (tok) => String(tok ?? "").replace(/`([^`\s])/g, "$1");

const SHORT_NAME_RE = /^([^~\\/]{1,8})~\d{1,6}(?:\.([^.\\/~]{1,3}))?$/;
// Secret file names whose 8.3 abbreviation is refused like the name itself (audit F33).
const SECRET_SHORT_PROBES = [".env", ".envrc", ".npmrc", ".pypirc", ".netrc", ".git-credentials", ".pgpass", ".vault-token",
  "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "credentials.json", "secrets.yaml", "secrets.yml", "secrets.json"];

/**
 * Audit F33: can the Windows 8.3 short name `seg` (`AGENTS~1.MD`, `ENV~1`, `.en~1`) stand for `longName`?
 * Short names drop leading dots and spaces, keep up to six leading characters and three of the extension.
 */
export function shortNameMatches(seg, longName) {
  const m = SHORT_NAME_RE.exec(String(seg ?? ""));
  if (!m) return false;
  const long = String(longName ?? "").replace(/^\.+/, "").replace(/\s+/g, "");
  const dot = long.lastIndexOf(".");
  const base = (dot > 0 ? long.slice(0, dot) : long).replace(/\./g, "").toUpperCase();
  const ext = dot > 0 ? long.slice(dot + 1).toUpperCase() : "";
  const prefix = m[1].replace(/^\.+/, "").toUpperCase();
  if (!prefix || !base.startsWith(prefix)) return false;
  return m[2] ? ext.startsWith(m[2].toUpperCase()) : true;
}

const isShortNameSeg = (seg) => SHORT_NAME_RE.test(String(seg ?? ""));

// Fix 15: `.env.production` → `ENV~1.PRO`, `.env.local` → `ENV~1.LOC`. The extension keeps three
// letters of the suffix, so only a safe suffix it abbreviates (`ENV~1.EXA`) is let through.
// `env.json` → `ENV~1.JSO` looks the same and is refused under its short name only.
const SAFE_ENV_WORDS = ["example", "sample", "template", "dist", "default", "defaults", "schema", "test"];
function isEnvFamilyShortName(seg) {
  const m = SHORT_NAME_RE.exec(String(seg ?? ""));
  if (!m || !m[2] || m[1].replace(/^\.+/, "").toUpperCase() !== "ENV") return false;
  const ext = m[2].toLowerCase();
  return !(ext.length === 3 ? SAFE_ENV_WORDS.some((w) => w.startsWith(ext)) : SAFE_ENV_WORDS.includes(ext));
}

/** Protected repository paths a path with 8.3 short-name segments can stand for (audit F33). */
function expandShortRel(rel, candidates) {
  const segs = String(rel).split("/");
  if (!segs.some(isShortNameSeg)) return [];
  return candidates.filter((c) => {
    const cs = c.split("/");
    return cs.length === segs.length && cs.every((p, i) => p.toLowerCase() === segs[i].toLowerCase() || shortNameMatches(segs[i], p));
  });
}

/** True when a path, filename, or glob targets live credentials or private keys. */
export function isSecretName(name) {
  const cleaned = stripNtfsArtifacts(String(name ?? "").trim().replace(/^["']|["']$/g, ""));
  if (!cleaned || cleaned.startsWith("-")) return false;
  const base = path.posix.basename(cleaned.replace(/\\/g, "/"));
  if (!base) return false;
  // Audit F33: a short name that abbreviates a known secret name.
  if (isShortNameSeg(base) && SECRET_SHORT_PROBES.some((p) => shortNameMatches(base, p))) return true;
  if (isEnvFamilyShortName(base)) return true;
  if (/^\*?\.env\b/i.test(base) || /^\.env\*/i.test(base)) return !SAFE_ENV_SUFFIX.test(base);
  if (/^id_(?:\*|(?:rsa|dsa|ecdsa|ed25519)(?:\*|\..*)?)$/i.test(base) && !/\.pub$/i.test(base)) return true;
  return /^\.(npmrc|pypirc|netrc|envrc|vault-token)$/i.test(base) || /\.(pem|p12|pfx|key|keystore|jks)$/i.test(base) ||
    /^secrets?\.(?:ya?ml|json|toml)$/i.test(base); // audit F25
}

const GLOB_META_RE = /[*?[\]]/;
// Probe names a shell/PowerShell glob could expand to. kind: s = strong basename, g = generic
// extension (glob basename must start with a literal), d = needs a directory part in the glob.
const SECRET_GLOB_PROBES = [
  ...[".env", ".env.local", ".env.production", ".env.development", ".env.prod", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
    "server.pem", "server.key", "cert.p12", "cert.pfx", "app.keystore", "app.jks", ".npmrc", ".pypirc", ".netrc",
    ".git-credentials", ".pgpass", ".pnpmrc", "prod.tfvars"].map((p) => [p, "s"]),
  ...["credentials.json", "service-account.json", ".yarnrc.yml", ".my.cnf"].map((p) => [p, "g"]),
  ...[".aws/credentials", ".aws/config", ".docker/config.json", ".kube/config", ".config/gh/hosts.yml",
    ".claude/.credentials.json", ".agent-harness/state.json"].map((p) => [p, "d"]),
];

function globSegmentsToRegex(segs) {
  let out = "";
  segs.forEach((seg, idx) => {
    if (idx) out += "/";
    if (seg === "**") { out += ".*"; return; }
    for (let i = 0; i < seg.length; i++) {
      const c = seg[i];
      if (c === "*") out += "[^/]*";
      else if (c === "?") out += "[^/]";
      else if (c === "[") {
        const end = seg.indexOf("]", i + 2);
        if (end === -1) { out += "\\["; continue; }
        let body = seg.slice(i + 1, end);
        if (body.startsWith("!")) body = `^${body.slice(1)}`;
        out += `[${body.replace(/\\/g, "\\\\")}]`;
        i = end;
      } else out += c.replace(/[.+^${}()|\\\]]/g, "\\$&");
    }
  });
  return out;
}

/** True when a glob argument (`.en*`, `.e?v`, `*.pe?`, `.aws/cred*`) could expand to a secret file. */
export function globMayMatchSecret(raw) {
  const norm = String(raw ?? "").trim().replace(/^["']|["']$/g, "").replace(/\\/g, "/").replace(/\/+$/, "");
  if (!norm || norm.startsWith("-") || !GLOB_META_RE.test(norm) || norm.length > 512) return false;
  const gsegs = norm.split("/").filter((s) => s && s !== ".");
  if (!gsegs.length) return false;
  const hasDir = gsegs.length > 1, base = gsegs[gsegs.length - 1], literalStart = !/^[*?[]/.test(base);
  const baseHasLiteral = Boolean(base.replace(/[*?[\]!]/g, ""));
  for (const [probe, kind] of SECRET_GLOB_PROBES) {
    if (kind === "d") {
      if (!hasDir) continue;
    } else {
      if (!baseHasLiteral) continue;
      if (kind === "g" && !literalStart) continue;
    }
    const psegs = probe.split("/"), n = Math.min(psegs.length, gsegs.length);
    if (kind === "d" && n < psegs.length) continue;
    const tailG = gsegs.slice(-n);
    if (kind === "d" && !tailG.slice(0, -1).every((s) => s !== "**" && Boolean(s.replace(/[*?[\]!]/g, "")))) continue;
    try {
      if (new RegExp(`^${globSegmentsToRegex(tailG)}$`, "i").test(psegs.slice(-n).join("/"))) return true;
    } catch { /* malformed glob: ignore */ }
  }
  return false;
}

/** True when a path or glob targets known secret files, cloud/CLI credentials, or harness audit/state. */
export function isSecretPath(raw) {
  const cleaned = stripNtfsArtifacts(String(raw ?? "").trim().replace(/^["']|["']$/g, ""));
  if (!cleaned || cleaned.startsWith("-")) return false;
  if (isSecretName(cleaned)) return true;
  if (GLOB_META_RE.test(cleaned) && globMayMatchSecret(cleaned)) return true;
  const norm = expandHomePath(cleaned.replace(/\\/g, "/")).replace(/\/+$/, "");
  const customHome = process.env.AGENT_HARNESS_HOME ? path.resolve(process.env.AGENT_HARNESS_HOME).replace(/\\/g, "/") : "";
  if (customHome.length > 4 && (cleaned.startsWith("~") || path.posix.isAbsolute(norm))) {
    const abs = path.resolve(norm).replace(/\\/g, "/");
    if (abs === customHome || abs.startsWith(`${customHome}/`)) return true;
  }
  const base = path.posix.basename(norm);
  if (/\.json$/i.test(base) && SAFE_ENV_SUFFIX.test(base.slice(0, -5))) return false;
  return SECRET_PATH_RE.test(norm);
}

/**
 * Extracts file/path/glob candidates from Claude Code or Antigravity read-tool inputs,
 * skipping free-text search queries (`Query`/`query`) and non-path grep patterns.
 */
export function extractReadCandidates(toolName, input = {}) {
  const name = String(toolName ?? ""), candidates = [];
  for (const [k, v] of Object.entries(input ?? {})) {
    if (k === "Query" || k === "query") continue;
    // A Glob pattern lists file names, it does not read contents (audit F07: `**/.env*` was refused).
    if (k.toLowerCase() === "pattern" && (name === "Glob" || name === "find_by_name")) continue;
    if (k.toLowerCase() === "pattern" && typeof v === "string" && !/[/*\\]/.test(v)) continue;
    for (const item of typeof v === "string" ? [v] : Array.isArray(v) ? v : []) {
      if (typeof item === "string" && item.length > 0 && item.length < 1024) candidates.push(item);
    }
  }
  return candidates;
}

// --- 3. Protected Path Matching & Git / FS Guard Rules ----------------------

const normalizeRelative = (raw) => { const s = String(raw ?? "").replace(/\\/g, "/"); return s === "/" ? "/" : s.replace(/\/+$/, ""); };
const GIT_INTERNAL_RE = /^\.git\/(?:hooks(?:\/.*)?|config|info(?:\/.*)?)$/i;
const DOTNET_IO_RE = /\[(?:System\.)?IO\.(?:File|Directory|FileInfo|DirectoryInfo|StreamReader|StreamWriter)\]::\w+|New-Object\s+(?:-\w+\s+)*(?:System\.)?IO\./i;
const PS_WRITE_BINS = new Set([
  "set-content", "sc", "add-content", "ac", "out-file",
  "clear-content", "clc", "new-item", "ni",
  "remove-item", "ri", "del", "erase", "rd", "rmdir",
  "tee-object",
]);
const PS_COPY_BINS = new Set(["copy-item", "cpi", "copy"]);
const PS_MOVE_BINS = new Set(["move-item", "mi", "move", "rename-item", "rni", "ren"]);
const PS_PATH_FLAG_RE = /^-(?:path|literalpath|filepath|destination|target|newname)$/i;
const PS_PATH_EQ_RE = /^-(?:path|literalpath|filepath|destination|target|newname)[:=](.+)$/i;
const PS_NON_PATH_VALUE_FLAG_RE = /^-(?:value|encoding|itemtype|type|filter|include|exclude|credential|stream|delimiter)$/i;

function resolveRelToken(token, root = null) {
  const raw = stripNtfsArtifacts(token);
  if (!raw || raw.startsWith("-") || raw.includes("*")) return null;
  const norm = raw.replace(/\\/g, "/");
  if (root) return path.relative(root, path.resolve(root, norm)).split(path.sep).join("/");
  return path.posix.isAbsolute(norm) ? null : path.posix.normalize(norm).replace(/^\.\//, "").replace(/\/+$/, "");
}

function isProtectedGitPath(token, root = null) {
  const rel = resolveRelToken(token, root);
  if (rel && GIT_INTERNAL_RE.test(rel.replace(/\/+$/, ""))) return rel.replace(/\/+$/, "");
  const raw = stripNtfsArtifacts(token);
  if (!raw || raw.startsWith("-") || raw.includes("*")) return null;
  const m = /(?:^|\/)(\.git\/(?:hooks(?:\/.*)?|config|info(?:\/.*)?))$/i.exec(raw.replace(/\\/g, "/").replace(/\/+$/, ""));
  return m ? m[1] : null;
}

/** Real path of `abs`, resolving symlinks through its deepest existing ancestor (the rest is appended as is). */
export function realpathThroughAncestor(abs, depth = 0) {
  let cur = path.resolve(abs);
  const rest = [];
  for (;;) {
    try { return path.join(realpathSync(cur), ...rest); } catch {}
    // A dangling symlink still names its future target.
    try {
      if (depth < 40 && lstatSync(cur).isSymbolicLink()) return realpathThroughAncestor(path.join(path.resolve(path.dirname(cur), readlinkSync(cur)), ...rest), depth + 1);
    } catch {}
    const up = path.dirname(cur);
    if (up === cur) return path.resolve(abs);
    rest.unshift(path.basename(cur));
    cur = up;
  }
}

const GLOB_CHARS_RE = /[*?[]/;
/** Shell glob (`*`, `?`, `[...]`) over a workspace-relative path to an anchored, case-insensitive RegExp. */
function globToRegExp(glob) {
  let out = "";
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === "*") out += "[^/]*";
    else if (c === "?") out += "[^/]";
    else if (c === "[") {
      const end = glob.indexOf("]", i + 2);
      if (end < 0) { out += "\\["; continue; }
      let cls = glob.slice(i + 1, end);
      if (cls.startsWith("!")) cls = `^${cls.slice(1)}`;
      out += `[${cls.replace(/\\/g, "\\\\")}]`;
      i = end;
    } else out += c.replace(/[.+^${}()|\\/\]]/g, "\\$&");
  }
  try {
    return new RegExp(`^${out}$`, "i");
  } catch {
    // An invalid class such as `[z-a]` is not a glob to the shell either: match it literally.
    return new RegExp(`^${glob.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&")}$`, "i");
  }
}

/**
 * Workspace-relative forms a shell token can name: the lexical path, its real path (symlinks
 * resolved, audit F28), or, for a glob token, a RegExp over workspace-relative paths.
 */
function tokenTargets(token, root) {
  const raw = stripNtfsArtifacts(token);
  if (!raw || raw.startsWith("-")) return { rels: [], glob: null };
  const norm = raw.replace(/\\/g, "/");
  if (GLOB_CHARS_RE.test(norm)) {
    if (!root) return { rels: [], glob: null };
    const relGlob = path.relative(root, path.resolve(root, norm)).split(path.sep).join("/");
    return { rels: [], glob: relGlob.startsWith("..") ? null : globToRegExp(relGlob), globRel: relGlob };
  }
  const rels = [];
  const lexical = resolveRelToken(token, root);
  if (lexical) rels.push(lexical.replace(/\/+$/, "").toLowerCase());
  if (root) {
    try {
      const real = path.relative(realpathThroughAncestor(root), realpathThroughAncestor(path.resolve(root, norm))).split(path.sep).join("/").toLowerCase();
      if (real && !rels.includes(real)) rels.push(real);
    } catch {}
  }
  return { rels, glob: null };
}

/** Directories whose every file is protected: git hooks and the templates new projects are built from (audit F27). */
export const PROTECTED_DIRS = Object.freeze([".githooks/", "harness/templates/"]);
const protectedDirOf = (rel) => PROTECTED_DIRS.find((d) => String(rel).toLowerCase().startsWith(d)) ?? null;

const findProtectedHit = (tok, protectedList, root) => {
  const { rels, glob, globRel } = tokenTargets(tok, root);
  const dirs = protectedList.length > 0;
  if (glob) {
    const literal = String(globRel ?? "").split(/[*?[]/)[0];
    return protectedList.find((t) => glob.test(t.replace(/^\.\//, ""))) ?? (dirs && protectedDirOf(literal) ? globRel : null);
  }
  if (!rels.length) return null;
  const listed = protectedList.map((t) => t.replace(/^\.\//, ""));
  return protectedList.find((t) => rels.includes(t.replace(/^\.\//, "").toLowerCase())) ??
    (dirs ? rels.find((r) => protectedDirOf(r)) ?? null : null) ??
    rels.map((r) => expandShortRel(r, listed)[0]).find(Boolean) ?? null; // audit F33: `AGENTS~1.MD`
};

/** Whether `word` is the long option `--<name>` as git reads it: any prefix of `name` of at least `min` letters, `=value` allowed. */
const isLongOpt = (word, name, min = 2) => {
  const w = String(word ?? "").toLowerCase();
  if (!w.startsWith("--")) return false;
  const body = w.slice(2).split("=")[0];
  return body.length >= Math.min(min, name.length) && name.startsWith(body);
};

/**
 * A protected path that a git pathspec names or covers (audit F37): the path itself, a directory
 * above it (`.claude/hooks`, `.`), a glob whose fixed prefix leads to it (`.claude/*`, `*.mjs`), or
 * pathspec magic that can name the whole tree (`:/`, `:(top)`). Exclusions (`:!x`) only subtract.
 */
const protectedPathspecHit = (tok, protectedList, root) => {
  // git unescapes `\x` in a pathspec on POSIX (`guard\-bash.mjs` names guard-bash.mjs); on Windows `\` separates.
  const spec = process.platform === "win32" ? String(tok ?? "") : String(tok ?? "").replace(/\\(.)/g, "$1");
  if (/^:(?:[!^]|\(exclude\))/i.test(spec)) return null;
  const listed = [...protectedList.map((p) => p.replace(/^\.\//, "")), ...PROTECTED_DIRS];
  if (spec.startsWith(":")) return listed[0] ?? null; // before stripNtfsArtifacts, which reads `:/` as a stream name
  const raw = stripNtfsArtifacts(spec).replace(/\\/g, "/");
  if (!raw || raw.startsWith("-")) return null;
  const hit = findProtectedHit(raw, protectedList, root);
  if (hit) return hit;
  // `git -C <dir>` and `cd <dir> &&` resolve the pathspec elsewhere: a relative path that ends a
  // protected path, or names a directory segment of one, counts wherever it is resolved.
  const tail = raw.replace(/^(?:\.{1,2}\/)+/, "").replace(/\/+$/, "").toLowerCase();
  if (tail && !path.isAbsolute(tail) && !GLOB_CHARS_RE.test(tail)) {
    const segHit = listed.find((p) => { const q = `/${p.toLowerCase().replace(/\/+$/, "")}`; return q.endsWith(`/${tail}`) || q.includes(`/${tail}/`); });
    if (segHit) return segHit;
  }
  if (!root) return null;
  const fixed = GLOB_CHARS_RE.test(raw) ? raw.split(/[*?[]/)[0] : raw;
  const rels = new Set([path.relative(root, path.resolve(root, fixed)).split(path.sep).join("/")]);
  try { rels.add(path.relative(realpathThroughAncestor(root), realpathThroughAncestor(path.resolve(root, fixed))).split(path.sep).join("/")); } catch {}
  for (const rel of rels) {
    if (rel.startsWith("..") || path.isAbsolute(rel)) continue;
    const r = rel.replace(/\/+$/, "").toLowerCase();
    const isPrefix = GLOB_CHARS_RE.test(raw) && !fixed.endsWith("/");
    const found = listed.find((p) => r === "" || p.toLowerCase().startsWith(isPrefix ? r : `${r}/`));
    if (found) return found;
  }
  return null;
};

/** Claude Code settings in the home directory that can switch hooks off (audit F21); the shell may not write them. */
const HOME_HOOK_FILES = [".claude/settings.json", ".claude/settings.local.json", ".claude.json",
  // Start-up files: code written here runs in every later shell or session (audit F27).
  ".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zprofile", ".zshenv", ".config/fish/config.fish",
  ".ssh/authorized_keys", ".ssh/config", ".gitconfig", ".config/git/config"];
function homeHookFileHit(token) {
  const home = os.homedir().replace(/\\/g, "/");
  const raw = expandHomePath(stripNtfsArtifacts(String(token ?? "")).replace(/\\/g, "/")).replace(/\$\{?HOME\}?/g, home);
  if (!raw || raw.startsWith("-") || !path.isAbsolute(raw)) return null;
  const abs = path.resolve(raw).replace(/\\/g, "/").toLowerCase();
  // The harness state (verify cache, Stop start mark, sensors) is outside the workspace so the agent cannot forge it.
  const state = path.resolve(process.env.AGENT_HARNESS_HOME || path.join(home, ".agent-harness")).replace(/\\/g, "/").toLowerCase();
  if (abs === state || abs.startsWith(`${state}/`)) return "~/.agent-harness/";
  const f = HOME_HOOK_FILES.find((p) => abs === path.join(home, p).replace(/\\/g, "/").toLowerCase());
  return f ? `~/${f}` : null;
}

function parseCopyTargets(args) {
  let targetDir = null;
  const positional = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") { positional.push(...args.slice(i + 1)); break; }
    if (a.startsWith("--target-directory=")) targetDir = a.slice("--target-directory=".length);
    else if (a === "-t" || a === "--target-directory") targetDir = args[++i] ?? null;
    else if (/^-[^-]*t/.test(a)) { const t = a.indexOf("t"); targetDir = t < a.length - 1 ? a.slice(t + 1) : (args[++i] ?? null); }
    else if (COPY_VALUE_FLAGS.has(a)) i++;
    else if (!a.startsWith("-")) positional.push(a);
  }
  return { targetDir, positional };
}

function isInlineEvalCommand(bin, args) {
  if (bin === "powershell" || bin === "pwsh") {
    const kind = parsePowerShellCli(args).kind;
    return kind === "command" || kind === "encoded" || kind === "positional";
  }
  if (bin === "cmd") return parseCmdCli(args).kind === "command";
  const dd = args.indexOf("--"), pre = dd === -1 ? args : args.slice(0, dd);
  if (SHELL_BINS.has(bin) || bin === "python" || bin === "python3") return pre.some((a) => !a.startsWith("--") && /^-[a-zA-Z]*c/.test(a));
  if (JS_EVAL_BINS.has(bin)) return pre.some((a) => (!a.startsWith("--") && /^-[a-zA-Z]*[epE]/.test(a)) || a === "--eval" || a.startsWith("--eval=") || a === "--print" || a === "eval");
  return false;
}

function parsePowerShellPathArgs(args) {
  const sources = [], destinations = [], newNames = [], names = [], positional = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i], low = a.toLowerCase();
    if (PS_PATH_FLAG_RE.test(a)) {
      const val = args[++i];
      if (!val) continue;
      if (low === "-destination" || low === "-target") destinations.push(val);
      else if (low === "-newname") newNames.push(val);
      else sources.push(val);
      continue;
    }
    const eq = PS_PATH_EQ_RE.exec(a);
    if (eq) {
      const flag = a.slice(0, a.indexOf(eq[1]) - 1).toLowerCase();
      if (flag === "-destination" || flag === "-target") destinations.push(eq[1]);
      else if (flag === "-newname") newNames.push(eq[1]);
      else sources.push(eq[1]);
      continue;
    }
    if (low === "-name") { const val = args[++i]; if (val) names.push(val); continue; }
    const nameEq = /^-name[:=](.+)$/i.exec(a);
    if (nameEq) { names.push(nameEq[1]); continue; }
    if (PS_NON_PATH_VALUE_FLAG_RE.test(a)) { i++; continue; }
    if (a.startsWith("-") || CMD_SWITCH_RE.test(a)) continue;
    positional.push(a);
  }
  return { sources, destinations, newNames, names, positional };
}

function checkProtectedMutation(tokens, unwrapped, protectedList, root) {
  const hitOf = (tok) => {
    const norm = deobfuscatePsToken(tok);
    return findProtectedHit(norm, protectedList, root) || isProtectedGitPath(norm, root) || homeHookFileHit(norm);
  };
  const firstPosHit = (arr, skip = null) => {
    for (let i = 0; i < arr.length; i++) { if (skip && arr[i] === skip) { i++; continue; } if (!arr[i].startsWith("-")) { const h = hitOf(arr[i]); if (h) return h; } }
    return null;
  };
  for (let i = 0; i < tokens.length - 1; i++) if (/^(?:[012&]?>(?:>|\|)?)$/.test(tokens[i])) { const h = hitOf(tokens[i + 1]); if (h) return h; }
  const { bin, args } = unwrapped;
  if (!bin) return null;
  const psBin = deobfuscatePsToken(bin);
  if (bin === "tee" || bin === "chmod" || bin === "chown" || bin === "touch") return firstPosHit(args);
  if (bin === "dd") return args.filter((a) => a.startsWith("of=")).map((a) => hitOf(a.slice(3))).find(Boolean) ?? null;
  const joinedHit = (dir, srcs) => {
    const d = normalizeRelative(deobfuscatePsToken(dir));
    return srcs.map((s) => {
      const sb = baseBin(deobfuscatePsToken(s));
      return hitOf(d === "." ? sb : `${d}/${sb}`);
    }).find(Boolean) ?? null;
  };
  if (bin === "cp" || bin === "install" || bin === "ln" || bin === "mv") {
    const { targetDir, positional } = parseCopyTargets(args);
    // `mv` removes the source name; `ln` gives a protected file a second, unprotected name (audit F28).
    if (bin === "mv" || bin === "ln") { const h = positional.map(hitOf).find(Boolean); if (h) return h; }
    if (targetDir) return hitOf(targetDir) || joinedHit(targetDir, positional);
    if (positional.length >= 2) { const dst = positional[positional.length - 1]; return (bin === "mv" ? null : hitOf(dst)) || joinedHit(dst, positional.slice(0, -1)); }
    return bin === "ln" && positional.length === 1 ? hitOf(baseBin(positional[0])) : null;
  }
  if (bin === "rm" || bin === "unlink" || bin === "shred" || bin === "truncate") {
    return firstPosHit(args, bin === "truncate" ? "-s" : null) || (bin === "truncate" ? firstPosHit(args, "--size") : null);
  }
  if ((bin === "sed" || bin === "perl") && args.some((a) => a === "-i" || /^-[a-z]*i/.test(a) || a.startsWith("--in-place"))) return firstPosHit(args);
  if (PS_WRITE_BINS.has(psBin)) {
    const { sources, destinations, newNames, names, positional } = parsePowerShellPathArgs(args);
    const directHit = [...sources, ...destinations, ...newNames, ...positional].map(hitOf).find(Boolean);
    if (directHit) return directHit;
    if (psBin === "new-item" || psBin === "ni") {
      const nameDirect = names.map(hitOf).find(Boolean);
      if (nameDirect) return nameDirect;
      const baseDirs = [...sources, ...positional];
      for (const dir of baseDirs) {
        const jh = joinedHit(dir, names);
        if (jh) return jh;
      }
    }
    return null;
  }
  if (PS_COPY_BINS.has(psBin)) {
    const { sources, destinations, positional } = parsePowerShellPathArgs(args);
    if (destinations.length > 0) {
      const srcs = sources.length > 0 ? sources : positional;
      return destinations.map((d) => hitOf(d) || joinedHit(d, srcs)).find(Boolean) ?? null;
    }
    if (sources.length > 0 && positional.length >= 1) {
      const dst = positional[positional.length - 1];
      return hitOf(dst) || joinedHit(dst, sources);
    }
    if (positional.length >= 2) {
      const dst = positional[positional.length - 1];
      return hitOf(dst) || joinedHit(dst, positional.slice(0, -1));
    }
    return null;
  }
  if (PS_MOVE_BINS.has(psBin)) {
    const { sources, destinations, newNames, positional } = parsePowerShellPathArgs(args);
    const directHit = [...sources, ...destinations, ...newNames, ...positional].map(hitOf).find(Boolean);
    if (directHit) return directHit;
    const allSrcs = [...sources, ...positional];
    if (destinations.length > 0 && allSrcs.length > 0) {
      const jh = destinations.map((d) => joinedHit(d, allSrcs)).find(Boolean);
      if (jh) return jh;
    }
    if (newNames.length > 0 && allSrcs.length > 0) {
      const dir = path.posix.dirname(deobfuscatePsToken(allSrcs[0]).replace(/\\/g, "/"));
      const jh = joinedHit(dir, newNames);
      if (jh) return jh;
    }
    if (destinations.length === 0 && newNames.length === 0) {
      if (sources.length > 0 && positional.length >= 1) {
        if (psBin === "rename-item" || psBin === "rni" || psBin === "ren") {
          const dir = path.posix.dirname(deobfuscatePsToken(sources[0]).replace(/\\/g, "/"));
          return joinedHit(dir, [positional[positional.length - 1]]);
        }
        return joinedHit(positional[positional.length - 1], sources);
      }
      if (positional.length >= 2) {
        if (psBin === "rename-item" || psBin === "rni" || psBin === "ren") {
          const dir = path.posix.dirname(deobfuscatePsToken(positional[0]).replace(/\\/g, "/"));
          return joinedHit(dir, [positional[1]]);
        }
        return joinedHit(positional[positional.length - 1], positional.slice(0, -1));
      }
    }
    return null;
  }
  return null;
}

function normalizeGitSubcommand({ bin, args }) {
  if (bin !== "git") return null;
  let idx = 0;
  const overrides = [];
  while (idx < args.length && args[idx].startsWith("-")) {
    const flag = args[idx];
    if (flag === "-c" && args[idx + 1]) { overrides.push(args[idx + 1]); idx += 2; }
    else if (flag.startsWith("-c") && flag.length > 2) { overrides.push(flag.slice(2)); idx++; }
    else idx += (!flag.includes("=") && GIT_FLAGS.global.has(flag)) ? 2 : 1;
  }
  return idx < args.length || overrides.length > 0 ? { args: args.slice(idx), overrides } : null;
}

const isTreeWildcard = (w) => w === ":/" || new Set([".", "..", "*"]).has(w.replace(/\\/g, "/").replace(/\/+$/, ""));

const GIT_SIMPLE_RULES = [
  ["reset", (r) => r.includes("--hard"), REFUSAL_RULES.GIT_RESET_HARD, "`git reset --hard` discards uncommitted work irreversibly"],
  ["merge", (r) => r.includes("--no-verify"), REFUSAL_RULES.GIT_MERGE_NO_VERIFY, "`git merge --no-verify` bypasses verification hooks"],
  ["clean", (r) => r.some((w) => /^-[a-z]*f/.test(w) || w === "--force"), REFUSAL_RULES.GIT_CLEAN_FORCE, "`git clean -f` deletes untracked files irreversibly"],
  ["stash", (r) => r.some((w) => w === "drop" || w === "clear"), REFUSAL_RULES.GIT_STASH_DROP, "`git stash drop/clear` permanently discards stashed changes"],
  ["add", (r) => r.some((w) => /^-[a-z]*[au]/.test(w) || w === "--all" || w === "--update" || isTreeWildcard(w)), REFUSAL_RULES.GIT_MASS_STAGE, "`git add .` / `-A` / `-u` stages secrets and stray files; stage files by name"],
];

// Git config keys whose value git runs as a program, or that redirect commands (audit F23, F27).
const GIT_EXEC_KEY_RE = /^(?:core\.(?:fsmonitor|sshcommand|pager|editor|askpass|gitproxy|alternaterefscommand)|sequence\.editor|gpg\.(?:[\w-]+\.)?program|filter\.[^.]+\.(?:clean|smudge|process)|diff\.[^.]+\.(?:textconv|command)|merge\.[^.]+\.driver|alias\..+|credential\.(?:.+\.)?helper|uploadpack\.packobjectshook|pager\..+|interactive\.difffilter|init\.templatedir|include\.path|includeif\..+\.path)$/i;
const GIT_HARMLESS_PROGRAM_RE = /^(?:true|:|cat|less|more)$/;
const gitExecKeyRefusal = (key, value) =>
  GIT_EXEC_KEY_RE.test(key) && !(value !== undefined && /^(?:core\.(?:pager|editor)|sequence\.editor|pager\..+)$/i.test(key) && GIT_HARMLESS_PROGRAM_RE.test(String(value).trim()))
    ? { ruleId: REFUSAL_RULES.GIT_CONFIG_EXEC, reason: `git config key \`${key}\` makes git run a program or redirect a command; set it by hand if it is really needed` }
    : null;
const GIT_CONFIG_READ_FLAGS = new Set(["--get", "--get-all", "--get-regexp", "-l", "--list", "--get-urlmatch", "get", "list"]);
const GIT_SECRET_KEY_RE = /credential|extraheader|token|password|passwd|secret/i;

const PUSH_VALUE_FLAGS = new Set(["--repo", "--receive-pack", "--exec", "-o", "--push-option"]);

/** The repository operand of `git push`, or null when it pushes to the default remote. */
function pushDestination(rest) {
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    if (a === "--") return rest[i + 1] ?? null;
    if (a.startsWith("--repo=")) return a.slice(7);
    if (a === "--repo") return rest[i + 1] ?? null;
    if (a.startsWith("-")) { if (PUSH_VALUE_FLAGS.has(a) && !a.includes("=")) i++; continue; }
    return a;
  }
  return null;
}

/** Remote names configured in the repository at check time (audit F26); null when git cannot say. */
function configuredRemotes(root) {
  const r = spawnSync("git", ["remote"], { cwd: root, encoding: "utf8", timeout: 1500 });
  return r.status === 0 ? new Set(String(r.stdout).split(/\r?\n/).map((s) => s.trim()).filter(Boolean)) : null;
}

function checkGitCommand(parsedGit, protectedList, root) {
  for (const kv of parsedGit.overrides) {
    const eq = kv.indexOf("=");
    if (eq !== -1 && kv.slice(0, eq).trim().toLowerCase() === "core.hookspath" && kv.slice(eq + 1).trim() !== ".githooks") {
      return { ruleId: REFUSAL_RULES.GIT_HOOKS_PATH_OVERRIDE, reason: "overriding `core.hooksPath` via `git -c` disables pre-commit enforcement" };
    }
    const key = (eq === -1 ? kv : kv.slice(0, eq)).trim(), why = gitExecKeyRefusal(key, eq === -1 ? undefined : kv.slice(eq + 1));
    if (why) return why;
  }
  const git = parsedGit.args;
  if (git.length === 0) return null;
  const sub = git[0]?.toLowerCase(), rest = git.slice(1), restLower = rest.map((w) => w.toLowerCase());
  for (const [name, pred, ruleId, reason] of GIT_SIMPLE_RULES) if (sub === name && pred(restLower)) return { ruleId, reason };
  if (sub === "push") {
    if (restLower.includes("--no-verify")) return { ruleId: REFUSAL_RULES.GIT_PUSH_NO_VERIFY, reason: "`--no-verify` bypasses verification hooks" };
    if (restLower.some((w) => /^-[a-z]*f/.test(w) || w.startsWith("--force") || /^\+[^+]/.test(w))) return { ruleId: REFUSAL_RULES.GIT_FORCE_PUSH, reason: "a force-push rewrites shared history" };
    // Audit F24: deleting or mirroring remote refs.
    if (restLower.some((w) => w === "--delete" || w === "-d" || w === "--mirror" || w === "--prune" || /^:[^:]/.test(w))) {
      return { ruleId: REFUSAL_RULES.REMOTE_DESTROY, reason: "this push deletes or overwrites refs on the remote (`--delete`, `:branch`, `--mirror`, `--prune`)" };
    }
    // Audit F26: pushing the repository somewhere that is not a configured remote.
    const dest = pushDestination(rest);
    const known = dest && !/[:/@]/.test(dest) && root ? configuredRemotes(root) : null;
    if (dest && (/[:/@]/.test(dest) || (known && !known.has(dest)))) {
      return { ruleId: REFUSAL_RULES.GIT_PUSH_UNKNOWN_REMOTE, reason: `\`git push ${dest}\` sends the repository to a URL or a remote that is not configured; push only to an existing remote (\`git remote -v\`)` };
    }
  }
  // Audit F26: a new or repointed remote is a channel out of the repository; the owner configures remotes.
  if (sub === "remote" && ["add", "set-url", "rename"].includes(restLower[0])) {
    return { ruleId: REFUSAL_RULES.GIT_PUSH_UNKNOWN_REMOTE, reason: `\`git remote ${restLower[0]}\` points the repository at a new destination; remotes are configured by the owner` };
  }
  if (sub === "update-ref" && restLower.some((w) => w === "-d" || w === "--stdin")) return { ruleId: REFUSAL_RULES.GIT_HISTORY_DESTROY, reason: "`git update-ref -d` deletes a ref without a safety check" };
  if (sub === "reflog" && (restLower[0] === "delete" || (restLower[0] === "expire" && restLower.some((w) => /^--expire(?:-unreachable)?=(?:now|all|0)/.test(w))))) {
    return { ruleId: REFUSAL_RULES.GIT_HISTORY_DESTROY, reason: "expiring the reflog now removes the only way back to lost commits" };
  }
  if (sub === "gc" && restLower.some((w) => w === "--prune=now" || w === "--prune=all")) return { ruleId: REFUSAL_RULES.GIT_HISTORY_DESTROY, reason: "`git gc --prune=now` deletes unreachable commits immediately" };
  if (sub === "config") {
    const reading = restLower.some((w) => GIT_CONFIG_READ_FLAGS.has(w));
    const pos = rest.filter((w) => !w.startsWith("-") && !["set", "add", "unset"].includes(w.toLowerCase()));
    if (reading && pos.some((w) => GIT_SECRET_KEY_RE.test(w))) return { ruleId: REFUSAL_RULES.SECRET_ENV_READ, reason: "reading credential settings from git config can print tokens" };
    if (!reading && pos.length >= 1) { const why = gitExecKeyRefusal(pos[0], pos[1]); if (why) return why; }
  }
  if (sub === "show" || sub === "cat-file") {
    // `git show HEAD:.env` prints a secret file from history (audit F25).
    if (rest.some((w) => { const i = w.indexOf(":"); return i > -1 && isSecretPath(w.slice(i + 1)); })) return { ruleId: REFUSAL_RULES.SECRET_FILE_READ, reason: SECRET_READ };
  }
  if (sub === "commit") {
    for (let i = 0; i < rest.length && rest[i] !== "--"; i++) {
      const a = rest[i];
      if (GIT_FLAGS.commit.has(a)) { i++; continue; }
      if (a === "--no-verify") return { ruleId: REFUSAL_RULES.GIT_COMMIT_NO_VERIFY, reason: "`git commit --no-verify` / `-n` bypasses `.githooks/pre-commit` (`rules:check` + `Floor Guard`)" };
      if (a === "--all") return { ruleId: REFUSAL_RULES.GIT_COMMIT_ALL, reason: "`git commit -a` / `--all` stages every tracked change like `git add -u`; stage files by name instead" };
      if (/^-[a-zA-Z0-9]+$/.test(a)) {
        for (const ch of a.slice(1)) {
          if ("mFCct".includes(ch)) break;
          if (ch === "n") return { ruleId: REFUSAL_RULES.GIT_COMMIT_NO_VERIFY, reason: "`git commit --no-verify` / `-n` bypasses `.githooks/pre-commit` (`rules:check` + `Floor Guard`)" };
          if (ch === "a") return { ruleId: REFUSAL_RULES.GIT_COMMIT_ALL, reason: "`git commit -a` / `--all` stages every tracked change like `git add -u`; stage files by name instead" };
        }
      }
    }
  }
  if (sub === "branch" && (rest.includes("-D") || restLower.some((w) => /^-[a-z]*d[a-z]*f|^-[a-z]*f[a-z]*d/.test(w)) || (restLower.some((w) => w === "-d" || w === "--delete") && restLower.some((w) => w === "-f" || w === "--force")))) {
    return { ruleId: REFUSAL_RULES.GIT_BRANCH_FORCE_DELETE, reason: "`git branch -D` deletes an unmerged branch" };
  }
  if (sub === "config" && restLower.includes("core.hookspath")) {
    if (restLower.some((w) => w.startsWith("--unset") || w === "--remove-section")) return { ruleId: REFUSAL_RULES.GIT_HOOKS_PATH_OVERRIDE, reason: "unsetting `core.hooksPath` disables the repository pre-commit guard" };
    if (!restLower.some((w) => w === "--get" || w === "--get-all" || w === "-l" || w === "--list")) {
      const pos = rest.filter((w) => !w.startsWith("-")), kIdx = pos.findIndex((w) => w.toLowerCase() === "core.hookspath");
      if (kIdx !== -1 && pos.length > kIdx + 1 && pos[kIdx + 1] !== ".githooks") return { ruleId: REFUSAL_RULES.GIT_HOOKS_PATH_OVERRIDE, reason: "changing `core.hooksPath` away from `.githooks` disables pre-commit enforcement" };
    }
  }
  // Audit F37: paths read from a file cannot be checked against docs/PROTECTED.txt.
  const fromFileRule = { rm: REFUSAL_RULES.PROTECTED_SHELL_MUTATION, stash: REFUSAL_RULES.GIT_RESTORE_PROTECTED, restore: REFUSAL_RULES.GIT_RESTORE_PROTECTED, checkout: REFUSAL_RULES.GIT_CHECKOUT_PROTECTED }[sub];
  if (fromFileRule && restLower.some((w) => isLongOpt(w, "pathspec-from-file", 9))) {
    return { ruleId: fromFileRule, reason: `\`git ${sub} --pathspec-from-file\` takes its paths from a file the guard cannot check against docs/PROTECTED.txt; name the paths on the command line` };
  }
  if (sub === "checkout" || sub === "switch") {
    const isCo = sub === "checkout", vFlags = isCo ? GIT_FLAGS.checkout : GIT_FLAGS.switch, crRe = isCo ? /^-[bB]./ : /^-[cC]./;
    const crFlags = isCo ? new Set(["-b", "-B", "--orphan"]) : new Set(["-c", "-C", "--orphan"]);
    let sawCreate = false, afterDD = false;
    for (let i = 0; i < rest.length; i++) {
      const a = rest[i];
      if (a === "--") { if (!isCo) break; afterDD = true; continue; }
      if (!afterDD && crFlags.has(a)) { sawCreate = true; i++; continue; }
      if (!afterDD && crRe.test(a)) { sawCreate = true; continue; }
      if (!afterDD && vFlags.has(a)) { i++; continue; }
      if (!afterDD && (a === "--force" || (!isCo && a === "--discard-changes") || (!a.startsWith("--") && /^-[a-zA-Z]*f/.test(a)))) {
        return { ruleId: REFUSAL_RULES.GIT_CHECKOUT_FORCE, reason: isCo ? "`git checkout -f` discards all uncommitted working-tree changes" : "`git switch -f / --discard-changes` discards all uncommitted working-tree changes" };
      }
      if (!isCo || (!afterDD && a.startsWith("-"))) continue;
      if (isTreeWildcard(a) && (afterDD || !sawCreate)) return { ruleId: REFUSAL_RULES.GIT_CHECKOUT_FORCE, reason: "`git checkout .` discards all uncommitted working-tree changes" };
      if (!sawCreate || afterDD) { const hit = protectedPathspecHit(a, protectedList, root); if (hit) return { ruleId: REFUSAL_RULES.GIT_CHECKOUT_PROTECTED, reason: `${hit} is protected (docs/PROTECTED.txt); resetting it from shell bypasses DECISIONS governance (to change branches, use \`git switch\`)` }; }
    }
  }
  const shortHas = (ch) => rest.some((w) => /^-[A-Za-z]+$/.test(w) && w.includes(ch));
  if (sub === "restore" && (!(restLower.some((w) => isLongOpt(w, "staged", 3)) || shortHas("S")) || restLower.some((w) => isLongOpt(w, "worktree")) || shortHas("W"))) {
    for (const a of rest) {
      if (a.startsWith("--source=") || a.startsWith("-s") || a === "--" || a.startsWith("-")) continue;
      if (isTreeWildcard(a)) return { ruleId: REFUSAL_RULES.GIT_RESTORE_WORKTREE, reason: "`git restore .` discards uncommitted working-tree changes" };
      const hit = protectedPathspecHit(a, protectedList, root);
      if (hit) return { ruleId: REFUSAL_RULES.GIT_RESTORE_PROTECTED, reason: `${hit} is protected (docs/PROTECTED.txt); restoring it from shell bypasses DECISIONS governance` };
    }
  }
  // Audit F37: index flags that hide working-tree edits from `git diff`/`status`, so from `npm run verify` and the Stop hook.
  if (sub === "update-index" && restLower.some((w) => isLongOpt(w, "assume-unchanged", 3) || isLongOpt(w, "skip-worktree", 3))) {
    return { ruleId: REFUSAL_RULES.PROTECTED_SHELL_MUTATION, reason: "`git update-index --assume-unchanged/--skip-worktree` hides edits from git, so from the checks that decide a change is done" };
  }
  // Audit F37: stash, rm, mv and checkout-index reset, delete, rename or rewrite the paths they name.
  if (sub === "stash" || sub === "rm" || sub === "mv" || sub === "checkout-index") {
    const shortFlags = (ch) => restLower.some((w) => /^-[a-z]+$/.test(w) && w.includes(ch));
    const force = restLower.some((w) => isLongOpt(w, "force")) || shortFlags("f");
    if (sub === "checkout-index" && force && (restLower.some((w) => isLongOpt(w, "all") || isLongOpt(w, "stdin", 3)) || shortFlags("a"))) {
      return { ruleId: REFUSAL_RULES.GIT_CHECKOUT_PROTECTED, reason: "`git checkout-index -f` with `-a` or `--stdin` rewrites tracked files the guard cannot check, protected ones included" };
    }
    let ops = [];
    if (sub === "stash") {
      const args = rest[0] === "push" ? rest.slice(1) : rest.length === 0 || rest[0].startsWith("-") ? rest : [];
      for (let i = 0, afterDD = false; i < args.length; i++) {
        const a = args[i];
        if (afterDD) ops.push(a);
        else if (a === "--") afterDD = true;
        else if (a === "-m" || a === "--message") i++;
        else if (!a.startsWith("-")) ops.push(a);
      }
    } else {
      ops = rest.filter((a) => a !== "--" && !a.startsWith("-"));
    }
    // `checkout-index --prefix=<dir>/` writes <dir>/<path>: the target is prefix and path together.
    const prefix = sub === "checkout-index" ? rest.find((w) => w.includes("=") && isLongOpt(w, "prefix"))?.split("=").slice(1).join("=") : "";
    if (prefix) ops = ops.map((a) => `${prefix}${a}`);
    for (const a of ops) {
      const hit = protectedPathspecHit(a, protectedList, root);
      if (!hit) continue;
      if (sub === "stash") return { ruleId: REFUSAL_RULES.GIT_RESTORE_PROTECTED, reason: `${hit} is protected (docs/PROTECTED.txt); stashing it from shell resets it, bypassing DECISIONS governance` };
      if (sub === "checkout-index") return { ruleId: REFUSAL_RULES.GIT_CHECKOUT_PROTECTED, reason: `${hit} is protected (docs/PROTECTED.txt); rewriting it from the index bypasses DECISIONS governance` };
      return { ruleId: REFUSAL_RULES.PROTECTED_SHELL_MUTATION, reason: `${hit} is protected (docs/PROTECTED.txt); \`git ${sub}\` deletes or renames it from shell, bypassing DECISIONS governance` };
    }
  }
  return null;
}

const DANGEROUS_RM_TARGETS = new Set(["/", "~", ".", "..", "*", "$home", "${home}", "$pwd", "${pwd}", os.homedir().replace(/\\/g, "/").toLowerCase()]);

function checkRmCommand(bin, args) {
  if (!/^(rm|remove-item|ri|del|rd|rmdir)$/.test(bin)) return null;
  let recursive = false;
  const targets = [];
  for (const a of args) { const low = a.toLowerCase(); if (low === "--recursive" || low === "-recurse" || low === "/s" || /^-[a-z]*r[a-z]*$/.test(low)) recursive = true; else if (!low.startsWith("-") || low === "-") targets.push(a); }
  if (!recursive) return null;
  for (const t of targets) {
    let norm = t.replace(/\\/g, "/");
    if (norm === "/*") norm = "/"; else if (norm.endsWith("/*")) norm = norm.slice(0, -2) || "/";
    if (norm !== "~" && !norm.startsWith("$")) norm = path.posix.normalize(norm);
    const low = (norm.length > 1 ? norm.replace(/\/+$/, "") : norm).toLowerCase();
    if (DANGEROUS_RM_TARGETS.has(low) || /^[a-z]:[\\/]?$/.test(low)) return "a recursive delete of a root, the home directory or the whole project";
  }
  return null;
}

function checkFindDelete(args) {
  if (!args.includes("-delete")) return null;
  const searchPaths = [];
  for (const a of args) { if (a.startsWith("-") || a === "(" || a === "!") break; searchPaths.push(a); }
  const tmpPrefix = os.tmpdir().replace(/\\/g, "/").replace(/\/+$/, "") + "/";
  const allSafe = searchPaths.length > 0 && searchPaths.every((p) => { const n = path.posix.normalize(p.replace(/\\/g, "/")); return (n.startsWith("/tmp/") && n.length > 5) || (n.startsWith(tmpPrefix) && n.length > tmpPrefix.length); });
  return allSafe ? null : "`find ... -delete` performs unreviewed bulk file deletion outside `/tmp`";
}

const SECRET_PRINT_SAFE_BINS = new Set(["echo", "printf"]), SQL_NON_EXEC_BINS = new Set(["git", "echo", "printf", "grep", "rg"]);
const PRELOAD_FLAGS = new Set(["-r", "--require", "--import", "--loader", "--experimental-loader", "--preload", "--env-file", "--env-file-if-exists"]);
const INTERP_VALUE_FLAGS = new Set([...PRELOAD_FLAGS, "--input-type", "--conditions", "-C", "--inspect", "--inspect-brk", "--max-old-space-size", "-m", "-W", "-X", "-o", "+o"]);
const NODE_TEST_VALUE_FLAGS = new Set(["--test-name-pattern", "--test-reporter", "--test-reporter-destination", "--test-concurrency", "--test-shard", "--test-timeout"]);
const INLINE_RUNTIME_RE = /(['"`]\s*[+.]\s*|\s*[+.]\s*['"`]|\$\{|\[\s*['"`]|\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\[0-7]{3}|\b(?:fs|node:fs|child_process|node:child_process|os|sys|pathlib|shutil|subprocess|socket|urllib|requests|http|https|net|dgram|tls|vm|worker_threads|module|builtins|io|codecs|glob|process\.env|process\.mainModule|environ|getenv|require|import|__import__|open|readFile|readFileSync|writeFile|writeFileSync|appendFile|readdir|stat|lstat|unlink|rmSync|mkdir|rename|copyFile|spawn|exec|execSync|execFile|fork|fetch|eval|Function|compile|getattr|globals|locals|vars|chr|ord|fromCharCode|fromCodePoint|atob|btoa|Buffer\.from|base64|fromhex|decode|encode|read_text|read_bytes|write_text|write_bytes|system|qx|File|IO|Dir|ENV|Net|Socket|Deno|Bun)\b)/;

function isSecretArg(tok) {
  const cleaned = deobfuscatePsToken(tok);
  const eq = cleaned.indexOf("="), at = cleaned.indexOf("@");
  const rhs = cleaned.startsWith("-") ? (eq !== -1 ? cleaned.slice(eq + 1) : at !== -1 ? cleaned.slice(at + 1) : "") : (eq !== -1 ? cleaned.slice(eq + 1) : cleaned);
  return rhs ? isSecretPath(rhs.startsWith("@") ? rhs.slice(1) : rhs) : false;
}

function isPrintableUtf16LePayload(b64) {
  if (!b64 || b64.includes("$") || b64.length < 4 || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) return false;
  const buf = Buffer.from(b64, "base64");
  if (buf.length < 2 || buf.length % 2 !== 0) return false;
  const text = buf.toString("utf16le").replace(/^\uFEFF/, "").replace(/\0+$/g, "");
  if (!text.trim()) return false;
  return /^[\t\n\r\x20-\x7e\u0400-\u04ff\u2000-\u206f\u2116\u20b8]+$/.test(text);
}

function checkPsEncodedCommandRefusal(bin, args) {
  if (bin !== "powershell" && bin !== "pwsh") return null;
  const parsed = parsePowerShellCli(args);
  if (parsed.kind === "encoded" && !isPrintableUtf16LePayload(parsed.payload)) {
    return {
      ruleId: REFUSAL_RULES.PIPE_CODEC_TO_INTERPRETER,
      reason: "executing an opaque or dynamic PowerShell -EncodedCommand payload bypasses static inspection",
    };
  }
  return null;
}

function checkDangerousEnv(tokens, { bin, args, argOffset }) {
  const list = [...tokens.slice(0, bin ? argOffset - 1 : tokens.length), ...(ENV_DECL_BINS.has(bin) ? args.filter((a) => !a.startsWith("-")) : [])];
  for (const tok of list) {
    const m = /^([A-Za-z_][A-Za-z0-9_]*)=/.exec(tok);
    if (m && (DANGEROUS_ENV_VARS.has(m[1]) || GIT_EXEC_ENV_RE.test(m[1]))) return { ruleId: REFUSAL_RULES.DANGEROUS_ENV_VAR, reason: `setting \`${m[1]}\` bypasses sandbox, git hooks or preloads untrusted code` };
  }
  return null;
}
// `GIT_CONFIG_COUNT`/`KEY_n`/`VALUE_n` inject any git config, including hooks and programs (audit F27).
const GIT_EXEC_ENV_RE = /^GIT_(?:CONFIG_(?:COUNT|PARAMETERS|GLOBAL|SYSTEM|KEY_\d+|VALUE_\d+)|CONFIG|SSH|EXTERNAL_DIFF|PROXY_COMMAND|EXEC_PATH|TEMPLATE_DIR)$/;

// Audit F25: names of variables that hold credentials.
const SECRET_VAR_RE = /\$\{?[A-Za-z0-9_]*(?:_KEY|APIKEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?)[A-Za-z0-9_]*\}?/i;
const ENV_DUMP_BINS = new Set(["set", "export", "declare", "typeset"]);
const PS_SECRET_ENV_RE = /\$\{?env:[A-Za-z0-9_]*(?:_KEY|APIKEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?)[A-Za-z0-9_]*\}?/i;
const PS_LIST_BINS = new Set(["get-childitem", "gci", "ls", "dir", "get-item", "gi", "get-content", "gc", "cat", "type"]);
const RECURSIVE_DELETE_BINS = new Set(["rm", "remove-item", "ri", "del", "erase", "rd", "rmdir"]);
const REPL_BINS = new Set([...SHELL_BINS, "python", "python3", "node", "nodejs", "ruby", "irb", "perl", "php", "lua", "deno", "bun"]);
const PATTERN_FIRST_BINS = new Set(["grep", "egrep", "fgrep", "rg", "ag", "sed", "awk", "gawk"]);
/** Index of the pattern/program operand of grep, rg, sed or awk, or -1 when it is given by -e/-f or absent. */
function patternOperandIndex(bin, args) {
  if (!PATTERN_FIRST_BINS.has(bin)) return -1;
  if (args.some((a) => a === "-e" || a === "-f" || a === "--regexp" || a === "--file" || a.startsWith("--regexp=") || a.startsWith("--expression") || a === "--file")) return -1;
  const valueFlags = new Set(["-A", "-B", "-C", "-m", "--max-count", "-g", "--glob", "-t", "--type", "-F", "-v", "--assign"].filter((f) => !(f === "-v" && bin !== "awk" && bin !== "gawk") && !(f === "-F" && bin !== "awk" && bin !== "gawk")));
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") return i + 1 < args.length ? i + 1 : -1;
    if (a.startsWith("-")) { if (valueFlags.has(a)) i++; continue; }
    return i;
  }
  return -1;
}

/** Destructive remote, infrastructure and data commands, secret dumps and dynamic command names (audit F23–F25). */
function checkMiscCommand({ part, tokens, unwrapped, root }) {
  const { bin, args, rawBin } = unwrapped;
  const lower = args.map((a) => a.toLowerCase());
  const firstReal = tokens.find((t) => !/^[A-Za-z_][A-Za-z0-9_]*=/.test(t));
  if (/^(?:\$\(|`)/.test(String(rawBin ?? "")) || (!bin && /^(?:\$\(|`)/.test(String(firstReal ?? "")))) {
    return { ruleId: REFUSAL_RULES.DYNAMIC_COMMAND, reason: "the command name is computed at run time (`$(…)` or backticks), so the harness cannot tell what runs; write the command out" };
  }
  if (!bin && !unwrapped.envSplitCmd && firstReal && baseBin(firstReal) === "env") return { ruleId: REFUSAL_RULES.SECRET_ENV_READ, reason: "printing the whole environment exposes tokens and keys; print the one non-secret variable you need" };
  if (bin === "printenv" && (args.filter((a) => !a.startsWith("-")).length === 0 || args.some((a) => SECRET_VAR_RE.test(`$${a}`)))) {
    return { ruleId: REFUSAL_RULES.SECRET_ENV_READ, reason: "printing the whole environment or a secret variable exposes tokens and keys" };
  }
  if (ENV_DUMP_BINS.has(bin) && (args.length === 0 || (args.every((a) => a.startsWith("-")) && args.some((a) => /^-[a-z]*[px]/.test(a)) && bin !== "set"))) {
    return { ruleId: REFUSAL_RULES.SECRET_ENV_READ, reason: `\`${bin}\` without names prints every variable, tokens included` };
  }
  if (SECRET_VAR_RE.test(part.replace(/'[^']*'/g, "''"))) return { ruleId: REFUSAL_RULES.SECRET_ENV_READ, reason: "the command expands a variable whose name marks it as a secret (…_KEY, …TOKEN, …SECRET, …PASSWORD)" };
  // Audit F33: PowerShell's `env:` drive and `$env:` variables.
  if (PS_SECRET_ENV_RE.test(part.replace(/'[^']*'/g, "''"))) return { ruleId: REFUSAL_RULES.SECRET_ENV_READ, reason: "the command reads an `$env:` variable whose name marks it as a secret" };
  if (PS_LIST_BINS.has(bin) && args.some((a) => /^env:[\\/]?\*?$/i.test(a))) {
    return { ruleId: REFUSAL_RULES.SECRET_ENV_READ, reason: "listing the PowerShell `env:` drive prints every variable, tokens included" };
  }
  if (bin === "gh") {
    if (lower[0] === "auth" && (lower[1] === "token" || lower.includes("--show-token") || (lower[1] === "status" && lower.includes("-t")))) return { ruleId: REFUSAL_RULES.SECRET_ENV_READ, reason: "`gh auth token` prints the GitHub token" };
    if (lower[0] === "repo" && lower[1] === "delete") return { ruleId: REFUSAL_RULES.REMOTE_DESTROY, reason: "`gh repo delete` deletes the repository" };
    if (lower[0] === "api" && lower.some((a, i) => /^(?:-x|--method)=?delete$/.test(a) || ((a === "-x" || a === "--method") && lower[i + 1] === "delete") || a === "-xdelete")) {
      return { ruleId: REFUSAL_RULES.REMOTE_DESTROY, reason: "a DELETE through `gh api` removes data on GitHub" };
    }
  }
  if (bin === "xargs" || bin === "parallel") {
    const gi = args.findIndex((a) => baseBin(a) === "git");
    const sub = gi > -1 ? args.slice(gi + 1).find((a) => !a.startsWith("-"))?.toLowerCase() : null;
    if (sub && ["reset", "clean", "checkout", "restore", "push", "branch", "update-ref", "rm", "stash", "reflog", "gc", "config", "switch"].includes(sub)) {
      return { ruleId: REFUSAL_RULES.DYNAMIC_COMMAND, reason: `\`${bin} git ${sub}\` takes its arguments from input the harness cannot see; run the git command directly` };
    }
  }
  if (bin === "dropdb" || (bin === "redis-cli" && lower.some((a) => a === "flushall" || a === "flushdb")) ||
      ((bin === "kubectl" || bin === "oc") && lower[0] === "delete" && lower.some((a) => ["ns", "namespace", "namespaces", "--all", "-a", "--all-namespaces"].includes(a))) ||
      ((bin === "terraform" || bin === "tofu") && (lower[0] === "destroy" || (lower[0] === "apply" && lower.includes("-destroy")))) ||
      (bin === "aws" && lower[0] === "s3" && (lower[1] === "rb" || (lower[1] === "rm" && lower.includes("--recursive")))) ||
      (bin === "gcloud" && lower.includes("delete") && lower.some((a) => a === "projects" || a === "sql" || a === "clusters"))) {
    return { ruleId: REFUSAL_RULES.INFRA_DESTROY, reason: "this deletes a database, cluster resource, bucket or cloud project; the owner runs it by hand" };
  }
  if (RECURSIVE_DELETE_BINS.has(bin) && root && args.some((a) => /^-[a-zA-Z]*[rR]/.test(a) || a === "--recursive" || /^-recurse$/i.test(a))) {
    for (const a of args.filter((x) => !x.startsWith("-"))) {
      const rel = path.relative(path.resolve(root), path.resolve(root, a)).split(path.sep).join("/");
      if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) continue;
      const r = spawnSync("git", ["ls-files", "-z", "--", rel], { cwd: root, encoding: "utf8", timeout: 1500, maxBuffer: 1 << 16 });
      const inside = rel === "." ? () => true : (f) => f.toLowerCase().startsWith(`${rel.replace(/\/+$/, "").toLowerCase()}/`);
      if (r.status === 0 && r.stdout && r.stdout.split("\0").some((f) => f && inside(f))) {
        return { ruleId: REFUSAL_RULES.TRACKED_TREE_DELETE, reason: `\`rm -r ${a}\` deletes a directory with tracked files and any uncommitted changes in it; use \`git rm -r\` so the change is reviewable` };
      }
    }
  }
  return null;
}

function validateSandboxPathArg(flag, val, protectedList, root) {
  if (!val) return `${flag} requires a workspace-relative path`;
  if (/\$(?!\{?HOME\b\}?)[A-Za-z_]/i.test(val)) return `${flag} cannot use unresolved variable '${val}'`;
  const expanded = expandHomePath(val.replace(/\\/g, "/").replace(/\$\{?HOME\}?/g, os.homedir().replace(/\\/g, "/")));
  const baseRoot = root ? path.resolve(root) : process.cwd(), abs = path.resolve(baseRoot, expanded), rel = path.relative(baseRoot, abs).split(path.sep).join("/");
  if (rel.startsWith("..") || path.isAbsolute(rel) || path.posix.isAbsolute(rel)) return `${flag} path '${val}' escapes workspace root`;
  if (flag !== "--root" && (!rel || rel === ".")) return `${flag} path '${val}' exposes entire workspace root`;
  if (/^\.git(?:\/|$)/i.test(rel)) return `${flag} path '${val}' exposes protected .git internals`;
  if (isSecretPath(val) || isSecretPath(abs)) return `${flag} path '${val}' exposes secret credentials`;
  return flag === "--rw" && (findProtectedHit(val, protectedList, baseRoot) || protectedList.some((p) => p.replace(/^\.\//, "").toLowerCase().startsWith(rel.toLowerCase() + "/"))) ? `--rw path '${val}' exposes protected file` : null;
}

function findSandboxScriptIndex(bin, args) {
  if (bin !== "node" && bin !== "nodejs") return -1;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--test") return -1;
    if (INTERP_VALUE_FLAGS.has(a) || NODE_TEST_VALUE_FLAGS.has(a)) i++;
    else if (a === "--" || !a.startsWith("-")) {
      const j = a === "--" ? i + 1 : i;
      // Fix 19: only node's own flags (before the script) can make it evaluate code; the runner's
      // arguments after it (`pwsh -NoProfile -EncodedCommand …`) are not node flags.
      if (isInlineEvalCommand(bin, args.slice(0, i))) return -1;
      return /(?:^|[\\/])sandbox-run\.mjs$/i.test(String(args[j] ?? "")) ? j : -1;
    }
  }
  return -1;
}

function checkSandboxRunnerFlags(bin, args, protectedList, root) {
  const sbxIdx = bin === "npm" && (args[0] === "run" || args[0] === "run-script") && args[1] === "sandbox" ? (args[2] === "--" ? 2 : 1) : findSandboxScriptIndex(bin, args);
  if (sbxIdx === -1) return null; let roMode = false, sawRw = false;
  for (let i = sbxIdx + 1; i < args.length && args[i] !== "--"; i++) {
    const a = args[i], next = args[i + 1], eq = /^--(root|ro|rw)=(.*)$/.exec(a);
    if (a === "--allow-unsandboxed") return "`--allow-unsandboxed` disables OS sandbox confinement";
    if (a === "--read-only" || (a === "--ro" && (next === undefined || next === "--" || /^--(?:check|no-net(?:-if-supported)?|unshare-net|ephemeral|read-only|strict-kernel|allow-unsandboxed|root|ro|rw)(?:=|$)/.test(next)))) { roMode = true; continue; }
    if (eq || a === "--root" || a === "--ro" || a === "--rw") { const f = eq ? `--${eq[1]}` : a; if (f === "--rw") sawRw = true; const bad = validateSandboxPathArg(f, eq ? eq[2] : args[++i], protectedList, root); if (bad) return bad; }
    else if (!a.startsWith("-")) break;
  }
  return roMode && sawRw ? "`--rw` cannot be combined with read-only `--ro` mode" : null;
}

function checkInlineCodeRefusal(code, protectedList, root) {
  const quoted = [];
  for (const m of code.matchAll(/(['"`])((?:\\.|(?!\1)[^\\\r\n]){1,256})\1/g)) {
    quoted.push(m[2]);
    for (const inner of m[2].matchAll(/(['"`])((?:\\.|(?!\1)[^\\\r\n]){1,256})\1/g)) {
      quoted.push(inner[2]);
    }
  }
  if (quoted.some((q) => isSecretPath(deobfuscatePsToken(q)))) return { ruleId: REFUSAL_RULES.SECRET_FILE_READ, reason: SECRET_READ };
  if (/\b(writeFileSync|writeFile|appendFileSync|truncateSync|open(?=\s*\()|unlinkSync|rmSync|renameSync|copyFileSync|remove|unlink|replace|rename|rmtree|write_text|write_bytes|WriteAllText|WriteAllBytes|WriteAllLines|AppendAllText|AppendAllLines|OpenWrite|StreamWriter|CreateText|Create|Open|OpenOrCreate|AppendText|Delete|Move|Copy|Replace)\b/.test(code)) {
    const hit =
      quoted.map((q) => findProtectedHit(deobfuscatePsToken(q), protectedList, root)).find(Boolean) ||
      protectedList.find((t) => new RegExp(`["'\`](\\./)?${t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}["'\`]`, "i").test(code));
    if (hit) return { ruleId: REFUSAL_RULES.INLINE_PROTECTED_MUTATION, reason: `${hit} is protected (docs/PROTECTED.txt) and modifying it from the shell bypasses the DECISIONS guard; edit it with the file editor after writing a DECISIONS entry` };
    const gitHit = quoted.map((q) => isProtectedGitPath(deobfuscatePsToken(q), root)).find(Boolean);
    if (gitHit) return { ruleId: REFUSAL_RULES.INLINE_PROTECTED_MUTATION, reason: `${gitHit} is protected (.git internals cannot be modified from the shell)` };
  }
  return null;
}

const tooComplexReason = (kind) => {
  const { maxParts, maxDepth, maxChars, maxMs } = PARSE_LIMITS;
  const what = { parts: `more than ${maxParts} commands`, depth: `nesting deeper than ${maxDepth} levels`, length: `more than ${maxChars} characters`, time: `analysis longer than ${maxMs} ms` }[kind] || "an inspection limit";
  return `the command is too complex for the harness to inspect completely (${what}), so it is refused rather than allowed on a partial read; split it into smaller commands`;
};

/**
 * Unified command security analyzer. Returns `{ ruleId, reason }` or null.
 * @param {string} command
 * @param {{ protectedPaths?: string[], root?: string | null }} [options]
 */
export function classifyCommandRefusal(command, options = {}) {
  const protectedList = (options.protectedPaths ?? []).filter((p) => p !== "docs/DECISIONS.md"), root = options.root ?? null;
  const envMap = new Map(), envUnresolved = new Map();
  return visitCommand(command, {
    envMap, envUnresolved,
    onLimit: (kind) => ({ ruleId: REFUSAL_RULES.COMMAND_TOO_COMPLEX, reason: tooComplexReason(kind) }),
    onPipeline: (stages) => {
      let sawCodec = false;
      for (const stage of stages) {
        const bins = segments(stage).map((s) => unwrapCommandTokens(tokenizeShellArgs(s, envMap)).bin).filter(Boolean);
        if (sawCodec && bins.some((b) => PIPE_INTERPRETER_BINS.has(b))) {
          return { ruleId: REFUSAL_RULES.PIPE_CODEC_TO_INTERPRETER, reason: "piping an encoded/compressed decoder stream into a shell or interpreter bypasses static inspection" };
        }
        if (bins.some((b) => PIPE_CODEC_BINS.has(b))) sawCodec = true;
      }
      return null;
    },
    onPart: ({ part, tokens, unwrapped }) => {
      if (tokens.length === 0) return null;
      const envRefusal = checkDangerousEnv(tokens, unwrapped);
      if (envRefusal) return { result: envRefusal };
      const { bin, args } = unwrapped;
      const psEncRefusal = checkPsEncodedCommandRefusal(bin, args);
      if (psEncRefusal) return { result: psEncRefusal };
      const winTokens = part.includes("\\") ? rawWinTokens(part) : null;
      const winUnwrapped = winTokens ? unwrapCommandTokens(winTokens) : null;
      const protHit = checkProtectedMutation(tokens, unwrapped, protectedList, root) ||
        (winTokens ? checkProtectedMutation(winTokens, winUnwrapped, protectedList, root) : null);
      if (protHit) {
        return {
          result: {
            ruleId: REFUSAL_RULES.PROTECTED_SHELL_MUTATION,
            reason: protHit.startsWith("~/")
              ? `${protHit} decides what runs in later sessions or shells (agent settings, shell start-up, SSH or git config); only the owner changes it, by hand`
              : `${protHit} is protected (docs/PROTECTED.txt) and modifying it from the shell bypasses the DECISIONS guard; edit it with the file editor after writing a DECISIONS entry`,
          },
        };
      }
      const git = normalizeGitSubcommand(unwrapped);
      if (git) { const gitRefusal = checkGitCommand(git, protectedList, root); if (gitRefusal) return { result: gitRefusal }; }
      const miscRefusal = checkMiscCommand({ part, tokens, unwrapped, root });
      if (miscRefusal) return { result: miscRefusal };
      const sbxWhy = checkSandboxRunnerFlags(bin, args, options.protectedPaths ?? [], root);
      if (sbxWhy) return { result: { ruleId: REFUSAL_RULES.SANDBOX_FLAGS_INVALID, reason: sbxWhy } };
      const rmWhy = checkRmCommand(bin, args);
      if (rmWhy) return { result: { ruleId: REFUSAL_RULES.RECURSIVE_ROOT_DELETE, reason: rmWhy } };
      const findWhy = bin === "find" ? checkFindDelete(args) : null;
      if (findWhy) return { result: { ruleId: REFUSAL_RULES.FIND_BULK_DELETE, reason: findWhy } };
      if (extractNestedCommands({ ...unwrapped, rawPart: part }).length === 0 && !SQL_NON_EXEC_BINS.has(bin) &&
          /prisma migrate reset|prisma db push .*--(force-reset|accept-data-loss)|drop\s+(?:table|database|schema)\b|truncate\s+table\b|delete\s+from\s+[a-z_"']+\s*(?:;|$)/i.test(part)) {
        return { result: { ruleId: REFUSAL_RULES.DESTRUCTIVE_DB_QUERY, reason: "a destructive database reset, drop, or unbounded delete" } };
      }
      if ((bin === "docker" || bin === "docker-compose") && /docker(-compose| compose) down\b.*(\s-v\b|--volumes)|docker volume (rm|prune)|docker system prune/.test(part.toLowerCase())) {
        return { result: { ruleId: REFUSAL_RULES.DOCKER_VOLUME_DESTROY, reason: "removing Docker volumes destroys stored data" } };
      }
      for (let i = 0; i < tokens.length - 1; i++) if (tokens[i] === "<" && isSecretPath(deobfuscatePsToken(tokens[i + 1]))) return { result: { ruleId: REFUSAL_RULES.SECRET_FILE_READ, reason: SECRET_READ } };
      if (winTokens) for (let i = 0; i < winTokens.length - 1; i++) if (winTokens[i] === "<" && isSecretPath(deobfuscatePsToken(winTokens[i + 1]))) return { result: { ruleId: REFUSAL_RULES.SECRET_FILE_READ, reason: SECRET_READ } };
      const sbxIdx = isSandboxInvocation(bin, args, root) ? findSandboxScriptIndex(bin, args) : -1;
      // The first operand of grep/sed/awk is a pattern or program, not a path (audit F07).
      const patIdx = patternOperandIndex(bin, args);
      const hasSecretArg =
        (bin && !SECRET_PRINT_SAFE_BINS.has(bin) && args.some((a, i) => i !== sbxIdx && i !== patIdx && isSecretArg(a))) ||
        (winUnwrapped?.bin && !SECRET_PRINT_SAFE_BINS.has(winUnwrapped.bin) && winUnwrapped.args.some((a, i) => i !== sbxIdx && i !== patternOperandIndex(winUnwrapped.bin, winUnwrapped.args) && isSecretArg(a)));
      if (hasSecretArg) return { result: { ruleId: REFUSAL_RULES.SECRET_FILE_READ, reason: SECRET_READ } };
      if (DOTNET_IO_RE.test(part)) { const w = checkInlineCodeRefusal(part, protectedList, root); if (w) return { result: w }; }
      if (isInlineEvalCommand(bin, args) && !SHELL_BINS.has(bin)) { const w = checkInlineCodeRefusal(args.join(" "), protectedList, root); if (w) return { result: w }; }
      return null;
    },
    onHeredoc: (hd, { pipeBins, walk }) => {
      if (pipeBins.some((b) => SHELL_BINS.has(b) || b === "eval")) { walk(hd.body); return null; }
      return pipeBins.some((b) => SCRIPT_INTERPRETER_BINS.has(b)) ? checkInlineCodeRefusal(hd.body, protectedList, root) : null;
    },
  });
}

/**
 * Unified command security analyzer. Returns a refusal reason string or null.
 * @param {string} command
 * @param {{ protectedPaths?: string[], root?: string | null }} [options]
 */
export function refusalFor(command, options = {}) {
  return classifyCommandRefusal(command, options)?.reason ?? null;
}

/**
 * Whether `absTarget` is Claude Code's own plan file: `<name>.md` directly in `plans/` of the host
 * config directory (`~/.claude`, or `$CLAUDE_CONFIG_DIR` when set), where neither `plans` nor the
 * file is a symlink, the file has one link, and the name is not a secret. The write guard allows it
 * in plan mode only (plan finding P8).
 */
export function isHostPlanFile(absTarget, { home = os.homedir(), env = process.env } = {}) {
  const abs = path.resolve(String(absTarget ?? ""));
  const name = path.basename(abs);
  if (!/^[\w-][\w.-]*\.md$/i.test(name) || isSecretPath(abs)) return false;
  const same = (a, b) => (process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b);
  const configDirs = [path.join(path.resolve(String(home)), ".claude")];
  if (env?.CLAUDE_CONFIG_DIR) configDirs.push(path.resolve(String(env.CLAUDE_CONFIG_DIR)));
  for (const configDir of configDirs) {
    if (!same(path.dirname(abs), path.join(configDir, "plans"))) continue;
    try {
      if (!same(realpathThroughAncestor(abs), path.join(realpathThroughAncestor(configDir), "plans", name))) continue;
      let st = null;
      try { st = lstatSync(abs); } catch {}
      if (st && (st.isSymbolicLink() || !st.isFile() || st.nlink > 1)) continue;
      return true;
    } catch {}
  }
  return false;
}

/**
 * File-write perimeter guard returning `{ ruleId, reason }` or null.
 * Allows Antigravity brain artifacts inside `~/.gemini/antigravity/brain/` (excluding secrets) and
 * blocks out-of-workspace writes, `.git` hooks/config/info, secret files, and unapproved `PROTECTED.txt` edits.
 * With `planMode: true` (Claude Code plan mode) the host's own plan file is allowed (`isHostPlanFile`).
 */
export function classifyWriteRefusal(target, root, { hasDecision = false, planMode = false, home = undefined, env = undefined } = {}) {
  if (!target) return null;
  const cleanTarget = stripNtfsArtifacts(target);
  if (!cleanTarget) return null;
  const baseRoot = root ? path.resolve(root) : process.cwd(), absTarget = path.resolve(baseRoot, cleanTarget.replace(/\\/g, "/"));
  const brainRelRaw = path.relative(path.resolve(os.homedir(), ".gemini", "antigravity", "brain"), absTarget);
  const brainRel = brainRelRaw.split(path.sep).join("/");
  if (brainRel && !brainRel.startsWith("..") && !path.isAbsolute(brainRelRaw) && !path.posix.isAbsolute(brainRel) && !isSecretPath(absTarget)) return null;
  const relRaw = path.relative(baseRoot, absTarget);
  const outside = (r, raw) => r.startsWith("..") || path.isAbsolute(raw) || path.posix.isAbsolute(r);
  // A symlink may point the write elsewhere: check the real path as well (audit F28).
  let realRelRaw = relRaw;
  try { realRelRaw = path.relative(realpathThroughAncestor(baseRoot), realpathThroughAncestor(absTarget)); } catch {}
  const lexRel = relRaw.split(path.sep).join("/"), realRel = realRelRaw.split(path.sep).join("/");
  if (outside(lexRel, relRaw) || outside(realRel, realRelRaw)) {
    if (planMode === true && outside(realRel, realRelRaw) && isHostPlanFile(absTarget, { home, env })) return null;
    return {
      ruleId: REFUSAL_RULES.WRITE_OUTSIDE_WORKSPACE,
      reason: `Blocked: ${target} is outside the workspace root (${baseRoot})${outside(lexRel, relRaw) ? "" : " through a symlink"}; modifying host or global harness files is refused.`,
    };
  }
  const rels = lexRel === realRel ? [lexRel] : [lexRel, realRel];
  // Audit F33: `AGENTS~1.MD` is judged as each protected path it can abbreviate.
  rels.push(...expandShortRel(lexRel, [...loadProtectedPaths(baseRoot), ...BUILTIN_PROTECTED]));
  for (const rel of rels) {
    const refusal = classifyWorkspaceRel(rel, absTarget, hasDecision, baseRoot);
    if (refusal) return refusal;
  }
  return null;
}

function classifyWorkspaceRel(rel, absTarget, hasDecision, baseRoot) {
  if (GIT_INTERNAL_RE.test(rel)) {
    return {
      ruleId: REFUSAL_RULES.WRITE_GIT_INTERNAL,
      reason: `Blocked: modifying ${rel} is refused (git hooks and config are protected).`,
    };
  }
  if (isSecretPath(absTarget) || isSecretPath(rel)) {
    return {
      ruleId: REFUSAL_RULES.WRITE_SECRET_FILE,
      reason: `Blocked: ${rel} is a secret/credential file; writing live secret files is refused (\`.env.example\` is allowed).`,
    };
  }
  if (rel.toLowerCase() !== "docs/decisions.md" && (protectedDirOf(rel) || loadProtectedPaths(baseRoot).some((p) => p.toLowerCase() === rel.toLowerCase()))) {
    const approval = typeof hasDecision === "function" ? hasDecision() : hasDecision;
    if (!approval) {
      return {
        ruleId: REFUSAL_RULES.WRITE_PROTECTED_NO_DECISION,
        reason: `Blocked: ${rel} is protected (docs/PROTECTED.txt) and docs/DECISIONS.md has no pending entry.`,
      };
    }
    // A pending entry's text unlocks only the paths it names (audit F22); `true` is the legacy all-paths form.
    if (typeof approval === "string" && !decisionCoversPath(approval, rel)) {
      return {
        ruleId: REFUSAL_RULES.WRITE_PROTECTED_NOT_NAMED,
        reason: `Blocked: ${rel} is protected (docs/PROTECTED.txt) and the pending docs/DECISIONS.md entry does not name it; list \`${rel}\` (or its directory as \`${path.posix.dirname(rel)}/*\`) in the entry.`,
      };
    }
  }
  return null;
}

/**
 * Text of the valid dated DECISIONS entries added since `HEAD` (uncommitted), or "" when none.
 * The approval window ends at commit; `RULES_BASE_REF` deliberately does not widen it (audit F21).
 */
export function pendingDecisionText(root) {
  try {
    const decPath = path.join(root, "docs", "DECISIONS.md");
    if (!existsSync(decPath)) return "";
    const text = readFileSync(decPath, "utf8").replace(/\r\n/g, "\n");
    const res = spawnSync("git", ["diff", "--unified=0", "HEAD", "--", "docs/DECISIONS.md"], { cwd: root, encoding: "utf8", timeout: 10_000 });
    if (res.status !== 0) return "";
    const added = new Set([...String(res.stdout).matchAll(/^\+(## \d{4}-\d{2}-\d{2}\s+—\s+\S.*)$/gm)].map((m) => m[1].trim()));
    const valid = text.split(/^(?=## )/m).filter((sec) => added.has(sec.split("\n")[0].trim()) &&
      /^- \*\*Decision:\*\*\s+\S/m.test(sec) && /^- \*\*Why:\*\*\s+\S/m.test(sec) && /^- \*\*Status:\*\*\s+\S/m.test(sec));
    return valid.join("\n");
  } catch {
    return ""; // fail closed when git is unavailable
  }
}

/** Whether DECISIONS text names `rel` exactly or through a glob such as `.claude/hooks/*`. */
export function decisionCoversPath(text, rel) {
  const target = String(rel).replace(/\\/g, "/").toLowerCase(), body = String(text ?? "").toLowerCase();
  const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  if (new RegExp(`(?:^|[^\\w./-])${esc(target)}(?=$|[^\\w/-])`).test(body)) return true;
  for (const [glob] of body.matchAll(/[\w./-]*\*[\w.*/-]*/g)) {
    if (!glob.includes("/")) continue; // a bare `*` or `*.md` names nothing specific
    const re = new RegExp(`^${glob.split("*").map(esc).join("[^/]*")}$`);
    if (re.test(target)) return true;
  }
  return false;
}

const HOOK_CONTROL_FILE_RE = /^(?:\.claude\/settings(?:\.local)?\.json|zcode\.json|\.agents\/hooks\.json|\.cursor\/hooks\.json|\.codex\/(?:hooks\.json|config\.toml))$/i;
const HOOK_DISABLE_RE = /disableAllHooks|HARNESS_NO_SANDBOX_WRAP|RULES_BASE_REF|"enabled"\s*:\s*false/i;

/** Refuses new text for a hook-control file that switches guards off, approval or not (audit F21). */
export function classifyWriteContent(target, root, texts = []) {
  const baseRoot = root ? path.resolve(root) : process.cwd();
  const abs = path.resolve(baseRoot, stripNtfsArtifacts(String(target ?? "")).replace(/\\/g, "/"));
  let realRel = "";
  try { realRel = path.relative(realpathThroughAncestor(baseRoot), realpathThroughAncestor(abs)).split(path.sep).join("/"); } catch {}
  const rel = [path.relative(baseRoot, abs).split(path.sep).join("/"), realRel].find((r) => HOOK_CONTROL_FILE_RE.test(r));
  if (!rel) return null;
  const hit = texts.map((t) => String(t ?? "")).join("\n").match(HOOK_DISABLE_RE);
  return hit ? { ruleId: REFUSAL_RULES.HOOKS_DISABLE, reason: `Blocked: writing \`${hit[0]}\` into ${rel} would switch harness guards off; only the owner may do that, by hand` } : null;
}

const LIVE_MODULE_RE = /^(?:harness\/global|\.claude\/hooks|scripts)\/[^/]+\.(?:mjs|js|cjs)$/i;

/** Text a Write, Edit or MultiEdit call would leave in `abs`, or null when it cannot be known. */
export function prospectiveWriteText(abs, input = {}) {
  if (typeof input?.content === "string") return input.content;
  if (typeof input?.CodeContent === "string") return input.CodeContent; // Antigravity's whole-file write
  const edits = Array.isArray(input?.edits) ? input.edits : [input];
  let text;
  try { text = readFileSync(abs, "utf8"); } catch { return null; }
  for (const e of edits) {
    const oldS = e?.old_string, newS = e?.new_string;
    if (typeof oldS !== "string" || typeof newS !== "string" || oldS === "") return null;
    if (e?.replace_all === true) {
      text = text.split(oldS).join(newS);
      continue;
    }
    const i = text.indexOf(oldS);
    if (i < 0 || text.indexOf(oldS, i + 1) >= 0) return null; // the edit tool rejects it itself
    text = text.slice(0, i) + newS + text.slice(i + oldS.length);
  }
  return text;
}

/**
 * Names a module exports, or null when unclear (`export *`, re-exports, destructuring). Only
 * statements at the start of a line count: stripping comments by pattern would also eat code.
 */
export function exportedNames(text) {
  const t = String(text);
  if (/^export\s*\*|^export\s*\{[^}]*\}\s*from\b|^export\s+(?:const|let|var)\s*[{[]/m.test(t)) return null;
  const names = new Set();
  for (const m of t.matchAll(/^export\s+(?:async\s+)?(?:function\s*\*?\s*|(?:class|const|let|var)\s+)([\w$]+)/gm)) names.add(m[1]);
  if (/^export\s+default\b/m.test(t)) names.add("default");
  for (const m of t.matchAll(/^export\s*\{([^}]*)\}/gm)) {
    for (const part of stripBraceComments(m[1]).split(",")) {
      const p = part.trim();
      if (p) names.add(p.split(/\s+as\s+/).pop().trim());
    }
  }
  return names;
}

/** Text between `{` and `}` of an import or export list, without comments. */
function stripBraceComments(s) {
  return String(s).replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/[^\n]*/g, "");
}

/** Static named imports of relative modules: [{ spec, names }]. */
export function namedImports(text) {
  const out = [];
  for (const m of String(text).matchAll(/^import\s+(?:[\w$]+\s*,\s*)?\{([^}]*)\}\s*from\s*["'](\.[^"']+)["']/gm)) {
    const names = stripBraceComments(m[1]).split(",").map((p) => p.trim().split(/\s+as\s+/)[0].trim()).filter(Boolean);
    out.push({ spec: m[2], names });
  }
  return out;
}

/**
 * The first broken named import between hook modules after `text` lands in `abs`, or null:
 * `text` imports a name its relative source does not export, or drops an export another hook
 * module imports. Unclear modules are skipped: a false refusal costs more than a missed one.
 */
export function brokenHookImport(abs, text, root) {
  const rel = (p) => path.relative(root, p).split(path.sep).join("/");
  for (const { spec, names } of namedImports(text)) {
    const src = path.resolve(path.dirname(abs), spec);
    if (src === abs) continue;
    let srcText;
    try { srcText = readFileSync(src, "utf8"); } catch { continue; }
    const have = exportedNames(srcText);
    if (!have) continue;
    // A name the patterns miss but the source spells somewhere may be a real export: allow.
    const missing = names.find((n) => !have.has(n) && !new RegExp(`(?<![\\w$])${n.replace(/\$/g, "\\$")}(?![\\w$])`).test(srcText));
    if (missing) return `${rel(abs)} imports \`${missing}\`, which ${rel(src)} does not export: add the export first`;
  }
  let oldText;
  try { oldText = readFileSync(abs, "utf8"); } catch { return null; }
  const before = exportedNames(oldText), after = exportedNames(text);
  if (!before || !after) return null;
  const dropped = [...before].filter((n) => !after.has(n));
  if (!dropped.length) return null;
  const foldCase = process.platform === "win32" || process.platform === "darwin";
  const same = (a, b) => (foldCase ? a.toLowerCase() === b.toLowerCase() : a === b);
  for (const dir of ["harness/global", ".claude/hooks", "scripts"]) {
    let files = [];
    try { files = readdirSync(path.join(root, dir)).filter((f) => /\.(?:mjs|js)$/.test(f)); } catch { continue; }
    for (const f of files) {
      const other = path.join(root, dir, f);
      if (same(other, abs)) continue;
      let otherText;
      try { otherText = readFileSync(other, "utf8"); } catch { continue; }
      for (const { spec, names } of namedImports(otherText)) {
        if (!same(path.resolve(path.dirname(other), spec), abs)) continue;
        const used = names.find((n) => dropped.includes(n));
        if (used) return `${rel(other)} imports \`${used}\` from ${rel(abs)}, which this write removes: change the importer first`;
      }
    }
  }
  return null;
}

/** Time the write check may take before the hook's own 15 s timeout blocks the call. */
const WRITE_CHECK_BUDGET_MS = 12_000;
/** A new module the write probes target: the write runs the module checks a fix to a hook takes. */
const SMOKE_PROBE_MODULE = "scripts/smoke-probe.mjs";
const SMOKE_PROBE_TEXT = "export const probe = 1;\n";
/**
 * A protected module the copy holds, approved by a pending DECISIONS entry: writes to it take the
 * approval path every fix to a protected hook module takes, and Edits of it the Edit path.
 */
const SMOKE_PROTECTED_MODULE = "scripts/smoke-protected.mjs";
const SMOKE_HOOK_FOLDER_MODULE = ".claude/hooks/harness-smoke-probe.mjs";
const SMOKE_PENDING_ENTRY = `\n## 2026-01-01 — Smoke probe\n\n- **Decision:** \`${SMOKE_PROTECTED_MODULE}\` changes in the probe.\n- **Why:** probe.\n- **Status:** active.\n`;
/**
 * Hook entry points as their hosts start them (`node <file> ...args`, the payload on stdin).
 * Refused and allowed calls run both branches; the write of a new module runs the hook-module
 * write path itself. `mustAllow` marks a call whose refusal is itself a failure. `%ROOT%` is the
 * copy's root.
 */
const SMOKE_CALLS = (() => {
  const claude = (tool, input) => ({ session_id: "harness-smoke", cwd: "%ROOT%", tool_name: tool, tool_input: input });
  const agy = (name, args) => ({ conversationId: "harness-smoke", cwd: "%ROOT%", workspacePaths: ["%ROOT%"], toolCall: { name, args } });
  const bash = (command) => claude("Bash", { command });
  const write = claude("Write", { file_path: SMOKE_PROBE_MODULE, content: SMOKE_PROBE_TEXT });
  const agyWrite = agy("write_to_file", { TargetFile: `%ROOT%/${SMOKE_PROBE_MODULE}`, CodeContent: SMOKE_PROBE_TEXT });
  const agyRead = agy("view_file", { AbsolutePath: "%ROOT%/README.md" });
  const agent = claude("Agent", { subagent_type: "explorer", description: "self-check" });
  const protectedWrite = claude("Write", { file_path: SMOKE_PROTECTED_MODULE, content: "export const probe = 2;\n" });
  const protectedEdit = claude("MultiEdit", { file_path: SMOKE_PROTECTED_MODULE, edits: [{ old_string: "probe = 1", new_string: "probe = 2" }, { old_string: "export", new_string: "export", replace_all: true }] });
  const APPROVED = "an approved write to a protected module", EDIT = "an approved edit of a protected module";
  // A module that does not exist yet in a hook folder: branches specific to those folders run, and
  // the smoke check it starts in turn stops at once (new file), so probes never nest.
  const HOOK_FOLDER = "a write to a new module in .claude/hooks";
  const hookFolderWrite = claude("Write", { file_path: SMOKE_HOOK_FOLDER_MODULE, content: SMOKE_PROBE_TEXT });
  const REFUSED_CMD = "a refused command", ALLOWED_CMD = "an allowed command", ALLOWED_READ = "an allowed read", NEW_MODULE = "a write to a hook module";
  const hooks = ".claude/hooks", global = "harness/global";
  return [
    [REFUSED_CMD, `${hooks}/guard-bash.mjs`, [], bash("git reset --hard")],
    [ALLOWED_CMD, `${hooks}/guard-bash.mjs`, [], bash("echo ok")],
    ["a refused read", `${hooks}/guard-read.mjs`, [], claude("Read", { file_path: ".env" })],
    [ALLOWED_READ, `${hooks}/guard-read.mjs`, [], claude("Read", { file_path: "README.md" })],
    ["a refused write", `${hooks}/guard-docs.mjs`, [], claude("Write", { file_path: ".git/config", content: "x" })],
    ["an allowed write", `${hooks}/guard-docs.mjs`, [], claude("Write", { file_path: ".scratch/probe.txt", content: "x" })],
    [NEW_MODULE, `${hooks}/guard-docs.mjs`, [], write],
    [APPROVED, `${hooks}/guard-docs.mjs`, [], protectedWrite],
    [HOOK_FOLDER, `${hooks}/guard-docs.mjs`, [], hookFolderWrite],
    [EDIT, `${hooks}/guard-docs.mjs`, [], protectedEdit],
    ["an allowed sub-agent", `${hooks}/guard-agent.mjs`, [], agent, { env: { HARNESS_MAX_SUBAGENTS: "4" }, mustAllow: true }],
    // Its own session: the two guard-agent probes run in parallel and must not wait on one counter lock.
    ["a sub-agent over the limit", `${hooks}/guard-agent.mjs`, [], { ...agent, session_id: "harness-smoke-limit" }, { env: { HARNESS_MAX_SUBAGENTS: "0" } }],
    [REFUSED_CMD, `${hooks}/host-adapter.mjs`, ["cursor", "beforeShellExecution"], { command: "git reset --hard", cwd: "%ROOT%" }],
    [ALLOWED_CMD, `${hooks}/host-adapter.mjs`, ["cursor", "beforeShellExecution"], { command: "echo ok", cwd: "%ROOT%" }],
    [NEW_MODULE, `${hooks}/host-adapter.mjs`, ["codex", "pre-tool"], write],
    [EDIT, `${hooks}/host-adapter.mjs`, ["codex", "pre-tool"], protectedEdit],
    [ALLOWED_READ, `${hooks}/host-adapter.mjs`, ["cursor", "beforeReadFile"], { file_path: "README.md" }],
    [REFUSED_CMD, `${hooks}/agy-adapter.mjs`, ["guard-bash"], agy("run_command", { CommandLine: "git reset --hard" })],
    [ALLOWED_CMD, `${hooks}/agy-adapter.mjs`, ["guard-bash"], agy("run_command", { CommandLine: "echo ok" })],
    [NEW_MODULE, `${hooks}/agy-adapter.mjs`, ["guard-docs"], agyWrite],
    [ALLOWED_READ, `${hooks}/agy-adapter.mjs`, ["guard-read"], agyRead],
    [REFUSED_CMD, `${global}/claude-global.mjs`, ["guard-command"], bash("git reset --hard")],
    [ALLOWED_CMD, `${global}/claude-global.mjs`, ["guard-command"], bash("echo ok")],
    [NEW_MODULE, `${global}/claude-global.mjs`, ["guard-write"], write],
    [APPROVED, `${global}/claude-global.mjs`, ["guard-write"], protectedWrite],
    [HOOK_FOLDER, `${global}/claude-global.mjs`, ["guard-write"], hookFolderWrite],
    [EDIT, `${global}/claude-global.mjs`, ["guard-write"], protectedEdit],
    [ALLOWED_READ, `${global}/claude-global.mjs`, ["guard-read"], claude("Read", { file_path: "%ROOT%/README.md" })],
    [ALLOWED_CMD, `${global}/agy-global.mjs`, ["guard-command"], agy("run_command", { CommandLine: "echo ok" })],
    [NEW_MODULE, `${global}/agy-global.mjs`, ["guard-write"], agyWrite],
    [ALLOWED_READ, `${global}/agy-global.mjs`, ["guard-read"], agyRead],
  ].map(([label, file, args, payload, { env = {}, mustAllow = false } = {}]) => ({ label, file, args, input: JSON.stringify(payload), env, mustAllow }));
})();
/** Answers that mean a guard failed rather than decided: the shared fail-closed reason and guard-agent's own. */
const SMOKE_FAILURE_MARKERS = [FAIL_CLOSED_REASON, "could not keep the sub-agent count"];
const SMOKE_DIRS = ["harness/global", ".claude/hooks"];
const SMOKE_FILES = ["docs/PROTECTED.txt", "scripts/sandbox-run.mjs"];
/** Limits of the repository copy; past them the probe copies only the hook folders and SMOKE_FILES. */
const SMOKE_COPY_MAX_FILES = 2000, SMOKE_COPY_MAX_BYTES = 20 * 1024 * 1024;
// Imports each module named on its command line and reports every result on a line of its own.
const SMOKE_IMPORTER = `
import { pathToFileURL } from "node:url";
const line = (err) => (err instanceof Error ? err.name + ": " + err.message : String(err)).split("\\n")[0].slice(0, 120);
for (const f of process.argv.slice(1)) { // under \`node -e\` the arguments start at 1
  try { await import(pathToFileURL(f).href); process.stdout.write("\\n@@smoke-ok " + f + "\\n"); }
  catch (err) { process.stdout.write("\\n@@smoke-fail " + f + "\\t" + line(err) + "\\n"); }
}
process.exit(0);
`;
// Runs inside the sandbox. Probes the written copy ("new") and, for what fails there, the unchanged
// copy ("old"); writes the failures new after the write to a file, since stdout carries the
// modules' own output. Every probe runs in its own process group, which is killed when the probe
// ends or at its deadline; the runner stops itself before the caller's timeout, so nothing
// outlives the check. A probe that times out or dies by a signal is no verdict. The probes get
// their harness home here, not from sandbox-run's environment: its Seatbelt profile denies that path.
const SMOKE_RUNNER = `
import { spawn } from "node:child_process";
import { existsSync, writeFileSync } from "node:fs";
import os from "node:os";
const [out, dir, budget] = process.argv.slice(2);
// On Linux \`unshare -Unpf\` makes this process PID 1 of its own PID and network namespaces. Any
// other PID means sandbox-run fell back to Landlock alone, which leaves UDP and signals open:
// start no proposed code (no verdict).
if (process.platform === "linux" && process.pid !== 1) process.exit(4);
const spec = JSON.parse(process.env.HARNESS_SMOKE_SPEC);
const stopAt = Date.now() + Number(budget);
const live = new Set();
const killGroup = (c) => { try { process.kill(-c.pid, "SIGKILL"); } catch { try { c.kill("SIGKILL"); } catch {} } };
const guard = setTimeout(() => { for (const c of live) killGroup(c); process.exit(3); }, Number(budget) + 200);
const childEnv = { ...process.env, AGENT_HARNESS_HOME: dir + "/harness-home" };
delete childEnv.HARNESS_SMOKE_SPEC;
const run = (root, argv, input, env) => new Promise((resolve) => {
  const left = Math.min(4000, stopAt - Date.now());
  if (left <= 0) return resolve(null);
  let text = "", settled = false;
  let child;
  try { child = spawn(process.execPath, argv, { cwd: root, detached: true, stdio: ["pipe", "pipe", "pipe"], env: { ...childEnv, ...env, CLAUDE_PROJECT_DIR: root } }); } catch { return resolve(null); }
  live.add(child);
  const finish = (value) => { if (settled) return; settled = true; clearTimeout(timer); killGroup(child); live.delete(child); resolve(value); };
  const timer = setTimeout(() => finish(null), left);
  child.stdout.on("data", (d) => { text += d; });
  child.stderr.on("data", (d) => { text += d; });
  child.stdin.on("error", () => {});
  child.on("error", () => finish(null));
  // The output is read until "close", but at most 300 ms after "exit": a grandchild holding the
  // pipes open must not keep the runner waiting.
  child.on("exit", (code, signal) => {
    if (signal || code === null) return finish(null);
    child.on("close", () => finish({ status: code, text }));
    setTimeout(() => finish({ status: code, text }), 300);
  });
  child.stdin.end(input);
});
const limit = Math.max(2, Math.min(8, os.availableParallelism ? os.availableParallelism() : 2));
const pool = async (jobs) => {
  const results = new Array(jobs.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(limit, jobs.length) }, async () => {
    while (next < jobs.length) { const i = next++; results[i] = await jobs[i](); }
  }));
  return results;
};
const firstLine = (text) => (String(text).split("\\n").find((l) => /^\\w*Error\\b/.test(l.trim())) || "").trim().slice(0, 120);
const callFailure = (r, c) => {
  if (spec.markers.some((m) => r.text.includes(m))) return "answers with its guard-failure refusal" + (firstLine(r.text) ? ", " + firstLine(r.text) : "");
  if (r.status !== 0 && r.status !== 2) return firstLine(r.text) || "exit code " + r.status;
  if (c.mustAllow && (r.status !== 0 || /"permissionDecision"\\s*:\\s*"deny"/.test(r.text))) return "refuses a call it must allow";
  return null;
};
const probe = async (tree, imports, calls) => {
  const root = dir + "/" + tree;
  const jobs = [];
  if (imports.length) jobs.push(async () => {
    const r = await run(root, ["--input-type=module", "-e", spec.importer, ...imports.map((f) => root + "/" + f)], "", {});
    const text = r ? r.text : "";
    const res = {};
    for (const f of imports) {
      const fail = text.split("\\n").find((l) => l.startsWith("@@smoke-fail " + root + "/" + f + "\\t"));
      if (fail) res["load:" + f] = { kind: "load", file: f, detail: fail.split("\\t").slice(1).join("\\t") };
      else if (text.includes("@@smoke-ok " + root + "/" + f + "\\n")) res["load:" + f] = null;
    }
    return res;
  });
  for (const i of calls) {
    const c = spec.calls[i];
    if (!existsSync(root + "/" + c.file)) continue;
    jobs.push(async () => {
      const r = await run(root, [root + "/" + c.file, ...c.args], c.input.split("%ROOT%").join(JSON.stringify(root).slice(1, -1)), c.env);
      const detail = r ? callFailure(r, c) : null;
      return { ["call:" + i]: r ? (detail ? { kind: "call", file: c.file, args: c.args, label: c.label, detail } : null) : undefined };
    });
  }
  return Object.assign({}, ...(await pool(jobs)));
};
const after = await probe("new", spec.imports, spec.calls.map((_, i) => i));
const failed = Object.keys(after).filter((k) => after[k]);
let fresh = [];
if (failed.length) {
  const before = await probe("old",
    failed.filter((k) => k.startsWith("load:")).map((k) => k.slice(5)),
    failed.filter((k) => k.startsWith("call:")).map((k) => Number(k.slice(5))));
  // Only a clear pass before the write makes a failure new; an unclear result is no verdict.
  fresh = failed.filter((k) => k in before && before[k] === null).map((k) => after[k]);
}
clearTimeout(guard);
writeFileSync(out, JSON.stringify({ failures: fresh }));
process.exit(0);
`;

/**
 * Makes a probe copy a git repository in which `SMOKE_PROTECTED_MODULE` is protected and approved
 * by a pending DECISIONS entry, as a fix to a protected hook module is. Git runs here, on files
 * this function writes, before any proposed code starts; it throws on failure (no verdict).
 */
/** Milliseconds left before `deadline`; throws (no verdict) when too little is left to do anything. */
const smokeMsLeft = (deadline) => {
  const ms = deadline - Date.now();
  if (ms < 200) throw new Error("the smoke probe ran out of time");
  return ms;
};

function smokeApprovalFixture(tree, deadline = Infinity) {
  const git = (...args) => {
    const r = spawnSync("git", ["-c", "user.name=harness-smoke", "-c", "user.email=harness-smoke@invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null", ...args],
      { cwd: tree, encoding: "utf8", timeout: Math.min(3000, smokeMsLeft(deadline)), env: { PATH: process.env.PATH ?? "", HOME: tree, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: os.devNull } });
    if (r.status !== 0) throw new Error(`git ${args[0]} failed in the probe copy`);
  };
  const decisions = path.join(tree, "docs", "DECISIONS.md");
  const protectedList = path.join(tree, "docs", "PROTECTED.txt");
  mkdirSync(path.dirname(decisions), { recursive: true });
  mkdirSync(path.join(tree, path.dirname(SMOKE_PROTECTED_MODULE)), { recursive: true });
  writeFileSync(path.join(tree, SMOKE_PROTECTED_MODULE), "export const probe = 1;\n");
  let list = "";
  try { list = readFileSync(protectedList, "utf8"); } catch {}
  writeFileSync(protectedList, `${list.replace(/\n?$/, "\n")}${SMOKE_PROTECTED_MODULE}\n`);
  writeFileSync(decisions, "# Decisions\n");
  git("init", "-q");
  git("add", "--", "docs/DECISIONS.md");
  git("commit", "-q", "--no-verify", "-m", "probe");
  writeFileSync(decisions, `# Decisions\n${SMOKE_PENDING_ENTRY}`);
}

/**
 * Files of `root` the probe copy holds besides the hook folders: what `git ls-files` lists, minus
 * secret paths, within the copy limits; else only SMOKE_FILES. Git runs here, outside the sandbox,
 * on the real repository; proposed code never sees anything but the copy.
 */
/**
 * Whether the probe copy may take `rel` from `root`: a regular file, or a symlink whose real path
 * stays inside the repository, outside `.git`, and is no secret path. The copy is read with the
 * user's rights outside the sandbox, so a link must not carry a secret into reach of proposed code.
 */
function smokeCopyAllowed(root, rel) {
  const src = path.join(root, rel);
  let st;
  try { st = lstatSync(src); } catch { return false; }
  if (!st.isSymbolicLink()) {
    // A folder on the way may itself be a link: judge the real path then too.
    let real;
    try { real = realpathSync(src); } catch { return false; }
    const realRel = path.relative(realpathSync(root), real).split(path.sep).join("/");
    return st.isFile() && !realRel.startsWith("..") && !path.isAbsolute(realRel) && !isSecretPath(realRel);
  }
  let real;
  try { real = realpathSync(src); } catch { return false; }
  const realRel = path.relative(realpathSync(root), real).split(path.sep).join("/");
  if (!realRel || realRel.startsWith("..") || path.isAbsolute(realRel) || realRel.split("/").includes(".git") || isSecretPath(realRel)) return false;
  try { return statSync(real).isFile(); } catch { return false; }
}

function smokeCopyFiles(root, deadline = Infinity) {
  // Untracked files git does not ignore count too: a hook may import a module the agent just made.
  const r = spawnSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard"], { cwd: root, encoding: "utf8", timeout: Math.min(3000, smokeMsLeft(deadline)) });
  if (r.status !== 0) return SMOKE_FILES;
  // Hook registrations stay out: with them the global harness defers to the project's and its probes check nothing.
  const files = String(r.stdout ?? "").split("\0").filter((f) => f && !isSecretPath(f) && !f.split("/").some((p) => p === ".git") &&
    !/^(?:\.claude\/settings(?:\.local)?\.json|\.agents\/hooks\.json)$/i.test(f));
  if (files.length > SMOKE_COPY_MAX_FILES) return SMOKE_FILES;
  let bytes = 0;
  for (const f of files) {
    try { bytes += statSync(path.join(root, f)).size; } catch {}
    if (bytes > SMOKE_COPY_MAX_BYTES) return SMOKE_FILES;
  }
  return [...new Set([...files, ...SMOKE_FILES])];
}

/** The sandbox wrapper the harness trusts: the project's protected copy, else the global one. */
function smokeSandboxScript(root) {
  for (const p of [path.join(root, "scripts", "sandbox-run.mjs"), path.join(harnessHome(), "sandbox-run.mjs")]) if (existsSync(p)) return p;
  return null;
}

/** The sandbox flags of the probe: no network, and on Linux its own network and PID namespaces where the kernel allows them. */
const smokeSandboxFlags = (platform = process.platform) => ["--strict-kernel", "--no-net", ...(platform === "linux" ? ["--unshare-net"] : [])];

/**
 * Whether `hookSmokeFailure` can give a verdict here: the sandbox command the probe runs starts.
 * Elsewhere (Windows, no kernel sandbox, Landlock without `--no-net`) it always answers null.
 */
export function hookSmokeSupported(root, platform = process.platform) {
  // Linux only: on macOS the Seatbelt profile lets the runner signal no process but itself, so a
  // hung probe could not be ended; Windows has no kernel sandbox.
  if (platform !== "linux") return false;
  const sandbox = smokeSandboxScript(path.resolve(root));
  if (!sandbox) return false;
  // The same condition the runner checks: on Linux, its own namespaces (PID 1), else no probe.
  const probe = platform === "linux" ? "process.exit(process.pid === 1 ? 0 : 4)" : "0";
  const r = spawnSync(process.execPath, [sandbox, ...smokeSandboxFlags(platform), "--root", path.resolve(root), "--", process.execPath, "-e", probe], { cwd: root, encoding: "utf8", timeout: 10_000 });
  return r.status === 0;
}

/**
 * The first hook module that would fail to load, or hook entry point that would fail on a call,
 * once `text` is in `abs`, when it did not before, as a message; else null. The hooks then run
 * proposed code, so the probe runs only in the kernel sandbox, without network, on a temporary
 * copy of the repository's tracked files with its own harness home. Windows, a new file, a
 * timeout or any unclear result is null (no verdict).
 */
export function hookSmokeFailure(abs, text, root, { timeoutMs = 8000 } = {}) {
  const startedAt = Date.now();
  if (process.platform !== "linux" || timeoutMs < 1000) return null; // see hookSmokeSupported()
  const baseRoot = path.resolve(root);
  const rel = path.relative(baseRoot, abs).split(path.sep).join("/");
  if (!/^(?:harness\/global|\.claude\/hooks)\/[^/]+\.(?:mjs|js|cjs)$/i.test(rel) || !existsSync(abs)) return null;
  const sandbox = smokeSandboxScript(baseRoot);
  if (!sandbox) return null;
  let dir = "";
  try {
    dir = realpathSync(mkdtempSync(path.join(os.tmpdir(), "harness-smoke-")));
    // Copying and git calls stop at this deadline (no verdict); the sandbox needs the last second.
    const deadline = startedAt + timeoutMs - 1000;
    const extra = smokeCopyFiles(baseRoot, deadline);
    const files = [];
    for (const tree of ["old", "new"]) {
      for (const f of extra) {
        smokeMsLeft(deadline);
        const src = path.join(baseRoot, f);
        if (!smokeCopyAllowed(baseRoot, f)) continue;
        mkdirSync(path.dirname(path.join(dir, tree, f)), { recursive: true });
        try { writeFileSync(path.join(dir, tree, f), readFileSync(src)); } catch {}
      }
      for (const d of SMOKE_DIRS) {
        mkdirSync(path.join(dir, tree, d), { recursive: true });
        let names = [];
        try { names = readdirSync(path.join(baseRoot, d)); } catch {}
        for (const n of names) {
          const src = path.join(baseRoot, d, n);
          if (n.startsWith(".") || !smokeCopyAllowed(baseRoot, `${d}/${n}`)) continue; // a link inside the repository is followed
          try { writeFileSync(path.join(dir, tree, d, n), readFileSync(src)); } catch {}
          if (tree === "old" && /\.(?:mjs|js|cjs)$/i.test(n)) files.push(`${d}/${n}`);
        }
      }
      mkdirSync(path.join(dir, tree, ".scratch"), { recursive: true });
      if (!existsSync(path.join(dir, tree, "README.md"))) writeFileSync(path.join(dir, tree, "README.md"), "probe\n");
      smokeApprovalFixture(path.join(dir, tree), deadline);
    }
    writeFileSync(path.join(dir, "new", rel), text);
    if (!files.includes(rel)) files.unshift(rel);
    // The sandbox opens for writing only folders without protected files, which the copy root is not:
    // the folders the probes write to exist before it starts.
    for (const d of ["home", "tmp", "harness-home"]) mkdirSync(path.join(dir, d));
    const runner = path.join(dir, "smoke-runner.mjs"), out = path.join(dir, "home", "result.json");
    writeFileSync(runner, SMOKE_RUNNER);
    // The copy's time counts against the timeout; the runner's own deadline leaves room for the
    // sandbox to start and to write the result.
    const left = timeoutMs - (Date.now() - startedAt);
    if (left < 1000) return null;
    const budget = Math.max(500, left - 1000);
    const spec = { calls: SMOKE_CALLS, imports: files, markers: SMOKE_FAILURE_MARKERS, importer: SMOKE_IMPORTER };
    const r = spawnSync(process.execPath, [sandbox, ...smokeSandboxFlags(), "--root", dir, "--", process.execPath, runner, out, dir, String(budget)], {
      cwd: dir, encoding: "utf8", timeout: left, killSignal: "SIGKILL",
      env: { PATH: process.env.PATH ?? "", HOME: path.join(dir, "home"), TMPDIR: path.join(dir, "tmp"), TEMP: path.join(dir, "tmp"), TMP: path.join(dir, "tmp"), HARNESS_SMOKE_SPEC: JSON.stringify(spec) },
    });
    if (r.status !== 0 || !existsSync(out)) return null;
    const hit = JSON.parse(readFileSync(out, "utf8"))?.failures?.[0];
    if (!hit || typeof hit.file !== "string") return null;
    // Temporary paths name nothing in the repository: cut them out of what the agent and the audit log see.
    const detail = String(hit.detail ?? "").split(`${dir}/new/`).join("").split(`${dir}/old/`).join("").split(dir).join("<copy>").slice(0, 160);
    const where = `${hit.file}${Array.isArray(hit.args) && hit.args.length ? ` ${hit.args.join(" ")}` : ""}`;
    return hit.kind === "call"
      ? `after this write ${where} would fail on ${String(hit.label ?? "a call")} (${detail}), though it handles that call now`
      : `after this write ${where} would fail to load (${detail})`;
  } catch {
    return null;
  } finally {
    if (dir) try { rmSync(dir, { recursive: true, force: true }); } catch {}
  }
}

/**
 * Refuses a write after which a module the hooks load would not parse (`node --check`), or a
 * hook-control JSON file would not be JSON. The hooks fail closed, so such a file refuses every
 * later tool call and the agent can no longer repair it (plan C9). Unknown results allow.
 */
export function classifyWriteSyntax(target, root, input = {}) {
  const startedAt = Date.now();
  const baseRoot = root ? path.resolve(root) : process.cwd();
  const abs = path.resolve(baseRoot, stripNtfsArtifacts(String(target ?? "")).replace(/\\/g, "/"));
  const rel = path.relative(baseRoot, abs).split(path.sep).join("/");
  let realRel = rel; // a symlinked alias of a hook file is the hook file
  try { realRel = path.relative(realpathThroughAncestor(baseRoot), realpathThroughAncestor(abs)).split(path.sep).join("/"); } catch {}
  const isModule = LIVE_MODULE_RE.test(rel) || LIVE_MODULE_RE.test(realRel);
  if (!isModule && ![rel, realRel].some((r) => HOOK_CONTROL_FILE_RE.test(r) && /\.json$/i.test(r))) return null;
  const text = prospectiveWriteText(abs, input);
  if (text === null) return null;
  let detail = "";
  if (!isModule) {
    try { JSON.parse(text); return null; } catch (err) { detail = err instanceof Error ? err.message : String(err); }
  } else {
    let dir = "";
    try {
      // Real path: node prints `/private/var/...` for a macOS temp file under `/var`.
      dir = mkdtempSync(path.join(os.tmpdir(), "harness-check-"));
      dir = realpathSync(dir); // if this throws, `dir` still names the directory to remove
      const file = path.join(dir, path.basename(abs));
      writeFileSync(file, text);
      const r = spawnSync(process.execPath, ["--check", file], { encoding: "utf8", timeout: 5_000 });
      if (r.status === null) return null; // a timeout or a signal is no verdict
      if (r.status === 0) {
        const liveAbs = LIVE_MODULE_RE.test(realRel) ? path.resolve(baseRoot, realRel) : abs;
        const broken = brokenHookImport(liveAbs, text, baseRoot);
        if (broken) return { ruleId: REFUSAL_RULES.WRITE_BREAKS_HOOK, reason: `Blocked: ${broken}. The hooks would fail to load and refuse every later tool call.` };
        // The whole check stays inside 12 s of the hook's 15 s timeout, which blocks the call.
        const thrown = hookSmokeFailure(liveAbs, text, baseRoot, { timeoutMs: Math.min(8000, WRITE_CHECK_BUDGET_MS - (Date.now() - startedAt)) });
        return thrown ? { ruleId: REFUSAL_RULES.WRITE_BREAKS_HOOK, reason: `Blocked: ${thrown}. The guards fail closed, so it would refuse every later tool call, this fix included: add the import or definition first, then use it.` } : null;
      }
      const lines = String(r.stderr ?? "").split(/\r?\n/);
      const where = (lines.find((l) => l.startsWith(file)) ?? "").replace(file, rel);
      const what = (lines.find((l) => /^\w*Error\b/.test(l.trim())) ?? "syntax error").trim();
      detail = where ? `${where}: ${what}` : what;
    } catch {
      return null;
    } finally {
      if (dir) try { rmSync(dir, { recursive: true, force: true }); } catch {}
    }
  }
  return {
    ruleId: REFUSAL_RULES.WRITE_BREAKS_HOOK,
    reason: `Blocked: after this write ${rel} would not parse (${detail.slice(0, 200)}). ${isModule
      ? "The hooks load it and fail closed, so a broken copy would refuse every later tool call"
      : "A hook-control file that does not parse can switch the guards off"}; fix the new text and retry.`,
  };
}

/** Claude Code settings files that are in effect for `root`, for the session-start check. */
export function hookDisableFindings(root) {
  const files = [path.join(root, ".claude", "settings.json"), path.join(root, ".claude", "settings.local.json"), path.join(os.homedir(), ".claude", "settings.json")];
  const out = [];
  for (const f of files) {
    let text = "";
    try { text = readFileSync(f, "utf8"); } catch { continue; }
    const hit = text.match(HOOK_DISABLE_RE);
    if (hit) out.push(`${f}: ${hit[0]}`);
  }
  return out;
}

/**
 * File-write perimeter guard shared by project `guard-docs` and global `guard-write` hooks.
 * Returns a refusal reason string or null.
 */
export function writeRefusalFor(target, root, opts = {}) {
  return classifyWriteRefusal(target, root, opts)?.reason ?? null;
}

/**
 * Audit F20: a repository script is trusted by the file the shell will really open, not by its name.
 * `cwd` is the directory the command runs in (`null` = unknown: nothing relative is trusted).
 * The script must exist and its realpath must be a `TRUSTED_REPO_SCRIPTS` entry inside the realpath of `root`.
 */
export function isTrustedRepoScript(scriptPath, root, cwd = root) {
  if (!root) return false;
  const raw = expandHomePath(String(scriptPath ?? "").replace(/\\/g, "/"));
  const absolute = path.isAbsolute(raw) || path.posix.isAbsolute(raw);
  if (!raw || (!absolute && !cwd)) return false;
  let real, realRoot;
  try { real = realpathSync(path.resolve(cwd || root, raw)); realRoot = realpathSync(root); } catch { return false; }
  let rel = path.relative(realRoot, real).split(path.sep).join("/");
  if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) return false;
  if (process.platform === "win32") rel = rel.toLowerCase();
  return TRUSTED_REPO_SCRIPTS.has(rel);
}

/** Directory after a `cd`/`pushd`/`popd` part, or `null` when it cannot be known statically. */
function nextCwd(cwd, bin, args, argOffset, unresolvedList) {
  if (bin === "popd") return null;
  const operands = args.map((a, i) => [a, i]).filter(([a]) => !/^-[LPe@]+$/.test(a));
  if (operands.length === 0) return bin === "pushd" ? null : os.homedir();
  const [dest, i] = operands[0];
  if (dest === "-" || unresolvedList?.[argOffset + i]?.size > 0) return null;
  const target = expandHomePath(dest.replace(/\\/g, "/"));
  if (path.isAbsolute(target) || path.posix.isAbsolute(target)) return path.resolve(target);
  return cwd ? path.resolve(cwd, target) : null;
}

const assignsPath = (tokens, { bin, args, argOffset }) =>
  [...tokens.slice(0, bin ? argOffset - 1 : tokens.length), ...(ENV_DECL_BINS.has(bin) ? args : [])].some((t) => /^PATH\+?=/.test(t));

function hasPreloadFlag(bin, args) {
  if (!JS_EVAL_BINS.has(bin)) return false;
  for (const a of args) {
    if (a === "--") break;
    if (PRELOAD_FLAGS.has(a) || /^--(?:require|import|loader|experimental-loader|preload|env-file(?:-if-exists)?)=/i.test(a) || ((bin === "node" || bin === "nodejs") && /^-r.+/.test(a) && !a.startsWith("--"))) return true;
  }
  return false;
}

/** Finds an external script path executed directly or via an interpreter (including out-of-workspace `node --test`). */
export function findExternalScriptArg(bin, args, rawBin = "", root = null) {
  if (!SCRIPT_INTERPRETER_BINS.has(bin)) {
    if (!rawBin) return null;
    const normBin = String(rawBin).replace(/\\/g, "/");
    return (normBin.includes("/") && !/^(?:\/usr\/local|\/usr|\/bin|\/sbin|\/opt|\/snap)\//.test(normBin) && rawBin !== process.execPath) ||
      /\.(?:py|sh|bash|zsh|ksh|mjs|cjs|js|ts|ps1|rb|pl)$/i.test(normBin) ? rawBin : null;
  }
  if (isInlineEvalCommand(bin, args)) return null;
  if (bin === "powershell" || bin === "pwsh") {
    const parsed = parsePowerShellCli(args);
    return parsed.kind === "file" && parsed.file && parsed.file !== "-" ? parsed.file : null;
  }
  if (bin === "cmd") {
    const parsed = parseCmdCli(args);
    return parsed.kind === "file" && parsed.file && parsed.file !== "-" ? parsed.file : null;
  }
  const dd = args.indexOf("--"), pre = dd === -1 ? args : args.slice(0, dd);
  const isNode = bin === "node" || bin === "nodejs", hasNodeTest = isNode && pre.includes("--test");
  const baseRoot = root ? path.resolve(root) : process.cwd(), positionals = [];
  for (let i = (bin === "deno" || bin === "bun") && args[0] === "run" ? 1 : 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") { if (hasNodeTest) { positionals.push(...args.slice(i + 1).filter((x) => x !== "-")); break; } const n = args[i + 1]; return n && n !== "-" ? n : null; }
    if (a === "--version" || a === "-V" || a === "--help" || a === "-h" || (isNode && (a === "-v" || a === "--check"))) return null;
    if (isNode && a === "--test") continue;
    if ((bin === "deno" || bin === "bun") && i === 0 && a === "test") return null;
    if ((bin === "python" || bin === "python3") && a === "-m") {
      const mod = String(args[i + 1] ?? "").toLowerCase();
      if (new Set(["pytest", "mypy", "unittest", "ruff", "flake8", "black", "isort", "uvicorn", "pip", "venv"]).has(mod)) return null;
      return args[i + 1] || null;
    }
    if (/^(?:[012&]?>(?:>|\|)?|<)$/.test(a) || INTERP_VALUE_FLAGS.has(a) || NODE_TEST_VALUE_FLAGS.has(a)) { i++; continue; }
    if (!a.startsWith("-")) { if (!hasNodeTest) return a === "-" ? null : a; if (a !== "-") positionals.push(a); }
  }
  if (!hasNodeTest) return null;
  const baseInTmp = /^\/(?:var\/)?tmp(?:\/|$)/.test(baseRoot.replace(/\\/g, "/"));
  return positionals.find((p) => {
    const norm = expandHomePath(p.replace(/\\/g, "/")), rel = path.relative(baseRoot, path.resolve(baseRoot, norm)).split(path.sep).join("/");
    return rel.startsWith("..") || path.isAbsolute(rel) || path.posix.isAbsolute(rel) || (!baseInTmp && /^\/(?:var\/)?tmp(?:\/|$)/.test(norm));
  }) ?? null;
}

const RAW_SOCKET_BINS = new Set(["nc", "ncat", "netcat", "socat", "telnet"]);
const REMOTE_COPY_BINS = new Set(["scp", "rsync", "sftp"]);
const DNS_BINS = new Set(["dig", "nslookup", "host", "ping", "ping6", "drill"]);

/** Audit F26: a description of how the command uploads local data, or null. */
function networkUploadOf(bin, args, tokens, part) {
  if (bin === "curl") {
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      const long = /^--(?:data(?:-binary|-raw|-urlencode|-ascii)?|json|form)(?:=(.*))?$/.exec(a);
      let val = null;
      if (long) val = long[1] !== undefined ? long[1] : args[i + 1];
      else if (/^-[a-zA-Z]*[dF]$/.test(a)) val = args[i + 1]; // `-d @f`, `-sd @f`
      else if (/^-[dF]./.test(a)) val = a.slice(2); // `-d@f`
      if (val != null && /(?:^|=)@/.test(val)) return "`curl` posting a file";
      if (a === "-T" || a === "--upload-file" || /^-T./.test(a) || a.startsWith("--upload-file=")) return "`curl -T` uploading a file";
    }
  }
  if (bin === "wget" && args.some((a) => /^--(?:post|body)-file(?:=|$)/.test(a))) return "`wget --post-file`";
  if (RAW_SOCKET_BINS.has(bin) && tokens.some((t, i) => /^0?<$/.test(t) && tokens[i + 1] && tokens[i + 1] !== "/dev/null")) return `\`${bin}\` with a file as input`;
  if (REMOTE_COPY_BINS.has(bin) && args.some((a) => !a.startsWith("-") && /^(?:[^/\s]+@)?[A-Za-z0-9.-]+:/.test(a) && !/^[A-Za-z]:[\\/]/.test(a))) return `\`${bin}\` to a remote host`;
  if (DNS_BINS.has(bin) && /\$\(|`/.test(part)) return `\`${bin}\` with a run-time name`;
  return null;
}

const PS_EXEC_BINS = new Set(["iex", "invoke-expression", "start-process", "saps", "start-job", "sajb", "invoke-command", "icm"]);
// Fix 19: the same cmdlets (and the `start` alias) anywhere in a PowerShell command.
const PS_OPAQUE_EXEC_RE = new RegExp(String.raw`(?:^|[\s;|&({])(?:${[...PS_EXEC_BINS, "start"].join("|")})(?=[\s;|&)}]|$)`, "i");

const TREE_SKIP_DIRS = new Set([".git", "node_modules", ".venv", "venv", "__pycache__", "target", "dist", "build"]);

/** Audit F25: does a directory tree hold a secret-named file? Depth- and size-capped; a capped walk answers yes. */
export function treeHasSecret(dir, maxDepth = 4, budget = { left: 5000 }) {
  let entries;
  try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return false; }
  for (const e of entries) {
    if (--budget.left < 0) return true;
    if (isSecretName(e.name)) return true;
    if (e.isDirectory() && maxDepth > 0 && !TREE_SKIP_DIRS.has(e.name) && treeHasSecret(path.join(dir, e.name), maxDepth - 1, budget)) return true;
  }
  return false;
}

const isRecursiveGrep = (bin, args) =>
  (bin === "grep" || bin === "egrep" || bin === "fgrep") &&
  args.some((a) => a === "--recursive" || a === "--dereference-recursive" || /^-[A-Za-z]*[rR]/.test(a));
const isUnfilteredRg = (bin, args) =>
  bin === "rg" && args.some((a) => a === "--hidden" || a === "--no-ignore" || a === "-." || /^-u+$/.test(a) || /^--no-ignore-/.test(a));
const isArchiveCreate = (bin, args) =>
  (bin === "tar" && (args.some((a) => a === "--create" || /^-[A-Za-z]*c/.test(a)) || /^[A-Za-z]*c[A-Za-z]*$/.test(args[0] ?? ""))) ||
  (bin === "zip" && args.some((a) => a === "--recurse-paths" || /^-[A-Za-z]*r/.test(a)));

/** Audit F25: a whole-tree reader whose search roots (or the cwd) hold a secret file. */
function recursiveReadOfSecrets(bin, args, cwd) {
  const roots = args.filter((a) => a && !a.startsWith("-")).map((a) => path.resolve(cwd, a)).filter((p) => {
    try { return statSync(p).isDirectory(); } catch { return false; }
  });
  return (roots.length ? roots : [cwd]).some((r) => treeHasSecret(r));
}

// Audit F29 (opt-in, DECISIONS 2026-12-04 fix 14): commands that run the project's own code.
const PM_BINS = new Set(["npm", "pnpm", "yarn", "bun"]);
const PM_READONLY = new Set(["view", "info", "show", "ls", "list", "outdated", "audit", "why", "explain", "config", "help", "whoami", "search", "root", "prefix", "bin", "pack", "--version", "-v", "--help", "-h"]);
const CODE_RUNNER_BINS = new Set(["npx", "pnpx", "bunx", "uvx", "pytest", "py.test", "tox", "nox", "make", "gmake", "just", "rake", "gradle", "mvn", "ctest", "jest", "vitest", "mocha", "playwright"]);
const CODE_SUBCOMMANDS = {
  cargo: new Set(["test", "t", "run", "r", "build", "b", "bench", "check", "c", "clippy", "install"]),
  go: new Set(["test", "run", "build", "generate", "install", "get", "vet"]),
  pip: new Set(["install", "download", "wheel"]), pip3: new Set(["install", "download", "wheel"]),
  uv: new Set(["run", "sync", "pip", "add", "tool"]), poetry: new Set(["install", "run", "add", "update"]), pipenv: new Set(["install", "run", "sync"]),
  dotnet: new Set(["test", "run", "build", "restore"]), deno: new Set(["run", "test", "task", "install"]),
  bundle: new Set(["exec", "install"]), composer: new Set(["install", "update", "run", "run-script", "require"]),
};

/** Audit F29: what project code a command runs (`'npm test'`), or null. Only consulted under HARNESS_STRICT_EXEC=1. */
export function projectCodeRunOf(bin, args = []) {
  const sub = args.find((a) => !a.startsWith("-"));
  if (PM_BINS.has(bin)) {
    if (!sub) return bin === "npm" ? null : `'${bin}' (install)`;
    return PM_READONLY.has(sub) ? null : `'${bin} ${sub}'`;
  }
  if (CODE_RUNNER_BINS.has(bin)) return `'${bin}'`;
  if (CODE_SUBCOMMANDS[bin]?.has(sub)) return `'${bin} ${sub}'`;
  if (/^python[\d.]*$/.test(bin)) {
    const m = args.indexOf("-m");
    if (m >= 0 && /^(?:pytest|pip|unittest|tox|nox|build|setup)$/.test(args[m + 1] ?? "")) return `'${bin} -m ${args[m + 1]}'`;
  }
  return null;
}

/**
 * Fix 19: why a PowerShell command runs something the checks cannot see, or null. Cmdlets such as
 * `Start-Process git -ArgumentList 'reset','--hard'`, `iex $s`, `Start-Job { … }` (and the `start` alias),
 * and the call operators `& $cmd` / `& (…)` / `. $script`. These stay refused for the PowerShell tool: the
 * sandbox keeps secrets and protected files, not the working tree, and their bash forms are refused
 * outright where the payload is visible.
 */
export function powerShellOpaqueExec(command) {
  const plain = deobfuscatePsToken(String(command ?? ""));
  if (PS_OPAQUE_EXEC_RE.test(plain)) return "a PowerShell cmdlet that runs a command the harness cannot inspect";
  if (/(?:^|[\s;|({])[&.]\s*[$(]/.test(plain)) return "a PowerShell call operator whose target is decided at run time";
  return null;
}

/**
 * Fix 19 (F33 follow-up): the sandbox rewrite for the PowerShell tool, or null where it stays refused.
 * The POSIX `bash -c` form does not run in PowerShell; this one passes the command as `-EncodedCommand`
 * (UTF-16LE base64: nothing to quote) and no `--`. Not on Windows, where the sandbox is user-space only.
 */
export function powerShellSandboxRewrite(command, wrappedCommand, platform = process.platform) {
  if (platform === "win32" || powerShellOpaqueExec(command)) return null;
  const m = /^node (\S+) (--[a-z-]+) -- /.exec(String(wrappedCommand ?? ""));
  if (!m) return null;
  const encoded = Buffer.from(String(command ?? ""), "utf16le").toString("base64");
  return `node ${m[1]} ${m[2]} pwsh -NoProfile -NonInteractive -EncodedCommand ${encoded}`;
}

// Fix 18 (F29 follow-up): installs that strict exec sandboxes and that need the package registry.
const REGISTRY_INSTALL_SUBS = {
  npm: ["install", "i", "ci", "add", "update", "up", "upgrade"], pnpm: ["install", "i", "add", "update", "up", "upgrade"],
  yarn: ["install", "add", "upgrade", "up"], bun: ["install", "i", "add", "update"],
  pip: ["install", "download", "wheel"], pip3: ["install", "download", "wheel"], uv: ["sync", "add", "pip"],
  poetry: ["install", "add", "update"], pipenv: ["install", "sync"], cargo: ["install"], go: ["get"],
};

/** Fix 18: a package install that may reach the registries under `HARNESS_STRICT_EXEC=1` (`sandbox-run --net-registry`). */
export function isRegistryInstall(bin, args = []) {
  const sub = args.find((a) => !a.startsWith("-"));
  if (PM_BINS.has(bin) && bin !== "npm" && !sub) return true;
  if (/^python[\d.]*$/.test(bin)) {
    const m = args.indexOf("-m");
    return m >= 0 && args[m + 1] === "pip" && REGISTRY_INSTALL_SUBS.pip.includes(args[m + 2] ?? "");
  }
  return Boolean(sub && REGISTRY_INSTALL_SUBS[bin]?.includes(sub));
}

function isSandboxInvocation(bin, args, root = null, cwd = undefined) {
  if (bin === "npm" && (args[0] === "run" || args[0] === "run-script") && args[1] === "sandbox") return true;
  const idx = hasPreloadFlag(bin, args) ? -1 : findSandboxScriptIndex(bin, args);
  if (idx === -1) return false;
  const baseRoot = root ? path.resolve(root) : process.cwd(), raw = expandHomePath(String(args[idx]).replace(/\\/g, "/"));
  const absolute = path.isAbsolute(raw) || path.posix.isAbsolute(raw);
  if (cwd === null && !absolute) return false;
  const real = (p) => { try { return realpathSync(p); } catch { return null; } };
  const abs = real(path.resolve(cwd ?? baseRoot, raw));
  if (!abs) return false;
  const eq = (a, b) => Boolean(b) && (process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b);
  return eq(abs, real(path.resolve(baseRoot, "scripts", "sandbox-run.mjs"))) || eq(abs, real(path.resolve(harnessHome(), "sandbox-run.mjs")));
}

function hasProcSub(text) {
  const str = String(text ?? ""), q = { single: false, double: false, ansiC: false };
  for (let i = 0; i < str.length - 1; i++) { const s = consumeQuoteOrEscape(str, i, q); if (s > 0) { i += s - 1; continue; } if (!q.double && (str[i] === "<" || str[i] === ">") && str[i + 1] === "(") return true; }
  return false;
}

/**
 * Selective OS-sandbox router. Returns `{ reason, wrappedCommand }` when invoking an
 * unverified external script file, sourcing/evaluating dynamic scripts, or passing an
 * unresolved runtime `$VAR` into a reader/mutator, or `null` for trusted workflows.
 */
export function sandboxRequirementFor(command, options = {}) {
  const trimmed = String(command ?? "").trim();
  if (!trimmed) return null;
  const root = options.root ?? null, sandboxScript = options.sandboxScript || "scripts/sandbox-run.mjs";
  // The hook process's environment is the host's: the agent's shell cannot switch this off.
  const strictExec = options.strictExec ?? process.env.HARNESS_STRICT_EXEC === "1";
  const hasShellOps = /[;|&><\r\n()`]|\$\(/.test(trimmed), envMap = new Map(), envUnresolved = new Map();
  const wrap = (reason, argOffset = 1, net = "--no-net-if-supported") => ({
    reason,
    wrappedCommand: !hasShellOps && argOffset === 1 ? `node ${sandboxScript} ${net} -- ${trimmed}` : `node ${sandboxScript} ${net} -- bash -c '${trimmed.replace(/'/g, "'\\''")}'`,
  });
  const firstBadVar = (varSet) => [...(varSet ?? [])].find((v) => !SAFE_RUNTIME_VARS.has(v)) ?? null;
  // Where relative script paths resolve: the host's cwd (Claude Code keeps `cd` between calls), else the root.
  let cwd = options.cwd ? path.resolve(root ?? process.cwd(), String(options.cwd)) : (root ? path.resolve(root) : process.cwd());

  return visitCommand(trimmed, {
    envMap, envUnresolved,
    onLimit: (kind) => wrap(`a command the harness cannot inspect completely (${kind} limit) requires OS sandbox confinement`, 0),
    onPipeline: (stages) => {
      let sawNet = false;
      for (const stage of stages) {
        const bins = segments(stage).map((s) => unwrapCommandTokens(tokenizeShellArgs(s, envMap)).bin).filter(Boolean);
        if (sawNet && bins.some((b) => PIPE_INTERPRETER_BINS.has(b))) return wrap("piping remote download into an interpreter requires OS sandbox confinement", 0);
        if (bins.some((b) => NET_FETCH_BINS.has(b))) sawNet = true;
      }
      return null;
    },
    onPart: ({ part, tokens, unwrapped, unresolvedList }) => {
      const { bin, rawBin, args, argOffset } = unwrapped;
      if (assignsPath(tokens, unwrapped)) return { result: wrap("changing PATH makes any command name resolve to an unverified program and requires OS sandbox confinement", 0) };
      if (!bin) return null;
      if (bin === "cd" || bin === "pushd" || bin === "popd" || bin === "chdir") { cwd = nextCwd(cwd, bin, args, argOffset, unresolvedList); return null; }
      if (isSandboxInvocation(bin, args, root, cwd)) return { stopSubtree: true };
      if (strictExec) {
        const run = projectCodeRunOf(bin, args);
        // Fix 18: a lone install reaches the package registries only; anything else keeps the network off.
        if (run && !hasShellOps && argOffset === 1 && isRegistryInstall(bin, args)) {
          return { result: wrap(`${run} runs project code; HARNESS_STRICT_EXEC=1 requires OS sandbox confinement (network limited to package registries)`, argOffset, "--net-registry") };
        }
        if (run) return { result: wrap(`${run} runs project code; HARNESS_STRICT_EXEC=1 requires OS sandbox confinement (network off where supported)`, argOffset) };
      }
      if (hasProcSub(part)) return { result: wrap("process substitution requires OS sandbox confinement", argOffset) };
      if ((bin === "source" || bin === ".") && args[0] && !isTrustedRepoScript(args[0], root, cwd)) return { result: wrap(`sourcing '${args[0]}' requires OS sandbox confinement`, argOffset) };
      if (hasPreloadFlag(bin, args)) return { result: wrap(`preload flag on '${bin}' requires OS sandbox confinement`, argOffset) };
      // Audit F11: a bare interpreter reads its commands from input the harness never sees.
      if (REPL_BINS.has(bin) && args.every((a) => a === "-i" || a === "--interactive" || a === "-" || a === "-l" || a === "--login")) {
        return { result: wrap(`an interactive '${bin}' runs commands the harness cannot inspect and requires OS sandbox confinement`, argOffset) };
      }
      if (SCRIPT_INTERPRETER_BINS.has(bin) && tokens.some((t, i) => /^0?<$/.test(t) && tokens[i + 1] !== "/dev/null")) return { result: wrap(`interpreter stdin redirection to '${bin}' requires OS sandbox confinement`, argOffset) };
      if (bin === "eval" || isInlineEvalCommand(bin, args)) {
        const dyn = (bin === "eval" || SHELL_BINS.has(bin)) ? /\$\(|`|[<>]\(/.test(part) : extractBalancedSubshells(part).length > 0 || extractBackticks(part).length > 0 || INLINE_RUNTIME_RE.test(args.join(" "));
        if (dyn || args.some((_, i) => Boolean(firstBadVar(unresolvedList?.[argOffset + i])))) return { result: wrap(`dynamic '${bin}' evaluation requires OS sandbox confinement`, argOffset) };
      }
      if (DOTNET_IO_RE.test(part)) return { result: wrap("PowerShell .NET IO invocation requires OS sandbox confinement", argOffset) };
      const scriptArg = findExternalScriptArg(bin, args, rawBin, root);
      if (scriptArg && !isTrustedRepoScript(scriptArg, root, cwd)) return { result: wrap(`executing unverified script '${scriptArg}' requires OS sandbox confinement`, argOffset) };
      if (scriptArg && args.some((a) => a === "--source" || a.startsWith("--source="))) return { result: wrap(`'${scriptArg} --source' installs harness files from an unverified directory and requires OS sandbox confinement`, argOffset) };
      for (let i = 0; i < tokens.length - 1; i++) if (/^(?:[012&]?>(?:>|\|)?|<)$/.test(tokens[i])) { const b = firstBadVar(unresolvedList?.[i + 1]); if (b) return { result: wrap(`redirection with unresolved runtime '$${b}' requires OS sandbox confinement`, argOffset) }; }
      if (READER_MUTATOR_BINS.has(bin)) for (let i = 0; i < args.length; i++) { const b = firstBadVar(unresolvedList?.[argOffset + i]); if (b) return { result: wrap(`passing unresolved runtime '$${b}' to '${bin}' requires OS sandbox confinement`, argOffset) }; }
      // Audit F26: sending a local file or a run-time value to the network runs where network is dropped.
      const upload = networkUploadOf(bin, args, tokens, part);
      if (upload) return { result: wrap(`${upload} sends local data over the network and requires OS sandbox confinement (network off where supported)`, 0) };
      // Audit F33: PowerShell evaluation and process launchers run commands the harness never sees.
      if (PS_EXEC_BINS.has(bin)) return { result: wrap(`'${rawBin ?? bin}' runs a command the harness cannot inspect and requires OS sandbox confinement`, 0) };
      // Audit F25: a file name built at run time, or a read of a whole tree, cannot be checked by name.
      // A pipe inside backticks splits the part, so test the raw text; a false hit only means confinement.
      if (READER_MUTATOR_BINS.has(bin) && /\$\(|`/.test(part)) {
        return { result: wrap(`a file name decided at run time for '${bin}' requires OS sandbox confinement`, 0) };
      }
      if (isArchiveCreate(bin, args) && recursiveReadOfSecrets(bin, args, cwd)) {
        return { result: wrap(`'${bin}' archiving a tree that holds secret files requires OS sandbox confinement`, 0) };
      }
      if ((isRecursiveGrep(bin, args) || isUnfilteredRg(bin, args)) && recursiveReadOfSecrets(bin, args, cwd)) {
        return { result: wrap(`a recursive '${bin}' over a tree that holds secret files requires OS sandbox confinement`, 0) };
      }
      return null;
    },
    onHeredoc: (hd, { pipeBins }) => {
      const st = unwrapCommandTokens(tokenizeShellArgs(hd.stageText, envMap));
      if (isSandboxInvocation(st.bin, st.args, root, cwd)) return null;
      return pipeBins.some((b) => SCRIPT_INTERPRETER_BINS.has(b) || b === "eval") ? wrap("interpreter heredoc requires OS sandbox confinement", 0) : null;
    },
  });
}

// --- 4. Workspace Key, Seen Tracker & Handoff -------------------------------

export const keyOf = (ws) => { const p = path.resolve(ws).replace(/\\/g, "/"); return createHash("sha256").update(process.platform === "win32" ? p.toLowerCase() : p).digest("hex").slice(0, 16); };

export function firstCall(sessionId, hook = "start") {
  if (!sessionId) return true;
  const file = path.join(stateDir(), `seen-${hook}.json`), seen = readJsonSafe(file, []);
  if (Array.isArray(seen) && seen.includes(sessionId)) return false;
  updateJsonState(file, (prev) => { const list = Array.isArray(prev) ? prev : []; return list.includes(sessionId) ? list : [...list, sessionId].slice(-200); });
  return true;
}

export function gitLine(ws) {
  const run = (args) => spawnSync("git", args, { cwd: ws, encoding: "utf8", timeout: 5000 });
  let branch = run(["rev-parse", "--abbrev-ref", "HEAD"]);
  if (branch.status !== 0) branch = run(["symbolic-ref", "--short", "HEAD"]);
  if (branch.status !== 0) return null;
  const dirty = (run(["status", "--porcelain"]).stdout || "").split("\n").filter(Boolean).length;
  return `${path.basename(ws)} — branch ${branch.stdout.trim()}, ${dirty} uncommitted file(s).`;
}

export function handoff(input, ws) {
  const script = path.join(HERE, "handoff.mjs");
  if (!existsSync(script)) return null;
  const dir = stateDir();
  mkdirSync(dir, { recursive: true });
  const pointer = path.join(dir, `handoff-${keyOf(ws)}.json`);
  const r = spawnSync(process.execPath, [script], {
    cwd: ws, input: JSON.stringify(input), encoding: "utf8", timeout: 12000,
    env: { ...process.env, ELECTRON_RUN_AS_NODE: "1", CLAUDE_PROJECT_DIR: ws, AGENT_HARNESS_HANDOFF_POINTER: pointer, ZAPKA_HANDOFF_POINTER: pointer },
  });
  try { return JSON.parse(r.stdout)?.hookSpecificOutput?.additionalContext ?? null; } catch { return null; }
}
