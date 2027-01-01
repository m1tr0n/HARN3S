// Unified Systems Core of the Universal OO-Harness, shared between the global layer (~/.agent-harness/) and project hooks (.claude/hooks/*.mjs):
// atomic text/JSON persistence (temp file, fsync, POSIX rename) and O_EXCL file locking; secret-file and protected-document classification; the
// command refusal engine, file-write perimeter guard and selective OS-sandbox router on the shell parser of `./shell-parser.mjs` (v4.3 ARCH-01).
import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { closeSync, constants as fsConstants, existsSync, fsyncSync, lstatSync, mkdirSync, mkdtempSync, openSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, statSync, unlinkSync, writeFileSync, writeSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  ASSIGNMENT_RE, baseBin, CMD_SWITCH_RE, EACH, endsTest, ENV_DECL_BINS, extractBackticks, extractBalancedSubshells, extractNestedCommands,
  findDynamicArithmetic, GIT_VALUE_FLAGS, gitCommandOf, hasProcessSubstitution, hereStringsOf, INPUT, isPureNumericArith, JS_EVAL_BINS, operandAt, PARSE_LIMITS, parseCmdCli,
  parsePowerShellCli, read, redirectionsOf, SAFE_RUNTIME_VARS, SCRIPT_INTERPRETER_BINS, segments, SHELL_BINS, tokenizeShellArgs,
  visitCommand, within, withoutSingleQuoted,
} from "./shell-parser.mjs";
import {
  atCwd, deobfuscatePsToken, expandHomePath, expandShortRel, filesUnder, foldersFrom, followFolder, GLOB_CHARS_RE, globMayMatchSecret, globSource, globToRegExp, homePath, isFolder, isLink, isSecretName, isSecretPath, leadsOn, leadsToSecret, linksSoFar, linksToSecrets, MOVE_BINS, namesakes,
  noteLink, oneDecision, placesOf, realpathThroughAncestor, secretAmong, secretFiles, SECRET_FILES, SECRET_GLOB_PROBES, secretsNamed, setOf, shortNameMatches, stripNtfsArtifacts, treeHasSecret, useLinks,
} from "./paths.mjs";

export { extractBalancedSubshells, segments, tokenizeShellArgs };
export { deobfuscatePsToken, expandHomePath, globMayMatchSecret, isSecretName, isSecretPath, realpathThroughAncestor, shortNameMatches, stripNtfsArtifacts, treeHasSecret };

export const HOME = process.env.AGENT_HARNESS_HOME || path.join(os.homedir(), ".agent-harness");
const harnessHome = () => process.env.AGENT_HARNESS_HOME || HOME;

export const REFUSAL_TAIL = "Do not ask the owner to run it by hand; say that it was refused and why, and change approach.";
export const FAIL_CLOSED_REASON = "Refused: malformed hook payload or guard failure (fail-closed)";
export const reasonFor = (why) => `Refused by the harness: ${why}. ${REFUSAL_TAIL}`;
/** `HARNESS_NO_SANDBOX_WRAP=1` refuses commands that need the sandbox instead of running them bare (audit F21). */
export const sandboxWrapDisabled = () => process.env.HARNESS_NO_SANDBOX_WRAP === "1";
export const sandboxWrapDisabledReason = (why) => reasonFor(`this command needs the harness sandbox (${why}), but HARNESS_NO_SANDBOX_WRAP=1 switches the sandbox off, so it is not run at all`);
export const SECRET_READ = "that file holds secrets (.env, private key, credentials); ask the owner for the specific non-secret configuration instead";

/** The id of each refusal rule, under its own name. */
const named = (ids) => Object.fromEntries(ids.split(" ").map((id) => [id, id]));
export const REFUSAL_RULES = Object.freeze({
  ...named("GIT_RESET_HARD GIT_CLEAN_FORCE GIT_STASH_DROP GIT_MASS_STAGE GIT_COMMIT_ALL GIT_COMMIT_NO_VERIFY GIT_MERGE_NO_VERIFY GIT_PUSH_NO_VERIFY"),
  ...named("GIT_FORCE_PUSH GIT_PUSH_UNKNOWN_REMOTE GIT_BRANCH_FORCE_DELETE GIT_HISTORY_DESTROY GIT_CHECKOUT_FORCE GIT_CHECKOUT_PROTECTED"),
  ...named("GIT_RESTORE_WORKTREE GIT_RESTORE_PROTECTED GIT_HOOKS_PATH_OVERRIDE GIT_CONFIG_EXEC"),
  ...named("RECURSIVE_ROOT_DELETE FIND_BULK_DELETE TRACKED_TREE_DELETE DESTRUCTIVE_DB_QUERY DOCKER_VOLUME_DESTROY REMOTE_DESTROY INFRA_DESTROY"),
  ...named("SECRET_FILE_READ SECRET_ENV_READ PROTECTED_SHELL_MUTATION INLINE_PROTECTED_MUTATION HOOKS_DISABLE DANGEROUS_ENV_VAR"),
  ...named("COMMAND_TOO_COMPLEX DYNAMIC_COMMAND PIPE_CODEC_TO_INTERPRETER SANDBOX_FLAGS_INVALID SANDBOX_WRAP_DISABLED SUBAGENT_LIMIT"),
  ...named("WRITE_OUTSIDE_WORKSPACE WRITE_GIT_INTERNAL WRITE_SECRET_FILE WRITE_PROTECTED_NO_DECISION WRITE_PROTECTED_NOT_NAMED WRITE_BREAKS_HOOK"),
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
export const writeAtomicJson = (filePath, data) => { writeAtomicText(filePath, JSON.stringify(data) + "\n", 0o600); };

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
  return withFileLock(filePath, () => { const next = mutator(readJsonSafe(filePath, fallback)); try { writeAtomicJson(filePath, next); } catch {} return next; });
}

/** Reads non-comment paths in `docs/PROTECTED.txt`, falling back to built-in control files (audit F32). */
export const BUILTIN_PROTECTED = Object.freeze([
  "AGENTS.md", "CLAUDE.md", "GEMINI.md", "docs/PROTECTED.txt", "docs/MODEL-RULES.md",
  ".claude/settings.json", ".claude/settings.local.json", "zcode.json", ".agents/hooks.json",
  ".cursor/hooks.json", ".codex/hooks.json",
  ...["guard-bash", "guard-docs", "guard-read", "guard-agent", "agy-adapter", "host-adapter", "session-start", "stop-checks", "after-bash", "after-docs", "handoff"].map((h) => `.claude/hooks/${h}.mjs`),
  ...["core", "paths", "shell-parser", "audit", "claude-global", "agy-global", "critic-gate", "version"].map((m) => `harness/global/${m}.mjs`),
  "harness/global/VERSION",
  ...["rules-check", "project-rules", "floor-guard", "sandbox-run", "adopt", "harness-sync", "install-global-harness", "verify", "decisions-index", "harness-metrics", "session-compact", "ab-benchmark", "link-agent-skills", "bootstrap", "harness-incident", "rlm-slice"].map((s) => `scripts/${s}.mjs`),
  ".githooks/pre-commit", ".github/workflows/ci.yml",
]);

export function loadProtectedPaths(root) {
  try { return readFileSync(path.join(root, "docs", "PROTECTED.txt"), "utf8").split(/\r?\n/).map((l) => l.replace(/#.*/, "").trim()).filter(Boolean); } catch { return [...BUILTIN_PROTECTED]; }
}

// --- 2. Read Tools ----------------------------------------------------------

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
      // The tools shorten a path such as `a/././b`; no system opens one that is as long then.
      const name = typeof item !== "string" || item.length < 32768 ? item : path.normalize(item);
      if (typeof name === "string" && name.length > 0 && name.length < 32768) candidates.push(name);
    }
  }
  return candidates;
}
/** The folder a command of Antigravity starts in, as its call or the host tells; undefined where neither does. */
export const startFolderOf = (payload) => [payload?.toolCall?.args?.Cwd, payload?.toolCall?.args?.cwd, payload?.cwd].find((dir) => typeof dir === "string" && dir);
/** `word` read in the folder `dir`, unless it says itself where it begins. */
const inFolder = (dir, word) => (dir && !/^(?:[~$/\\]|[a-z]:)/i.test(word) ? `${dir}/${word}` : word);
/** The paths among them, not the patterns and file filters. The pattern of Glob names the folder it looks in. */
export function readPathsOf(toolName, input = {}) {
  const { pattern, Pattern = pattern, ...rest } = input ?? {}, folder = /^(?:Glob|find_by_name)$/.test(toolName) ? /^[^*?[{]*[\\/]/.exec(String(Pattern ?? ""))?.[0] : null;
  const paths = extractReadCandidates(toolName, Object.fromEntries(Object.entries(rest).filter(([key]) => !/^(?:glob|type|output_mode|includes|excludes|extensions)$/i.test(key))));
  return folder ? [...paths, inFolder(rest.path ?? rest.SearchDirectory ?? "", folder)] : paths;
}
/** What a read tool is given that stands for a secret file or a folder of such files, as it is written or where it leads from each of the folders `cwds`; or null. */
export const secretReadOf = (toolName, input, cwds, root) => extractReadCandidates(toolName, input).find(isSecretPath) ?? secretAmong(readPathsOf(toolName, input), cwds, root);

// --- 3. Protected Path Matching & Git / FS Guard Rules ----------------------

const normalizeRelative = (raw) => { const s = String(raw ?? "").replace(/\\/g, "/"); return s === "/" ? "/" : s.replace(/\/+$/, ""); };
const GIT_INTERNAL_RE = /^\.git\/(?:hooks(?:\/.*)?|config|info(?:\/.*)?)$/i;
const DOTNET_IO_RE = /\[(?:System\.)?IO\.(?:File|Directory|FileInfo|DirectoryInfo|StreamReader|StreamWriter)\]::\w+|New-Object\s+(?:-\w+\s+)*(?:System\.)?IO\./i;
// PowerShell / .NET APIs that run code or start processes the guard cannot read (DECISIONS 2026-12-14):
// script blocks and runspaces, invoke methods, Process.Start, Add-Type, reflection, VB Shell, COM, WMI/CIM. For text in small letters.
const PS_DYNAMIC_CODE_RE = new RegExp([
  String.raw`\[\s*(?:system\.)?(?:management\.automation\.)?(?:scriptblock|powershell|runspacefactory|runspaces\.\w+)\s*\]`,
  String.raw`\.(?:newscriptblock|invokescript|invoke|invokereturnasis|invokemember|invokewithcontext)\s*\(`,
  String.raw`diagnostics\.process`, String.raw`\badd-type\b`, String.raw`visualbasic\.interaction`,
  String.raw`\[\s*(?:system\.)?(?:reflection\.assembly|activator|appdomain|type|runtime\.interopservices\.marshal)\s*\]`,
  String.raw`[.:]gettype\s*\(`, String.raw`-as\s*\[\s*(?:system\.)?type\s*\]`, String.raw`-comobject\b`,
  String.raw`\bwin32_process\b`, String.raw`\binvoke-(?:wmi|cim)method\b`, String.raw`\[\s*wmiclass\s*\]`,
].join("|"));
// Quoted text is data: PowerShell quoting (no `\` escapes, typographic quotes) ends a string earliest.
const PS_QUOTED_RE = /['‘’‚‛][^'‘’‚‛]*['‘’‚‛]|["“”„][^"“”„]*["“”„]/g;
const PS_WRITE_BINS = new Set(["set-content", "sc", "add-content", "ac", "out-file", "clear-content", "clc", "new-item", "ni", "remove-item", "ri", "del", "erase", "rd", "rmdir", "tee-object"]);
const PS_COPY_BINS = new Set(["copy-item", "cpi", "copy"]);
const PS_MOVE_BINS = new Set(["move-item", "mi", "move", "rename-item", "rni", "ren"]);
const PS_PATH_FLAG_RE = /^-(?:path|literalpath|filepath|destination|target|newname)$/i;
const PS_PATH_EQ_RE = /^(-(?:path|literalpath|filepath|destination|target|newname))[:=](.+)$/i;
const PS_NON_PATH_VALUE_FLAG_RE = /^-(?:value|encoding|itemtype|type|filter|include|exclude|credential|stream|delimiter)$/i;

/** A way that leaves the folder `top` and finds it again by a pattern, from there on: `../p?/docs/x` is `docs/x` in a folder `p1`. */
function backInto(way, top) {
  const parts = way.split("/"), ups = parts.findIndex((part) => part !== "..");
  if (ups < 1 || !GLOB_CHARS_RE.test(way)) return way;
  for (const [i, name] of top.split(path.sep).slice(-ups).entries()) {
    if (parts[ups + i] === "**") return parts.slice(ups + i).join("/");
    if (!parts[ups + i] || !globToRegExp(parts[ups + i]).test(name)) return way;
  }
  return parts.slice(2 * ups).join("/");
}
/** The ways from the project to what `token` names, as it is written and where that leads (audit F28). Without a project a relative name itself. `last` as for `placesOf`. */
function waysTo(token, root, last = true) {
  const raw = stripNtfsArtifacts(token);
  if (!raw || raw.startsWith("-")) return [];
  if (!root) { const name = path.posix.normalize(raw.replace(/\\/g, "/")).replace(/\/+$/, ""); return path.posix.isAbsolute(name) ? [] : [name]; }
  const tops = [path.resolve(root), realpathThroughAncestor(root)];
  return [...new Set(placesOf(String(token), [root], last).flatMap((place) => tops.map((top) => backInto(path.relative(top, place).split(path.sep).join("/"), top))))];
}

/** The ways down to `place` from the folders `tops`, as they are written and where they lead; none when it lies outside of them. */
const waysDown = (place, ...tops) => tops.flatMap((top) => [top, realpathThroughAncestor(top)]).map((top) => path.relative(top, place).split(path.sep).join("/")).filter((way) => !(/^\.\.(?:\/|$)/.test(way) || path.isAbsolute(way) || path.posix.isAbsolute(way)));

/** The hook, config or info file of git, in any repository, that `name` stands for, or null. */
const gitFileHit = (name) => (name.startsWith("-") || !/\.git/i.test(name) ? null : /(?:^|\/)(\.git\/(?:hooks(?:\/.*)?|config|info(?:\/.*)?))\/*$/i.exec(stripNtfsArtifacts(name).replace(/\\/g, "/"))?.[1] ?? null);

/** Directories whose every file is protected: git hooks and the templates new projects are built from (audit F27). */
export const PROTECTED_DIRS = Object.freeze([".githooks/", "harness/templates/"]);
const protectedDirOf = (rel) => PROTECTED_DIRS.find((d) => String(rel).toLowerCase().startsWith(d)) ?? null;

const findProtectedHit = (tok, protectedList, root) => {
  const listed = protectedList.map((p) => p.replace(/^\.\//, "")), small = listed.map((p) => p.toLowerCase());
  for (const way of waysTo(tok, root)) {
    const glob = GLOB_CHARS_RE.test(way) ? globToRegExp(way) : null;
    const hit = listed[glob ? listed.findIndex((p) => glob.test(p)) : small.indexOf(way.toLowerCase())] ?? (listed.length > 0 && protectedDirOf(way.split(/[*?[]/)[0]) ? way : null) ?? expandShortRel(way, listed)[0]; // audit F33: `AGENTS~1.MD`
    if (hit) return hit;
  }
  return null;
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
  for (const rel of waysTo(fixed || ".", root)) {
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
  ".ssh/authorized_keys", ".ssh/config", ".gitconfig", ".config/git/config", ".claude/CLAUDE.md"];
function homeHookFileHit(token) {
  const home = os.homedir().replace(/\\/g, "/");
  const raw = stripNtfsArtifacts(homePath(token));
  if (!raw || raw.startsWith("-") || !path.isAbsolute(raw)) return null;
  const abs = path.resolve(raw).replace(/\\/g, "/").toLowerCase();
  // The harness state (verify cache, Stop start mark, sensors) is outside the workspace so the agent cannot forge it.
  const state = path.resolve(process.env.AGENT_HARNESS_HOME || path.join(home, ".agent-harness")).replace(/\\/g, "/").toLowerCase();
  if (abs === state || abs.startsWith(`${state}/`)) return "~/.agent-harness/";
  const managed = managedPolicyHit(abs);
  if (managed) return managed;
  const near = path.join(home, "x").slice(0, -1).replace(/\\/g, "/").toLowerCase(), f = abs.startsWith(near) && HOME_HOOK_FILES.find((p) => p.toLowerCase() === abs.slice(near.length));
  return f ? `~/${f}` : claudeUserFolderHit(abs, home);
}

/**
 * Claude Code's user folder: the home directory's `.claude`, and `CLAUDE_CONFIG_DIR` when set. What Claude Code loads
 * from it in every project (its docs, read 2026-12-11) is not written from the shell: these files, these folders with
 * everything in them, and the folder itself, which a copy or an unpacked archive can fill with any of them.
 */
const CLAUDE_USER_FILES = ["settings.json", "settings.local.json", ".claude.json", "CLAUDE.md"];
const CLAUDE_USER_TREES = ["rules", "agents", "skills", "commands", "output-styles", "plugins", "workflows", "agent-memory"];

/** The protected part of Claude Code's user folder that `abs` (absolute, `/`-separated, lower case) names, or null. */
function claudeUserFolderHit(abs, home, env = process.env) {
  const norm = (p) => path.resolve(expandHomePath(String(p).replace(/\\/g, "/"))).replace(/\\/g, "/").toLowerCase();
  const dirs = [[norm(path.join(home, ".claude")), "~/.claude"]];
  if (env.CLAUDE_CONFIG_DIR) dirs.push([norm(env.CLAUDE_CONFIG_DIR), "$CLAUDE_CONFIG_DIR"]);
  for (const [dir, label] of dirs) {
    if (abs === dir) return `${label}/`;
    if (!abs.startsWith(`${dir}/`)) continue;
    const rest = abs.slice(dir.length + 1), top = rest.split("/")[0];
    const file = CLAUDE_USER_FILES.find((name) => name.toLowerCase() === rest);
    if (file) return `${label}/${file}`;
    if (CLAUDE_USER_TREES.includes(top)) return `${label}/${top}/`;
    // A project's auto memory, loaded at that project's session start (owner decision 2026-12-11: auto memory off).
    // The project folder itself too: a copy or unpack into it can create `memory/`.
    if (/^projects\/[^/]+(?:\/memory(?:\/.*)?)?$/.test(rest)) return `${label}/projects/*/memory/`;
  }
  const cache = env.CLAUDE_CODE_PLUGIN_CACHE_DIR ? norm(env.CLAUDE_CODE_PLUGIN_CACHE_DIR) : null;
  return cache && (abs === cache || abs.startsWith(`${cache}/`)) ? "$CLAUDE_CODE_PLUGIN_CACHE_DIR/" : null;
}

/** Claude Code's managed policy folders (lower case, `/`): their settings override every other scope on the machine. */
const MANAGED_POLICY_DIRS = ["/etc/claude-code", "/library/application support/claudecode", "c:/program files/claudecode", "c:/programdata/claudecode"];

/** The managed policy folder that `abs` (absolute, `/`-separated, lower case) is or lies in, or null. */
function managedPolicyHit(abs) { const dir = MANAGED_POLICY_DIRS.find((d) => abs === d || abs.startsWith(`${d}/`)); return dir ? `managed Claude Code policy (${dir}/)` : null; }

/** Folders a bulk copy, sync or unpack may not fill: home itself and those holding start-up or config files. */
const BULK_HOME_DIRS = ["", ".ssh", ".config", ".config/git", ".config/fish"];

/**
 * A protected folder that a bulk write into `token` (read from `cwd` when relative) would fill: the home rules'
 * folders, or the home directory itself, `~/.ssh`, `~/.config`, `~/.config/git` or `~/.config/fish`. Null otherwise.
 */
function bulkHomeDirHit(token, cwd = null) {
  const name = String(token ?? "");
  for (const place of name && !name.startsWith("-") ? placesOf(name, [cwd]) : []) {
    const d = BULK_HOME_DIRS.find((p) => place.toLowerCase() === path.resolve(os.homedir(), p).toLowerCase()), hit = homeHookFileHit(place) ?? (d === undefined ? null : `~/${d}${d ? "/" : ""} filled in bulk`);
    if (hit) return hit;
  }
  return null;
}

/** A source that names a folder's contents rather than one entry: `.`, `..`, `dir/.`, or a glob. */
const isContentsSource = (s) => /(?:^|[\\/])\.{1,2}[\\/]?$/.test(s) || /[*?[]/.test(s);

/**
 * Why a `claude` CLI command writes configuration outside the repository, or null: MCP servers added in the user or
 * local scope, and plugins or marketplaces installed, enabled or updated (their code goes to the user's plugin cache).
 */
function claudeConfigCommandWhy(lowerArgs) {
  const pos = [];
  let scope = null;
  for (let i = 0; i < lowerArgs.length; i++) {
    const a = lowerArgs[i];
    if (a === "--") break; // what follows is the MCP server's own command line
    if (a === "-s" || a === "--scope") { scope = lowerArgs[++i] ?? null; continue; }
    if (a.startsWith("--scope=")) { scope = a.slice(8); continue; }
    if (/^-s./.test(a)) { scope = a.slice(2); continue; }
    if (!a.startsWith("-")) pos.push(a);
  }
  // One global option value may stand before the subcommand (`claude --model x mcp add …`).
  const k = pos.findIndex((p) => p === "mcp" || p === "plugin" || p === "plugins");
  if (k < 0 || k > 1) return null;
  pos.splice(0, k);
  if (pos[0] === "mcp" && ["add", "add-json", "add-from-claude-desktop"].includes(pos[1]) && scope !== "project") {
    return `\`claude mcp ${pos[1]}\` in the ${scope ?? "default local"} scope writes an MCP server into the user's Claude config outside the repository; use \`--scope project\` (it writes .mcp.json, which the diff shows) or ask the owner`;
  }
  if ((pos[0] === "plugin" || pos[0] === "plugins") && (["install", "i", "enable", "update"].includes(pos[1]) || (pos[1] === "marketplace" && pos[2] === "add"))) {
    return `\`claude plugin ${pos.slice(1, pos[1] === "marketplace" ? 3 : 2).join(" ")}\` puts code into the user's Claude plugin folder, where it runs in every project; only the owner installs plugins`;
  }
  return null;
}

/**
 * A protected path that a download, clone, unpack or sync tool writes, judged by `hitAt(token, dir)`. When the tool
 * writes into its working directory, that directory is judged by the home rules.
 */
function toolWriteHit(bin, args, hitAt, joinedHit, cwd, texts = []) {
  const valuesOf = (shorts, longs, words = args) => {
    const out = [];
    for (let i = 0; i < words.length; i++) {
      const a = words[i];
      if (a === "--") break;
      const long = longs.find((l) => a === l || a.startsWith(`${l}=`));
      if (long) { out.push(a === long ? words[++i] : a.slice(long.length + 1)); continue; }
      if (a.length < 2 || a[0] !== "-" || a[1] === "-") continue;
      for (let j = 1; j < a.length; j++) { if (shorts.includes(a[j])) { out.push(j + 1 < a.length ? a.slice(j + 1) : words[++i]); break; } if (!/[a-zA-Z0-9]/.test(a[j])) break; }
    }
    return out.filter((v) => typeof v === "string" && v !== "");
  };
  const firstHit = (vals, at = cwd) => { for (const v of new Set(vals)) { const hit = hitAt(v, at); if (hit) return hit; } return null; };
  const dirHit = (dir) => (dir ? homeHookFileHit(dir) : null);
  // A tool that names its own files from the download or archive may not fill home or its config folders.
  const bulkInto = (dirs) => (dirs.length ? dirs.map((d) => bulkHomeDirHit(d, cwd)).find(Boolean) ?? null : (cwd ? bulkHomeDirHit(cwd) : null));
  if (bin === "curl") {
    const remoteName = args.some((a) => a === "--remote-name" || a === "--remote-name-all" || /^-[a-zA-Z]*O/.test(a));
    return firstHit(valuesOf(["o"], ["--output", "--output-dir"])) || (remoteName ? dirHit(cwd) || bulkInto(valuesOf([], ["--output-dir"])) : null);
  }
  if (bin === "wget") {
    const named = valuesOf(["O"], ["--output-document"]).length > 0;
    return firstHit(valuesOf(["O", "P"], ["--output-document", "--directory-prefix"])) || dirHit(cwd) || (named ? null : bulkInto(valuesOf(["P"], ["--directory-prefix"])));
  }
  if (bin === "tar" || bin === "bsdtar") {
    const extracting = args.some((a) => a === "--extract" || a === "--get" || /^-[a-zA-Z]*x/.test(a)) || /^[a-zA-Z]*x[a-zA-Z]*$/.test(args[0] ?? "");
    const into = valuesOf(["C"], ["--directory"]);
    return extracting ? firstHit(into) || dirHit(cwd) || bulkInto(into) : null;
  }
  if (bin === "unzip") { const into = valuesOf(["d"], []); return firstHit(into) || dirHit(cwd) || bulkInto(into); }
  if (bin === "rsync" || bin === "scp") {
    const pos = args.filter((a) => !a.startsWith("-"));
    const dst = pos.length >= 2 ? pos[pos.length - 1] : null;
    if (!dst || (/^[^/\\]*:/.test(dst) && !/^[a-zA-Z]:[\\/]/.test(dst))) return null; // host:path writes elsewhere
    // `rsync --files-from=-` writes each file a here-string names under the same name there.
    const listed = texts.flatMap((text) => text.split("\n")).map((name) => name.trim() && hitAt(`${dst}/${name.trim()}`, cwd)).find(Boolean);
    return hitAt(dst, cwd) || joinedHit(dst, pos.slice(0, -1)) || listed || bulkHomeDirHit(dst, cwd);
  }
  if (bin === "git") {
    const git = readGitCommand(args, cwd), sub = git.args[0], words = git.args.slice(1).map(wholeGitOption), named = words.filter((a) => !a.startsWith("-"));
    if (sub === "clone") return firstHit(named, git.at) || dirHit(git.at);
    // `git merge-file [options] <file> <base> <other>` writes to its first file.
    if (sub === "merge-file") return words.some((a) => /^-(?:[a-z]*p|-stdout)$/.test(a)) ? null : firstHit([git.args.at(-3)], git.at);
    // `git commit -o` and `git push -o` name no file.
    const files = valuesOf(sub === "archive" || sub === "format-patch" ? ["o"] : [], ["--output", "--output-directory"], words);
    return firstHit(sub === "bundle" && named[0] === "create" ? [...files, named[1]] : files, git.at);
  }
  return null;
}

/** The options of `New-Item` that tell of a link, as PowerShell finds them by the first letters, and those without a value. */
const NEW_ITEM_OPTIONS = Object.entries({ itemtype: "type", type: "type", name: "name", path: "path", value: "target", target: "target" }), NEW_ITEM_SWITCH_RE = /^(?:f|verb|vb|deb|db|con|cf|wh|wi|us)/i;
/** The links that a command of cmd or PowerShell or the program `link` makes, as the commands `ln` that would make them. */
function asLn({ bin, args }) {
  const make = (hard, name, target) => (name && target ? [{ bin: "ln", args: [...(hard ? [] : ["-s"]), "--", target, name] }] : []);
  if (bin === "link") return make(true, ...args.filter((a) => !a.startsWith("-")).slice(0, 2).reverse());
  if (bin === "mklink") return make(args.some((a) => /^\/h$/i.test(a)), ...args.filter((a) => !/^\/[a-z]$/i.test(a)));
  if (bin === "fsutil") return /^hardlink create$/i.test(args.slice(0, 2).join(" ")) ? make(true, args[2], args[3]) : [];
  if (bin !== "new-item" && bin !== "ni") return [];
  const said = { type: "", path: [] };
  for (let i = 0; i < args.length; i++) {
    const [, option, value] = /^-([a-z]+)(?::([^]*))?$/i.exec(args[i]) ?? [];
    if (option && NEW_ITEM_SWITCH_RE.test(option)) continue;
    const kind = option ? NEW_ITEM_OPTIONS.find(([name]) => name.startsWith(option.toLowerCase()))?.[1] : "path", given = option ? value || args[++i] : args[i];
    if (kind === "path") said.path.push(given); else if (kind) said[kind] = given;
  }
  // PowerShell takes the first type that begins like this; one that nobody can tell may be any.
  const type = ["directory", "container", "file", "symboliclink", "junction", "hardlink"].find((name) => globToRegExp(`${said.type}*`).test(name)), hard = /[$`]/.test(said.type) ? [true, false] : /^[sjh]/.test(type) ? [type === "hardlink"] : [];
  return hard.flatMap((is) => (said.path.length > 0 ? said.path : ["."]).flatMap((name) => make(is, said.name ? inFolder(name, said.name) : name, said.target)));
}

const COPY_VALUE_FLAGS = setOf("-t --target-directory -S --suffix");
function parseCopyTargets(args) {
  let targetDir = null;
  const positional = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") { positional.push(...args.slice(i + 1)); break; }
    if (/^--t[a-z-]*=/.test(a)) targetDir = a.slice(a.indexOf("=") + 1);
    else if (a === "-t" || /^--t[a-z-]*$/.test(a)) targetDir = args[++i] ?? null;
    else if (/^-[^-]*t/.test(a)) { const t = a.indexOf("t"); targetDir = t < a.length - 1 ? a.slice(t + 1) : (args[++i] ?? null); }
    else if (COPY_VALUE_FLAGS.has(a)) i++;
    else if (!a.startsWith("-")) positional.push(a);
  }
  return { targetDir, positional };
}

/** Where `ln`, `cp`, `mv` or a move of cmd or PowerShell puts things. A new name of PowerShell counts from the folder of the file. */
function putsInto(bin, args) {
  if (!PS_MOVE_BINS.has(bin)) { const { targetDir, positional } = parseCopyTargets(args); return targetDir ?? (positional.length > 1 ? positional.at(-1) : "."); }
  const { sources, destinations, newNames, positional } = parsePowerShellPathArgs(args), to = destinations[0] ?? newNames[0] ?? positional[sources.length > 0 ? 0 : 1] ?? ".";
  return /^r/.test(bin) ? inFolder(path.dirname(homePath(sources[0] ?? positional[0] ?? "")), to) : to;
}

/**
 * Notes where the links lead that `ln -s` makes, seen from each of `cwds`, and returns their names. What `mv` and its like move leads to its old place from then
 * on, and so do the links that `cp` copies as links: this is asked for once the move or copy itself is judged.
 */
function linksMade({ bin, args }, cwds) {
  const has = (re) => args.some((a) => re.test(a)), makes = bin === "ln", copies = bin === "cp";
  if (makes ? !has(/^(?:-[a-zA-Z]*s|--sy)/) : copies ? !has(/^(?:-[a-zA-Z]*[adPRr]|--(?:ar|no-d|rec))/) || has(/^(?:-[a-zA-Z]*[HL]|--de)/) : bin !== "mv" && !PS_MOVE_BINS.has(bin)) return [];
  const into = putsInto(bin, args), words = sourcesOf(bin, args), whole = has(makes ? /^(?:-[a-zA-Z]*[nT]|--no-)/ : /^(?:-[a-zA-Z]*T|--no-t)/), from = [...cwds].filter(Boolean);
  // It gets this name, or its own one in a folder of this name, which the command may have made before. Several go into a folder.
  // An old link of this name may be gone: `rm now && ln -s v2 now`.
  const names = words.length > 1 ? [] : placesOf(into, cwds, false).filter((place) => whole || !isFolder(place) || isLink(place)), folders = whole && words.length < 2 ? [] : placesOf(into, cwds);
  return words.map(homePath).flatMap((word) => {
    // What lies in a folder (`dir/*`, `dir/.`) goes into the new one.
    const target = makes ? word : word.replace(/(^|[\\/])\*$/, "$1."), own = path.basename(target), inside = /^\.{0,2}$/.test(own);
    if (!makes && !leadsOn(target, cwds)) return [];
    const at = [...names, ...(inside && makes ? [] : folders.map((dir) => (inside ? dir : path.join(dir, own))))], old = from.map((cwd) => path.resolve(cwd, target));
    // The system reads a relative target from the folder of the link, cmd and PowerShell some from the current one.
    for (const to of makes ? [target, ...old] : /[\\/]\.?$/.test(target) ? old.map(realpathThroughAncestor) : old) at.forEach((name) => noteLink(name, to, copies));
    return at;
  });
}

function isInlineEvalCommand(bin, args) {
  if (bin === "powershell" || bin === "pwsh") { const kind = parsePowerShellCli(args).kind; return kind === "command" || kind === "encoded" || kind === "positional"; }
  if (bin === "cmd") return parseCmdCli(args).kind === "command";
  return programOf(bin, args).kind === "code";
}

// The words in front of the program of an interpreter: one that `takes` the next word, holds `code`, names a `module` or only `tells` something; `told`: it tells something and goes on. `switches` take no word.
const NODE_OPTIONS = {
  takes: /^(?:-[rC]|--(?:require|import|(?:experimental-)?loader|preload|env-file(?:-if-exists)?|input-type|conditions|inspect-port|title|test-(?:(?:name|skip)-pattern|reporter(?:-destination)?|concurrency|shard|timeout)))$/,
  code: /^(?:-(?:e|p|pe)|--(?:eval|print)(?:=[\s\S]*)?)$/, tells: /^(?:-[hvc]|--(?:version|help|check|v8-options|completion-bash))$/,
  switches: /^--(?:no-|enable-|inspect(?:-brk|-wait)?$|trace-(?!event|require)|watch$)/, more: /^-(?:i|-interactive)$/,
}, PYTHON_OPTIONS = {
  takes: /^(?:-[bBdEiIOPqRsSuvx]*[WX]|--check-hash-based-pycs)$/, code: /^-[bBdEiIOPqRsSuvx]*c/, module: /^-[bBdEiIOPqRsSuvx]*m([\s\S]*)$/, more: /^-[bBdEIOPqRsSuvx]*i/, tells: /^(?:-[bBdEiIOPqRsSuvx]*[hV?]|--(?:version|help))/,
}, BUN_OPTIONS = { takes: /^--conditions$/, code: /^(?:-[a-zA-Z]*[epE]|--(?:eval|print)$|--eval=)/, tells: /^(?:-[hV]|--(?:version|help))$/ };
const INTERPRETER_OPTIONS = {
  __proto__: null, node: NODE_OPTIONS, nodejs: NODE_OPTIONS, tsx: NODE_OPTIONS, python: PYTHON_OPTIONS, python3: PYTHON_OPTIONS, bun: BUN_OPTIONS, deno: { ...BUN_OPTIONS, takes: /^(?:-[cL]|--(?:config|import-map|cert|location|seed|ext|log-level))$/, code: /^$/ },
  perl: { takes: /^-[\dacdfglnpsStTuUwWX]*I$/, code: /^-[\dacdfglnpsStTuUwWX]*[eE]/, tells: /^-(?:[hv]|-(?:version|help)$)/, told: /^-V/ },
  ruby: { takes: /^-[\dacdlnpsSUvwWy]*[IrCE]$/, code: /^-[\dacdlnpsSUvwWy]*e/, tells: /^(?:-h|--(?:version|help|copyright)$)/, told: /^-v$/ },
};
/**
 * What an interpreter runs, by `kind` ("code", "module", "script", "test", "input", or "tells": nothing), the index `at` of the word that says so, and the `words` that name programs.
 * `unsure`: the program stands behind an option that may take it for its value, and what would then run comes later. `more`: `-i` goes on with the input.
 */
function programOf(bin, args) {
  if (SHELL_BINS.has(bin)) {
    const at = operandAt(args), has = (re) => args.slice(0, at).some((a) => re.test(a));
    return { kind: has(/^--(?:version|help)$/) ? "tells" : has(/^-[a-zA-Z]*c/) ? "code" : at >= args.length || has(/^-[a-zA-Z]*s/) ? "input" : "script", at, words: args.slice(at, at + 1) };
  }
  const how = INTERPRETER_OPTIONS[bin], found = [], runs = bin === "deno" || bin === "bun";
  let test = false, told = false, options = true, i = 0;
  const verb = runs ? args.findIndex((a, k) => !a.startsWith("-") && !how.takes.test(args[k - 1])) : -1;
  if (!how || /^(?:eval|test)$/.test(args[verb])) return { kind: how && (args[verb] === "eval" ? "code" : "tells"), at: verb, words: [] };
  for (i = args[verb] === "run" ? verb + 1 : 0; i < args.length && (test || found.length === 0); i++) {
    const a = args[i], module = how.module?.exec(a);
    if (options && a === "--") options = false;
    else if (!options || a === "-" || !a.startsWith("-")) found.push(i);
    // `node -p` without code takes its input for it. With `-i` python and node go on with the input; for perl and ruby it means an edit in place.
    else if (how.code.test(a)) return { kind: how === NODE_OPTIONS && i === args.length - 1 && !a.includes("=") ? "input" : "code", at: i, words: [], more: args.slice(0, how === PYTHON_OPTIONS ? i + 1 : undefined).some((b) => how.more?.test(b)) };
    else if (module) return { kind: "module", at: i, words: [module[1] || (args[i + 1] ?? "")] };
    else if (how.tells.test(a)) return { kind: "tells", at: i, words: [] };
    else if (how.takes.test(a)) i++;
    else { test ||= how === NODE_OPTIONS && a === "--test"; told ||= Boolean(how.told?.test(a)); }
  }
  const words = found.map((k) => args[k]), at = found[0] ?? -1, before = args[at - 1] ?? "";
  const unsure = /^-(?!-$)[^=]+$/.test(before) && !how.switches?.test(before) && args.slice(at + 1).some((a) => !a.startsWith("-") || how.code.test(a));
  return { kind: test ? "test" : words.length > 0 && words[0] !== "-" ? "script" : told && words.length === 0 ? "tells" : "input", at, words, unsure };
}

function parsePowerShellPathArgs(args) {
  const out = { sources: [], destinations: [], newNames: [], names: [], positional: [] };
  const listOf = (flag) => (/^-(?:destination|target)$/i.test(flag) ? out.destinations : /^-newname$/i.test(flag) ? out.newNames : out.sources);
  for (let i = 0; i < args.length; i++) {
    const a = args[i], [, flag, value] = PS_PATH_EQ_RE.exec(a) ?? [], name = /^-name[:=](.+)$/i.exec(a)?.[1];
    if (PS_PATH_FLAG_RE.test(a)) { if (args[++i]) listOf(a).push(args[i]); }
    else if (flag) listOf(flag).push(value);
    else if (/^-name$/i.test(a)) { if (args[++i]) out.names.push(args[i]); }
    else if (name) out.names.push(name);
    else if (PS_NON_PATH_VALUE_FLAG_RE.test(a)) i++;
    else if (!a.startsWith("-") && !CMD_SWITCH_RE.test(a)) out.positional.push(a);
  }
  return out;
}

const IN_PLACE_RE = { __proto__: null, sed: /^-(?:[nErsuzalb]*[iI]|-i)/, perl: /^-(?:0x[\da-fA-F]{1,8}|[\dacdfglnpsStTuUwWX])*i/, ruby: /^-[\dacdlnpsSUvwWy]*i/ };
/** Whether `sed`, `perl`, `ruby` or `awk` writes to the files it is given; `-I` does so in the sed of macOS. */
export const editsInPlace = (bin, args) => args.some((a) => (bin === "awk" ? /^(?:-i|--inc[a-z]*=)?(?:.*\/)?inplace(?:\.awk)?$/ : IN_PLACE_RE[bin])?.test(a));
/** The files no command may write, for the comparison with a file that has more than one name. */
const guardedFiles = (protectedList, root) => [...(root ? [...protectedList, ".git/config"].map((file) => path.join(root, file)) : []), ...HOME_HOOK_FILES.map((file) => path.join(os.homedir(), file)),
  ...(root ? [".git/hooks", ".git/info", ...(protectedList.length > 0 ? PROTECTED_DIRS : [])].flatMap((dir) => filesUnder(path.join(root, dir))) : [])];
/** These take away a name and leave the file as it is, so a second name of a protected file is theirs. */
const NAME_ONLY_BINS = setOf("rm unlink rmdir mv remove-item ri del erase rd move-item mi move rename-item rni ren");
function checkProtectedMutation(tokens, unwrapped, protectedList, root, cwd = null) {
  // The refusal is kept in a log, so it names the file without the folders of this machine.
  const guarded = () => guardedFiles(protectedList, root);
  const shownAs = (file) => [[root, ""], [os.homedir(), "~/"]].flatMap(([top, lead]) => (top ? waysDown(file, top).map((name) => lead + name) : [])).concat(path.basename(file))[0];
  // A relative path is judged where it lands: from the working directory, not the repository root.
  const hitAt = (tok, at, second = !NAME_ONLY_BINS.has(psBin)) => {
    const name = atCwd(deobfuscatePsToken(tok), at), places = name && !name.startsWith("-") ? [...(at ? [] : [name]), ...placesOf(name, [root])] : [];
    return findProtectedHit(name, protectedList, root) ?? places.map((place) => gitFileHit(place) ?? homeHookFileHit(place) ?? (second && namesakes(place, guarded).map(shownAs)[0])).find(Boolean) ?? null;
  };
  const hitOf = (tok) => hitAt(tok, cwd);
  /** The protected file in the folder `tok` names, or the one it is. */
  const holds = (tok) => {
    const follows = unwrapped.bin === "cp" && unwrapped.args.some((a) => /^(?:-[a-zA-Z]*[HL]|--deref)/.test(a)), ways = root ? waysTo(atCwd(deobfuscatePsToken(tok), cwd ?? root), root, follows) : [];
    return hitOf(tok) ?? protectedList.find((p) => ways.some((way) => (GLOB_CHARS_RE.test(way) ? p.split("/").some((_, i, all) => globToRegExp(way).test(all.slice(0, i).join("/"))) : /^(?:\.\.(?:\/|$))*$/.test(way) || p.toLowerCase().startsWith(`${way.toLowerCase()}/`))));
  };
  const firstPosHit = (arr, skip = null) => {
    for (let i = 0; i < arr.length; i++) { if (skip && arr[i] === skip) { i++; continue; } if (!arr[i].startsWith("-")) { const h = hitOf(arr[i]); if (h) return h; } }
    return null;
  };
  const { bin, args } = unwrapped, psBin = deobfuscatePsToken(bin);
  for (const { op, target } of redirectionsOf(tokens)) { const h = op.includes(">") ? hitAt(target, cwd, true) : null; if (h) return h; }
  if (!bin) return null;
  if (bin === "tee" || bin === "chmod" || bin === "chown" || bin === "touch") return firstPosHit(args);
  if (bin === "dd") return args.filter((a) => a.startsWith("of=")).map((a) => hitOf(a.slice(3))).find(Boolean) ?? null;
  const joinedHit = (dir, srcs) => {
    const d = normalizeRelative(deobfuscatePsToken(dir));
    return srcs.map((s) => { const sb = baseBin(deobfuscatePsToken(s)); return hitOf(d === "." ? sb : `${d}/${sb}`); }).find(Boolean) ?? null;
  };
  const toolHit = toolWriteHit(bin, args, hitAt, joinedHit, cwd, hereStringsOf(tokens));
  if (toolHit) return toolHit;
  if (bin === "cp" || bin === "install" || bin === "ln" || bin === "mv") {
    const { targetDir, positional } = parseCopyTargets(args);
    // A folder's contents copied or moved into home or a config folder can place any start-up file there.
    const bulkDst = targetDir ?? (positional.length >= 2 ? positional[positional.length - 1] : null);
    const bulkSrcs = targetDir ? positional : positional.slice(0, -1);
    const recursive = bin === "mv" || args.some((a) => a === "--recursive" || a === "--archive" || /^-[a-zA-Z]*[rRa]/.test(a));
    if ((bin === "cp" || bin === "mv") && bulkDst && recursive && bulkSrcs.some(isContentsSource)) { const bulk = bulkHomeDirHit(deobfuscatePsToken(bulkDst), cwd); if (bulk) return bulk; }
    // `mv` removes the source name; `ln` and `cp -l` give a protected file a second, unprotected name (audit F28).
    if (bin === "mv" || bin === "ln" || (bin === "cp" && args.some((a) => /^(?:-(?!filter|include|[Ll]iteral|[Pp]ass[Tt])[abcdfHiLnPpRrTuvxXZ]*[ls]|--(?:l|sy))/.test(a)))) { const h = (bin === "ln" ? [] : bulkSrcs).map(holds).find(Boolean) ?? positional.map(hitOf).find(Boolean); if (h) return h; }
    if (targetDir) return hitOf(targetDir) || joinedHit(targetDir, positional);
    if (positional.length >= 2) { const dst = positional[positional.length - 1]; return (bin === "mv" ? null : hitOf(dst)) || joinedHit(dst, positional.slice(0, -1)); }
    return bin === "ln" && positional.length === 1 ? hitOf(baseBin(positional[0])) : null;
  }
  if (bin === "rm" || bin === "unlink" || bin === "shred" || bin === "truncate") {
    return firstPosHit(args, bin === "truncate" ? "-s" : null) || (bin === "truncate" ? firstPosHit(args, "--size") : null);
  }
  if (editsInPlace(bin, args)) return firstPosHit(args);
  if (bin === "patch") return firstPosHit(args.map((a) => a.replace(/^-(?:-[\w-]+=|\w)/, "")));
  if (![PS_WRITE_BINS, PS_COPY_BINS, PS_MOVE_BINS].some((bins) => bins.has(psBin))) return null;
  const { sources, destinations, newNames, names, positional } = parsePowerShellPathArgs(args), last = positional[positional.length - 1];
  const any = (list, hit) => list.map(hit).find(Boolean) ?? null, dirOf = (p) => path.posix.dirname(deobfuscatePsToken(p).replace(/\\/g, "/"));
  const from = sources.length > 0 ? sources : positional.slice(0, -1), all = [...sources, ...positional];
  if (PS_COPY_BINS.has(psBin)) {
    const srcs = sources.length > 0 || destinations.length === 0 ? from : positional;
    return any(destinations.length > 0 ? destinations : srcs.length > 0 && positional.length > 0 ? [last] : [], (d) => hitOf(d) || joinedHit(d, srcs));
  }
  const direct = any([...sources, ...destinations, ...newNames, ...positional], hitOf) ?? (PS_MOVE_BINS.has(psBin) ? any(from, holds) : null);
  if (direct) return direct;
  if (PS_WRITE_BINS.has(psBin)) return psBin === "new-item" || psBin === "ni" ? any(names, hitOf) ?? any(all, (dir) => joinedHit(dir, names)) : null;
  if (all.length === 0) return null;
  if (destinations.length + newNames.length > 0) return any(destinations, (d) => joinedHit(d, all)) ?? joinedHit(dirOf(all[0]), newNames);
  if (positional.length === 0 || from.length === 0) return null;
  return /^(?:rename-item|rni|ren)$/.test(psBin) ? joinedHit(dirOf(all[0]), [sources.length > 0 ? last : positional[1]]) : joinedHit(last, from);
}

/** The options of these subcommands that take the next word. */
const GIT_FLAGS = {
  commit: setOf("-m -F -C -c -t --message --file --reuse-message --reedit-message --template --author --date --cleanup --fixup --squash --pathspec-from-file"),
  checkout: setOf("-U --unified --conflict --pathspec-from-file"), switch: setOf("--conflict"),
};
/** The words behind git's own options, the settings given there with `-c`, `--config-env` or `--exec-path`, and the folder `-C` leads to from `cwd`. */
export function readGitCommand(args, cwd = null) {
  const overrides = [];
  let i = 0, at = cwd;
  for (; args[i]?.startsWith("-"); i++) {
    const flag = args[i], attached = /^(?:-c|--config-env=|--(?=exec-path=))([\s\S]+)$/.exec(flag)?.[1], value = attached ?? (GIT_VALUE_FLAGS.has(flag) ? args[++i] : undefined);
    if (value && (attached || flag === "-c" || flag === "--config-env")) overrides.push(value);
    if (value !== undefined && flag === "-C") at = path.resolve(at ?? "", homePath(value));
  }
  return { args: args.slice(i), overrides, at };
}

const isTreeWildcard = (w) => w === ":/" || new Set([".", "..", "*"]).has(w.replace(/\\/g, "/").replace(/(?:\/\.?)+$/, ""));

const GIT_SIMPLE_RULES = [
  ["reset", (r) => r.includes("--hard"), REFUSAL_RULES.GIT_RESET_HARD, "`git reset --hard` discards uncommitted work irreversibly"],
  ["merge", (r) => r.includes("--no-verify"), REFUSAL_RULES.GIT_MERGE_NO_VERIFY, "`git merge --no-verify` bypasses verification hooks"],
  ["clean", (r) => r.some((w) => /^-[a-z]*f/.test(w) || w === "--force"), REFUSAL_RULES.GIT_CLEAN_FORCE, "`git clean -f` deletes untracked files irreversibly"],
  ["stash", (r) => r.some((w) => w === "drop" || w === "clear"), REFUSAL_RULES.GIT_STASH_DROP, "`git stash drop/clear` permanently discards stashed changes"],
  ["add", (r) => r.some((w) => /^-[a-z]*[au]/.test(w) || w === "--all" || w === "--update" || isTreeWildcard(w)), REFUSAL_RULES.GIT_MASS_STAGE, "`git add .` / `-A` / `-u` stages secrets and stray files; stage files by name"],
];

// Git config keys whose value git runs as a program, or that redirect commands (audit F23, F27).
const GIT_EXEC_KEY_RE = /^(?:tar\..+\.command|remote\..+\.(?:uploadpack|receivepack)|core\.(?:fsmonitor|sshcommand|pager|editor|askpass|gitproxy|alternaterefscommand)|sequence\.editor|gpg\.(?:[\w-]+\.)?program|filter\.[^.]+\.(?:clean|smudge|process)|diff\.[^.]+\.(?:textconv|command)|(?:diff|merge)tool\..+\.(?:cmd|path)|merge\.[^.]+\.driver|alias\..+|credential\.(?:.+\.)?helper|uploadpack\.packobjectshook|pager\..+|interactive\.difffilter|init\.templatedir|include\.path|includeif\..+\.path|exec-path)$/i;
const GIT_HARMLESS_PROGRAM_RE = /^(?:true|:|cat|less|more)$/;
const gitExecKeyRefusal = (key, value) =>
  (GIT_EXEC_KEY_RE.test(key) || (/^submodule\..+\.update$/i.test(key) && /^\s*!|[$`]/.test(value ?? ""))) && !(value !== undefined && /^(?:core\.(?:pager|editor)|sequence\.editor|pager\..+)$/i.test(key) && GIT_HARMLESS_PROGRAM_RE.test(String(value).trim()))
    ? { ruleId: REFUSAL_RULES.GIT_CONFIG_EXEC, reason: `git config key \`${key}\` makes git run a program or redirect a command; set it by hand if it is really needed` }
    : null;
const GIT_CONFIG_READ_FLAGS = new Set(["--get", "--get-all", "--get-regexp", "-l", "--list", "--get-urlmatch", "get", "list"]);
// Newer git has subcommands (`git config unset <key>`); options stand in front of the key, behind a subcommand too.
const GIT_CONFIG_VERB_RE = /^(?:list|get|set|add|edit|unset|(?:rename|remove)-section)$/, GIT_CONFIG_VALUE_FLAGS = new Set(["-f", "--file", "--blob", "-t", "--type", "--default", "--comment", "--value", "--url"]);
/** The long options the rules below look for. git takes the beginning of one for the whole: `--har` is `--hard`. */
const GIT_LONG = ("--hard --force --no-verify --all --update --delete --discard-changes --mirror --prune --keep --merge --stdin --apply --repo --output --output-directory "
  + "--expire --expire-unreachable --unset --remove-section --rename-section --create --force-create --orphan").split(" ");
const wholeGitOption = (w) => { const name = /^--\w[\w-]*/.exec(w)?.[0]; return name ? (GIT_LONG.find((o) => o.startsWith(name)) ?? name) + w.slice(name.length) : w; };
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

// Audit F37 remainder (DECISIONS 2026-12-12): patches, stashes and commit moves are judged by the files they change.
const PATCH_PATH_RE = /^(?:diff --git a\/(\S+) b\/(\S+)|(?:---|\+\+\+) (?:[ab]\/)?(\S+)|(?:rename|copy) (?:from|to) (\S+))/gm;
/** Why applying these patch files would change a protected path, or null. */
function patchHit(files, dir, protectedList, root, cwd) {
  if (files.length === 0 || files.includes("-")) return "the patch comes from standard input, which the guard cannot read";
  for (const f of files) {
    let text = "";
    try { const abs = path.resolve(cwd || root || ".", f); if (statSync(abs).size > 8e6) throw new Error("large"); text = readFileSync(abs, "utf8"); } catch { return `${f} cannot be read, so the guard cannot see which files it changes`; }
    for (const m of text.matchAll(PATCH_PATH_RE)) {
      const hit = m.slice(1).map((p) => (p && p !== "/dev/null" ? findProtectedHit(dir ? `${dir.replace(/\/+$/, "")}/${p}` : p, protectedList, root) : null)).find(Boolean);
      if (hit) return `${f} changes ${hit}, which is protected (docs/PROTECTED.txt)`;
    }
  }
  return null;
}
/**
 * The first protected path that differs between commits `from` and `to`; null when none or `to` is not a commit; fails closed when git cannot compare a commit.
 * With `guess` a name that is no commit stands for the branches of that name at the remotes, from which git makes a local one.
 */
function commitChangeHit(from, to, protectedList, root, guess = false) {
  if (protectedList.length === 0) return null;
  const git = (args) => spawnSync("git", args, { cwd: root || undefined, encoding: "utf8", timeout: 3000 });
  const d = git(["diff", "--name-only", "--no-renames", "--no-ext-diff", from, to, "--", ...protectedList]);
  if (d.status === 0) return String(d.stdout).split(/\r?\n/).find(Boolean) ?? null;
  if (git(["rev-parse", "--verify", "-q", `${to}^{commit}`]).status === 0) return `the protected files of ${to} (git could not compare them)`;
  // `remote.<name>.fetch` says under which name git keeps each branch of a remote: `+refs/heads/*:refs/remotes/origin/*`.
  const maps = guess ? [...String(git(["config", "--get-regexp", "^remote\\..*\\.fetch$"]).stdout).matchAll(/ \+?([^\s:*^]+)(\*?)([^\s:]*):(\S+)$/gm)] : [], branch = `refs/heads/${to}`;
  const kept = maps.filter(([, head, star, tail]) => (star ? branch.length >= head.length + tail.length && branch.startsWith(head) && branch.endsWith(tail) : branch === head + tail));
  return kept.map(([, head, , tail, ref]) => commitChangeHit(from, ref.replace("*", () => branch.slice(head.length, branch.length - tail.length)), protectedList, root)).find(Boolean) ?? null;
}

/** A refusal when moving the working tree from HEAD to commit `to` would change a protected file, or null; `guess` as above. */
function moveRefusal(cmd, to, protectedList, root, guess = false) {
  const hit = commitChangeHit("HEAD", to, protectedList, root, guess);
  return hit ? { ruleId: REFUSAL_RULES.GIT_CHECKOUT_PROTECTED, reason: `\`${cmd} ${to}\` would change ${hit}, which is protected (docs/PROTECTED.txt), swapping the guards without a DECISIONS entry; read the other version with \`git diff HEAD ${to}\` or \`git show ${to}:<path>\`` } : null;
}

function checkGitCommand(parsedGit, protectedList, root, cwd) {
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
  const sub = git[0]?.toLowerCase(), rest = git.slice(1).map(wholeGitOption), restLower = rest.map((w) => w.toLowerCase());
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
    let at = 0;
    while (rest[at]?.startsWith("-") || GIT_CONFIG_VERB_RE.test(rest[at] ?? "")) at += GIT_CONFIG_VALUE_FLAGS.has(rest[at]) ? 2 : 1;
    const flags = restLower.slice(0, at), [key = "", value] = rest.slice(at), reading = flags.some((w) => GIT_CONFIG_READ_FLAGS.has(w));
    if (reading) return rest.slice(at).some((w) => GIT_SECRET_KEY_RE.test(w)) ? { ruleId: REFUSAL_RULES.SECRET_ENV_READ, reason: "reading credential settings from git config can print tokens" } : null;
    if (/^core(?:\.hookspath)?$/i.test(key) && flags.some((w) => /^(?:--)?(?:unset|(?:remove|rename)-section)/.test(w))) return { ruleId: REFUSAL_RULES.GIT_HOOKS_PATH_OVERRIDE, reason: "unsetting `core.hooksPath` disables the repository pre-commit guard" };
    if (/^core\.hookspath$/i.test(key) && value !== undefined && value !== ".githooks") return { ruleId: REFUSAL_RULES.GIT_HOOKS_PATH_OVERRIDE, reason: "changing `core.hooksPath` away from `.githooks` disables pre-commit enforcement" };
    return gitExecKeyRefusal(key, value);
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
  // Audit F37: paths read from a file cannot be checked against docs/PROTECTED.txt.
  const fromFileRule = { rm: REFUSAL_RULES.PROTECTED_SHELL_MUTATION, stash: REFUSAL_RULES.GIT_RESTORE_PROTECTED, restore: REFUSAL_RULES.GIT_RESTORE_PROTECTED, checkout: REFUSAL_RULES.GIT_CHECKOUT_PROTECTED }[sub];
  if (fromFileRule && restLower.some((w) => isLongOpt(w, "pathspec-from-file", 9))) {
    return { ruleId: fromFileRule, reason: `\`git ${sub} --pathspec-from-file\` takes its paths from a file the guard cannot check against docs/PROTECTED.txt; name the paths on the command line` };
  }
  if (sub === "checkout" || sub === "switch") {
    const isCo = sub === "checkout", vFlags = isCo ? GIT_FLAGS.checkout : GIT_FLAGS.switch, crRe = isCo ? /^(?:-[bB].|--orphan=)/ : /^(?:-[cC].|--(?:(?:force-)?create|orphan)=)/;
    const crFlags = isCo ? new Set(["-b", "-B", "--orphan"]) : new Set(["-c", "-C", "--create", "--force-create", "--orphan"]);
    let sawCreate = false, afterDD = false;
    const pos = [];
    for (let i = 0; i < rest.length; i++) {
      const a = rest[i];
      if (a === "--") { if (!isCo || i === rest.length - 1) break; afterDD = true; continue; }
      if (!afterDD && crFlags.has(a)) { sawCreate = true; i++; continue; }
      if (!afterDD && crRe.test(a)) { sawCreate = true; continue; }
      if (!afterDD && vFlags.has(a)) { i++; continue; }
      if (!afterDD && (a === "-" || !a.startsWith("-"))) pos.push(a === "-" ? "@{-1}" : a);
      if (!afterDD && (a === "--force" || (!isCo && a === "--discard-changes") || (!a.startsWith("--") && /^-[a-zA-Z]*f/.test(a)))) {
        return { ruleId: REFUSAL_RULES.GIT_CHECKOUT_FORCE, reason: isCo ? "`git checkout -f` discards all uncommitted working-tree changes" : "`git switch -f / --discard-changes` discards all uncommitted working-tree changes" };
      }
      if (!isCo || (!afterDD && a.startsWith("-"))) continue;
      if (isTreeWildcard(a) && (afterDD || !sawCreate)) return { ruleId: REFUSAL_RULES.GIT_CHECKOUT_FORCE, reason: "`git checkout .` discards all uncommitted working-tree changes" };
      if (!sawCreate || afterDD) { const hit = protectedPathspecHit(a, protectedList, root); if (hit) return { ruleId: REFUSAL_RULES.GIT_CHECKOUT_PROTECTED, reason: `${hit} is protected (docs/PROTECTED.txt); resetting it from shell bypasses DECISIONS governance (to change branches, use \`git switch\`)` }; }
    }
    const to = pos.length === 1 && !(isCo && afterDD) ? pos[0] : null;
    // `git checkout <name>` means the file of that name where there is one.
    const guess = !isCo || rest.at(-1) === "--" || !existsSync(path.resolve(parsedGit.at ?? root ?? "", to ?? ""));
    const why = to ? moveRefusal(`git ${sub}`, to, protectedList, root, guess) : null;
    if (why) return why;
  }
  if (sub === "reset" && restLower.some((w) => w === "--keep" || w === "--merge")) {
    const why = moveRefusal("git reset", rest.find((w) => !w.startsWith("-")) ?? "HEAD", protectedList, root);
    if (why) return why;
  }
  if (sub === "read-tree" && restLower.some((w) => /^-[a-z]*u[a-z]*$/.test(w))) {
    return { ruleId: REFUSAL_RULES.PROTECTED_SHELL_MUTATION, reason: "`git read-tree -u` rewrites the working tree from a tree the guard does not check; `git switch` and `git checkout <rev>` are checked" };
  }
  // `git -C <folder>` names a repository of its own there, such as a clone.
  let top = path.resolve(parsedGit.at ?? root ?? "");
  while (root && top !== path.resolve(root) && top !== path.dirname(top) && existsSync(top) && !existsSync(path.join(top, ".git"))) top = path.dirname(top);
  if (sub === "sparse-checkout" && /^(?:set|init|reapply)$/.test(restLower[0]) && protectedList.length > 0 && root && top === path.resolve(root)) {
    return { ruleId: REFUSAL_RULES.PROTECTED_SHELL_MUTATION, reason: "`git sparse-checkout` takes files out of the working tree, the guards and other protected files among them; for another repository use `git -C <its folder> sparse-checkout …`" };
  }
  if (sub === "apply" || sub === "am") {
    const files = rest.filter((w) => w === "-" || !w.startsWith("-"));
    const readOnly = sub === "apply" ? restLower.some((w) => ["--check", "--stat", "--numstat", "--summary"].includes(w)) && !restLower.includes("--apply")
      : files.length === 0 && restLower.some((w) => /^(?:--(?:abort|continue|skip|quit|resolved|retry|show-current-patch)|-r)(?:=|$)/.test(w));
    const dir = rest.find((w) => w.includes("=") && isLongOpt(w, "directory"))?.split("=").slice(1).join("=") ?? "";
    const why = readOnly ? null : patchHit(files, dir, protectedList, root, cwd);
    if (why) return { ruleId: REFUSAL_RULES.PROTECTED_SHELL_MUTATION, reason: `\`git ${sub}\`: ${why}; change protected files with the file editor after a DECISIONS entry` };
  }
  if (sub === "stash" && ["apply", "pop", "branch"].includes(restLower[0])) {
    const pos = rest.slice(1).filter((w) => !w.startsWith("-")), ref = (restLower[0] === "branch" ? pos[1] : pos[0]) ?? "stash@{0}";
    const s = /^\d+$/.test(ref) ? `stash@{${ref}}` : ref, hit = commitChangeHit(`${s}^1`, s, protectedList, root);
    if (hit) return { ruleId: REFUSAL_RULES.PROTECTED_SHELL_MUTATION, reason: `\`git stash ${restLower[0]}\` would change ${hit}, which is protected (docs/PROTECTED.txt); see it with \`git stash show -p ${s}\` and change protected files with the file editor after a DECISIONS entry` };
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

function checkRmCommand(bin, args, cwds) {
  if (!/^(rm|remove-item|ri|del|rd|rmdir)$/.test(bin)) return null;
  let recursive = false;
  const targets = [];
  for (const a of args) { const low = a.toLowerCase(); if (low === "--recursive" || low === "-recurse" || low === "/s" || /^-[a-z]*r[a-z]*$/.test(low)) recursive = true; else if (low === "-" || !(low.startsWith("-") || (bin !== "rm" && CMD_SWITCH_RE.test(low)))) targets.push(a); }
  // Any file that `find` found below a folder: `find . -type f -exec rm {} +`.
  const found = bin === "rmdir" ? [] : targets.filter((t) => t.endsWith(`/./${INPUT}`)).map((t) => t.slice(0, -INPUT.length - 2) || "/");
  for (const t of recursive ? [...targets, ...found] : found) {
    let norm = t.replace(/\\/g, "/");
    if (norm === "/*") norm = "/"; else if (norm.endsWith("/*")) norm = norm.slice(0, -2) || "/";
    if (norm !== "~" && !norm.startsWith("$")) norm = path.posix.normalize(norm);
    const low = (norm.length > 1 ? norm.replace(/\/+$/, "") : norm).toLowerCase();
    // `link/*` takes what lies behind the link, `link` alone the link; an old PowerShell follows that one as well.
    const places = t.includes(INPUT) ? [] : placesOf(t.replace(/[*?]+$/, ""), cwds, !/^rm(?:dir)?$/.test(bin)), above = (place) => `${os.homedir()}${path.sep}`.toLowerCase().startsWith(`${place}${path.sep}`.toLowerCase());
    if (DANGEROUS_RM_TARGETS.has(low) || /^[a-z]:[\\/]?$/.test(low) || places.some((place) => place === path.parse(place).root || above(place))) return "a recursive delete of a root, the home directory or the whole project";
  }
  return null;
}

/** Regex source for the names in git's list, each ended by `\0`, that begin with `glob`; `\0` in front of `*`, `?` or `[` makes it a pattern. No pattern finds a name with a dot in front, and `**` as a whole name spans folders. */
const listed = (glob, id) => glob.replace(/\0?[*?[]/g, (c) => c[1] ?? `[${c}]`).split("/").map((part, i, parts) => {
  if (part === "**" && parts[i + 1]) return "(?:[^/.\\0][^/\\0]*/)*";
  const source = globSource(part, `${id}_${i}`, "[^/\\0]").replace(/\[\^(?!\/)/g, "[^/\\x00");
  return `${/^[*?[]/.test(part) ? "(?!\\.)" : ""}${source}${i < parts.length - 1 ? "/" : ""}`;
}).join("");

/** Refuses recursive deletes that take files git tracks. `deletes`: each folder such a command may run in, with its words and the links made before it. Git lists its files once for all of them. */
function trackedTreeDelete(deletes, root) {
  const taken = new Set(), reals = new Map(), real = (dir) => reals.get(dir) ?? reals.set(dir, realpathThroughAncestor(dir)).get(dir);
  const fold = /^(?:win32|darwin)$/.test(process.platform) ? "i" : "", fits = (glob, name) => { try { return new RegExp(`^${listed(glob, 0)}$`, fold).test(name); } catch { return false; } };
  const drive = (p, lead) => (process.platform === "win32" ? p.replace(lead, "$1:/") : p); // Git Bash writes `/c/x` for `C:\x`
  for (const [cwd, words, links] of deletes) {
    useLinks(links);
    // A folder that is not there may be a pattern: `cd s*c`.
    const at = !cwd || existsSync(cwd) ? cwd ?? root : drive(cwd, /^[a-z]:[\\/]([a-z])(?:[\\/]|$)/i).replace(/[*?[]/g, "\0$&");
    for (const word of words.map((w) => w.replace(/^-(?:literal)?path:/i, "")).filter((w, i, all) => w && (!w.startsWith("-") || all.indexOf("--") < i && all.includes("--"))).map((w) => drive(homePath(w), /^\/([a-z])(?:\/|$)/i))) {
      // The quotes are gone, so `[id]` may be a name or a pattern, beside a star as well: `"app/[id]"/*`. zsh and `extglob` have patterns in parentheses; `[[:lower:]]` counts as any sign.
      for (const form of new Set([word.replace(/[*?]/g, "\0$&"), word.replace(/[?*+@!]\([^()]*\)|\([^()]*\|[^()]*\)/g, "*").replace(/\[[^\]]*(?:\[:\w+:\][^\]]*)+\]/g, "?").replace(/[*?[]/g, "\0$&")])) {
        // The system follows the links in front of the last part of a name, and with a slash behind it that one too.
        const abs = path.resolve(at, form), dir = form.endsWith("/") ? abs : path.dirname(abs);
        for (const behind of new Set([real(dir), ...(links.size > 0 ? placesOf(dir, []) : [])])) {
          const place = path.relative(real(root), path.join(behind, path.relative(dir, abs))).split(path.sep).join("/");
          // A pattern above the project may find the folders the project lies in, and the project itself.
          const parts = place.split("/"), ups = parts.findIndex((part) => part !== ".."), above = ups > 0 ? real(root).split(path.sep).slice(-ups) : [];
          const rest = parts.slice(ups < 0 ? parts.length : ups), met = !path.isAbsolute(place) && above.every((name) => rest.length === 0 || rest[0] === "\0*\0*" || fits(rest.shift(), name));
          // What lies in a folder counts, and behind a lone star at the end single files too.
          if (met) taken.add(rest.join("") === "" ? "" : listed(rest.join("/") + (/(?:^|\/)(?:\0\*)+$/.test(form) ? "" : "/"), taken.size));
        }
      }
    }
  }
  if (taken.size === 0) return null;
  const r = spawnSync("git", ["ls-files", "-z"], { cwd: root, encoding: "utf8", timeout: 3000, maxBuffer: 1 << 28 });
  // A class such as `[z-a]` is no pattern.
  const sources = [...taken].filter((source) => { try { return new RegExp(source); } catch { return false; } });
  const [file] = new RegExp(`(?<=\0)(?:${sources.join("|")})[^\0]+`, fold).exec(`\0${r.stdout ?? ""}`) ?? [];
  if (file) return { ruleId: REFUSAL_RULES.TRACKED_TREE_DELETE, reason: `this deletes files git tracks, such as ${file.slice(0, 120)}, and any uncommitted changes beside them; use \`git rm -r\` so the change is reviewable` };
  const inRepository = (dir) => existsSync(path.join(dir, ".git")) || (dir !== path.dirname(dir) && inRepository(path.dirname(dir)));
  // A list that was cut off may come with status 0.
  if ((r.status === 0 && !r.error) || !inRepository(path.resolve(root))) return null;
  const said =String(r.stderr || r.error?.message || "no answer").trim().split(/\r?\n/)[0].slice(0, 120);
  return { ruleId: REFUSAL_RULES.TRACKED_TREE_DELETE, reason: `git did not list the files it tracks (${said}), so the harness cannot tell whether this deletes any; see what \`git ls-files\` says first` };
}

function checkFindDelete(args) {
  if (!args.includes("-delete")) return null;
  const searchPaths = [];
  for (const a of args) { if (a.startsWith("-") || a === "(" || a === "!") break; searchPaths.push(a); }
  const tmpPrefix = os.tmpdir().replace(/\\/g, "/").replace(/\/+$/, "") + "/";
  const allSafe = searchPaths.length > 0 && searchPaths.every((p) => { const n = path.posix.normalize(p.replace(/\\/g, "/")); return (n.startsWith("/tmp/") && n.length > 5) || (n.startsWith(tmpPrefix) && n.length > tmpPrefix.length); });
  return allSafe ? null : "`find ... -delete` performs unreviewed bulk file deletion outside `/tmp`";
}

// These copy the text of a here-string or keep it in a variable; to others it may name files (`git add --pathspec-from-file=-`).
const TEXT_INPUT_BINS = setOf("cat tee read mapfile readarray xargs");
const SECRET_PRINT_SAFE_BINS = new Set(["echo", "printf"]), SQL_NON_EXEC_BINS = new Set(["git", "echo", "printf", "grep", "rg"]);
const PRELOAD_FLAGS = new Set(["-r", "--require", "--import", "--loader", "--experimental-loader", "--preload", "--env-file", "--env-file-if-exists"]);
const INLINE_RUNTIME_RE = /(['"`]\s*[+.]\s*|\s*[+.]\s*['"`]|\$\{|\[\s*['"`]|\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\[0-7]{3}|\b(?:fs|node:fs|child_process|node:child_process|os|sys|pathlib|shutil|subprocess|socket|urllib|requests|http|https|net|dgram|tls|vm|worker_threads|module|builtins|io|codecs|glob|process\.env|process\.mainModule|environ|getenv|require|import|__import__|open|readFile|readFileSync|writeFile|writeFileSync|appendFile|readdir|stat|lstat|unlink|rmSync|mkdir|rename|copyFile|spawn|exec|execSync|execFile|fork|fetch|eval|Function|compile|getattr|globals|locals|vars|chr|ord|fromCharCode|fromCodePoint|atob|btoa|Buffer\.from|base64|fromhex|decode|encode|read_text|read_bytes|write_text|write_bytes|system|qx|File|IO|Dir|ENV|Net|Socket|Deno|Bun)\b)/;

/** Whether the word `tok`, seen from one of `cwds`, names a secret file. `last` as for `placesOf`. */
function isSecretArg(tok, cwds, root, last) {
  const cleaned = deobfuscatePsToken(tok).replaceAll(`${INPUT}/`, "");
  // What stands behind `=`, behind an `@`, or behind the `:` of an option (PowerShell's `-Path:x`); `curl` writes `x=@file`, `x=<file;type=…` and `x@file`.
  const eq = cleaned.indexOf("="), at = cleaned.search(/@|(?<=^-[a-z]+):/i), option = cleaned.startsWith("-"), behind = (i) => (i === -1 ? "" : cleaned.slice(i + 1).replace(/^[@<]([^;]*)[^]*$/, "$1"));
  // A name may have these signs itself.
  return [eq === -1 && !option ? cleaned.replace(/^@/, "") : behind(eq), behind(at)].some((name) => name !== "" && isSecretPath(name)) ||
    new Set([option ? "" : cleaned, behind(eq), behind(at)]).values().some((name) => name !== "" && leadsToSecret(name, cwds, root, last));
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
    return { ruleId: REFUSAL_RULES.PIPE_CODEC_TO_INTERPRETER, reason: "executing an opaque or dynamic PowerShell -EncodedCommand payload bypasses static inspection" };
  }
  return null;
}

// In `-e --exclude .env` the option is the value of another one: behind such a letter, or as a value of a bundle such as `tar cf`.
const EXCLUDE_VALUE_LETTERS = { grep: "efmABCDd", egrep: "efmABCDd", fgrep: "efmABCDd", tar: "bCfFgHIKLNTVX", bsdtar: "bCfITXs", rsync: "efBTM", rg: "efgtTmABCMjrdE", diff: "xXUCIWFL" };
/** Programs whose first word is a command of their own. */
const COMMAND_TREE_BINS = setOf("git gh glab kubectl oc helm aws gcloud az docker podman npm pnpm yarn pip pip3 poetry rclone terraform tofu heroku vercel netlify firebase flyctl");
/** The tests of `find` for a name or a path. */
const FIND_NAME_RE = /^-i?(?:name|path|regex|wholename)$/;
/** Whether argument `i` names what the command leaves out, or what it only tests or keeps as a value, so that no file of this name is read. */
function onlyNames(bin, args, i) {
  const option = args[i - 1] ?? "", before = args[i - 2] ?? "", letters = EXCLUDE_VALUE_LETTERS[bin];
  if (bin === EACH || /^(?:test|\[\[?)$/.test(bin)) return true;
  // `kubectl config view` has a command `config`.
  if (COMMAND_TREE_BINS.has(bin) && /^[\w-]+$/.test(args[i]) && args.slice(0, i).every((a, k) => a.startsWith("-") || args[k - 1]?.startsWith("-"))) return true;
  if (letters) {
    const bundled = bin === "tar" && !args[0].startsWith("-") ? [...args[0]].filter((c) => letters.includes(c)).length : 0;
    return !args.slice(0, i).includes("--") && (/^--exclude(?:-dir)?=/.test(args[i]) || (/^--exclude(?:-dir)?$/.test(option) && i - 1 > bundled
      && (!before.startsWith("-") || /^--(?:[\w-]+=|delete|archive$|verbose$|progress$|recursive$|create$)/.test(before) || (/^-\w+$/.test(before) && !letters.includes(before.at(-1))))));
  }
  if (bin !== "find" || !FIND_NAME_RE.test(option)) return false;
  const from = findTestsAt(args);
  return playFind(args.slice(from), { fit: i - from }).gets.size === 0;
}
// --- What `find` hands on. The rules know some files by their place, so its tests are played through for these.
/** Where the tests of `find` begin, behind the folders. */
const findTestsAt = (args) => { const at = args.findIndex((a) => /^(?:-[a-z]{2}|[(!])/.test(a)); return at < 0 ? args.length : at; };
// Words of `find` that take no value, those among them only the disk can answer, and those that act on a file.
const FIND_ALONE_RE = /^-(?:acl|d|depth|daystart|delete|empty|executable|false|follow|(?:no)?ignore_readdir_race|ls|mount|no(?:group|user|leaf|warn)|print0?|prune|quit|readable|sparse|true|warn|writable|x|xattr|xdev)$/;
const FIND_RUNS_RE = /^-(?:exec|ok)(?:dir)?$/, FIND_DISK_RE = /^-(?:acl|delete|empty|executable|no(?:group|user)|quit|readable|sparse|writable|xattr)$/, FIND_ACTS_RE = /^-(?:(?:exec|ok)(?:dir)?|delete|f?(?:ls|print[0f]?))$/;
/** Whether `glob` fits all of `text` as `find` reads it: a star takes slashes and dots as well. */
const findFits = (glob, text) => { try { return new RegExp(`^${globSource(glob.replace(/\\([^\\\]!^])/g, "[$1]"), 0, "[^]")}$`).test(text); } catch { return false; } };
/** 0 where the pattern of `-regex` cannot fit, else 0.5: an option says whether it is written as for emacs, grep or egrep, and with a repeated group or many repeats it may take endless time. */
const findRegexFits = (value, text, fold) => {
  if (/\)\\?[*+?{]|(?:[*+?{][^*+?{]*){6}/.test(value)) return 0.5;
  const swapped = (chars) => value.replace(chars, (c) => (c.length === 1 ? `\\${c}` : c[1]));
  try { return [value, swapped(/\\?[()|]/g), swapped(/\\?[(){}|+?]/g)].some((re) => new RegExp(`^(?:${re})$`, fold).test(text)) ? 0.5 : 0; } catch { return 0.5; }
};
/** Plays the tests of `find` through for one file: `gets` are the places of the actions that get it, -1 where `find` prints it; `left`: `-prune` keeps `find` out of it. Known of the file may be its
 * name `base`, its path `at` as `find` prints it, its `depth`, whether it is a folder with files (`dir`), and `fit`, the place of a pattern that fits it. */
function playFind(tests, { base, at, depth, dir, fit }) {
  if (tests.length > 600) return { gets: { has: () => true, size: 1 }, left: false }; // too many to play: any action may get the file
  const gets = new Set(), acts = tests.some((a) => FIND_ACTS_RE.test(a)), late = tests.some((a) => /^-(?:d|depth|delete)$/.test(a));
  let i = 0, left = false, least = 0, most = Infinity;
  const one = (run) => { // 1: yes, 0: no, 0.5: nobody can tell; `run`: whether `find` gets to this test
    const place = i++, test = tests[place] ?? "", value = tests[i] ?? "", [, fold, what] = /^-(i?)(name|path|wholename|regex)$/.exec(test) ?? [], text = what === "name" ? base : at;
    if (test === "!" || test === "-not") return 1 - one(run);
    if (test === "(") { const res = any(run); i++; return res; }
    if (run > 0 && FIND_ACTS_RE.test(test)) gets.add(/^-(?:ls|print[0f]?)$/.test(test) ? -1 : place);
    if (FIND_RUNS_RE.test(test)) { while (i < tests.length && tests[i] !== ";" && !(tests[i] === "+" && tests[i - 1] === "{}")) i++; i++; return 0.5; }
    if (test === "-prune") left ||= run === 1 && !late;
    if (FIND_ALONE_RE.test(test) && !(test === "-depth" && /^\d+$/.test(value))) return test === "-false" || (test === "-empty" && dir) ? 0 : FIND_DISK_RE.test(test) ? 0.5 : 1;
    // A word nobody can tell, such as `$x`, hides no action.
    if (test[0] === "-" && !FIND_RUNS_RE.test(value)) i += test === "-fprintf" ? 2 : 1;
    if (test === "-mindepth") least = parseInt(value, 10) || 0; // these two hold for all of the tests, wherever they stand
    if (test === "-maxdepth" && /^\d+$/.test(value)) most = +value;
    if (/^-m(?:ax|in)depth$/.test(test) || place + 1 === fit) return 1;
    if (what && text !== undefined && !value.includes(INPUT) && !/\[[[:.=]/.test(value)) return what === "regex" ? findRegexFits(value, text, fold) : Number(fold ? findFits(value.toLowerCase(), text.toLowerCase()) : findFits(value, text));
    return dir !== undefined && /^-x?type$/.test(test) ? Number(value.split(",").includes(dir ? "d" : "f")) : /^-f?(?:ls|print)/.test(test) ? 1 : 0.5;
  };
  const all = (run) => { let res = one(run); while (i < tests.length && !/^(?:-or?|,|\))$/.test(tests[i])) { if (/^-a(?:nd)?$/.test(tests[i])) i++; res = Math.min(res, one(Math.min(run, res))); } return res; };
  const any = (run) => { let res = all(run); // GNU find 4.9 may take either side of a comma for the answer
    while (/^(?:-or?|,)$/.test(tests[i])) { const comma = tests[i++] === ",", next = all(comma ? run : Math.min(run, 1 - res)); res = !comma ? Math.max(res, next) : res === next ? res : 0.5; } return res; };
  if ((tests.length === 0 || any(1) > 0) && !acts) gets.add(-1);
  return depth < least || (depth ?? 1) > most ? { gets: new Set(), left: depth > most } : { gets, left };
}
/** The files the rules know by their place that lie in `folder`, seen from each of `cwds`: the names on the way to them, and whether they hold logins. */
function knownIn(folder, root, kept, cwds) {
  const home = os.homedir(), files = [...(root ? [...kept, ...PROTECTED_DIRS.filter((dir) => kept.length > 0 && existsSync(path.join(root, dir))).map((dir) => dir + INPUT), ".git/config", ".git/hooks/pre-commit", ".git/info/attributes"].map((file) => [path.join(root, file), false]) : []),
    ...HOME_HOOK_FILES.map((file) => [path.join(home, file), false]), ...SECRET_FILES.map((file) => [path.join(home, file), true])];
  return placesOf(folder.replace(/^\$\{?PWD\}?(?=\/|$)/, "."), [...cwds].map((cwd) => cwd ?? root ?? home))
    .flatMap((from) => files.map(([file, secret]) => [path.relative(from, file).split(path.sep).join("/"), secret])).filter(([rel]) => !/^\.\.(?:\/|$)/.test(rel) && !path.isAbsolute(rel)).map(([rel, secret]) => [rel.split("/").filter(Boolean), secret]);
}
/** Tells `visitCommand` what `find` hands on by the action at `place` (-1: prints) from each of its folders `F`: the folder itself, `F/./INPUT` for any file, or `F/INPUT/INPUT` where only the path is open
 * or a secret may be among them, one file of each name it tests (of a pattern only where it may name a secret), the first protected file it gets, and the first folder around such a file and around a secret. */
const findReader = (root, kept, cwds) => (words, place = -1) => {
  const spelled = (text) => text.replace(/^~(?=\/|$)|\$HOME\b|\$\{HOME\}/g, () => expandHomePath("~")), from = findTestsAt(words), late = words.slice(0, from).some((a) => /^-[A-Za-z]*d/.test(a)), tests = words.slice(from).map((a) => (late && a === "-prune" ? "-true" : spelled(a))), folders = words.slice(0, from).filter((a) => !a.startsWith("-"));
  const gets = (file) => playFind(tests, file).gets.has(place < 0 ? -1 : place - from), other = "\0";
  const named = tests.flatMap((value, i) => {
    // A star in a path takes slashes as well, so only what stands behind the last one tells the name.
    const what = /^-i?(name|path|wholename)$/.exec(tests[i - 1] ?? "")?.[1], name = what === "name" ? value : value.replace(/^[^]*[*?/](?=[^*?/]*$)/, (head) => (head.endsWith("/") ? "" : "*"));
    if (!what || /^\**$/.test(name)) return [];
    const like = value.replace(/\\([^])|\[([^!^])[^\]]*\]|\[[^\]]*\]|[*?]/g, (_, plain, first) => plain ?? first ?? "x");
    return gets({ base: path.posix.basename(like), at: what === "name" ? undefined : like, fit: i }) ? [{ name, plain: like === value, whole: what === "name" ? "" : value }] : [];
  });
  return (folders.length > 0 ? folders : ["."]).values().flatMap((folder) => {
    const start = spelled(folder), at = (names) => (names.length > 0 ? `${start.replace(/\/*$/, "/")}${names.join("/")}` : start);
    const file = (names, dir) => ({ base: names.at(-1) ?? (path.posix.basename(start) || "/"), at: at(names), depth: names.length, dir });
    const passes = (names, dir = false) => names.every((_, k) => !playFind(tests, file(names.slice(0, k), true)).left) && gets(file(names, dir));
    const known = knownIn(folder, root, kept, cwds), first = known.find((f) => !f[1] && passes(f[0]))?.[0];
    const around = (secret) => { const names = known.flatMap((f) => (f[1] === secret ? f[0].slice(1).map((_, k) => f[0].slice(0, k + 1)) : [])).find((dir) => passes(dir, true)); return names && at(names); };
    const secret = () => known.some((f) => f[1] && passes(f[0])) || SECRET_GLOB_PROBES.some(([name, kind]) => kind !== "d" && gets({ base: name }));
    return [gets(file([], /^(?:\.{0,2}\/?|~)$/.test(folder) || undefined)) && folder,
      gets({ base: other, at: at([other, other]) }) ? `${folder}/./${INPUT}` : (gets({ base: other }) || secret()) && `${folder}/${INPUT}/${INPUT}`,
      ...named.map(({ name, plain, whole }) => (!plain ? (isSecretArg(`${folder}/${name}`, cwds, root) || secretsNamed(`${folder}/${name}`, cwds)) && `${folder}/${INPUT}/${name}`
        : whole || `${folder}/${gets(file([name], undefined)) ? "" : `${INPUT}/`}${name}`)), first && at(first), around(false), around(true)].filter(Boolean);
  }).take(PARSE_LIMITS.maxParts + 1).toArray();
};

/** The assignments of a command: those in front of it and those given to `export`, `declare` and the like. */
const assignmentsOf = (tokens, { bin, args, argOffset }) => [...tokens.slice(0, bin ? argOffset - 1 : argOffset), ...(ENV_DECL_BINS.has(bin) ? args : [])].filter((t) => /^\w[^=]*=/.test(t));
const NODE_LIMIT_RE = /^(?:--(?:max-old-space-size|max-semi-space-size|stack-trace-limit|dns-result-order|unhandled-rejections|max-http-header-size|disable-warning)=[\w.-]+|--(?:openssl-legacy-provider|enable-source-maps|no-warnings|no-deprecation|trace-warnings|trace-deprecation|experimental-vm-modules|experimental-strip-types)|\$(?:NODE-OPTIONS|\{NODE-OPTIONS\}))$/;
/** Whether an assignment gives PYTHONPATH only folders of the project, seen from each of `cwds` (null: unknown), or NODE_OPTIONS only limits and switches that load nothing. */
function isHarmlessSetting(text, root, cwds) {
  const [, name, value] = /^(PYTHONPATH|NODE_OPTIONS)=([\s\S]*)$/.exec(text) ?? [];
  if (name === "NODE_OPTIONS") return value.split(/\s+/).every((o) => !o || NODE_LIMIT_RE.test(o.replaceAll("_", "-")));
  if (!name || !root) return false;
  const inside = (dir) => { const rel = path.relative(realpathThroughAncestor(root), realpathThroughAncestor(dir)); return !rel.startsWith("..") && !path.isAbsolute(rel); };
  // On Windows Git Bash takes `:` as well as `;`, but the one in `C:/x` ends no entry. An empty entry is the current folder.
  const entries = value.split(process.platform === "win32" ? /;|(?<!(?:^|[;:])[A-Za-z]):|:(?![\\/])/ : /[:;]/);
  return !value || entries.every((dir) => /^\$(?:PYTHONPATH|\{PYTHONPATH\})$/.test(dir)
    || (!/[$`*?[~\ufdd0-\ufdd2]/.test(dir) && [...cwds].every((at) => (at || path.isAbsolute(dir)) && inside(path.resolve(at ?? root, dir)))));
}

const DANGEROUS_ENV_VARS = setOf("HARNESS_FORCE_USERSPACE_SANDBOX NODE_OPTIONS BASH_ENV ENV SHELLOPTS PYTHONPATH LD_PRELOAD LD_LIBRARY_PATH GIT_SSH_COMMAND GIT_ASKPASS");
function checkDangerousEnv(tokens, unwrapped, root, cwds) {
  const [name] = assignmentsOf(tokens, unwrapped).filter((t) => !isHarmlessSetting(t, root, cwds)).map((t) => /^\w+/.exec(t)[0]).filter((n) => DANGEROUS_ENV_VARS.has(n) || GIT_EXEC_ENV_RE.test(n));
  return name ? { ruleId: REFUSAL_RULES.DANGEROUS_ENV_VAR, reason: `setting \`${name}\` bypasses sandbox, git hooks or preloads untrusted code` } : null;
}
// `GIT_CONFIG_COUNT`/`KEY_n`/`VALUE_n` inject any git config, including hooks and programs (audit F27); `BASH_FUNC_name%%` holds a function.
const GIT_EXEC_ENV_RE = /^(?:BASH_FUNC_.*|GIT_(?:CONFIG_(?:COUNT|PARAMETERS|GLOBAL|SYSTEM|KEY_\d+|VALUE_\d+)|CONFIG|SSH|EXTERNAL_DIFF|PROXY_COMMAND|EXEC_PATH|TEMPLATE_DIR))$/;

// Audit F25: names of variables that hold credentials.
const SECRET_VAR_RE = /\$\{?[A-Za-z0-9_]*(?:_KEY|APIKEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?)[A-Za-z0-9_]*\}?/i;
const ENV_DUMP_BINS = new Set(["set", "export", "declare", "typeset"]);
const PS_SECRET_ENV_RE = /\$\{?env:[A-Za-z0-9_]*(?:_KEY|APIKEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?)[A-Za-z0-9_]*\}?/i;
/** These show a link itself, not the file it leads to. */
const LISTER_BINS = setOf("ls dir gci get-childitem readlink");
/** Commands of PowerShell that hand on the files they are given, those that take files from the pipe or from parentheses, and the names of both kinds that other shells have as well. */
const PS_GIVER_BINS = setOf("get-item gi resolve-path rvpa convert-path cvpa write-output"), PS_TAKER_BINS = setOf("get-content gc cat type select-string sls copy-item cpi copy cp import-csv ipcsv import-clixml format-hex fhx compress-archive "
  + "remove-item ri del erase rd rmdir rm move-item mi move mv rename-item rni ren clear-content clc set-content sc add-content ac % foreach foreach-object"), SHELL_NAMES = setOf("ls dir cat cp mv rm rmdir");
/** What `Get-ChildItem` with these words lists: `names` as patterns, whole `folders`, and `trees` in which it follows the links. */
function filesListed(args) {
  const { sources, positional } = parsePowerShellPathArgs(args), words = [...sources, ...positional], has = (re) => args.some((a) => re.test(a)), deep = has(/^-(?:r|s$|dep)/i) ? "**/" : "";
  const filters = args.map((a, i) => /^-(?:filt|inc)[a-z]*[:=](.+)$/i.exec(a)?.[1] ?? (/^-(?:filt|inc)[a-z]*$/i.test(args[i - 1]) ? a : "")).filter(Boolean);
  // The second word is a filter as well.
  while (words.length > 1 && /^[^\\/]*[*?[][^\\/]*$/.test(words.at(-1))) filters.push(words.pop());
  const folders = words.length > 0 ? words : ["."], top = (dir) => (GLOB_CHARS_RE.test(path.posix.basename(dir.replace(/\\/g, "/"))) ? path.posix.dirname(dir.replace(/\\/g, "/")) : dir);
  return { names: folders.flatMap((dir) => (filters.length > 0 ? filters.map((name) => `${top(dir)}/${deep}${name}`) : [dir, `${dir}/${deep}*`])), folders: filters.length > 0 ? [] : folders, trees: deep && has(/^-fo/i) ? folders : [] };
}
/**
 * What PowerShell hands from one command to another: `Get-ChildItem docs | Remove-Item` is `Remove-Item docs/*`, and so is `Remove-Item (Get-ChildItem docs)`. `stages` notes the stages of a pipe,
 * `feed` gives a command with the names it gets so, and with the `folders` and `trees` they come from. Other words in parentheses stand in the command itself.
 */
function handedOn() {
  const before = new Map(), given = [], holds = (whole, text, from) => whole.split(text).slice(0, -1).some((head) => from.test(head));
  return {
    stages: (stages) => stages.forEach((stage, k) => before.set(stage, stages.slice(0, k))),
    feed(part, unwrapped, mode) {
      const { bin, rawBin, args } = unwrapped, plain = args.filter((a) => a[0] !== "-"), lists = LISTER_BINS.has(bin) && bin !== "readlink", both = mode !== "ps" && SHELL_NAMES.has(bin);
      const own = lists ? filesListed(args) : { names: PS_GIVER_BINS.has(bin) || (mode === "ps" && /^(?:echo|write)$/.test(bin)) ? plain : mode === "ps" && /^\s*["'@]/.test(part) ? [rawBin, ...args] : [], folders: [], trees: [] };
      // The value of `Set-Content` may come from the pipe or from parentheses as well.
      const writes = /^(?:sc|ac|(?:set|add)-content)$/.test(bin), takes = PS_TAKER_BINS.has(bin) && (!writes || args.some((a) => /^-v/i.test(a)));
      const got = (takes ? given : []).filter(([text, , listed, shell]) => text !== part && !(both && shell) && (before.get(part)?.some((stage) => holds(stage, text, /(?:^|[(;|&])\s*$/)) || (listed && !writes && holds(part, text, /[(;|&]\s*$/)))).map(([, files]) => files);
      if (own.names.length > 0) given.push([part, own, lists, both]);
      // `% Name` runs a method of each file or tells something about it.
      const method = /^(?:%|foreach(?:-object)?)$/.test(bin) ? plain[0] ?? "" : null, as = method === null ? bin : /^(?:openread|opentext|copyto)$/i.test(method) ? "copy-item" : /^(?:open|delete|moveto|create|append|replace|set)/i.test(method) ? "move-item" : "";
      if (got.length === 0 || !as) return { ...unwrapped, folders: [], trees: [] };
      const all = (key) => got.flatMap((files) => files[key]);
      return { ...unwrapped, bin: as, args: [...(method === null ? args : []), ...all("names").flatMap((name) => ["-Path", name])], folders: all("folders"), trees: all("trees") };
    },
  };
}
const PS_LIST_BINS = new Set(["get-childitem", "gci", "ls", "dir", "get-item", "gi", "get-content", "gc", "cat", "type"]);
const RECURSIVE_DELETE_BINS = new Set(["rm", "remove-item", "ri", "del", "erase", "rd", "rmdir"]);
const REPL_BINS = new Set([...SHELL_BINS, "python", "python3", "node", "nodejs", "ruby", "irb", "perl", "php", "lua", "deno", "bun"]);
const PATTERN_FIRST_BINS = setOf("grep egrep fgrep zgrep rgrep rg ag ack sed awk gawk mawk nawk");
/** Index of the pattern/program operand of grep, rg, sed or awk, or -1 when it is given by -e/-f or absent. */
function patternOperandIndex(bin, args) {
  if (!PATTERN_FIRST_BINS.has(bin)) return -1;
  if (args.some((a) => a === "-e" || a === "-f" || a === "--regexp" || a === "--file" || a.startsWith("--regexp=") || a.startsWith("--expression") || a === "--file")) return -1;
  const valueFlags = new Set(["-A", "-B", "-C", "-m", "--max-count", "-g", "--glob", "-t", "--type", "-F", "-v", "--assign", "--include", "--exclude", "--exclude-dir", "--exclude-from", "--context", "--after-context",
    "--before-context", "--label", "--binary-files", "--directories", "--devices"].filter((f) => !(f === "-v" && bin !== "awk" && bin !== "gawk") && !(f === "-F" && bin !== "awk" && bin !== "gawk")));
  for (let i = 0; i < args.length; i++) { const a = args[i]; if (a === "--") return i + 1 < args.length ? i + 1 : -1; if (a.startsWith("-")) { if (valueFlags.has(a)) i++; continue; } return i; }
  return -1;
}

/** The words behind the subcommands `names`, or null. In front of each stand only options, with or without a value, and words nobody can tell. */
function behind(args, names) {
  let at = 0;
  for (const name of names) { for (; args[at] !== name; at++) if (at >= args.length || !(args[at].startsWith("-") || args[at - 1]?.startsWith("-") || /[$`]/.test(args[at]))) return null; at++; }
  return args.slice(at);
}

/** Destructive remote, infrastructure and data commands, secret dumps and dynamic command names (audit F23–F25). */
function checkMiscCommand({ part, tokens, unwrapped, mode }) {
  const { bin, args, rawBin } = unwrapped, unquoted = withoutSingleQuoted(part, mode);
  const lower = args.map((a) => a.toLowerCase());
  const firstReal = tokens.slice(0, tokens.words).find((t) => !ASSIGNMENT_RE.test(t));
  if (/\$\(|`/.test(rawBin || firstReal || "") && !endsTest(part, mode)) {
    return { ruleId: REFUSAL_RULES.DYNAMIC_COMMAND, reason: "the command name is computed at run time (`$(…)` or backticks), so the harness cannot tell what runs; write the command out" };
  }
  if (PS_DYNAMIC_CODE_RE.test(deobfuscatePsToken(part).replace(PS_QUOTED_RE, "''").toLowerCase())) {
    return { ruleId: REFUSAL_RULES.DYNAMIC_COMMAND, reason: "a PowerShell/.NET call that runs code or starts a process (script block, invoke method, Process.Start, Add-Type, reflection, COM, WMI) hides what runs; write the command out" };
  }
  if (unwrapped.dumpsEnv || (!bin && !unwrapped.envSplitCmd && firstReal && baseBin(firstReal) === "env")) return { ruleId: REFUSAL_RULES.SECRET_ENV_READ, reason: "printing the whole environment exposes tokens and keys; print the one non-secret variable you need" };
  if (bin === "printenv" && (args.filter((a) => !a.startsWith("-")).length === 0 || args.some((a) => SECRET_VAR_RE.test(`$${a}`)))) {
    return { ruleId: REFUSAL_RULES.SECRET_ENV_READ, reason: "printing the whole environment or a secret variable exposes tokens and keys" };
  }
  if (ENV_DUMP_BINS.has(bin) && (args.length === 0 || (args.every((a) => a.startsWith("-")) && args.some((a) => /^-[a-z]*[px]/.test(a)) && bin !== "set"))) {
    return { ruleId: REFUSAL_RULES.SECRET_ENV_READ, reason: `\`${bin}\` without names prints every variable, tokens included` };
  }
  if (SECRET_VAR_RE.test(unquoted)) return { ruleId: REFUSAL_RULES.SECRET_ENV_READ, reason: "the command expands a variable whose name marks it as a secret (…_KEY, …TOKEN, …SECRET, …PASSWORD)" };
  // Audit F33: PowerShell's `env:` drive and `$env:` variables.
  if (PS_SECRET_ENV_RE.test(unquoted)) return { ruleId: REFUSAL_RULES.SECRET_ENV_READ, reason: "the command reads an `$env:` variable whose name marks it as a secret" };
  if ((PS_LIST_BINS.has(bin) || MOVE_BINS.has(bin)) && args.some((a) => /^(?:-[a-z]+:)?(?:env|(?:[\w.]+\\)?environment:):[\\/]?\*?$/i.test(a))) {
    return { ruleId: REFUSAL_RULES.SECRET_ENV_READ, reason: "listing the PowerShell `env:` drive prints every variable, tokens included" };
  }
  // `claude …` directly or through a package runner (`npx @anthropic-ai/claude-code …`).
  const runnerAt = bin === "npx" || bin === "bunx" ? lower.findIndex((a) => !a.startsWith("-")) : -1;
  const claudeArgs = bin === "claude" ? lower
    : runnerAt >= 0 && /^(?:claude|@anthropic-ai\/claude-code(?:@\S+)?)$/.test(lower[runnerAt]) ? lower.slice(runnerAt + 1) : null;
  if (claudeArgs) { const why = claudeConfigCommandWhy(claudeArgs); if (why) return { ruleId: REFUSAL_RULES.PROTECTED_SHELL_MUTATION, reason: why }; }
  if (bin === "gh") {
    if (lower[0] === "auth" && (lower[1] === "token" || lower.includes("--show-token") || (lower[1] === "status" && lower.includes("-t")))) return { ruleId: REFUSAL_RULES.SECRET_ENV_READ, reason: "`gh auth token` prints the GitHub token" };
    if (lower[0] === "repo" && lower[1] === "delete") return { ruleId: REFUSAL_RULES.REMOTE_DESTROY, reason: "`gh repo delete` deletes the repository" };
    if (lower[0] === "api" && lower.some((a, i) => /^(?:-x|--method)=?delete$/.test(a) || ((a === "-x" || a === "--method") && lower[i + 1] === "delete") || a === "-xdelete")) {
      return { ruleId: REFUSAL_RULES.REMOTE_DESTROY, reason: "a DELETE through `gh api` removes data on GitHub" };
    }
  }
  // `xargs` may start git with options in front or through a shell as well: `xargs sh -c 'git -C a reset "$1"' _`.
  if (bin === "xargs" || bin === "parallel" || bin === "git") {
    const command = bin === "git" ? gitCommandOf(args) : args.slice(args.findIndex((a) => baseBin(a) === "git") + 1 || args.length).find((a) => !a.startsWith("-"));
    const sub = command?.toLowerCase(), fed = bin !== "git" || args.slice(args.indexOf(command) + 1).some((a) => a.includes(INPUT));
    if (fed && sub && ["reset", "clean", "checkout", "restore", "push", "branch", "update-ref", "rm", "stash", "reflog", "gc", "config", "switch"].includes(sub)) {
      return { ruleId: REFUSAL_RULES.DYNAMIC_COMMAND, reason: `\`${bin === "git" ? "" : `${bin} `}git ${sub}\` takes its arguments from input the harness cannot see; run the git command directly` };
    }
  }
  if (bin === "dropdb" || (bin === "redis-cli" && lower.some((a) => a === "flushall" || a === "flushdb")) ||
      ((bin === "kubectl" || bin === "oc") && behind(lower, ["delete"])?.some((a, i, all) => /^(?:(?:--all(?:-namespaces)?|-a)(?:$|=(?![0f]))|(?:ns|namespaces?)$)/.test(a)
        || (/^(?:[^/]*,)?(?:ns|namespaces?)(?:$|[,/])/.test(a) && !/^(?:-[fk]|--filename|--kustomize)$/.test(all[i - 1])))) ||
      ((bin === "terraform" || bin === "tofu") && (behind(lower, ["destroy"]) || behind(lower, ["apply"])?.some((a) => /^--?destroy(?:$|=(?![0f]))/.test(a)))) ||
      (bin === "aws" && (behind(lower, ["s3", "rb"]) || behind(lower, ["s3", "rm"])?.includes("--recursive"))) ||
      (bin === "gcloud" && lower.includes("delete") && lower.some((a) => a === "projects" || a === "sql" || a === "clusters"))) {
    return { ruleId: REFUSAL_RULES.INFRA_DESTROY, reason: "this deletes a database, cluster resource, bucket or cloud project; the owner runs it by hand" };
  }
  return null;
}

/** Whether files that are protected here are open to a command when the sandbox runner takes the folder `dir` for the project: it knows only the list it finds there. */
function opensProtected(dir, root, protectedList = loadProtectedPaths(root)) {
  const places = placesOf(dir, [root]), kept = [root, realpathThroughAncestor(root)].flatMap((top) => [...protectedList, ...PROTECTED_DIRS, ".git"].map((file) => path.join(top, file)));
  return !places.some((place) => waysDown(place, root).includes("")) && kept.some((file) => places.some((place) => waysDown(file, place).length > 0));
}

function validateSandboxPathArg(flag, val, protectedList, root, cwds) {
  if (!val) return `${flag} requires a workspace-relative path`;
  if (/\$(?!\{?HOME\b\}?)[A-Za-z_({]|`/i.test(val)) return `${flag} cannot use unresolved variable '${val}'`;
  // The runner reads its project from the folder it starts in, the other folders from the project.
  const baseRoot = root ? path.resolve(root) : process.cwd(), from = flag === "--root" ? [...cwds].map((at) => at ?? baseRoot) : [baseRoot], ways = placesOf(val, from).map((place) => waysDown(place, baseRoot)), rels = ways.flat();
  if (ways.some((own) => own.length === 0)) return `${flag} path '${val}' escapes workspace root`;
  if (flag !== "--root" && rels.includes("")) return `${flag} path '${val}' exposes entire workspace root`;
  if (rels.some((rel) => /^\.git(?:\/|$)/i.test(rel))) return `${flag} path '${val}' exposes protected .git internals`;
  if (isSecretPath(val) || leadsToSecret(val, from, baseRoot)) return `${flag} path '${val}' exposes secret credentials`;
  if (flag === "--root" && placesOf(val, from).some((place) => opensProtected(place, baseRoot, protectedList))) return `--root path '${val}' is a part of the project, and the runner leaves files open there that are protected here`;
  return flag === "--rw" && (findProtectedHit(val, protectedList, baseRoot) || protectedList.some((p) => rels.some((rel) => p.replace(/^\.\//, "").toLowerCase().startsWith(`${rel.toLowerCase()}/`)))) ? `--rw path '${val}' exposes protected file` : null;
}

function findSandboxScriptIndex(bin, args) {
  // Fix 19: only the flags of node itself, in front of the script, can make it evaluate code; those behind it belong to the runner.
  const { kind, at, unsure } = bin === "node" || bin === "nodejs" ? programOf(bin, args) : {};
  return kind === "script" && !unsure && /(?:^|[\\/])sandbox-run\.mjs$/i.test(args[at]) ? at : -1;
}

function checkSandboxRunnerFlags(bin, args, protectedList, root, cwds) {
  const sbxIdx = bin === "npm" && (args[0] === "run" || args[0] === "run-script") && args[1] === "sandbox" ? (args[2] === "--" ? 2 : 1) : findSandboxScriptIndex(bin, args);
  if (sbxIdx === -1) return null; let roMode = false, sawRw = false;
  for (let i = sbxIdx + 1; i < args.length && args[i] !== "--"; i++) {
    const a = args[i], next = args[i + 1], eq = /^--(root|ro|rw)=(.*)$/.exec(a);
    if (a === "--allow-unsandboxed") return "`--allow-unsandboxed` disables OS sandbox confinement";
    if (a === "--read-only" || (a === "--ro" && (next === undefined || next === "--" || /^--(?:check|no-net(?:-if-supported)?|unshare-net|ephemeral|read-only|strict-kernel|allow-unsandboxed|root|ro|rw)(?:=|$)/.test(next)))) { roMode = true; continue; }
    if (eq || a === "--root" || a === "--ro" || a === "--rw") { const f = eq ? `--${eq[1]}` : a; if (f === "--rw") sawRw = true; const bad = validateSandboxPathArg(f, eq ? eq[2] : args[++i], protectedList, root, cwds); if (bad) return bad; }
    else if (a === "--max-output") i++;
    else if (!a.startsWith("-")) break;
  }
  return roMode && sawRw ? "`--rw` cannot be combined with read-only `--ro` mode" : null;
}

function checkInlineCodeRefusal(code, protectedList, root) {
  const quoted = [];
  for (const m of code.matchAll(/(['"`])((?:\\.|(?!\1)[^\\\r\n]){1,256})\1/g)) {
    quoted.push(m[2]);
    for (const inner of m[2].matchAll(/(['"`])((?:\\.|(?!\1)[^\\\r\n]){1,256})\1/g)) quoted.push(inner[2]);
  }
  if (quoted.some((q) => isSecretPath(deobfuscatePsToken(q)))) return { ruleId: REFUSAL_RULES.SECRET_FILE_READ, reason: SECRET_READ };
  if (/\b(writeFileSync|writeFile|appendFileSync|truncateSync|open(?=\s*\()|unlinkSync|rmSync|renameSync|copyFileSync|remove|unlink|replace|rename|rmtree|write_text|write_bytes|WriteAllText|WriteAllBytes|WriteAllLines|AppendAllText|AppendAllLines|OpenWrite|StreamWriter|CreateText|Create|Open|OpenOrCreate|AppendText|Delete|Move|Copy|Replace)\b/.test(code)) {
    const hit =
      quoted.map((q) => findProtectedHit(deobfuscatePsToken(q), protectedList, root)).find(Boolean) ||
      protectedList.find((t) => new RegExp(`["'\`](\\./)?${t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}["'\`]`, "i").test(code));
    if (hit) return { ruleId: REFUSAL_RULES.INLINE_PROTECTED_MUTATION, reason: `${hit} is protected (docs/PROTECTED.txt) and modifying it from the shell bypasses the DECISIONS guard; edit it with the file editor after writing a DECISIONS entry` };
    const gitHit = quoted.flatMap((q) => waysTo(deobfuscatePsToken(q), root)).map(gitFileHit).find(Boolean);
    if (gitHit) return { ruleId: REFUSAL_RULES.INLINE_PROTECTED_MUTATION, reason: `${gitHit} is protected (.git internals cannot be modified from the shell)` };
  }
  return null;
}

/** `loops`: the guard that asks can read loops, conditions, blocks and brace lists. */
export const tooComplexReason = (kind, loops = false) => {
  if (kind === "grammar" && loops) return "functions, `case`, `select`, `coproc`, short forms of zsh, and a loop, condition or brace list that is incomplete, very long or part of a redirection are not read in a one-line command; put the logic in a script under .scratch/ and run it through the Bash tool, where it runs in the OS sandbox";
  if (kind === "grammar") return "shell control constructs (if/for/while/until/case/select, functions, `!`, `{ … }` blocks, PowerShell script blocks such as `if (…) {…}`, `foreach`, `try`, `% {…}`) are not allowed in a one-line command, because the harness does not read them; put the logic in a script under .scratch/ and run it through the Bash tool, where it runs in the OS sandbox";
  if (kind === "ambiguous") return "shells read the quotes, brackets or heredocs of this command in different ways, so the harness cannot tell what runs; close every quote and heredoc in it, or put the logic in a script under .scratch/";
  const { maxParts, maxDepth, maxChars, maxMs } = PARSE_LIMITS;
  const what = {
    parts: `more than ${maxParts} commands`, depth: `nesting deeper than ${maxDepth} levels`, length: `more than ${maxChars} characters`, time: `analysis longer than ${maxMs} ms`,
    "wrapper-flags": "several wrapper flags the harness does not know",
  }[kind] || "an inspection limit";
  return `the command is too complex for the harness to inspect completely (${what}), so it is refused rather than allowed on a partial read; split it into smaller commands`;
};

function checkParamExpansionArith(body, confined) {
  // Indirect expansion reads a name from a value, subscript included; only name lists and keys pass.
  if (body[0] === "!") return /^!(?:[A-Za-z_][A-Za-z0-9_]*(?:[*@]|\[[*@]\])|#)$/.test(body) ? null : "${!name}";
  // The flag `e` of zsh expands what the value holds, and `P` takes it for the name of a variable.
  if (/^\([^)]*[eP]/.test(body)) return "${(e)name}";
  const m = /^#?(?:[A-Za-z_]\w*|\d+|[@*])(\[\s*(?:[@*]|[+-]?\d+)\s*\])?/.exec(body), rest = m ? body.slice(m[0].length) : "";
  if (/^(?:\[[\s\S]*\])?@P/.test(rest)) return "${var@P}";
  if (confined || !rest) return null;
  return rest[0] === "[" ? "${var[…]}" : /^:[^=+?-]/.test(rest) && !isPureNumericArith(rest.slice(1)) ? "${var:offset}" : null;
}

// The first arithmetic in `text` whose variables bash evaluates as code (`$((…))`, `$[…]`, `${arr[…]}`, `${var:offset}`,
// `((…))`; DECISIONS 2026-12-15), or null. Numbers are harmless; what stands in a substitution is judged when that is walked.
// `confined`: the command runs in the sandbox, so arithmetic may take values, but a name or a prompt string still may not.
function findDynamicArithmeticInText(text, { allowCmdArith = false, heredocBody = false, confined = false } = {}) {
  const str = String(text ?? "");
  for (const g of read(str, heredocBody ? "body" : "sh").nodes.values()) {
    if (g.sub) continue;
    const body = str.slice(g.from, g.to), dynamic = !confined && (g.open || !isPureNumericArith(body));
    if (g.kind === "$((" && dynamic) return "$(( … ))";
    if (g.kind === "$[" && dynamic) return "$[ … ]";
    if (g.kind === "((" && allowCmdArith && dynamic) return "(( … ))";
    const hit = g.kind === "${" ? checkParamExpansionArith(body, confined) : null;
    if (hit) return hit;
  }
  return null;
}

const PIPE_CODEC_BINS = setOf("base64 xxd openssl rev gzip"), NET_FETCH_BINS = setOf("curl wget");
const PIPE_INTERPRETER_BINS = new Set([...SHELL_BINS, "python", "python3", "node", "perl", "ruby", "eval"]);
/**
 * Unified command security analyzer. Returns `{ ruleId, reason }` or null. Options: `protectedPaths`; `root`; `cwd`: the host's working
 * directory; `ps`: whether PowerShell may get the command (true, the default), gets it ("only") or not (false); `onConstruct` as in
 * `visitCommand`; `confined`: all of the command runs in the OS sandbox, where arithmetic may take a value for code.
 */
export const classifyCommandRefusal = oneDecision(commandRefusal);
function commandRefusal(command, options = {}) {
  // The parser marks values with these characters, which mean nothing in any text.
  if (/[\ufdd0-\ufdd2]/.test(command)) return { ruleId: REFUSAL_RULES.COMMAND_TOO_COMPLEX, reason: tooComplexReason("ambiguous") };
  const protectedList = (options.protectedPaths ?? []).filter((p) => p !== "docs/DECISIONS.md"), root = options.root ?? null;
  // Where relative names land: the host's working directory, then each folder the command has gone through (null: unknown), the start included (DECISIONS 2026-12-14).
  const place = foldersFrom(options.cwd ? path.resolve(root ?? process.cwd(), String(options.cwd)) : (root ? path.resolve(root) : null)), seenCwds = place.all;
  // The recursive deletes: each folder one may run in, with its words and the links made so far. Then the names one command of PowerShell hands on to another.
  const deletes = [], handed = handedOn();
  useLinks();
  // Dynamic bash arithmetic (`$((x))`, `((x))`, `let`, `[[ x -eq … ]]`, `${a[x]}`) can evaluate runtime
  // values as commands (DECISIONS 2026-12-15); recorded as a deferred refusal so direct hits keep priority.
  let deferredRefusal = null;
  const noteDynamicArith = (hit) => {
    if (hit && !deferredRefusal) {
      deferredRefusal = {
        ruleId: REFUSAL_RULES.DYNAMIC_COMMAND,
        reason: `\`${hit}\` makes bash run code taken from a value (arithmetic, array subscripts, indirect names, prompt strings, a trap action or a command held in a variable), which the harness cannot read; write the command out with literal values or put the logic in a script under .scratch/ run in the OS sandbox`,
      };
    }
  };
  const direct = visitCommand(command, {
    ps: options.ps ?? true,
    found: findReader(root, protectedList, seenCwds),
    onConstruct: options.onConstruct,
    onLimit: (kind) => ({ ruleId: REFUSAL_RULES.COMMAND_TOO_COMPLEX, reason: tooComplexReason(kind, Boolean(options.onConstruct)) }),
    onPipeline: (stages, binsOf) => {
      handed.stages(stages);
      let sawCodec = false;
      for (const k of stages.keys()) {
        const bins = binsOf(k);
        if (sawCodec && bins.some((b) => PIPE_INTERPRETER_BINS.has(b))) {
          return { ruleId: REFUSAL_RULES.PIPE_CODEC_TO_INTERPRETER, reason: "piping an encoded/compressed decoder stream into a shell or interpreter bypasses static inspection" };
        }
        if (bins.some((b) => PIPE_CODEC_BINS.has(b))) sawCodec = true;
      }
      return null;
    },
    onPart: ({ part, tokens, unwrapped: written, unresolvedList, mode, emptied }) => {
      if (tokens.length === 0) return null;
      const unwrapped = mode === "ps" || options.ps !== false ? handed.feed(part, written, mode) : written;
      const envRefusal = checkDangerousEnv(tokens, unwrapped, root, seenCwds);
      if (envRefusal) return { result: envRefusal };
      const { bin, args } = unwrapped;
      followFolder(place, unwrapped, unresolvedList, mode);
      if (root && RECURSIVE_DELETE_BINS.has(bin) && args.some((a) => /^(?:-[a-z]*r|--r|\/(?:\w\/)*s\b)/i.test(a))) for (const at of seenCwds) deletes.push([at, args, linksSoFar()]);
      const psEncRefusal = checkPsEncodedCommandRefusal(bin, args);
      if (psEncRefusal) return { result: psEncRefusal };
      // A value may be empty and a file pattern gone: `git ${x} reset --hard` is `git reset --hard`, `cp x AGENTS.md zz*` is `cp x AGENTS.md`.
      const made = asLn(unwrapped), links = (bin === "ln" ? [unwrapped] : made).flatMap((one) => linksMade(one, seenCwds));
      const readings = [unwrapped, ...made, ...(/[*?[#^~]|(?<!\$)\(/.test(part) || (bin === "git" && /[$`]/.test(part)) ? [emptied()] : [])];
      let protHit = null;
      for (const at of seenCwds) for (const reading of readings) protHit ??= checkProtectedMutation(tokens, reading, protectedList, root, at);
      if (protHit) {
        return {
          result: {
            ruleId: REFUSAL_RULES.PROTECTED_SHELL_MUTATION,
            reason: protHit.startsWith("~/") || protHit.startsWith("$") || protHit.startsWith("managed ")
              ? `${protHit} decides what runs in later sessions or shells (Claude Code settings, memory, agents, skills, commands or plugins; shell start-up; SSH or git config); only the owner changes it, by hand`
              : `${protHit} is protected (docs/PROTECTED.txt) and modifying it from the shell bypasses the DECISIONS guard; edit it with the file editor after writing a DECISIONS entry`,
          },
        };
      }
      for (const reading of readings) {
        if (reading.bin !== "git") continue;
        for (const at of seenCwds) {
          const hit = checkGitCommand(readGitCommand(reading.args, at), protectedList, root, at);
          if (hit) return { result: reading === unwrapped ? hit : { ...hit, reason: `where a value or file pattern in it is empty, ${hit.reason}; write it out` } };
        }
      }
      const miscRefusal = checkMiscCommand({ part, tokens, unwrapped, mode });
      if (miscRefusal) return { result: miscRefusal };
      const sbxWhy = checkSandboxRunnerFlags(bin, args, options.protectedPaths ?? [], root, seenCwds);
      if (sbxWhy) return { result: { ruleId: REFUSAL_RULES.SANDBOX_FLAGS_INVALID, reason: sbxWhy } };
      // An empty name, such as the default of `"${x-}"`, is no folder.
      const rmWhy = checkRmCommand(bin, bin === "rm" ? args.filter(Boolean) : args, seenCwds);
      if (rmWhy) return { result: { ruleId: REFUSAL_RULES.RECURSIVE_ROOT_DELETE, reason: rmWhy } };
      const findWhy = bin === "find" ? checkFindDelete(args) : null;
      if (findWhy) return { result: { ruleId: REFUSAL_RULES.FIND_BULK_DELETE, reason: findWhy } };
      // The command as it is written, then its words with the values of variables.
      const said = `${part}\n${[bin, ...args].join(" ")}`;
      if (extractNestedCommands(unwrapped).length === 0 && !SQL_NON_EXEC_BINS.has(bin) &&
          /prisma migrate reset|prisma db push .*--(force-reset|accept-data-loss)|drop\s+(?:table|database|schema)\b|truncate\s+table\b|delete\s+from\s+[a-z_"']+\s*(?:;|$)/i.test(said)) {
        return { result: { ruleId: REFUSAL_RULES.DESTRUCTIVE_DB_QUERY, reason: "a destructive database reset, drop, or unbounded delete" } };
      }
      const inDocker = (...names) => behind(bin === "docker-compose" ? ["compose", ...args] : args, names);
      if (/^docker(?:-compose)?$/.test(bin) && (/docker(-compose| compose) down\b.*(\s-v\b|--volumes)|docker volume (rm|prune)|docker system prune/.test(said.toLowerCase())
        || inDocker("compose", "down")?.some((a) => /^(?:-[a-z]*v|--vo)/.test(a)) || ["rm", "remove", "prune"].some((verb) => inDocker("volume", verb)) || inDocker("system", "prune"))) {
        return { result: { ruleId: REFUSAL_RULES.DOCKER_VOLUME_DESTROY, reason: "removing Docker volumes destroys stored data" } };
      }
      const sbxIdx = isSandboxInvocation(bin, args, root) ? findSandboxScriptIndex(bin, args) : -1;
      // The first operand of grep/sed/awk is a pattern or program, not a path (audit F07).
      const patIdx = patternOperandIndex(bin, args), prints = SECRET_PRINT_SAFE_BINS.has(bin);
      const isName = (i) => NAME_ONLY_BINS.has(bin) || LISTER_BINS.has(bin) || (bin === "find" && FIND_NAME_RE.test(args[i - 1])), asLink = bin === "git" && /^(?:add|stage|rm|mv)$/.test(gitCommandOf(args));
      const hasSecretArg = (!prints && args.some((a, i) => i !== sbxIdx && i !== patIdx && isSecretArg(a, seenCwds, root, isName(i) ? false : asLink ? null : true) && !onlyNames(bin, args, i))) ||
        redirectionsOf(tokens).some(({ op, target }) => (op.endsWith("<<<") ? !prints && !TEXT_INPUT_BINS.has(bin) : !prints || op.includes("<")) && isSecretArg(target, seenCwds, root));
      if (hasSecretArg || links.some((name) => leadsToSecret(name, seenCwds, root))) return { result: { ruleId: REFUSAL_RULES.SECRET_FILE_READ, reason: SECRET_READ } };
      const listed = { bin: "copy-item", args: (unwrapped.folders ?? []).flatMap((dir) => ["-Path", dir]) };
      const folders = links.some((name) => secretsNamed(name, seenCwds, true) === "secrets") || unwrapped.trees?.some((dir) => [...seenCwds].some((at) => at && linksToSecrets(path.resolve(at, homePath(dir))))) ? "secrets" : foldersRead(listed, seenCwds) ?? foldersRead(made[0] ?? unwrapped, seenCwds);
      if (folders === "secrets") return { result: { ruleId: REFUSAL_RULES.SECRET_FILE_READ, reason: "that folder holds private keys or logins; name the one file in it you need that is not secret, such as ~/.ssh/config, or ask the owner" } };
      if (folders && (options.homeOpen ?? process.platform === "win32")) return { result: { ruleId: REFUSAL_RULES.SECRET_FILE_READ, reason: "that folder holds the folders with private keys and logins (~/.ssh, ~/.aws and the like), which the sandbox does not close on this system; name the folder inside it you need" } };
      if (DOTNET_IO_RE.test(part)) { const w = checkInlineCodeRefusal(part, protectedList, root); if (w) return { result: w }; }
      if (isInlineEvalCommand(bin, args) && !SHELL_BINS.has(bin)) { const w = checkInlineCodeRefusal(args.join(" "), protectedList, root); if (w) return { result: w }; }
      if (mode !== "ps") noteDynamicArith(findDynamicArithmeticInText(part, { allowCmdArith: true, confined: options.confined }));
      noteDynamicArith(findDynamicArithmetic({ part, tokens, unwrapped, unresolvedList, mode, confined: options.confined }));
      if (bin !== "ln" && made.length === 0) linksMade(unwrapped, seenCwds);
      return null;
    },
    onHeredoc: (hd, { bins, walk }) => {
      if (!hd.quoted) noteDynamicArith(findDynamicArithmeticInText(hd.body, { heredocBody: true, confined: options.confined }));
      if (!hd.quoted && SECRET_VAR_RE.test(hd.body.replace(/\\[\s\S]/g, ""))) return { ruleId: REFUSAL_RULES.SECRET_ENV_READ, reason: "the heredoc expands a variable whose name marks it as a secret (…_KEY, …TOKEN, …SECRET, …PASSWORD); quote its end word (`<<'EOF'`) to keep the text as it stands" };
      if (bins.some((b) => SHELL_BINS.has(b) || b === "eval")) walk();
      return bins.some((b) => SCRIPT_INTERPRETER_BINS.has(b) && !SHELL_BINS.has(b)) ? checkInlineCodeRefusal(hd.body, protectedList, root) : null;
    },
  });
  const late = () => ({ ruleId: REFUSAL_RULES.COMMAND_TOO_COMPLEX, reason: tooComplexReason("time") });
  return direct ?? deferredRefusal ?? (deletes.length > 0 ? within(2 * PARSE_LIMITS.maxMs, () => trackedTreeDelete(deletes, root), late) : null);
}

/** The reason why `command` is refused, or null; `options` as for `classifyCommandRefusal`. */
export const refusalFor = (command, options = {}) => classifyCommandRefusal(command, options)?.reason ?? null;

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
 * Allows Antigravity brain artifacts inside `~/.gemini/{antigravity,jetski}/brain/` (excluding secrets) and
 * blocks out-of-workspace writes, `.git` hooks/config/info, secret files, and unapproved `PROTECTED.txt` edits.
 * With `planMode: true` (Claude Code plan mode) the host's own plan file is allowed (`isHostPlanFile`).
 */
export const classifyWriteRefusal = oneDecision(writeRefusal);
function writeRefusal(target, root, { hasDecision = false, planMode = false, home = undefined, env = undefined } = {}) {
  if (!target) return null;
  const cleanTarget = stripNtfsArtifacts(target);
  if (!cleanTarget) return null;
  const baseRoot = root ? path.resolve(root) : process.cwd(), absTarget = path.resolve(baseRoot, cleanTarget.replace(/\\/g, "/"));
  // A link may lead the write elsewhere, and a file may have a second name (audit F28).
  const list = loadProtectedPaths(baseRoot), named = placesOf(String(target), [baseRoot]), places = [...named, ...named.flatMap((place) => namesakes(place, () => [...guardedFiles(list, baseRoot), ...secretFiles(baseRoot)]))];
  const brains = ["antigravity", "jetski"].map((app) => path.resolve(os.homedir(), ".gemini", app, "brain")); // jetski: Antigravity's cloud runtime (DECISIONS 2026-12-07)
  if (places.every((place) => waysDown(place, ...brains).some(Boolean) && !isSecretPath(place))) return null;
  const outside = (place) => waysDown(place, baseRoot).length === 0, far = outside(absTarget) ? absTarget : places.find(outside);
  if (far !== undefined) {
    if (planMode === true && isHostPlanFile(absTarget, { home, env })) return null;
    return {
      ruleId: REFUSAL_RULES.WRITE_OUTSIDE_WORKSPACE,
      reason: `Blocked: ${target} is outside the workspace root (${baseRoot})${far === absTarget ? "" : " through a link"}; modifying host or global harness files is refused.`,
    };
  }
  const rels = places.flatMap((place) => waysDown(place, baseRoot));
  // Audit F33: `AGENTS~1.MD` is judged as each protected path it can abbreviate.
  rels.push(...expandShortRel(rels[0], [...list, ...BUILTIN_PROTECTED]));
  for (const rel of new Set(rels)) { const refusal = classifyWorkspaceRel(rel, absTarget, hasDecision, baseRoot); if (refusal) return refusal; }
  return null;
}

function classifyWorkspaceRel(rel, absTarget, hasDecision, baseRoot) {
  if (GIT_INTERNAL_RE.test(rel)) { return { ruleId: REFUSAL_RULES.WRITE_GIT_INTERNAL, reason: `Blocked: modifying ${rel} is refused (git hooks and config are protected).` }; }
  if (isSecretPath(absTarget) || isSecretPath(rel)) {
    return { ruleId: REFUSAL_RULES.WRITE_SECRET_FILE, reason: `Blocked: ${rel} is a secret/credential file; writing live secret files is refused (\`.env.example\` is allowed).` };
  }
  if (rel.toLowerCase() !== "docs/decisions.md" && (protectedDirOf(rel) || loadProtectedPaths(baseRoot).some((p) => p.toLowerCase() === rel.toLowerCase()))) {
    const approval = typeof hasDecision === "function" ? hasDecision() : hasDecision;
    if (!approval) { return { ruleId: REFUSAL_RULES.WRITE_PROTECTED_NO_DECISION, reason: `Blocked: ${rel} is protected (docs/PROTECTED.txt) and docs/DECISIONS.md has no pending entry.` }; }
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

/** The names in the project of the file that a write to `target` changes: as it is written, where that leads, and those of a file of the guards it is a second name of. */
function filesWritten(target, baseRoot) {
  const named = placesOf(String(target ?? ""), [baseRoot]), guarded = () => [...guardedFiles(loadProtectedPaths(baseRoot), baseRoot), ...[...BUILTIN_PROTECTED, ".codex/config.toml"].map((file) => path.join(baseRoot, file))];
  return [...named, ...named.flatMap((place) => namesakes(place, guarded))].flatMap((place) => waysDown(place, baseRoot));
}

/** Refuses new text for a hook-control file that switches guards off, approval or not (audit F21). */
export function classifyWriteContent(target, root, texts = []) {
  const rel = filesWritten(target, root ? path.resolve(root) : process.cwd()).find((r) => HOOK_CONTROL_FILE_RE.test(r));
  if (!rel) return null;
  const hit = texts.map((t) => String(t ?? "")).join("\n").match(HOOK_DISABLE_RE);
  return hit ? { ruleId: REFUSAL_RULES.HOOKS_DISABLE, reason: `Blocked: writing \`${hit[0]}\` into ${rel} would switch harness guards off; only the owner may do that, by hand` } : null;
}

/** Lines of the Codex/Cursor `apply_patch` section for `rel` (Add or Update), or null when absent or not unique. */
function patchSection(patch, rel) {
  const norm = (p) => String(p ?? "").trim().replace(/\\/g, "/").replace(/^\.\//, "");
  const want = norm(rel);
  const sections = [];
  let cur = null;
  for (const line of String(patch ?? "").replace(/\r\n/g, "\n").split("\n")) {
    const hdr = /^\*\*\* (Add|Update|Delete) File:\s*(.+)$/.exec(line);
    if (hdr) { cur = norm(hdr[2]) === want ? { kind: hdr[1], lines: [] } : null; if (cur) sections.push(cur); continue; }
    if (/^\*\*\* Move to:/.test(line) && cur) { cur.kind = "Move"; continue; }
    if (line === "*** End of File") continue;
    if (/^\*\*\* /.test(line)) { cur = null; continue; }
    if (cur) cur.lines.push(line);
  }
  return sections.length === 1 ? sections[0] : null;
}

/**
 * Added lines of the `apply_patch` section for `rel`: what a content check should read (DECISIONS
 * 2026-12-07). Without one clear section the whole patch is read, as before.
 */
export function patchAddedText(patch, rel) { const sec = patchSection(patch, rel); return sec ? sec.lines.filter((l) => l.startsWith("+")).map((l) => l.slice(1)).join("\n") : String(patch ?? ""); }

/**
 * Text of `rel` after a Codex/Cursor `apply_patch`, or null when it cannot be known exactly: an Add
 * section is the file; each Update hunk's old lines must occur exactly once in `currentText`.
 */
export function patchFileText(patch, rel, currentText) {
  const sec = patchSection(patch, rel);
  if (!sec) return null;
  if (sec.kind === "Add") return `${sec.lines.filter((l) => l.startsWith("+")).map((l) => l.slice(1)).join("\n")}\n`;
  if (sec.kind !== "Update" || typeof currentText !== "string") return null;
  const hunks = [];
  let h = null;
  for (const line of sec.lines) {
    if (line.startsWith("@@")) { h = { old: [], add: [] }; hunks.push(h); continue; }
    if (!h) { h = { old: [], add: [] }; hunks.push(h); }
    const tag = line[0], body = line.slice(1);
    if (tag === "-" ) h.old.push(body);
    else if (tag === "+") h.add.push(body);
    else if (tag === " " || line === "") { h.old.push(line === "" ? "" : body); h.add.push(line === "" ? "" : body); }
    else return null;
  }
  let text = currentText;
  for (const { old, add } of hunks) {
    if (!old.length && !add.length) continue;
    const oldS = old.join("\n");
    if (!oldS) return null; // nothing to anchor the insertion on
    const i = text.indexOf(oldS);
    if (i < 0 || text.indexOf(oldS, i + 1) >= 0) return null;
    text = text.slice(0, i) + add.join("\n") + text.slice(i + oldS.length);
  }
  return text;
}

/** `text` with the single occurrence of `oldS` inside lines `start`–`end` (1-based) replaced, or null. */
function replaceInLines(text, oldS, newS, start, end) {
  if (!Number.isInteger(start) || !Number.isInteger(end) || start < 1 || end < start) return null;
  const lines = text.split("\n");
  if (end > lines.length) return null;
  const head = lines.slice(0, start - 1).join("\n"), win = lines.slice(start - 1, end).join("\n"), tail = lines.slice(end).join("\n");
  const i = win.indexOf(oldS);
  if (i < 0 || win.indexOf(oldS, i + 1) >= 0) return null;
  return [start > 1 ? head : null, win.slice(0, i) + newS + win.slice(i + oldS.length), end < lines.length ? tail : null]
    .filter((p) => p !== null).join("\n");
}

const LIVE_MODULE_RE = /^(?:harness\/global|\.claude\/hooks|scripts)\/[^/]+\.(?:mjs|js|cjs)$/i;

/** Text a Write, Edit or MultiEdit call would leave in `abs`, or null when it cannot be known. */
export function prospectiveWriteText(abs, input = {}) {
  if (input?.isPatch === true) { // a Codex/Cursor patch: rebuild the file it leaves (DECISIONS 2026-12-07)
    let current = null;
    try { current = readFileSync(abs, "utf8"); } catch {}
    return patchFileText(input.patchText, input.file_path, current);
  }
  if (typeof input?.content === "string") return input.content;
  if (typeof input?.CodeContent === "string") return input.CodeContent; // Antigravity's whole-file write
  const edits = Array.isArray(input?.edits) ? input.edits
    : Array.isArray(input?.ReplacementChunks) ? input.ReplacementChunks : [input];
  let text;
  try { text = readFileSync(abs, "utf8"); } catch { return null; }
  for (const e of edits) {
    const oldS = e?.old_string ?? e?.TargetContent, newS = e?.new_string ?? e?.ReplacementContent;
    if (typeof oldS !== "string" || typeof newS !== "string" || oldS === "") return null;
    if (e?.replace_all === true || e?.AllowMultiple === true) { text = text.split(oldS).join(newS); continue; }
    const i = text.indexOf(oldS);
    if (i >= 0 && text.indexOf(oldS, i + 1) >= 0 && e?.StartLine !== undefined) { // Antigravity's line window
      text = replaceInLines(text, oldS, newS, e.StartLine, e.EndLine);
      if (text === null) return null;
      continue;
    }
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
  for (const m of t.matchAll(/^export\s*\{([^}]*)\}/gm)) { for (const part of stripBraceComments(m[1]).split(",")) { const p = part.trim(); if (p) names.add(p.split(/\s+as\s+/).pop().trim()); } }
  return names;
}

/** Text between `{` and `}` of an import or export list, without comments. */
const stripBraceComments = (s) => String(s).replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/[^\n]*/g, "");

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

/**
 * Refuses a write after which a module the hooks load would not parse (`node --check`), or a
 * hook-control JSON file would not be JSON. The hooks fail closed, so such a file refuses every
 * later tool call and the agent can no longer repair it (plan C9). Unknown results allow.
 */
export function classifyWriteSyntax(target, root, input = {}) {
  const baseRoot = root ? path.resolve(root) : process.cwd();
  const abs = path.resolve(baseRoot, stripNtfsArtifacts(String(target ?? "")).replace(/\\/g, "/"));
  const rel = path.relative(baseRoot, abs).split(path.sep).join("/");
  const rels = filesWritten(target, baseRoot), live = rels.findLast((r) => LIVE_MODULE_RE.test(r)), isModule = live !== undefined; // an alias of a hook file is the hook file
  if (!isModule && !rels.some((r) => HOOK_CONTROL_FILE_RE.test(r) && /\.json$/i.test(r))) return null;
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
      const r = spawnSync(process.execPath, ["--check", file], { encoding: "utf8", timeout: 10_000 });
      if (r.status === null) return null; // a timeout or a signal is no verdict
      if (r.status === 0) {
        const broken = brokenHookImport(path.resolve(baseRoot, live), text, baseRoot);
        return broken ? { ruleId: REFUSAL_RULES.WRITE_BREAKS_HOOK, reason: `Blocked: ${broken}. The hooks would fail to load and refuse every later tool call.` } : null;
      }
      const lines = String(r.stderr ?? "").split(/\r?\n/);
      const where = (lines.find((l) => l.startsWith(file)) ?? "").replace(file, rel);
      const what = (lines.find((l) => /^\w*Error\b/.test(l.trim())) ?? "syntax error").trim();
      detail = where ? `${where}: ${what}` : what;
    } catch { return null; } finally { if (dir) try { rmSync(dir, { recursive: true, force: true }); } catch {} }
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
  for (const f of files) { let text = ""; try { text = readFileSync(f, "utf8"); } catch { continue; } const hit = text.match(HOOK_DISABLE_RE); if (hit) out.push(`${f}: ${hit[0]}`); }
  return out;
}

// Not scripts/adopt.mjs and scripts/harness-sync.mjs: they overwrite harness files, so agents run them in the sandbox (audit F18).
const TRUSTED_REPO_SCRIPTS = setOf("scripts/rules-check.ts scripts/rules-check.mjs scripts/floor-guard.mjs scripts/harness-metrics.mjs "
  + "scripts/session-compact.mjs scripts/ab-benchmark.mjs scripts/link-agent-skills.mjs scripts/install-global-harness.mjs scripts/sandbox-run.mjs "
  + "harness/global/critic-gate.mjs scripts/bootstrap.mjs scripts/harness-incident.mjs scripts/verify.mjs scripts/decisions-index.mjs scripts/rlm-slice.mjs");
/**
 * Audit F20: a repository script is trusted by the file the shell will really open, not by its name.
 * `cwd` is the directory the command runs in (`null` = unknown: nothing relative is trusted).
 * The script must exist and its realpath must be a `TRUSTED_REPO_SCRIPTS` entry inside the realpath of `root`.
 */
export function isTrustedRepoScript(scriptPath, root, cwd = root) {
  if (!root) return false;
  const raw = expandHomePath(String(scriptPath ?? "").replace(/\\/g, "/"));
  const absolute = path.isAbsolute(raw) || path.posix.isAbsolute(raw);
  // `$x/../a` is no path of the folder it stands in.
  if (!raw || /[$`]/.test(raw) || (!absolute && !cwd)) return false;
  try {
    const realRoot = realpathSync(root);
    // The system reads `link/../x` from behind the link, node from the text.
    return placesOf(raw, [cwd || root]).every((place) => {
      const low = path.relative(realRoot, realpathSync(place)).split(path.sep).join("/").toLowerCase();
      return TRUSTED_REPO_SCRIPTS.has(low) && loadProtectedPaths(realRoot).some((p) => p.replace(/^\.\//, "").toLowerCase() === low);
    });
  } catch { return false; }
}

function hasPreloadFlag(bin, args) {
  if (SHELL_BINS.has(bin)) return args.slice(0, operandAt(args)).some((a) => /^--?(?:rcfile|init-file)$/.test(a));
  if (!JS_EVAL_BINS.has(bin)) return false;
  for (const a of args) {
    if (a === "--") break;
    if (PRELOAD_FLAGS.has(a) || /^--(?:require|import|loader|experimental-loader|preload|env-file(?:-if-exists)?)=/i.test(a) || ((bin === "node" || bin === "nodejs") && /^-r.+/.test(a) && !a.startsWith("--"))) return true;
  }
  return false;
}

const KNOWN_MODULES = setOf("pytest mypy unittest ruff flake8 black isort uvicorn pip venv");
/** Finds an external script path executed directly or via an interpreter (including out-of-workspace `node --test`, seen from each of the folders `cwds`). */
export function findExternalScriptArg(bin, args, rawBin = "", root = null, cwds = [root ?? process.cwd()]) {
  if (!SCRIPT_INTERPRETER_BINS.has(bin)) {
    if (!rawBin) return null;
    const normBin = String(rawBin).replace(/\\/g, "/");
    // `find -exec {}` runs the files it finds.
    return normBin.includes("{}") || (normBin.includes("/") && !/^(?:\/usr\/local|\/usr|\/bin|\/sbin|\/opt|\/snap)\//.test(normBin) && rawBin !== process.execPath) ||
      /\.(?:py|sh|bash|zsh|ksh|mjs|cjs|js|ts|ps1|rb|pl)$/i.test(normBin) ? rawBin : null;
  }
  if (bin === "powershell" || bin === "pwsh" || bin === "cmd") {
    const parsed = bin === "cmd" ? parseCmdCli(args) : parsePowerShellCli(args);
    return parsed.kind === "file" && parsed.file && parsed.file !== "-" ? parsed.file : null;
  }
  const { kind, words } = programOf(bin, args);
  if (kind === "module") return KNOWN_MODULES.has(words[0].toLowerCase()) ? null : words[0] || null;
  if (kind !== "test") return kind === "script" ? words[0] : null;
  // A project at `/` has the folders for temporary files inside.
  // Without a file `node --test` runs those of its folder.
  const baseRoot = root ? path.resolve(root) : process.cwd(), temporary = (place) => /^\/(?:(?:var|private)\/)?tmp(?:\/|$)/.test(place);
  return (words.length > 0 ? words : ["."]).find((word) => placesOf(word, cwds).map((place) => realpathThroughAncestor(place)).some((place) => waysDown(place, baseRoot).length === 0 || (temporary(place) && !temporary(baseRoot)))) ?? null;
}

const RAW_SOCKET_BINS = new Set(["nc", "ncat", "netcat", "socat", "telnet"]);
const REMOTE_COPY_BINS = new Set(["scp", "rsync", "sftp"]);
const DNS_BINS = new Set(["dig", "nslookup", "host", "ping", "ping6", "drill"]);

/** Whether a command reads its input from a file or a here-string. */
const redirectsInput = (tokens) => redirectionsOf(tokens).some(({ op, target }) => /^0?<(?:<<|>)?$/.test(op) && target !== "/dev/null");

/** Audit F26: a description of how the command uploads local data, or null. */
function networkUploadOf(bin, args, tokens, part) {
  if (bin === "curl") {
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      const long = /^--(?:data(?:-binary|-raw|-urlencode|-ascii)?|json|form)(?:=(.*))?$/s.exec(a);
      let val = null;
      if (long) val = long[1] !== undefined ? long[1] : args[i + 1];
      else if (/^-[a-zA-Z]*[dF]$/.test(a)) val = args[i + 1]; // `-d @f`, `-sd @f`
      else if (/^-[dF]./.test(a)) val = a.slice(2); // `-d@f`
      if (val != null && (/(?:^|=)@/.test(val) || (/^--form|^-\w*F/.test(a) && /^[^=]*=</.test(val)) || (/^--data-urlencode/.test(a) && /^[^=]*@/.test(val)))) return "`curl` posting a file";
      if (a === "-T" || a === "--upload-file" || /^-T./.test(a) || a.startsWith("--upload-file=")) return "`curl -T` uploading a file";
    }
  }
  if (bin === "wget" && args.some((a) => /^--(?:post|body)-file(?:=|$)/.test(a))) return "`wget --post-file`";
  // `xargs` and `find -exec` hand their input on to the program they start.
  const socket = [bin, ...(bin === "xargs" || bin === "find" ? args.map(baseBin) : [])].find((b) => RAW_SOCKET_BINS.has(b));
  if (socket && redirectsInput(tokens)) return `\`${socket}\` with a file as input`;
  if (REMOTE_COPY_BINS.has(bin) && args.some((a) => !a.startsWith("-") && /^(?:[^/\s]+@)?[A-Za-z0-9.-]+:/.test(a) && !/^[A-Za-z]:[\\/]/.test(a))) return `\`${bin}\` to a remote host`;
  if (DNS_BINS.has(bin) && /\$\(|`/.test(part)) return `\`${bin}\` with a run-time name`;
  return null;
}

const PS_EXEC_BINS = new Set(["iex", "invoke-expression", "start-process", "saps", "start-job", "sajb", "invoke-command", "icm", "invoke-item", "ii"]);
/** Settings of bash and zsh: `cd x` goes to the folder that the variable `x` names, and `*` finds names that begin with a dot. */
const PATH_SETTING_RE = /(?:^|[=:])(?:cdable_?vars|dotglob|glob_?dots)(?=:|$)/i;
const PS_NAMING_RE = /^(?:(?:set|new)-(?:alias|variable)|[sn]al|[sn]v|new-psdrive|ndr|subst)$/;
// Fix 19: the same cmdlets (and the `start` alias) anywhere in a PowerShell command.
const PS_OPAQUE_EXEC_RE = new RegExp(String.raw`(?:^|[\s;|&({])(?:${[...PS_EXEC_BINS, "start"].join("|")})(?=[\s;|&)}]|$)`, "i");

/**
 * Audit F25, Grep tool (DECISIONS 2026-12-04 fix 14; moved here 2026-12-07 so the global hooks
 * share it): matching lines from a whole tree that holds a secret file, with no file filter, would
 * print secret values. Names-only output stays allowed. Returns the searched directory (relative
 * to root) or null.
 */
export function grepOverSecretTree(toolName, input = {}, root = process.cwd(), cwd = null) {
  const claude = toolName === "Grep", agy = toolName === "grep_search";
  if (!claude && !agy) return null;
  const lines = claude ? input?.output_mode === "content" : input?.MatchPerLine === true;
  const filtered = claude ? Boolean(input?.glob || input?.type) : (Array.isArray(input?.Includes) ? input.Includes.length > 0 : Boolean(input?.Includes));
  if (!lines || filtered) return null;
  const base = cwd ? path.resolve(root, String(cwd)) : root;
  const dir = path.resolve(base, homePath((claude ? input?.path : input?.SearchPath) || "."));
  try { if (!statSync(dir).isDirectory()) return null; } catch { return null; }
  return treeHasSecret(dir) ? (path.relative(root, dir).split(path.sep).join("/") || ".") : null;
}

/** The refusal text for grepOverSecretTree's directory. */
export const grepTreeReason = (tree) => `matching lines from '${tree}', a tree that holds secret files — ${SECRET_READ} Add a \`glob\` or \`type\` filter, search a narrower path, or list file names only (output_mode files_with_matches).`;

const isRecursiveGrep = (bin, args) => bin === "rgrep" || (/^[ef]?grep$/.test(bin) &&
  args.some((a, i) => /^(?:-[A-Za-z]*[rR]|--(?:rec|der|di[a-z]*=recurse$))/.test(a) || (a === "recurse" && /^-(?:[A-Za-z]*d|-di[a-z]*)$/.test(args[i - 1]))));
/** Whether a search goes through hidden files as well; `ack` always does. */
const isUnfilteredRg = (bin, args) => bin === "ack" || (/^[ar]g$/.test(bin) && args.some((a) => /^(?:-[^-efgtTmABCMjrdE]*[u.L]|--(?:hidden|no-ignore|unrestricted|follow))/.test(a)));
const isArchiveCreate = (bin, args) =>
  (/^(?:bsd)?tar$/.test(bin) && (args.some((a) => /^(?:--(?:cr|ap|up)|-[A-Za-z]*[cru])/.test(a)) || /^(?=[a-z]*[cru])[a-z]+$/i.test(args[0] ?? ""))) ||
  (bin === "zip" && args.some((a) => a === "--recurse-paths" || /^-[A-Za-z]*r/.test(a))) || (/^7z[arz]?$/.test(bin) && /^[au]$/.test(args[0] ?? "")) || bin === "compress-archive";

const READER_BINS = setOf("cat head tail less more sed awk cut dd base64 xxd od strings gc get-content bat tac nl fold rev");
const TREE_SEARCH_BINS = setOf("rg ag ack rgrep"), PRINTER_BINS = new Set([...READER_BINS, ...PATTERN_FIRST_BINS,
  ...setOf("sort uniq paste hexdump column pr comm join select-string sls type perl ruby gzip gunzip zcat bzip2 bzcat xz xzcat zstd zstdcat")]);
const TREE_COPY_BINS = new Set([...PS_COPY_BINS, ...setOf("cp rsync scp ditto robocopy xcopy")]);
const COPIER_BINS = new Set([...TREE_COPY_BINS, ...PS_MOVE_BINS, ...setOf("mv ln install diff zip jar pax cpio aws gsutil rclone restic borg gcloud azcopy gh")]);
const printsFiles = (bin, args) => PRINTER_BINS.has(bin) && !editsInPlace(bin, args);
/** The words that name what a command reads: no options or their values, no pattern, nothing it leaves out and, for a copy, not where it goes. */
function sourcesOf(bin, args) {
  if (bin === "install" && args.some((a) => /^-(?:[bcCDpsvTZ]*d|-d)/.test(a))) return []; // It makes folders.
  if (/^(?:cp|mv|ln|install)$/.test(bin)) { const { targetDir, positional } = parseCopyTargets(args); return targetDir || positional.length < 2 ? positional : positional.slice(0, -1); }
  if (PS_COPY_BINS.has(bin) || PS_MOVE_BINS.has(bin)) { const { sources, positional } = parsePowerShellPathArgs(args); return sources.length > 0 ? sources : positional.slice(0, 1); }
  const pattern = patternOperandIndex(bin, args), letters = /tar$/.test(bin) ? "bfITX" : EXCLUDE_VALUE_LETTERS[bin] ?? "", out = [];
  for (let i = 0, dir = "", left = false; i < args.length; i++) {
    const a = args[i], [, into] = (/tar$/.test(bin) && /^(?:-\w*?C|--directory(?:=|$))([\s\S]*)$/.exec(a)) || [];
    if (into !== undefined) dir = inFolder(dir, into || (args[++i] ?? ""));
    else if (a.startsWith("-")) {
      // `zip` leaves out what stands behind `-x`.
      left = bin === "zip" && /^(?:-\w*[xi]|--(?:exclude|include))$/.test(a);
      if (letters && (/^--(?:file|regexp|rsh|filter|glob|type|(?:exclude|include)(?:-dir|-from)?)$/.test(a) || (/^-\w+$/.test(a) && letters.includes(a.at(-1))))) i++;
    // Behind a place on the network stands where a download goes.
    } else if (/^(?:aws|gsutil|rclone|gcloud|azcopy)$/.test(bin) && /^(?:[a-z]\w*:\/\/|[\w-]{2,}:|\w:(?![\\/]))/i.test(a) && !args[i - 1]?.startsWith("-")) break;
    else if (!left && i !== pattern) out.push(inFolder(dir, a));
  }
  return /^(?:rsync|scp)$/.test(bin) ? out.slice(0, -1) : out;
}

/** What is known of the folders whose files a command prints, copies or packs, seen from `cwds`: "secrets", "some" secrets among them, or null. */
function foldersRead({ bin, args }, cwds) {
  const whole = isArchiveCreate(bin, args) || isRecursiveGrep(bin, args) || isUnfilteredRg(bin, args), prints = printsFiles(bin, args), searches = whole || TREE_SEARCH_BINS.has(bin);
  if (!whole && !prints && !COPIER_BINS.has(bin)) return null;
  const words = sourcesOf(bin, args);
  let some = false;
  for (const word of new Set(words.length === 0 && searches ? ["."] : words)) {
    // INPUT is a file that `find` found or `xargs` read. A program such as `cat` reads `dir/*`, but no folder.
    const name = word.replaceAll(`${INPUT}/`, "").replaceAll(INPUT, "*"), written = !word.includes(INPUT), folder = searches || !prints, star = /(?:^|[\\/])[*?]+$/.test(name), last = !NAME_ONLY_BINS.has(bin);
    // The other programs go into the folders behind the links that `dir/*` names.
    const found = folder && star && written && last ? placesOf(name, cwds).filter((place) => !GLOB_CHARS_RE.test(place)) : [];
    for (const rank of [name, ...found].map((one) => secretsNamed(one, cwds, folder || star, written, last))) {
      // Behind a link the names tell nothing any more.
      if (rank === "secrets" || (rank && bin === "ln")) return "secrets";
      some ||= rank === "some" && (whole || (written ? !prints && bin !== "gh" && bin !== "install" : word !== INPUT));
    }
  }
  return some ? "some" : null;
}

/** Whether a program that goes through a tree reads or copies what stands behind the links in it. In Git Bash every copy does, on macOS `cp -r`. */
function followsLinks(bin, args) {
  const has = (re) => args.some((a) => re.test(a));
  if (/grep$/.test(bin)) return has(/^(?:-[A-Za-z]*R|--der)/);
  if (/^(?:rg|ag|ack)$/.test(bin)) return has(/^(?:-[A-Za-z]*[Lf]|--follow)/);
  if (/tar$/.test(bin)) return has(/^(?:-[A-Za-z]*[hHL]|--der)/) || /^[a-z]*h/.test(args[0]);
  if (bin === "zip") return !has(/^(?:-[A-Za-z]*y|--sy)/);
  if (bin === "rsync") return has(/^(?:-[A-Za-z]*[Lk]|--copy-[lud])/);
  if (bin === "cp") return has(/^(?:-[A-Za-z]*[rRa]|--(?:rec|ar))/) && (process.platform === "win32" || has(/^(?:-[A-Za-z]*L|--der)/) || (process.platform === "darwin" && has(/^-[A-Za-z]*r/)));
  return !PS_COPY_BINS.has(bin) || has(/^-r/i);
}

/** Audit F25: whether the folders among `words`, which a whole-tree reader names, or else the cwd hold a secret file; `links`: it follows the links there. */
function recursiveReadOfSecrets(words, cwd, links) {
  const roots = words.map((a) => path.resolve(cwd, homePath(a))).filter((p) => { try { return statSync(p).isDirectory(); } catch { return false; } });
  return (roots.length ? roots : [cwd]).some((r) => treeHasSecret(r, links));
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
  if (PM_BINS.has(bin)) { if (!sub) return bin === "npm" ? null : `'${bin}' (install)`; return PM_READONLY.has(sub) ? null : `'${bin} ${sub}'`; }
  if (CODE_RUNNER_BINS.has(bin)) return `'${bin}'`;
  if (CODE_SUBCOMMANDS[bin]?.has(sub)) return `'${bin} ${sub}'`;
  if (/^python[\d.]*$/.test(bin)) { const m = args.indexOf("-m"); if (m >= 0 && /^(?:pytest|pip|unittest|tox|nox|build|setup)$/.test(args[m + 1] ?? "")) return `'${bin} -m ${args[m + 1]}'`; }
  return null;
}

/**
 * Fix 19: why a PowerShell command runs something the checks cannot see, or null. Cmdlets such as `Start-Process git -ArgumentList
 * 'reset','--hard'`, `iex $s`, `Start-Job { … }` (and the `start` alias), and the call operators `& $cmd` / `& (…)` / `. $script`. These stay refused
 * for the PowerShell tool: the sandbox keeps secrets and protected files, not the working tree, and their bash forms are refused where the payload is visible.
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
  if (/^python[\d.]*$/.test(bin)) { const m = args.indexOf("-m"); return m >= 0 && args[m + 1] === "pip" && REGISTRY_INSTALL_SUBS.pip.includes(args[m + 2] ?? ""); }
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
  // Without `--root` the runner takes the folder it starts in for the project. Behind its own options stands the command.
  const own = args.slice(idx + 1), end = own.findIndex((a, i) => a === "--" || !(a.startsWith("-") || /^--(?:root|ro|rw|max-output)$/.test(own[i - 1])));
  if (cwd !== undefined && cwd !== baseRoot && !own.slice(0, end < 0 ? undefined : end).some((a) => /^--root(?:=|$)/.test(a)) && (cwd === null || opensProtected(cwd, baseRoot))) return false;
  return eq(abs, real(path.resolve(baseRoot, "scripts", "sandbox-run.mjs"))) || eq(abs, real(path.resolve(harnessHome(), "sandbox-run.mjs")));
}

/**
 * The sandbox wrapper for `trimmed`. From the repository root it is `node <script> <net> -- …` as before. From another
 * working directory a relative script path would not load, and sandbox-run would take that directory as its
 * workspace: there the script is named absolutely, `--root` keeps the repository as the workspace, and the command
 * runs after a `cd` back to the working directory, so its relative paths mean what the checks judged.
 */
function sandboxWrapperFor(trimmed, { sandboxScript, root, startCwd, net, direct }) {
  const q = (s) => `'${String(s).replace(/'/g, "'\\''")}'`;
  const fwd = (p) => String(p).replace(/\\/g, "/");
  const away = Boolean(root) && Boolean(startCwd) && path.resolve(startCwd) !== path.resolve(root);
  if (!away) return direct ? `node ${sandboxScript} ${net} -- ${trimmed}` : `node ${sandboxScript} ${net} -- bash -c ${q(trimmed)}`;
  const script = path.isAbsolute(sandboxScript) ? sandboxScript : path.resolve(root, sandboxScript);
  return `node ${q(fwd(script))} --root ${q(fwd(path.resolve(root)))} ${net} -- bash -c ${q(`cd ${q(fwd(startCwd))} && ${trimmed}`)}`;
}

/** These make no names, or names that `linksMade` follows. Behind any other program a pattern may find what is not there yet. */
const KNOWN_NAMES_BINS = new Set([...PS_COPY_BINS, ...PS_MOVE_BINS, ...setOf("cp mv ln echo printf ls cat head tail wc grep pwd date sleep set true false test [ mkdir rm rmdir touch "
  + "get-date write-output write-host get-childitem gci get-content gc get-item gi get-location test-path select-string set-content remove-item ri del")]);
const GIT_KNOWN_NAMES = setOf("status diff log show add commit rev-parse ls-files");
/** Whether the command may make names that the guard does not follow. `cp -H` keeps the links in a tree, and `linksMade` leaves it out. */
function makesNames(bin, args) {
  if (bin === "git") return !GIT_KNOWN_NAMES.has(gitCommandOf(args));
  return !KNOWN_NAMES_BINS.has(bin) || (bin === "cp" && args.some((a) => /^-[a-zA-Z]*H/.test(a)));
}
/** The folder in which the first pattern of a path looks, and this pattern; of a path without one the path itself. */
function cutAtPattern(text) {
  const [, dir, part] = /^((?:[^*?[]*\/)?)([^/]*[*?[][^/]*)/.exec(text) ?? [];
  return part ? [dir || ".", part] : [text, ""];
}
/** The folders that a copy of `word` goes through, each with the pattern that tells its names there, or with none for all of them. With `whole` the pattern does not tell everything. */
function treesOf(word, whole) {
  const name = homePath(word), [dir, part] = cutAtPattern(name);
  const up = part !== "" && /\/\.\.(?:\/|$)/.test(name.slice(name.indexOf(part) + part.length));
  // Behind a link that the pattern finds `..` is another folder than in the text. The walk through a whole folder has a limit, so the names of the pattern count as well.
  return [up ? cutAtPattern(path.posix.normalize(name)) : [dir, part], ...(part && (up || whole) ? [[dir, ""]] : [])];
}
/** A path below a folder that the shell has opened: `exec 3<docs; rm /dev/fd/3/x`. */
const OPEN_FOLDER_RE = /^\/(?:proc\/[^/]+|dev)\/+fd\/+[^/]+\/+./;
const JAVA_OPTIONS_RE = /^(?:JAVA_TOOL|_JAVA|JDK_JAVA)_OPTIONS\+?=/;
const JAVA_LOADS_RE = /[$`\ufdd2]|(?:^|[\s'"])(?:@|-javaagent|-agent(?:lib|path)|-Xbootclasspath|-Xrun|-XX:(?:On|Flags=|VMOptionsFile)|-cp\b|-classpath|--(?:class-path|(?:upgrade-)?module-path|patch-module)|-Djava\.(?:class\.path|library\.path|system\.class\.loader))/;
const PY_TEST_RUN_RE = /^(?:-[bBdEiIOqsSuvx]+\0|-[WX]\0?[^\0]+\0)*-m\0(?:pytest|unittest)\0/;
const READER_MUTATOR_BINS = new Set([...READER_BINS, ...setOf("curl wget cp mv rm unlink shred truncate install ln tee chmod chown touch mkdir rmdir remove-item ri del rd tar unzip zip")]);
/** A word of the command that is, in some folder, a protected file it writes, also as a pattern, or a file with logins it reads; or null. For a folder nobody can tell. */
function keptSomewhere(tokens, unwrapped, protectedList, root) {
  const files = [...protectedList.map((file) => [root, file]), ...(READER_MUTATOR_BINS.has(unwrapped.bin) ? SECRET_FILES.map((file) => [os.homedir(), file]) : [])].map(([top, file]) => [top, file, `/${file}`.toLowerCase()]);
  for (const word of new Set(tokens)) {
    const [, up, name] = /^((?:\.{1,2}\/)*)([^]*)$/.exec(stripNtfsArtifacts(homePath(word)).replace(/^[^/]*[=@:]/, "").toLowerCase());
    const parts = name.split("/").length, fits = GLOB_CHARS_RE.test(name) ? globToRegExp(name) : null;
    for (const [top, file, low] of name ? files : []) {
      if (!low.endsWith(`/${name}`) && !(fits && top === root && fits.test(low.split("/").slice(-parts).join("/")))) continue;
      const at = path.join(top, ...file.split("/").slice(0, -parts), up.replaceAll("../", "x/").replaceAll("./", ""));
      if (top === root ? checkProtectedMutation(tokens, unwrapped, protectedList, root, at) : isSecretArg(word, [at], root)) return word;
    }
  }
  return null;
}
/**
 * Selective OS-sandbox router. Returns `{ reason, wrappedCommand }` when invoking an unverified external script file, sourcing/evaluating
 * dynamic scripts, or passing an unresolved runtime `$VAR` into a reader/mutator, or `null` for trusted workflows.
 */
export const sandboxRequirementFor = oneDecision(sandboxRequirement);
function sandboxRequirement(command, options = {}) {
  const trimmed = String(command ?? "").trim();
  if (!trimmed) return null;
  const root = options.root ?? null, sandboxScript = options.sandboxScript || "scripts/sandbox-run.mjs", protectedList = (options.protectedPaths ?? []).filter((p) => p !== "docs/DECISIONS.md");
  // The hook process's environment is the host's: the agent's shell cannot switch this off.
  const strictExec = options.strictExec ?? process.env.HARNESS_STRICT_EXEC === "1";
  const hasShellOps = /[;|&><\r\n()`]|\$\(/.test(trimmed);
  // Where relative script paths resolve: the host's cwd (Claude Code keeps `cd` between calls), else the root.
  const startCwd = options.cwd ? path.resolve(root ?? process.cwd(), String(options.cwd)) : (root ? path.resolve(root) : process.cwd());
  const wrap = (reason, argOffset = 1, net = "--no-net-if-supported") => ({
    reason,
    wrappedCommand: sandboxWrapperFor(trimmed, { sandboxScript, root, startCwd, net, direct: !hasShellOps && argOffset === 1 }),
  });
  const firstBadVar = (varSet) => [...(varSet ?? [])].find((v) => !SAFE_RUNTIME_VARS.has(v)) ?? null;
  let modules = false;
  // A change of the folder may never run (DECISIONS 2026-12-14): a script is trusted only if trusted from every directory passed.
  const place = foldersFrom(startCwd), seenCwds = place.all;
  useLinks();
  // The commands that may have made names nobody follows. One text can be read several times.
  const makers = new Set();
  const trustedScript = (p) => [...seenCwds].every((at) => isTrustedRepoScript(p, root, at));
  const isSandboxFromAll = (b, a) => [...seenCwds].every((at) => isSandboxInvocation(b, a, root, at));
  const secretsFromAny = (words, links = true) => [...seenCwds].some((at) => at === null || recursiveReadOfSecrets(words, at, links)); // a folder nobody can tell may hold some
  const substituted = (argOffset) => ({ result: wrap("process substitution requires OS sandbox confinement", argOffset) });
  const unknownFile = (tokens, names, argOffset) => {
    const b = redirectionsOf(tokens).map(({ at }) => firstBadVar(names?.[at])).find(Boolean);
    return b ? { result: wrap(`redirection with unresolved runtime '$${b}' requires OS sandbox confinement`, argOffset) } : null;
  };

  return visitCommand(trimmed, {
    ps: options.ps ?? true,
    found: findReader(root, [], seenCwds),
    onLimit: (kind) => wrap(`${kind === "grammar" ? "a loop, condition, block or brace list" : `a command the harness cannot inspect completely (${kind} limit)`} requires OS sandbox confinement`, 0),
    onPipeline: (stages, binsOf) => {
      let sawNet = false;
      for (const k of stages.keys()) {
        const bins = binsOf(k);
        if (sawNet && bins.some((b) => PIPE_INTERPRETER_BINS.has(b))) return wrap("piping remote download into an interpreter requires OS sandbox confinement", 0);
        if (bins.some((b) => NET_FETCH_BINS.has(b))) sawNet = true;
      }
      return null;
    },
    onPart: ({ part, tokens, unwrapped, unresolvedList, mode }) => {
      const { bin, rawBin, args, argOffset } = unwrapped;
      const sets = assignmentsOf(tokens, unwrapped);
      modules ||= sets.some((t) => /^PYTHONPATH\+?=./s.test(t));
      if (sets.some((t) => /^PATH\b/.test(t))) return { result: wrap("changing PATH makes any command name resolve to an unverified program and requires OS sandbox confinement", 0) };
      // In front of any other program HOME changes nothing for this shell.
      const ours = !bin || ENV_DECL_BINS.has(bin) || MOVE_BINS.has(bin) || SHELL_BINS.has(bin) || bin === "eval";
      const setting = sets.find((t) => (ours ? /^(?:CDPATH|GLOBIGNORE|HOME|OLDPWD)\+?=./s : /^(?:CDPATH|GLOBIGNORE)\+?=./s).test(t))?.split(/\+?=/)[0] ?? tokens.find((t) => PATH_SETTING_RE.test(t));
      if (setting) return { result: wrap(`'${setting}' changes where \`cd\` and \`~\` lead or what \`*\` finds and requires OS sandbox confinement`, 0) };
      if (sets.some((t) => JAVA_OPTIONS_RE.test(t) && JAVA_LOADS_RE.test(t.replace(JAVA_OPTIONS_RE, " ").replace(/\$\{?_?J\w+OPTIONS\b\}?/g, " ")))) return { result: wrap("options of Java that load code, or a value nobody can tell, require OS sandbox confinement", 0) };
      const kept = place.lost && root ? keptSomewhere(tokens, unwrapped, protectedList, root) : null;
      if (kept) return { result: wrap(`'${kept}' in a folder known only at run time may be a protected file or one with logins; write the folder out, or the command requires OS sandbox confinement`, argOffset) };
      if (tokens.some((word) => OPEN_FOLDER_RE.test(`${homePath(word)}${MOVE_BINS.has(bin) ? "/." : ""}`))) return { result: wrap("a file below an open descriptor may be any file and requires OS sandbox confinement", argOffset) };
      // `> "$x"` and `< <(…)` need no program.
      if (!bin) return hasProcessSubstitution(part) ? substituted(0) : unknownFile(tokens, unresolvedList, 0);
      if (endsTest(part, mode) && /[$`]/.test(rawBin)) return { result: wrap("a value behind `||` in `[[ … ]]`, which dash runs as a command, requires OS sandbox confinement", 0) };
      if (followFolder(place, unwrapped, unresolvedList, mode)) return null;
      if (makesNames(bin, args)) makers.add(part.trim());
      const made = bin === "ln" ? [unwrapped] : asLn(unwrapped);
      for (const one of made) linksMade(one, seenCwds);
      if (isSandboxFromAll(bin, args)) return { stopSubtree: true };
      if (strictExec) {
        const run = projectCodeRunOf(bin, args);
        // Fix 18: a lone install reaches the package registries only; anything else keeps the network off.
        if (run && !hasShellOps && argOffset === 1 && isRegistryInstall(bin, args)) {
          return { result: wrap(`${run} runs project code; HARNESS_STRICT_EXEC=1 requires OS sandbox confinement (network limited to package registries)`, argOffset, "--net-registry") };
        }
        if (run) return { result: wrap(`${run} runs project code; HARNESS_STRICT_EXEC=1 requires OS sandbox confinement (network off where supported)`, argOffset) };
      }
      if (hasProcessSubstitution(part)) return substituted(argOffset);
      // The dot PowerShell calls a script with is gone here, one in front is its `$PWD`.
      if ((bin === "source" || (bin === "." && mode !== "ps")) && args[0] && !trustedScript(args[0])) return { result: wrap(`sourcing '${args[0]}' requires OS sandbox confinement`, argOffset) };
      if (hasPreloadFlag(bin, args)) return { result: wrap(`preload flag on '${bin}' requires OS sandbox confinement`, argOffset) };
      // Audit F11: a bare interpreter reads its commands from input the harness never sees.
      const reads = programOf(bin, args);
      if ((REPL_BINS.has(bin) && args.every((a) => /^-(?:[il]?|-interactive|-login)$/.test(a))) || reads.more || (reads.kind === "input" && (!/^(?:deno|bun)$/.test(bin) || args.includes("-")))) {
        return { result: wrap(`an interactive '${bin}' runs commands the harness cannot inspect and requires OS sandbox confinement`, argOffset) };
      }
      if (SCRIPT_INTERPRETER_BINS.has(bin) && redirectsInput(tokens)) return { result: wrap(`interpreter stdin redirection to '${bin}' requires OS sandbox confinement`, argOffset) };
      // What `xargs` and `find` put there is a file name or a value, as in `xargs cat`; it may not name the program (`classifyCommandRefusal`).
      const text = part.replaceAll(INPUT, "{}");
      const shellText = /^(?:eval|trap|alias|emulate)$/.test(bin), run = programOf(bin, args);
      if (shellText || isInlineEvalCommand(bin, args)) {
        const dyn = (bin === "eval" || SHELL_BINS.has(bin)) ? /\$\(|`|[<>]\(/.test(text) : (run.kind === "code" && args.slice(run.at, run.at + 2).some((a) => a.replace(/^-(?:-\w+=|\w+)/, "") === INPUT)) || extractBalancedSubshells(text, mode).length > 0 || extractBackticks(text, mode).length > 0 || (!shellText && INLINE_RUNTIME_RE.test(args.join(" ")));
        if (dyn || args.some((_, i) => Boolean(firstBadVar(unresolvedList?.[argOffset + i])))) return { result: wrap(`dynamic '${bin}' evaluation requires OS sandbox confinement`, argOffset) };
      }
      if (DOTNET_IO_RE.test(part)) return { result: wrap("PowerShell .NET IO invocation requires OS sandbox confinement", argOffset) };
      if (findSandboxScriptIndex(bin, args) >= 0) return { result: wrap("the sandbox runner protects what it finds in the folder it starts in; there it needs `--root` with the folder of the project, or requires OS sandbox confinement itself", argOffset) };
      const scriptArg = findExternalScriptArg(bin, args, rawBin, root, seenCwds);
      if (scriptArg && (!trustedScript(scriptArg) || programOf(bin, args).unsure)) return { result: wrap(`executing unverified script '${scriptArg}' requires OS sandbox confinement`, argOffset) };
      if (scriptArg && args.some((a) => a === "--source" || a.startsWith("--source="))) return { result: wrap(`'${scriptArg} --source' installs harness files from an unverified directory and requires OS sandbox confinement`, argOffset) };
      // A folder of PYTHONPATH may stand in for any module a Python program loads; pytest and unittest run the project's code bare already.
      if (modules && (scriptArg || (/^(?:python|pypy)[\d.]*$/.test(bin) && !PY_TEST_RUN_RE.test(`${args.join("\0")}\0`)))) return { result: wrap(`'${bin}' with PYTHONPATH requires OS sandbox confinement`, argOffset) };
      const written = unknownFile(tokens, unresolvedList, argOffset);
      if (written) return written;
      if (READER_MUTATOR_BINS.has(bin)) for (let i = 0; i < args.length; i++) { const b = firstBadVar(unresolvedList?.[argOffset + i]); if (b) return { result: wrap(`passing unresolved runtime '$${b}' to '${bin}' requires OS sandbox confinement`, argOffset) }; }
      // Audit F26: sending a local file or a run-time value to the network runs where network is dropped.
      const upload = networkUploadOf(bin, args, tokens, text);
      if (upload) return { result: wrap(`${upload} sends local data over the network and requires OS sandbox confinement (network off where supported)`, 0) };
      // Audit F33: PowerShell evaluation and process launchers run commands the harness never sees.
      if (PS_NAMING_RE.test(bin)) return { result: wrap(`'${rawBin ?? bin}' gives a command, a folder or a value a name the harness does not follow and requires OS sandbox confinement`, 0) };
      if (PS_EXEC_BINS.has(bin)) return { result: wrap(`'${rawBin ?? bin}' runs a command the harness cannot inspect and requires OS sandbox confinement`, 0) };
      // Audit F25: a file name built at run time, or a read of a whole tree, cannot be checked by name.
      // A pipe inside backticks splits the part, so test the raw text; a false hit only means confinement.
      if ((READER_MUTATOR_BINS.has(bin) || (bin === "xargs" && hereStringsOf(tokens).length > 0 && args.some((a) => READER_MUTATOR_BINS.has(a)))) && /\$\(|`/.test(text)) {
        return { result: wrap(`a file name decided at run time for '${bin}' requires OS sandbox confinement`, 0) };
      }
      // A diff may name any other file.
      if (bin === "patch") return { result: wrap(`'${bin}' writes the files its diff names and requires OS sandbox confinement`, argOffset) };
      const found = printsFiles(bin, args) ? args.filter((a) => a.endsWith(`/${INPUT}`)).map((a) => a.slice(0, -INPUT.length)) : [];
      const how = isArchiveCreate(bin, args) ? `'${bin}' archiving` : isRecursiveGrep(bin, args) || isUnfilteredRg(bin, args) ? `a recursive '${bin}' over` : null;
      if (foldersRead(unwrapped, seenCwds) || (how ? secretsFromAny(sourcesOf(bin, args), followsLinks(bin, args)) : found.length > 0 && secretsFromAny(found))) {
        return { result: wrap(`${how ?? `'${bin}' reading`} a tree that holds secret files requires OS sandbox confinement`, 0) };
      }
      // Of a pattern the folder it looks in counts, with the names that its first part finds there.
      const whole = linksSoFar().size > 0 || [...makers].some((text) => text !== part.trim());
      const trees = new Set(TREE_COPY_BINS.has(bin) && followsLinks(bin, args) ? sourcesOf(bin, args).flatMap((word) => treesOf(word, whole)).map((tree) => tree.join("\0")) : []);
      if ([...trees].map((tree) => tree.split("\0")).some(([dir, names]) => [...seenCwds].some((at) => at && linksToSecrets(path.resolve(at, dir), names)))) return { result: wrap(`'${bin}' copies what stands behind a link to a secret file or folder and requires OS sandbox confinement`, 0) };
      if (made.length === 0) linksMade(unwrapped, seenCwds);
      return null;
    },
    onHeredoc: (hd, { bins }) => {
      if (isSandboxFromAll(hd.stage.bin, hd.stage.args)) return null;
      return bins.some((b) => SCRIPT_INTERPRETER_BINS.has(b) || b === "eval") ? wrap("interpreter heredoc requires OS sandbox confinement", 0) : null;
    },
  });
}

// --- 4. Workspace Key -------------------------------------------------------

export const keyOf = (ws) => { const p = path.resolve(ws).replace(/\\/g, "/"); return createHash("sha256").update(process.platform === "win32" ? p.toLowerCase() : p).digest("hex").slice(0, 16); };
