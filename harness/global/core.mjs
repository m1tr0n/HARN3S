// Unified Systems Core of the Universal OO-Harness.
// Shared between the global layer (~/.agent-harness/) and project hooks (.claude/hooks/*.mjs):
//   1. Atomic text/JSON persistence (temp-file + fsync + POSIX rename) & O_EXCL file locking.
//   2. Re-exports canonical symlink/secret/brain perimeter from `./path-perimeter.mjs` (v5.5).
//   3. Re-exports quote-aware recursive shell parser from `./shell-parser.mjs` (v4.3 ARCH-01).
//   4. Command refusal engine, file-write perimeter guard, and selective OS-sandbox router.
import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { closeSync, constants as fsConstants, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, statSync, unlinkSync, writeSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  deobfuscatePsToken, expandHomePath, extractReadCandidates, getHarnessHome, globMayMatchSecret,
  HOME, isAllowedBrainArtifact, isHarnessSpillLogPath, isSecretName, isSecretPath,
  resolveCanonicalPath, stripNtfsArtifacts,
} from "./path-perimeter.mjs";
import {
  baseBin, CMD_SWITCH_RE, consumeQuoteOrEscape, COPY_VALUE_FLAGS, DANGEROUS_ENV_VARS,
  ENV_DECL_BINS, extractBackticks, extractBalancedSubshells, extractNestedCommands,
  GIT_FLAGS, JS_EVAL_BINS, NET_FETCH_BINS, parseCmdCli, parsePowerShellCli,
  PIPE_CODEC_BINS, PIPE_INTERPRETER_BINS, rawWinTokens, READER_MUTATOR_BINS,
  SAFE_RUNTIME_VARS, SCRIPT_INTERPRETER_BINS, segments, SHELL_BINS,
  splitShellPipeline, stripHeredocs, tokenizeShellArgs, TRUSTED_REPO_SCRIPTS,
  unwrapCommandTokens, visitCommand,
} from "./shell-parser.mjs";

export {
  deobfuscatePsToken, expandHomePath, extractBalancedSubshells, extractReadCandidates,
  globMayMatchSecret, HOME, isAllowedBrainArtifact, isHarnessSpillLogPath, isSecretName,
  isSecretPath, resolveCanonicalPath, segments, splitShellPipeline, stripHeredocs,
  stripNtfsArtifacts, tokenizeShellArgs, unwrapCommandTokens,
};

const HERE = path.dirname(fileURLToPath(import.meta.url));
const stateDir = () => path.join(getHarnessHome(), "state");

export const REFUSAL_TAIL = "Do not ask the owner to run it by hand; say that it was refused and why, and change approach.";
export const FAIL_CLOSED_REASON = "Refused: malformed hook payload or guard failure (fail-closed)";
export const reasonFor = (why) => `Refused by the harness: ${why}. ${REFUSAL_TAIL}`;
export const SECRET_READ = "that file holds secrets (.env, private key, credentials); ask the owner for the specific non-secret configuration instead";

export const REFUSAL_RULES = Object.freeze({
  PIPE_CODEC_TO_INTERPRETER: "PIPE_CODEC_TO_INTERPRETER",
  DANGEROUS_ENV_VAR: "DANGEROUS_ENV_VAR",
  ENV_SECRET_DUMP: "ENV_SECRET_DUMP",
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
export function loadProtectedPaths(root) {
  try { return readFileSync(path.join(root, "docs", "PROTECTED.txt"), "utf8").split(/\r?\n/).map((l) => l.replace(/#.*/, "").trim()).filter(Boolean); } catch { return []; }
}

// --- 2. Protected Path Matching & Git / FS Guard Rules ----------------------

const normalizeRelative = (raw) => { const s = String(raw ?? "").replace(/\\/g, "/"); return s === "/" ? "/" : s.replace(/\/+$/, ""); };
const fileBase = (tok) => path.posix.basename(String(tok ?? "").replace(/\\/g, "/").replace(/\/+$/, ""));
const isCpLink = (bin, args) => bin === "cp" && args.some((a) => a === "--symbolic-link" || a === "--link" || (!a.startsWith("--") && /^-[a-zA-Z]*[sl]/.test(a)));
const GIT_INTERNAL_RE = /^\.git\/(?:hooks(?:\/.*)?|config|info(?:\/.*)?)$/i;
const DOTNET_IO_RE = /\[(?:System\.)?IO\.(?:File|Directory|FileInfo|DirectoryInfo|StreamReader|StreamWriter)\]::\w+|New-Object\s+(?:-\w+\s+)*(?:System\.)?IO\./i;
const SECRET_ENV_NAME_RE = /(?:^|_)(?:TOKEN|SECRET|PASSWORD|PASSWD|PRIVATE_KEY|API_KEY|PAT|DSN|CREDENTIAL)(?:_|$)|^AWS_|^(?:[A-Z0-9_]+_)?(?:DATABASE_URL|POSTGRES(?:QL)?_URL|REDIS_URL|MONGO(?:DB)?_UR[IL])$/i;
const PS_WRITE_BINS = new Set(["set-content", "sc", "add-content", "ac", "out-file", "clear-content", "clc", "new-item", "ni", "remove-item", "ri", "del", "erase", "rd", "rmdir", "tee-object"]);
const PS_COPY_BINS = new Set(["copy-item", "cpi", "copy"]);
const PS_MOVE_BINS = new Set(["move-item", "mi", "move", "rename-item", "rni", "ren"]);
const PS_PATH_FLAG_RE = /^-(?:path|literalpath|filepath|destination|target|newname)$/i;
const PS_PATH_EQ_RE = /^-(?:path|literalpath|filepath|destination|target|newname)[:=](.+)$/i;
const PS_NON_PATH_VALUE_FLAG_RE = /^-(?:value|encoding|itemtype|type|filter|include|exclude|credential|stream|delimiter)$/i;

function applyLinkMap(rel, linkMap) {
  if (!rel || !linkMap?.size) return rel;
  let cur = rel;
  for (let hop = 0; hop < 8; hop++) {
    let changed = false;
    for (const [k, v] of linkMap.entries()) {
      if (cur === k || cur.startsWith(`${k}/`)) {
        cur = path.posix.normalize(cur === k ? v : `${v}/${cur.slice(k.length + 1)}`).replace(/^\.\//, "").replace(/\/+$/, "");
        changed = true; break;
      }
    }
    if (!changed) break;
  }
  return cur;
}

function resolveRelToken(token, root = null, linkMap = null) {
  const raw = stripNtfsArtifacts(token);
  if (!raw || raw.startsWith("-") || raw.includes("*")) return null;
  const norm = expandHomePath(raw.replace(/\\/g, "/"));
  if (root) return applyLinkMap(path.relative(root, path.resolve(root, norm)).split(path.sep).join("/").replace(/\/+$/, ""), linkMap);
  return path.posix.isAbsolute(norm) ? null : applyLinkMap(path.posix.normalize(norm).replace(/^\.\//, "").replace(/\/+$/, ""), linkMap);
}

function resolveCanonRelToken(token, root = null, linkMap = null) {
  if (!root) return null;
  const raw = stripNtfsArtifacts(token);
  if (!raw || raw.startsWith("-") || raw.includes("*")) return null;
  const realRoot = resolveCanonicalPath(".", root), realTok = resolveCanonicalPath(raw, root);
  return applyLinkMap(path.relative(realRoot, realTok).split(path.sep).join("/").replace(/\/+$/, ""), linkMap);
}

function isProtectedGitPath(token, root = null, linkMap = null) {
  for (const rel of [resolveRelToken(token, root, linkMap), resolveCanonRelToken(token, root, linkMap)]) if (rel && GIT_INTERNAL_RE.test(rel)) return rel;
  const raw = stripNtfsArtifacts(token);
  if (!raw || raw.startsWith("-") || raw.includes("*")) return null;
  const m = /(?:^|\/)(\.git\/(?:hooks(?:\/.*)?|config|info(?:\/.*)?))$/i.exec(raw.replace(/\\/g, "/").replace(/\/+$/, ""));
  return m ? m[1] : null;
}

const matchesProtectedPath = (token, target, root = null, linkMap = null) => {
  const lowTarget = target.toLowerCase(), rel = resolveRelToken(token, root, linkMap);
  if (rel && rel.toLowerCase() === lowTarget) return true;
  const canonRel = resolveCanonRelToken(token, root, linkMap);
  return canonRel ? canonRel.toLowerCase() === lowTarget : false;
};
const findProtectedHit = (tok, protectedList, root, linkMap = null) => protectedList.find((t) => matchesProtectedPath(tok, t, root, linkMap)) ?? null;

function checkLinkTargetHit(srcTok, dstTok, symMode, protectedList, root, linkMap) {
  const srcRaw = stripNtfsArtifacts(deobfuscatePsToken(srcTok)), dstRaw = dstTok ? stripNtfsArtifacts(deobfuscatePsToken(dstTok)) : "";
  if (!srcRaw || srcRaw === "/dev/null") return null;
  const effRoot = root ? path.resolve(root) : process.cwd(), realRoot = resolveCanonicalPath(".", effRoot), srcNorm = expandHomePath(srcRaw.replace(/\\/g, "/"));
  let dstExpanded = dstRaw ? applyLinkMap(resolveRelToken(dstRaw, effRoot, linkMap) || dstRaw.replace(/\\/g, "/"), linkMap) : "";
  try { if (dstExpanded && existsSync(path.resolve(effRoot, dstExpanded)) && statSync(path.resolve(effRoot, dstExpanded)).isDirectory()) dstExpanded = `${dstExpanded}/${fileBase(srcRaw)}`; } catch {}
  const isRelSrc = !path.posix.isAbsolute(srcNorm) && !path.win32.isAbsolute(srcNorm);
  const linkParents = dstExpanded ? [path.dirname(path.resolve(effRoot, dstExpanded)), path.dirname(resolveCanonicalPath(dstExpanded, effRoot))] : [effRoot];
  const bases = symMode === "posix" && isRelSrc ? linkParents : symMode === "both" && isRelSrc ? [effRoot, ...linkParents] : [effRoot];
  for (const bDir of bases) {
    for (const [cand, rBase] of [[path.resolve(bDir, srcNorm), effRoot], [resolveCanonicalPath(srcRaw, bDir), realRoot]]) {
      const relRaw = path.relative(rBase, cand), rel = applyLinkMap(relRaw.split(path.sep).join("/").replace(/\/+$/, ""), linkMap);
      if (rel.startsWith("..") || path.isAbsolute(relRaw) || path.posix.isAbsolute(rel)) return `outside-workspace link target (${srcRaw})`;
      if (!rel || rel === ".") return "workspace root directory (.)";
      if (/^\.git(?:\/|$)/i.test(rel)) return rel;
      const exact = protectedList.find((p) => p.replace(/\/+$/, "").toLowerCase() === rel.toLowerCase());
      if (exact) return exact;
      const anc = protectedList.find((p) => p.replace(/\/+$/, "").toLowerCase().startsWith(`${rel.toLowerCase()}/`));
      if (anc) return `${anc} (via ancestor directory link ${rel})`;
    }
  }
  if (linkMap && dstExpanded && !dstExpanded.startsWith("..")) {
    const baseForLink = symMode && isRelSrc ? path.dirname(path.resolve(effRoot, dstExpanded)) : effRoot;
    const mapped = applyLinkMap(path.relative(effRoot, path.resolve(baseForLink, srcNorm)).split(path.sep).join("/").replace(/\/+$/, ""), linkMap);
    if (mapped) linkMap.set(dstExpanded, mapped);
  }
  return null;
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
  if (bin === "powershell" || bin === "pwsh") { const kind = parsePowerShellCli(args).kind; return kind === "command" || kind === "encoded" || kind === "positional"; }
  if (bin === "cmd") return parseCmdCli(args).kind === "command";
  const dd = args.indexOf("--"), pre = dd === -1 ? args : args.slice(0, dd);
  if (SHELL_BINS.has(bin) || bin === "python" || bin === "python3") return pre.some((a) => !a.startsWith("--") && /^-[a-zA-Z]*c/.test(a));
  if (JS_EVAL_BINS.has(bin)) return pre.some((a) => (!a.startsWith("--") && /^-[a-zA-Z]*[epE]/.test(a)) || a === "--eval" || a.startsWith("--eval=") || a === "--print" || a === "eval");
  return false;
}

function parsePowerShellPathArgs(args) {
  const sources = [], destinations = [], newNames = [], names = [], values = [], positional = [];
  let isLinkItem = false, linkType = "";
  for (let i = 0; i < args.length; i++) {
    const a = args[i], low = a.toLowerCase();
    if (/^-(?:itemtype|type)$/i.test(a)) { const v = String(args[++i] ?? "").toLowerCase(); if (/^(?:symboliclink|hardlink|junction)$/.test(v)) { isLinkItem = true; linkType = v; } continue; }
    const ltEq = /^-(?:itemtype|type)[:=](symboliclink|hardlink|junction)$/i.exec(a);
    if (ltEq) { isLinkItem = true; linkType = ltEq[1].toLowerCase(); continue; }
    if (low === "-value") { const val = args[++i]; if (val) values.push(val); continue; }
    const valEq = /^-value[:=](.+)$/i.exec(a);
    if (valEq) { values.push(valEq[1]); continue; }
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
  return { sources, destinations, newNames, names, values, isLinkItem, linkType, positional };
}

function checkProtectedMutation(tokens, unwrapped, protectedList, root, linkMap = null) {
  const effRoot = root || process.cwd();
  const hitOf = (tok) => {
    const norm = deobfuscatePsToken(tok);
    if (isHarnessSpillLogPath(norm, effRoot)) return norm;
    if (/(?:^|[\\/])\.system_generated(?:[\\/]|$)/i.test(norm)) return ".system_generated";
    return findProtectedHit(norm, protectedList, root, linkMap) || isProtectedGitPath(norm, root, linkMap);
  };
  const firstPosHit = (arr, skip = null) => {
    for (let i = 0; i < arr.length; i++) { if (skip && arr[i] === skip) { i++; continue; } if (!arr[i].startsWith("-")) { const h = hitOf(arr[i]); if (h) return h; } }
    return null;
  };
  for (let i = 0; i < tokens.length - 1; i++) if (/^(?:[012&]?>(?:>|\|)?)$/.test(tokens[i])) { const h = hitOf(tokens[i + 1]); if (h) return h; }
  const { bin, args, argOffset } = unwrapped;
  for (let i = 0; i < Math.max(0, (argOffset ?? 1) - 1); i++) {
    if (baseBin(tokens[i]) !== "time") continue;
    for (let j = i + 1; j < Math.max(0, (argOffset ?? 1) - 1) && tokens[j]?.startsWith("-"); j++) {
      const tf = tokens[j];
      if ((tf === "-o" || tf === "--output") && tokens[j + 1]) { const h = hitOf(tokens[++j]); if (h) return h; }
      else if (tf.startsWith("--output=")) { const h = hitOf(tf.slice(9)); if (h) return h; }
      else if (/^-[^-]*o/.test(tf)) { const p = tf.indexOf("o"), h = hitOf(p < tf.length - 1 ? tf.slice(p + 1) : tokens[++j]); if (h) return h; }
    }
  }
  if (!bin) return null;
  const psBin = deobfuscatePsToken(bin);
  if (bin === "tee" || bin === "chmod" || bin === "chown" || bin === "touch") return firstPosHit(args);
  if (bin === "dd") return args.filter((a) => a.startsWith("of=")).map((a) => hitOf(a.slice(3))).find(Boolean) ?? null;
  const joinedHit = (dir, srcs) => {
    const d = normalizeRelative(deobfuscatePsToken(dir));
    return srcs.map((s) => { const sb = fileBase(deobfuscatePsToken(s)); return hitOf(d === "." ? sb : `${d}/${sb}`); }).find(Boolean) ?? null;
  };
  if (psBin === "mklink") {
    const mFlags = args.filter((a) => /^\/[dhj]$/i.test(a)), mPos = args.filter((a) => !a.startsWith("/") && !a.startsWith("-"));
    const isHardOrJunc = mFlags.some((f) => /^\/[hj]$/i.test(f));
    if (mPos.length >= 2) return hitOf(mPos[0]) || hitOf(mPos[1]) || checkLinkTargetHit(mPos[1], mPos[0], isHardOrJunc ? null : "both", protectedList, root, linkMap);
    return mPos.length === 1 ? hitOf(mPos[0]) : null;
  }
  if (bin === "cp" || bin === "install" || bin === "ln" || bin === "mv") {
    const { targetDir, positional } = parseCopyTargets(args), cpLink = isCpLink(bin, args);
    if (bin === "ln" || cpLink) {
      const isSym = bin === "ln"
        ? args.some((a) => a === "--symbolic" || (!a.startsWith("--") && /^-[a-zA-Z]*s/.test(a))) && !args.some((a) => a === "--relative" || (!a.startsWith("--") && /^-[a-zA-Z]*r/.test(a)))
        : args.some((a) => a === "--symbolic-link" || (!a.startsWith("--") && /^-[a-zA-Z]*s/.test(a)));
      const srcs = targetDir ? positional : (positional.length >= 2 ? positional.slice(0, -1) : positional);
      const dstBase = targetDir || (positional.length >= 2 ? positional[positional.length - 1] : ".");
      for (const s of srcs) {
        const dstPath = targetDir ? `${normalizeRelative(dstBase)}/${fileBase(s)}` : (positional.length >= 2 ? dstBase : fileBase(s));
        const lh = (!isSym && hitOf(s)) || checkLinkTargetHit(s, dstPath, isSym ? "posix" : null, protectedList, root, linkMap);
        if (lh) return lh;
      }
    }
    if (bin === "mv") { const h = positional.map(hitOf).find(Boolean); if (h) return h; }
    if (targetDir) return hitOf(targetDir) || joinedHit(targetDir, positional);
    if (positional.length >= 2) { const dst = positional[positional.length - 1]; return (bin === "mv" ? null : hitOf(dst)) || joinedHit(dst, positional.slice(0, -1)); }
    return bin === "ln" && positional.length === 1 ? hitOf(fileBase(positional[0])) : null;
  }
  if (bin === "rm" || bin === "unlink" || bin === "shred" || bin === "truncate") {
    return firstPosHit(args, bin === "truncate" ? "-s" : null) || (bin === "truncate" ? firstPosHit(args, "--size") : null);
  }
  if ((bin === "sed" || bin === "perl") && args.some((a) => a === "-i" || /^-[a-z]*i/.test(a) || a.startsWith("--in-place"))) return firstPosHit(args);
  if (PS_WRITE_BINS.has(psBin)) {
    const { sources, destinations, newNames, names, values, isLinkItem, linkType, positional } = parsePowerShellPathArgs(args);
    if (isLinkItem) {
      const linkDst = [...sources, ...positional][0] || ".", symMode = linkType === "symboliclink" ? "both" : null;
      for (const v of [...values, ...destinations]) { const lh = hitOf(v) || checkLinkTargetHit(v, linkDst, symMode, protectedList, root, linkMap); if (lh) return lh; }
    }
    const directHit = [...sources, ...destinations, ...newNames, ...(isLinkItem ? values : []), ...positional].map(hitOf).find(Boolean);
    if (directHit) return directHit;
    if (psBin === "new-item" || psBin === "ni") {
      const nameDirect = names.map(hitOf).find(Boolean);
      if (nameDirect) return nameDirect;
      for (const dir of [...sources, ...positional]) { const jh = joinedHit(dir, names); if (jh) return jh; }
    }
    return null;
  }
  if (PS_COPY_BINS.has(psBin)) {
    const { sources, destinations, positional } = parsePowerShellPathArgs(args);
    if (destinations.length > 0) return destinations.map((d) => hitOf(d) || joinedHit(d, sources.length > 0 ? sources : positional)).find(Boolean) ?? null;
    if (sources.length > 0 && positional.length >= 1) { const dst = positional[positional.length - 1]; return hitOf(dst) || joinedHit(dst, sources); }
    if (positional.length >= 2) { const dst = positional[positional.length - 1]; return hitOf(dst) || joinedHit(dst, positional.slice(0, -1)); }
    return null;
  }
  if (PS_MOVE_BINS.has(psBin)) {
    const { sources, destinations, newNames, positional } = parsePowerShellPathArgs(args);
    const directHit = [...sources, ...destinations, ...newNames, ...positional].map(hitOf).find(Boolean);
    if (directHit) return directHit;
    const allSrcs = [...sources, ...positional];
    if (destinations.length > 0 && allSrcs.length > 0) { const jh = destinations.map((d) => joinedHit(d, allSrcs)).find(Boolean); if (jh) return jh; }
    if (newNames.length > 0 && allSrcs.length > 0) { const jh = joinedHit(path.posix.dirname(deobfuscatePsToken(allSrcs[0]).replace(/\\/g, "/")), newNames); if (jh) return jh; }
    if (destinations.length === 0 && newNames.length === 0) {
      const isRen = psBin === "rename-item" || psBin === "rni" || psBin === "ren";
      if (sources.length > 0 && positional.length >= 1) {
        return isRen ? joinedHit(path.posix.dirname(deobfuscatePsToken(sources[0]).replace(/\\/g, "/")), [positional[positional.length - 1]]) : joinedHit(positional[positional.length - 1], sources);
      }
      if (positional.length >= 2) {
        return isRen ? joinedHit(path.posix.dirname(deobfuscatePsToken(positional[0]).replace(/\\/g, "/")), [positional[1]]) : joinedHit(positional[positional.length - 1], positional.slice(0, -1));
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

function checkGitCommand(parsedGit, protectedList, root, linkMap = null) {
  for (const kv of parsedGit.overrides) {
    const eq = kv.indexOf("=");
    if (eq !== -1 && kv.slice(0, eq).trim().toLowerCase() === "core.hookspath" && kv.slice(eq + 1).trim() !== ".githooks") {
      return { ruleId: REFUSAL_RULES.GIT_HOOKS_PATH_OVERRIDE, reason: "overriding `core.hooksPath` via `git -c` disables pre-commit enforcement" };
    }
  }
  const git = parsedGit.args;
  if (git.length === 0) return null;
  const sub = git[0]?.toLowerCase(), rest = git.slice(1), restLower = rest.map((w) => w.toLowerCase());
  for (const [name, pred, ruleId, reason] of GIT_SIMPLE_RULES) if (sub === name && pred(restLower)) return { ruleId, reason };
  if (sub === "push") {
    if (restLower.includes("--no-verify")) return { ruleId: REFUSAL_RULES.GIT_PUSH_NO_VERIFY, reason: "`--no-verify` bypasses verification hooks" };
    if (restLower.some((w) => /^-[a-z]*f/.test(w) || w.startsWith("--force") || /^\+[^+]/.test(w))) return { ruleId: REFUSAL_RULES.GIT_FORCE_PUSH, reason: "a force-push rewrites shared history" };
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
      if (!sawCreate || afterDD) { const hit = findProtectedHit(a, protectedList, root, linkMap); if (hit) return { ruleId: REFUSAL_RULES.GIT_CHECKOUT_PROTECTED, reason: `${hit} is protected (docs/PROTECTED.txt); resetting it from shell bypasses DECISIONS governance` }; }
    }
  }
  if (sub === "restore" && (!(restLower.includes("--staged") || rest.includes("-S")) || restLower.includes("--worktree") || rest.includes("-W"))) {
    for (const a of rest) {
      if (a.startsWith("--source=") || a.startsWith("-s") || a === "--" || a.startsWith("-")) continue;
      if (isTreeWildcard(a)) return { ruleId: REFUSAL_RULES.GIT_RESTORE_WORKTREE, reason: "`git restore .` discards uncommitted working-tree changes" };
      const hit = findProtectedHit(a, protectedList, root, linkMap);
      if (hit) return { ruleId: REFUSAL_RULES.GIT_RESTORE_PROTECTED, reason: `${hit} is protected (docs/PROTECTED.txt); restoring it from shell bypasses DECISIONS governance` };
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

function isSecretArg(tok, root = null, linkMap = null) {
  const cleaned = deobfuscatePsToken(tok), eq = cleaned.indexOf("="), at = cleaned.indexOf("@");
  const rhs = cleaned.startsWith("-") ? (eq !== -1 ? cleaned.slice(eq + 1) : at !== -1 ? cleaned.slice(at + 1) : "") : (eq !== -1 ? cleaned.slice(eq + 1) : cleaned);
  if (!rhs) return false;
  const target = rhs.startsWith("@") ? rhs.slice(1) : rhs;
  if (isSecretPath(target, root)) return true;
  if (linkMap?.size) { const mapped = applyLinkMap(target.replace(/\\/g, "/").replace(/^\.\//, ""), linkMap); if (mapped !== target && isSecretPath(mapped, root)) return true; }
  return false;
}

function isPrintableUtf16LePayload(b64) {
  if (!b64 || b64.includes("$") || b64.length < 4 || !/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) return false;
  const buf = Buffer.from(b64, "base64");
  if (buf.length < 2 || buf.length % 2 !== 0) return false;
  const text = buf.toString("utf16le").replace(/^\uFEFF/, "").replace(/\0+$/g, "");
  return Boolean(text.trim()) && /^[\t\n\r\x20-\x7e\u0400-\u04ff\u2000-\u206f\u2116\u20b8]+$/.test(text);
}

function checkPsEncodedCommandRefusal(bin, args) {
  if (bin !== "powershell" && bin !== "pwsh") return null;
  const parsed = parsePowerShellCli(args);
  return parsed.kind === "encoded" && !isPrintableUtf16LePayload(parsed.payload)
    ? { ruleId: REFUSAL_RULES.PIPE_CODEC_TO_INTERPRETER, reason: "executing an opaque or dynamic PowerShell -EncodedCommand payload bypasses static inspection" }
    : null;
}

function checkDangerousEnv(tokens, { bin, args, argOffset }) {
  const list = [...tokens.slice(0, bin ? argOffset - 1 : tokens.length), ...(ENV_DECL_BINS.has(bin) ? args.filter((a) => !a.startsWith("-")) : [])];
  for (const tok of list) { const m = /^([A-Za-z_][A-Za-z0-9_]*)=/.exec(tok); if (m && DANGEROUS_ENV_VARS.has(m[1])) return { ruleId: REFUSAL_RULES.DANGEROUS_ENV_VAR, reason: `setting \`${m[1]}\` bypasses sandbox or preloads untrusted code` }; }
  return null;
}

function checkEnvSecretDump(tokens, { bin, args, envSplitCmd }, part, unresolvedList = null) {
  const dumpReason = "dumping host environment variables exposes secret API keys and tokens; inspect a specific non-secret variable instead";
  const hasHelpVer = (arr) => arr.some((t) => t === "--version" || t === "--help" || t === "-v" || t === "-h");
  const hasEnvHelpVer = (arr) => arr.some((t) => t === "--version" || t === "--help");
  if (!bin && !envSplitCmd && tokens.some((t) => baseBin(t) === "env") && !tokens.some((t) => t === "-i" || t === "--ignore-environment" || /^-[^-]*i/.test(t)) && !hasEnvHelpVer(tokens)) return { ruleId: REFUSAL_RULES.ENV_SECRET_DUMP, reason: dumpReason };
  if (bin === "printenv" && !hasHelpVer(args)) {
    const pos = args.filter((a) => !a.startsWith("-"));
    if (pos.length === 0 || pos.some((v) => SECRET_ENV_NAME_RE.test(v))) return { ruleId: REFUSAL_RULES.ENV_SECRET_DUMP, reason: dumpReason };
  }
  if (bin === "export" || bin === "declare" || bin === "typeset") {
    const pos = args.filter((a) => !a.startsWith("-")), hasPrint = args.some((a) => /^-[a-zA-Z]*p/.test(a));
    if (args.length === 0 || (pos.length === 0 && !hasHelpVer(args) && (bin === "export" || args.some((a) => /^-[a-zA-Z]*[px]/.test(a))))) return { ruleId: REFUSAL_RULES.ENV_SECRET_DUMP, reason: dumpReason };
    if (hasPrint && pos.some((v) => !v.includes("=") && SECRET_ENV_NAME_RE.test(v))) return { ruleId: REFUSAL_RULES.ENV_SECRET_DUMP, reason: dumpReason };
  }
  if (bin === "set" && args.length === 0) return { ruleId: REFUSAL_RULES.ENV_SECRET_DUMP, reason: dumpReason };
  const psBin = deobfuscatePsToken(bin);
  if (/^(?:get-childitem|gci|dir|ls|get-item|gi|get-content|gc|type|cat)$/i.test(psBin)) {
    const hit = args.some((a) => {
      const stripped = deobfuscatePsToken(a).replace(/^-(?:path|literalpath|filepath)[:=]/i, "");
      const m = /^env:(?:[\\/]*(.*))?$/i.exec(stripped);
      return m ? (!m[1] || m[1] === "*" || SECRET_ENV_NAME_RE.test(m[1])) : false;
    });
    if (hit) return { ruleId: REFUSAL_RULES.ENV_SECRET_DUMP, reason: dumpReason };
  }
  const partStr = String(part ?? "");
  if (/\[(?:System\.)?Environment\]::GetEnvironmentVariables\s*\(/i.test(partStr)) return { ruleId: REFUSAL_RULES.ENV_SECRET_DUMP, reason: dumpReason };
  for (const m of partStr.matchAll(/\[(?:System\.)?Environment\]::GetEnvironmentVariable\s*\(\s*['"]([^'"]+)['"]/gi)) if (SECRET_ENV_NAME_RE.test(m[1])) return { ruleId: REFUSAL_RULES.ENV_SECRET_DUMP, reason: dumpReason };
  for (const m of partStr.matchAll(/\$env:([A-Za-z_][A-Za-z0-9_]*)/gi)) if (SECRET_ENV_NAME_RE.test(m[1])) return { ruleId: REFUSAL_RULES.ENV_SECRET_DUMP, reason: dumpReason };
  if (unresolvedList?.some((set) => [...(set ?? [])].some((v) => SECRET_ENV_NAME_RE.test(v)))) return { ruleId: REFUSAL_RULES.ENV_SECRET_DUMP, reason: dumpReason };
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
  if (isSecretPath(val, baseRoot) || isSecretPath(abs, baseRoot)) return `${flag} path '${val}' exposes secret credentials`;
  return flag === "--rw" && (findProtectedHit(val, protectedList, baseRoot) || protectedList.some((p) => p.replace(/^\.\//, "").toLowerCase().startsWith(rel.toLowerCase() + "/"))) ? `--rw path '${val}' exposes protected file` : null;
}

function findSandboxScriptIndex(bin, args) {
  if ((bin !== "node" && bin !== "nodejs") || isInlineEvalCommand(bin, args)) return -1;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--test") return -1;
    if (INTERP_VALUE_FLAGS.has(a) || NODE_TEST_VALUE_FLAGS.has(a)) i++;
    else if (a === "--" || !a.startsWith("-")) { const j = a === "--" ? i + 1 : i; return /(?:^|[\\/])sandbox-run\.mjs$/i.test(String(args[j] ?? "")) ? j : -1; }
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
  const quoted = [], effRoot = root || process.cwd();
  for (const m of code.matchAll(/(['"`])((?:\\.|(?!\1)[^\\\r\n]){1,256})\1/g)) {
    quoted.push(m[2]);
    for (const inner of m[2].matchAll(/(['"`])((?:\\.|(?!\1)[^\\\r\n]){1,256})\1/g)) quoted.push(inner[2]);
  }
  if (quoted.some((q) => isSecretPath(deobfuscatePsToken(q), root))) return { ruleId: REFUSAL_RULES.SECRET_FILE_READ, reason: SECRET_READ };
  if (/\b(writeFileSync|writeFile|appendFileSync|truncateSync|open(?=\s*\()|unlinkSync|rmSync|renameSync|copyFileSync|symlinkSync|linkSync|symlink|link|remove|unlink|replace|rename|rmtree|write_text|write_bytes|WriteAllText|WriteAllBytes|WriteAllLines|AppendAllText|AppendAllLines|OpenWrite|StreamWriter|CreateText|Create|Open|OpenOrCreate|AppendText|Delete|Move|Copy|Replace)\b/.test(code)) {
    const hit =
      quoted.map((q) => findProtectedHit(deobfuscatePsToken(q), protectedList, root)).find(Boolean) ||
      protectedList.find((t) => new RegExp(`["'\`](\\./)?${t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}["'\`]`, "i").test(code));
    if (hit) return { ruleId: REFUSAL_RULES.INLINE_PROTECTED_MUTATION, reason: `${hit} is protected (docs/PROTECTED.txt) and modifying it from the shell bypasses the DECISIONS guard; edit it with the file editor after writing a DECISIONS entry` };
    const gitHit = quoted.map((q) => isProtectedGitPath(deobfuscatePsToken(q), root)).find(Boolean);
    if (gitHit) return { ruleId: REFUSAL_RULES.INLINE_PROTECTED_MUTATION, reason: `${gitHit} is protected (.git internals cannot be modified from the shell)` };
    const roHit = quoted.map((q) => deobfuscatePsToken(q)).find((q) => isHarnessSpillLogPath(q, effRoot) || /(?:^|[\\/])\.system_generated(?:[\\/]|$)/i.test(q));
    if (roHit) return { ruleId: REFUSAL_RULES.INLINE_PROTECTED_MUTATION, reason: `${roHit} is read-only harness/transcript state and cannot be modified from the shell` };
  }
  return null;
}

/** Unified command security analyzer. Returns `{ ruleId, reason }` or null. */
export function classifyCommandRefusal(command, options = {}) {
  const protectedList = (options.protectedPaths ?? []).filter((p) => p !== "docs/DECISIONS.md"), root = options.root ?? null;
  const envMap = new Map(), envUnresolved = new Map(), linkMap = new Map();
  return visitCommand(command, {
    envMap, envUnresolved,
    onPipeline: (stages) => {
      let sawCodec = false;
      for (const stage of stages) {
        const bins = segments(stage).map((s) => unwrapCommandTokens(tokenizeShellArgs(s, envMap)).bin).filter(Boolean);
        if (sawCodec && bins.some((b) => PIPE_INTERPRETER_BINS.has(b))) return { ruleId: REFUSAL_RULES.PIPE_CODEC_TO_INTERPRETER, reason: "piping an encoded/compressed decoder stream into a shell or interpreter bypasses static inspection" };
        if (bins.some((b) => PIPE_CODEC_BINS.has(b))) sawCodec = true;
      }
      return null;
    },
    onPart: ({ part, tokens, unwrapped, unresolvedList }) => {
      if (tokens.length === 0) return null;
      const envRefusal = checkDangerousEnv(tokens, unwrapped);
      if (envRefusal) return { result: envRefusal };
      const { bin, args } = unwrapped;
      const psEncRefusal = checkPsEncodedCommandRefusal(bin, args);
      if (psEncRefusal) return { result: psEncRefusal };
      const envDumpRefusal = checkEnvSecretDump(tokens, unwrapped, part, unresolvedList);
      if (envDumpRefusal) return { result: envDumpRefusal };
      const winTokens = part.includes("\\") ? rawWinTokens(part) : null, winUnwrapped = winTokens ? unwrapCommandTokens(winTokens) : null;
      const protHit = checkProtectedMutation(tokens, unwrapped, protectedList, root, linkMap) || (winTokens ? checkProtectedMutation(winTokens, winUnwrapped, protectedList, root, linkMap) : null);
      if (protHit) return { result: { ruleId: REFUSAL_RULES.PROTECTED_SHELL_MUTATION, reason: `${protHit} is protected (docs/PROTECTED.txt) and modifying it from the shell bypasses the DECISIONS guard; edit it with the file editor after writing a DECISIONS entry` } };
      const git = normalizeGitSubcommand(unwrapped);
      if (git) { const gitRefusal = checkGitCommand(git, protectedList, root, linkMap); if (gitRefusal) return { result: gitRefusal }; }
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
      for (let i = 0; i < tokens.length - 1; i++) if (tokens[i] === "<" && isSecretArg(tokens[i + 1], root, linkMap)) return { result: { ruleId: REFUSAL_RULES.SECRET_FILE_READ, reason: SECRET_READ } };
      if (winTokens) for (let i = 0; i < winTokens.length - 1; i++) if (winTokens[i] === "<" && isSecretArg(winTokens[i + 1], root, linkMap)) return { result: { ruleId: REFUSAL_RULES.SECRET_FILE_READ, reason: SECRET_READ } };
      const sbxIdx = isSandboxInvocation(bin, args, root) ? findSandboxScriptIndex(bin, args) : -1;
      const hasSecretArg =
        (bin && !SECRET_PRINT_SAFE_BINS.has(bin) && args.some((a, i) => i !== sbxIdx && isSecretArg(a, root, linkMap))) ||
        (winUnwrapped?.bin && !SECRET_PRINT_SAFE_BINS.has(winUnwrapped.bin) && winUnwrapped.args.some((a, i) => i !== sbxIdx && isSecretArg(a, root, linkMap)));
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

/** Unified command security analyzer. Returns a refusal reason string or null. */
export function refusalFor(command, options = {}) { return classifyCommandRefusal(command, options)?.reason ?? null; }

/** File-write perimeter guard returning `{ ruleId, reason }` or null (including hardlink inode checks). */
export function classifyWriteRefusal(target, root, { hasDecision = false } = {}) {
  if (!target) return null;
  const cleanTarget = stripNtfsArtifacts(target);
  if (!cleanTarget) return null;
  const baseRoot = root ? path.resolve(root) : process.cwd(), absTarget = path.resolve(baseRoot, cleanTarget.replace(/\\/g, "/"));
  const realRoot = resolveCanonicalPath(".", baseRoot), realTarget = resolveCanonicalPath(cleanTarget, baseRoot);
  if (isAllowedBrainArtifact(absTarget, realTarget)) return null;
  const relRaw = path.relative(baseRoot, absTarget), rel = relRaw.split(path.sep).join("/");
  const realRelRaw = path.relative(realRoot, realTarget), realRel = realRelRaw.split(path.sep).join("/");
  const escapes = (rRaw, r) => r.startsWith("..") || path.isAbsolute(rRaw) || path.posix.isAbsolute(r);
  if (escapes(relRaw, rel) || escapes(realRelRaw, realRel)) return { ruleId: REFUSAL_RULES.WRITE_OUTSIDE_WORKSPACE, reason: `Blocked: ${target} resolves outside the workspace root (${baseRoot}); modifying host or global harness files is refused.` };
  if (GIT_INTERNAL_RE.test(rel) || GIT_INTERNAL_RE.test(realRel)) return { ruleId: REFUSAL_RULES.WRITE_GIT_INTERNAL, reason: `Blocked: modifying ${GIT_INTERNAL_RE.test(rel) ? rel : realRel} is refused (git hooks and config are protected).` };
  if (isSecretPath(absTarget, baseRoot) || isSecretPath(rel, baseRoot) || isSecretPath(realTarget, realRoot) || isSecretPath(realRel, realRoot)) {
    return { ruleId: REFUSAL_RULES.WRITE_SECRET_FILE, reason: `Blocked: ${rel} is a secret/credential file; writing live secret files is refused (\`.env.example\` is allowed).` };
  }
  const protectedList = loadProtectedPaths(baseRoot), decisionOk = typeof hasDecision === "function" ? hasDecision() : hasDecision;
  let hitRel = [rel, realRel].find((cand) => cand.toLowerCase() !== "docs/decisions.md" && protectedList.some((p) => p.toLowerCase() === cand.toLowerCase()));
  if (!hitRel) {
    try {
      const st = existsSync(realTarget) ? statSync(realTarget) : null;
      if (st && st.nlink > 1) {
        for (const sec of [".env", ".env.local", ".env.production", ".npmrc", ".netrc", "credentials.json"]) {
          const sp = path.join(realRoot, sec);
          if (existsSync(sp)) { const sst = statSync(sp); if (sst.dev === st.dev && sst.ino === st.ino) return { ruleId: REFUSAL_RULES.WRITE_SECRET_FILE, reason: `Blocked: ${rel} is hardlinked to secret file ${sec}.` }; }
        }
        hitRel = protectedList.find((p) => {
          if (p.toLowerCase() === "docs/decisions.md") return false;
          const pp = path.join(realRoot, p);
          if (!existsSync(pp)) return false;
          const pst = statSync(pp);
          return pst.dev === st.dev && pst.ino === st.ino;
        });
      }
    } catch {}
  }
  if (hitRel && !decisionOk) return { ruleId: REFUSAL_RULES.WRITE_PROTECTED_NO_DECISION, reason: `Blocked: ${hitRel} is protected (docs/PROTECTED.txt) and docs/DECISIONS.md has no pending entry.` };
  return null;
}

/** File-write perimeter guard shared by project `guard-docs` and global `guard-write` hooks. */
export function writeRefusalFor(target, root, opts = {}) { return classifyWriteRefusal(target, root, opts)?.reason ?? null; }

const normalizeRepoScriptPath = (scriptPath, root) => {
  const norm = String(scriptPath ?? "").replace(/\\/g, "/");
  return root && path.posix.isAbsolute(norm) ? path.relative(root, path.resolve(root, norm)).split(path.sep).join("/") : norm.replace(/^\.\//, "");
};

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
  if (bin === "powershell" || bin === "pwsh") { const parsed = parsePowerShellCli(args); return parsed.kind === "file" && parsed.file && parsed.file !== "-" ? parsed.file : null; }
  if (bin === "cmd") { const parsed = parseCmdCli(args); return parsed.kind === "file" && parsed.file && parsed.file !== "-" ? parsed.file : null; }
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
      return new Set(["pytest", "mypy", "unittest", "ruff", "flake8", "black", "isort", "uvicorn", "pip", "venv"]).has(mod) ? null : (args[i + 1] || null);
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

function isSandboxInvocation(bin, args, root = null) {
  if (bin === "npm" && (args[0] === "run" || args[0] === "run-script") && args[1] === "sandbox") return true;
  const idx = hasPreloadFlag(bin, args) ? -1 : findSandboxScriptIndex(bin, args);
  if (idx === -1) return false;
  const baseRoot = root ? path.resolve(root) : process.cwd(), abs = path.resolve(baseRoot, expandHomePath(String(args[idx]).replace(/\\/g, "/")));
  const eq = (a, b) => (process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b);
  return eq(abs, path.resolve(baseRoot, "scripts", "sandbox-run.mjs")) || eq(abs, path.resolve(getHarnessHome(), "sandbox-run.mjs"));
}

function hasProcSub(text) {
  const str = String(text ?? ""), q = { single: false, double: false, ansiC: false };
  for (let i = 0; i < str.length - 1; i++) { const s = consumeQuoteOrEscape(str, i, q); if (s > 0) { i += s - 1; continue; } if (!q.double && (str[i] === "<" || str[i] === ">") && str[i + 1] === "(") return true; }
  return false;
}

/** Selective OS-sandbox router for unverified scripts, dynamic evaluation, compound links, and unresolved `$VAR`s. */
export function sandboxRequirementFor(command, options = {}) {
  const trimmed = String(command ?? "").trim();
  if (!trimmed) return null;
  const root = options.root ?? null, sandboxScript = options.sandboxScript || "scripts/sandbox-run.mjs";
  const hasShellOps = /[;|&><\r\n()`]|\$\(/.test(trimmed), envMap = new Map(), envUnresolved = new Map();
  const wrap = (reason, argOffset = 1) => ({
    reason,
    wrappedCommand: !hasShellOps && argOffset === 1 ? `node ${sandboxScript} --no-net-if-supported -- ${trimmed}` : `node ${sandboxScript} --no-net-if-supported -- bash -c '${trimmed.replace(/'/g, "'\\''")}'`,
  });
  const firstBadVar = (varSet) => [...(varSet ?? [])].find((v) => !SAFE_RUNTIME_VARS.has(v)) ?? null;

  return visitCommand(trimmed, {
    envMap, envUnresolved,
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
      if (!bin) return null;
      if (isSandboxInvocation(bin, args, root)) return { stopSubtree: true };
      const psB = deobfuscatePsToken(bin);
      if (hasShellOps && (bin === "ln" || psB === "mklink" || isCpLink(bin, args) || (PS_WRITE_BINS.has(psB) && parsePowerShellPathArgs(args).isLinkItem))) {
        return { result: wrap("compound symlink/link creation requires OS sandbox confinement", argOffset) };
      }
      if (hasProcSub(part)) return { result: wrap("process substitution requires OS sandbox confinement", argOffset) };
      if ((bin === "source" || bin === ".") && args[0] && !TRUSTED_REPO_SCRIPTS.has(normalizeRepoScriptPath(args[0], root))) return { result: wrap(`sourcing '${args[0]}' requires OS sandbox confinement`, argOffset) };
      if (hasPreloadFlag(bin, args)) return { result: wrap(`preload flag on '${bin}' requires OS sandbox confinement`, argOffset) };
      if (SCRIPT_INTERPRETER_BINS.has(bin) && tokens.some((t, i) => /^0?<$/.test(t) && tokens[i + 1] !== "/dev/null")) return { result: wrap(`interpreter stdin redirection to '${bin}' requires OS sandbox confinement`, argOffset) };
      if (bin === "eval" || isInlineEvalCommand(bin, args)) {
        const dyn = (bin === "eval" || SHELL_BINS.has(bin)) ? /\$\(|`|[<>]\(/.test(part) : extractBalancedSubshells(part).length > 0 || extractBackticks(part).length > 0 || INLINE_RUNTIME_RE.test(args.join(" "));
        if (dyn || args.some((_, i) => Boolean(firstBadVar(unresolvedList?.[argOffset + i])))) return { result: wrap(`dynamic '${bin}' evaluation requires OS sandbox confinement`, argOffset) };
      }
      if (DOTNET_IO_RE.test(part)) return { result: wrap("PowerShell .NET IO invocation requires OS sandbox confinement", argOffset) };
      const scriptArg = findExternalScriptArg(bin, args, rawBin, root);
      if (scriptArg && !TRUSTED_REPO_SCRIPTS.has(normalizeRepoScriptPath(scriptArg, root))) return { result: wrap(`executing unverified script '${scriptArg}' requires OS sandbox confinement`, argOffset) };
      for (let i = 0; i < tokens.length - 1; i++) if (/^(?:[012&]?>(?:>|\|)?|<)$/.test(tokens[i])) { const b = firstBadVar(unresolvedList?.[i + 1]); if (b) return { result: wrap(`redirection with unresolved runtime '$${b}' requires OS sandbox confinement`, argOffset) }; }
      if (READER_MUTATOR_BINS.has(bin)) for (let i = 0; i < args.length; i++) { const b = firstBadVar(unresolvedList?.[argOffset + i]); if (b) return { result: wrap(`passing unresolved runtime '$${b}' to '${bin}' requires OS sandbox confinement`, argOffset) }; }
      return null;
    },
    onHeredoc: (hd, { pipeBins }) => {
      const st = unwrapCommandTokens(tokenizeShellArgs(hd.stageText, envMap));
      if (isSandboxInvocation(st.bin, st.args, root)) return null;
      return pipeBins.some((b) => SCRIPT_INTERPRETER_BINS.has(b) || b === "eval") ? wrap("interpreter heredoc requires OS sandbox confinement", 0) : null;
    },
  });
}

// --- 3. Workspace Key, Seen Tracker & Handoff -------------------------------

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
