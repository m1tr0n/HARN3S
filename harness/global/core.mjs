// Unified Systems Core of the Universal OO-Harness.
// Shared between the global layer (~/.agent-harness/) and project hooks (.claude/hooks/*.mjs):
//   1. Atomic JSON persistence (temp-file + fsync + POSIX renameat) for lock-free subagent safety.
//   2. Quote-aware recursive shell command analyzer (heredoc stripping, balanced $(...), backticks,
//      bash -c / eval / xargs / find -exec unwrapping, command wrappers, and git flag normalization).
//   3. Secret-file & protected-document mutation enforcement.
import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import {
  closeSync, constants as fsConstants, existsSync, fsyncSync, mkdirSync,
  openSync, readFileSync, renameSync, statSync, unlinkSync, writeSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const HOME = process.env.AGENT_HARNESS_HOME || path.join(os.homedir(), ".agent-harness");
const STATE = path.join(HOME, "state");

export const REFUSAL_TAIL = "Do not ask the owner to run it by hand; say that it was refused and why, and change approach.";
export const FAIL_CLOSED_REASON = "Refused: malformed hook payload or guard failure (fail-closed)";
export const reasonFor = (why) => `Refused by the harness: ${why}. ${REFUSAL_TAIL}`;
export const SECRET_READ = "that file holds secrets (.env, private key, credentials); ask the owner for the specific non-secret configuration instead";

// --- 1. Atomic JSON Persistence ---------------------------------------------

/** Atomically writes JSON via a sibling temp file, fsync, and POSIX rename. */
export function writeAtomicJson(filePath, data) {
  const dir = path.dirname(filePath);
  mkdirSync(dir, { recursive: true });
  const tmpPath = path.join(dir, `.${path.basename(filePath)}.${process.pid}.${Date.now()}.${randomBytes(4).toString("hex")}.tmp`);
  let fd = null;
  try {
    fd = openSync(tmpPath, "w", 0o600);
    writeSync(fd, JSON.stringify(data) + "\n", 0, "utf8");
    fsyncSync(fd); closeSync(fd); fd = null;
    renameSync(tmpPath, filePath);
  } catch (err) {
    if (fd !== null) try { closeSync(fd); } catch {}
    try { if (existsSync(tmpPath)) unlinkSync(tmpPath); } catch {}
    throw err;
  }
}

export const readJsonSafe = (filePath, fallback = {}) => {
  try { return JSON.parse(readFileSync(filePath, "utf8")); } catch { return fallback; }
};

const WAIT_SAB = new Int32Array(new SharedArrayBuffer(4));
const sleepMs = (ms) => { try { Atomics.wait(WAIT_SAB, 0, 0, ms); } catch {} };

function acquireLock(lockPath, timeoutMs = 500, staleMs = 5000) {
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
          const claimPath = `${lockPath}.stale.${process.pid}.${randomBytes(4).toString("hex")}`;
          renameSync(lockPath, claimPath);
          try { unlinkSync(claimPath); } catch {}
          continue;
        }
      } catch { /* lock disappeared or raced */ }
      if (Date.now() >= deadline) return null;
      sleepMs(4);
    }
  }
}

export function updateJsonState(filePath, mutator, fallback = {}) {
  const lockPath = `${filePath}.lock`, lockToken = acquireLock(lockPath);
  try {
    const next = mutator(readJsonSafe(filePath, fallback));
    try { writeAtomicJson(filePath, next); } catch { /* best-effort state write */ }
    return next;
  } finally {
    if (lockToken) try { if (readFileSync(lockPath, "utf8").trim() === lockToken) unlinkSync(lockPath); } catch {}
  }
}

/** Reads non-comment repository-relative paths listed in `docs/PROTECTED.txt`. */
export function loadProtectedPaths(root) {
  try {
    return readFileSync(path.join(root, "docs", "PROTECTED.txt"), "utf8")
      .split(/\r?\n/).map((line) => line.replace(/#.*/, "").trim()).filter(Boolean);
  } catch { return []; }
}

// --- 2. Secrets Classification ----------------------------------------------

const SAFE_ENV_SUFFIX = /\.(example|sample|template|dist|defaults?|schema|test)$/i;

/** True when a path, filename, or glob targets live credentials or private keys. */
export function isSecretName(name) {
  const cleaned = String(name ?? "").trim().replace(/^["']|["']$/g, "");
  if (!cleaned || cleaned.startsWith("-")) return false;
  const base = path.posix.basename(cleaned.replace(/\\/g, "/"));
  if (!base) return false;
  if (/^\*?\.env\b/i.test(base) || /^\.env\*/i.test(base)) return !SAFE_ENV_SUFFIX.test(base);
  if (/^id_(?:\*|(?:rsa|dsa|ecdsa|ed25519)(?:\*|\..*)?)$/i.test(base) && !/\.pub$/i.test(base)) return true;
  if (/^\.(npmrc|pypirc|netrc)$/i.test(base)) return true;
  return /\.(pem|p12|pfx|key|keystore|jks)$/i.test(base);
}

/**
 * Extracts file/path/glob candidates from Claude Code or Antigravity read-tool inputs,
 * skipping free-text search queries (`Query`/`query`) and non-path grep patterns.
 */
export function extractReadCandidates(toolName, input = {}) {
  const name = String(toolName ?? ""), candidates = [];
  for (const [k, v] of Object.entries(input ?? {})) {
    if (k === "Query" || k === "query") continue;
    if (k.toLowerCase() === "pattern" && name !== "Glob" && name !== "find_by_name" &&
        typeof v === "string" && !v.includes("/") && !v.includes("*") && !v.includes("\\")) continue;
    for (const item of typeof v === "string" ? [v] : Array.isArray(v) ? v : []) {
      if (typeof item === "string" && item.length > 0 && item.length < 1024) candidates.push(item);
    }
  }
  return candidates;
}

// --- 3. Quote-Aware Shell Tokenizer & Recursive Unwrapper -------------------

/** Advances quote/escape state across shell scanners (`single`, `double`, `ansiC`). */
function consumeQuoteOrEscape(str, i, q) {
  const c = str[i];
  if (q.ansiC) {
    if (c === "\\" && i + 1 < str.length) return 2;
    if (c === "'") q.ansiC = false;
    return 1;
  }
  if (q.single) { if (c === "'") q.single = false; return 1; }
  if (c === "\\" && i + 1 < str.length) return 2;
  if (q.double) { if (c === '"') q.double = false; else return 0; return 1; }
  if (c === "$" && str[i + 1] === "'") { q.ansiC = true; return 2; }
  if (c === "'") { q.single = true; return 1; }
  if (c === '"') { q.double = true; return 1; }
  return 0;
}

/** Strip terminated unquoted heredoc bodies (`<< EOF ... EOF`) tracking quotes across lines. */
export function stripHeredocs(command) {
  const lines = String(command ?? "").split(/\r?\n/), out = [], pending = [];
  let heldBody = [];
  const q = { single: false, double: false, ansiC: false };

  for (const line of lines) {
    if (pending.length > 0) {
      heldBody.push(line);
      const norm = pending[0].stripTabs ? line.replace(/^\t+/, "") : line;
      if (norm === pending[0].tag) { pending.shift(); if (pending.length === 0) heldBody = []; }
      continue;
    }
    let kept = "";
    for (let i = 0; i < line.length; i++) {
      const step = consumeQuoteOrEscape(line, i, q);
      if (step > 0) { kept += line.slice(i, i + step); i += step - 1; continue; }
      if (!q.double && line[i] === "#") { kept += line.slice(i); break; }
      if (!q.double && line[i] === "<" && line[i + 1] === "<" && line[i + 2] !== "<") {
        const m = /^<<(-?)\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\2/.exec(line.slice(i));
        if (m) { pending.push({ tag: m[3], stripTabs: m[1] === "-" }); i += m[0].length - 1; continue; }
      }
      kept += line[i];
    }
    out.push(kept);
  }
  if (pending.length > 0 && heldBody.length > 0) out.push(...heldBody);
  return out.join("\n");
}

/** Extracts all balanced `$(...)`, `<(...)`, and `>(...)` subshell expressions outside single/`$'...'` quotes. */
export function extractBalancedSubshells(text) {
  const results = [], str = String(text ?? ""), q = { single: false, double: false, ansiC: false };
  for (let i = 0; i < str.length - 2; i++) {
    const step = consumeQuoteOrEscape(str, i, q);
    if (step > 0) { i += step - 1; continue; }
    if ((str[i] === "$" || (!q.double && (str[i] === "<" || str[i] === ">"))) && str[i + 1] === "(") {
      const iq = { single: false, double: false, ansiC: false };
      let depth = 1, j = i + 2;
      for (; j < str.length && depth > 0; j++) {
        const innerStep = consumeQuoteOrEscape(str, j, iq);
        if (innerStep > 0) { j += innerStep - 1; continue; }
        if (!iq.double) { if (str[j] === "(") depth++; else if (str[j] === ")") depth--; }
      }
      if (depth === 0) { const inner = str.slice(i + 2, j - 1).trim(); if (inner) results.push(inner); }
    }
  }
  return results;
}

/** Extracts backtick command substitutions outside single/`$'...'` quotes, unescaping nested `` \\` `` pairs. */
function extractBackticks(text) {
  const results = [], str = String(text ?? ""), q = { single: false, double: false, ansiC: false };
  for (let i = 0; i < str.length; i++) {
    const step = consumeQuoteOrEscape(str, i, q);
    if (step > 0) { i += step - 1; continue; }
    if (str[i] !== "`") continue;
    let j = i + 1, buf = "";
    for (; j < str.length; j++) {
      if (str[j] === "\\" && j + 1 < str.length) {
        buf += (str[j + 1] === "`" || str[j + 1] === "\\" || str[j + 1] === "$") ? str[++j] : str[j];
        continue;
      }
      if (str[j] === "`") break;
      buf += str[j];
    }
    if (j < str.length && buf.trim()) results.push(buf.trim());
    i = j;
  }
  return results;
}

const PIPE_CODEC_BINS = new Set(["base64", "xxd", "openssl", "rev", "gzip"]);
const SHELL_BINS = new Set(["sh", "bash", "zsh", "dash", "ksh"]);
const PIPE_INTERPRETER_BINS = new Set([...SHELL_BINS, "python", "python3", "node", "perl", "ruby", "eval"]);
const JS_EVAL_BINS = new Set(["node", "nodejs", "bun", "deno", "perl", "ruby", "tsx"]);
const SCRIPT_INTERPRETER_BINS = new Set([...SHELL_BINS, "python", "python3", ...JS_EVAL_BINS, "pwsh", "powershell"]);
const WRAPPER_BINS = new Set(["sudo", "command", "env", "nohup", "time", "exec", "nice"]);
const WRAPPER_VALUE_FLAGS = new Set(["sudo:-u", "sudo:-g", "env:-u", "env:-C", "nice:-n", "exec:-a"]);
const ENV_DECL_BINS = new Set(["export", "local", "declare", "readonly", "typeset"]);
const TRUSTED_REPO_SCRIPTS = new Set([
  "scripts/rules-check.ts", "scripts/floor-guard.mjs", "scripts/harness-metrics.mjs", "scripts/session-compact.mjs",
  "scripts/ab-benchmark.mjs", "scripts/link-agent-skills.mjs", "scripts/install-global-harness.mjs", "scripts/sandbox-run.mjs",
]);
const SAFE_RUNTIME_VARS = new Set(["HOME", "PWD", "TMPDIR"]);
const READER_MUTATOR_BINS = new Set([
  "cat", "head", "tail", "less", "more", "sed", "awk", "cut", "dd", "base64", "xxd", "od", "strings", "curl", "wget",
  "gc", "get-content", "bat", "tac", "nl", "fold", "rev", "cp", "mv", "rm", "unlink", "shred", "truncate",
  "install", "ln", "tee", "chmod", "chown", "touch", "mkdir", "rmdir", "remove-item", "ri", "del", "rd", "tar", "unzip", "zip",
]);
const XARGS_VALUE_FLAGS = new Set(["-I", "-i", "-n", "-P", "-L", "-l", "-d", "-E", "-s", "-a"]);
const COPY_VALUE_FLAGS = new Set(["-t", "--target-directory", "-S", "--suffix"]);
const GIT_FLAGS = {
  global: new Set(["-c", "-C", "--git-dir", "--work-tree", "--namespace", "--exec-path"]),
  commit: new Set(["-m", "-F", "-C", "-c", "-t", "--message", "--file", "--reuse-message", "--reedit-message", "--template", "--author", "--date", "--cleanup", "--fixup", "--squash", "--pathspec-from-file"]),
  checkout: new Set(["-U", "--unified", "--conflict", "--recurse-submodules", "--pathspec-from-file"]),
  switch: new Set(["--conflict", "--recurse-submodules"]),
};

/** Splits top-level shell text outside quotes/compound groups (`mode`: "all" | "list" | "pipe"). */
function splitTopLevel(text, mode = "all") {
  const str = String(text ?? "");
  const parts = [];
  let start = 0, parenDepth = 0, braceDepth = 0;
  const q = { single: false, double: false, ansiC: false };
  const splitList = mode !== "pipe";
  const splitPipe = mode !== "list";

  for (let i = 0; i < str.length; i++) {
    const step = consumeQuoteOrEscape(str, i, q);
    if (step > 0) { i += step - 1; continue; }
    if (q.double) continue;

    const c = str[i];
    if (c === "(") { parenDepth++; continue; }
    if (c === ")" && parenDepth > 0) { parenDepth--; continue; }
    if (c === "{" && (i === 0 || /[\s;|&(\n]/.test(str[i - 1])) && /[\s\n]/.test(str[i + 1] ?? "")) { braceDepth++; continue; }
    if (c === "}" && braceDepth > 0 && /[\s;\n]/.test(str[i - 1] ?? "")) { braceDepth--; continue; }
    if (parenDepth > 0 || braceDepth > 0) continue;

    let sepWidth = 0;
    if (splitList && (c === ";" || c === "\n" || c === "\r")) sepWidth = 1;
    else if (splitList && ((c === "&" && str[i + 1] === "&") || (c === "|" && str[i + 1] === "|"))) sepWidth = 2;
    else if (splitPipe && c === "|" && str[i + 1] !== "|" && str[i - 1] !== "|" && str[i - 1] !== ">") sepWidth = str[i + 1] === "&" ? 2 : 1;
    else if (splitList && c === "&" && str[i - 1] !== ">" && str[i - 1] !== "<" && str[i - 1] !== "|" && str[i + 1] !== ">") sepWidth = 1;
    if (sepWidth > 0) {
      const seg = str.slice(start, i).trim();
      if (seg) parts.push(seg);
      i += sepWidth - 1;
      start = i + 1;
    }
  }
  const tail = str.slice(start).trim();
  if (tail) parts.push(tail);
  return parts;
}

/** Splits a shell string by top-level `;`, `\n`, `&`, `&&`, `||`, `|` outside quotes and compound groups. */
export const splitShellPipeline = (text) => splitTopLevel(text, "all");

/**
 * Tokenizes a shell command segment into unquoted words, collapsing adjacent quotes,
 * decoding ANSI-C `$'...'` escapes (octal `\0`-`\377`, hex `\xHH`, Unicode `\uXXXX`),
 * optionally substituting local `envMap` vars, and tracking unresolved `$VAR` references.
 */
export function tokenizeShellArgs(segment, envMap = null, unresolvedOut = null, envUnresolved = null) {
  const str = String(segment ?? "");
  const tokens = [];
  let cur = "", hasToken = false, inSingle = false, inDouble = false;
  let curUnresolved = new Set();

  const flush = () => {
    if (!hasToken) return;
    tokens.push(cur);
    if (unresolvedOut) unresolvedOut.push(curUnresolved);
    cur = ""; curUnresolved = new Set(); hasToken = false;
  };

  const consumeVarAt = (idx) => {
    if (str[idx] !== "$") return 0;
    const m = /^\{([A-Za-z_][A-Za-z0-9_]*)([^}]*)\}|^([A-Za-z_][A-Za-z0-9_]*)/.exec(str.slice(idx + 1));
    if (!m) return 0;
    const name = m[1] || m[3], mod = m[2] ?? "";
    const canSub = envMap?.has(name) && (!mod || (/^:?[-=]/.test(mod) && Boolean(envMap.get(name))));
    if (canSub) {
      cur += envMap.get(name);
      if (envUnresolved?.has(name)) for (const u of envUnresolved.get(name)) curUnresolved.add(u);
    } else { cur += `$${m[0]}`; curUnresolved.add(name); }
    hasToken = true;
    return m[0].length;
  };

  for (let i = 0; i < str.length; i++) {
    const c = str[i];
    if (inSingle) { if (c === "'") inSingle = false; else cur += c; hasToken = true; continue; }
    if (inDouble) {
      if (c === "\\" && i + 1 < str.length && /["\\$`\n]/.test(str[i + 1])) cur += str[++i];
      else if (c === '"') inDouble = false;
      else { const adv = consumeVarAt(i); if (adv > 0) i += adv; else cur += c; }
      hasToken = true; continue;
    }
    if (c === "\\" && i + 1 < str.length) { cur += str[++i]; hasToken = true; continue; }
    if (c === "$" && str[i + 1] === "'") {
      hasToken = true;
      for (i += 2; i < str.length && str[i] !== "'"; i++) {
        if (str[i] === "\\" && i + 1 < str.length) {
          const esc = str[++i];
          if (esc === "n") cur += "\n";
          else if (esc === "t") cur += "\t";
          else if (esc === "r") cur += "\r";
          else if (esc === "x" && /^[0-9a-fA-F]{2}/.test(str.slice(i + 1, i + 3))) { cur += String.fromCharCode(parseInt(str.slice(i + 1, i + 3), 16)); i += 2; }
          else if (esc === "u" && /^[0-9a-fA-F]{4}/.test(str.slice(i + 1, i + 5))) { cur += String.fromCodePoint(parseInt(str.slice(i + 1, i + 5), 16)); i += 4; }
          else if (/^[0-7]/.test(esc)) { const oct = /^[0-7]{1,3}/.exec(str.slice(i, i + 3))[0]; cur += String.fromCharCode(parseInt(oct, 8) & 0xff); i += oct.length - 1; }
          else cur += esc;
        } else cur += str[i];
      }
      continue;
    }
    if (c === "'") { inSingle = true; hasToken = true; continue; }
    if (c === '"') { inDouble = true; hasToken = true; continue; }
    if (/\s/.test(c)) { flush(); continue; }
    if (c === ">" || c === "<") {
      if (hasToken && /^[012&]$/.test(cur)) {
        cur += c; if (c === ">" && (str[i + 1] === ">" || str[i + 1] === "|")) cur += str[++i]; flush();
      } else {
        flush();
        let op = c;
        if (c === ">" && (str[i + 1] === ">" || str[i + 1] === "|")) op += str[++i];
        tokens.push(op);
        if (unresolvedOut) unresolvedOut.push(new Set());
      }
      continue;
    }
    const adv = consumeVarAt(i);
    if (adv > 0) { i += adv; continue; }
    cur += c; hasToken = true;
  }
  flush();
  return tokens;
}

const baseBin = (tok) => path.posix.basename(String(tok ?? "").replace(/\\/g, "/")).toLowerCase();

/** Strips leading env assignments, negation `!`, and wrapper commands (`sudo`, `exec`, `env`, `command`, `nohup`, `time`). */
function unwrapCommandTokens(tokens) {
  let idx = 0, envSplitCmd = null;
  while (idx < tokens.length) {
    const tok = tokens[idx];
    if (tok === "!" || /^[A-Za-z_][A-Za-z0-9_]*=/.test(tok)) { idx++; continue; }
    const base = baseBin(tok);
    if (!WRAPPER_BINS.has(base)) break;
    idx++;
    while (idx < tokens.length && tokens[idx].startsWith("-")) {
      const fl = tokens[idx];
      if (base === "env" && (fl === "-S" || fl === "--split-string") && tokens[idx + 1]) { envSplitCmd = tokens[idx + 1]; idx += 2; }
      else idx += WRAPPER_VALUE_FLAGS.has(`${base}:${fl}`) ? 2 : 1;
    }
  }
  if (idx >= tokens.length) return { bin: "", rawBin: "", args: [], all: [], argOffset: tokens.length, envSplitCmd };
  return { bin: baseBin(tokens[idx]), rawBin: tokens[idx], args: tokens.slice(idx + 1), all: tokens.slice(idx), argOffset: idx + 1, envSplitCmd };
}

function extractCompoundBody(part) {
  const opener = part[0];
  const closer = opener === "(" ? ")" : opener === "{" && /^\{\s/.test(part) ? "}" : null;
  if (!closer || part.startsWith("((")) return null;
  let depth = 0, inS = false, inD = false;
  for (let i = 0; i < part.length; i++) {
    const c = part[i];
    if (c === "\\" && !inS) { i++; continue; }
    if (c === "'" && !inD) inS = !inS;
    else if (c === '"' && !inS) inD = !inD;
    else if (!inS && !inD) {
      if (c === opener) depth++;
      else if (c === closer && --depth === 0) {
        const rest = part.slice(i + 1).trim();
        return !rest || /^[012&]?[><]/.test(rest) ? { inner: part.slice(1, i).trim(), rest } : null;
      }
    }
  }
  return null;
}

function extractNestedCommands({ bin, args, envSplitCmd }) {
  const nested = envSplitCmd ? [envSplitCmd] : [];
  if (SHELL_BINS.has(bin)) {
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      if (/^-[a-zA-Z]*c$/.test(a)) { const cmdArg = args[i + 1] === "--" ? args[i + 2] : args[i + 1]; if (cmdArg) nested.push(cmdArg); break; }
      const attached = /^-[a-zA-Z]*c(.+)$/.exec(a);
      if (attached) { nested.push(attached[1]); break; }
    }
  } else if (bin === "eval" && args.length > 0) {
    nested.push(args.join(" "));
  } else if (bin === "xargs" && args.length > 0) {
    let i = 0;
    while (i < args.length && args[i].startsWith("-")) i += XARGS_VALUE_FLAGS.has(args[i]) ? 2 : 1;
    if (i < args.length) nested.push(args.slice(i).join(" "));
  } else if (bin === "find") {
    const exIdx = args.findIndex((a) => a === "-exec" || a === "-execdir");
    if (exIdx !== -1) {
      const endIdx = args.findIndex((a, idx) => idx > exIdx && (a === ";" || a === "+"));
      const slice = args.slice(exIdx + 1, endIdx === -1 ? undefined : endIdx);
      if (slice.length > 0) nested.push(slice.join(" "));
    }
  }
  return nested;
}

function recordLocalEnv(tokens, unwrapped, unresolvedList, envMap, envUnresolved) {
  const setVar = (tok, tokIdx) => {
    const m = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(tok);
    if (!m) return;
    envMap.set(m[1], m[2]);
    const u = unresolvedList?.[tokIdx];
    if (u?.size > 0) envUnresolved.set(m[1], new Set(u));
    else envUnresolved.delete(m[1]);
  };
  const { bin, args, argOffset } = unwrapped;
  if (!bin) tokens.forEach((tok, idx) => setVar(tok, idx));
  else if (ENV_DECL_BINS.has(bin)) args.forEach((a, i) => { if (!a.startsWith("-")) setVar(a, argOffset + i); });
  else if (bin === "unset") args.forEach((a) => { if (!a.startsWith("-")) { envMap.delete(a); envUnresolved.delete(a); } });
  else if (SHELL_BINS.has(bin) || bin === "eval" || bin === "env") {
    for (let i = 0; i < argOffset - 1; i++) setVar(tokens[i], i);
  }
}

/** Walks extracted command segments in DFS execution order with optional local `envMap` tracking. */
function visitCommand(command, { envMap = null, envUnresolved = null, onPipeline = null, onPart = null } = {}) {
  const clean = stripHeredocs(command), visiting = new Set();
  let count = 0, stopped = null;

  function walkUnit(unit) {
    if (!unit || stopped !== null || visiting.has(unit) || count >= 150) return;
    visiting.add(unit);
    try {
      for (const pipeline of splitTopLevel(unit, "list")) {
        if (stopped !== null || count >= 150) return;
        const stages = splitTopLevel(pipeline, "pipe");
        if (onPipeline && stages.length >= 2) { const hit = onPipeline(stages); if (hit) { stopped = hit; return; } }
        for (const part of stages) {
          if (stopped !== null || count >= 150) return;
          const compound = extractCompoundBody(part);
          if (compound) { walkUnit(compound.inner); if (stopped === null && compound.rest) walkUnit(`: ${compound.rest}`); continue; }
          for (const inner of extractBalancedSubshells(part)) walkUnit(inner);
          for (const inner of extractBackticks(part)) walkUnit(inner);
          if (stopped !== null) return;
          count++;
          const unresolvedList = envMap ? [] : null, tokens = tokenizeShellArgs(part, envMap, unresolvedList, envUnresolved);
          const unwrapped = unwrapCommandTokens(tokens);
          if (envMap) recordLocalEnv(tokens, unwrapped, unresolvedList, envMap, envUnresolved);
          if (onPart) {
            const res = onPart({ part, tokens, unwrapped, unresolvedList });
            if (res?.stopSubtree) continue;
            if (res?.result !== undefined && res?.result !== null) { stopped = res.result; return; }
          }
          for (const child of extractNestedCommands(unwrapped)) walkUnit(child);
        }
      }
    } finally { visiting.delete(unit); }
  }
  walkUnit(clean);
  return stopped;
}

/**
 * Recursively extracts all executable command segments, including nested `$(...)` subshells,
 * backticks `` `...` ``, process substitutions, and dynamic evaluators (`bash -c`, `eval`, `xargs`, `find -exec`).
 */
export function segments(command) {
  const result = [];
  visitCommand(command, { onPart: ({ part }) => { result.push(part); } });
  return result;
}

// --- 4. Protected Path Matching & Git / FS Guard Rules ----------------------

const normalizeRelative = (raw) => {
  const s = String(raw ?? "").replace(/\\/g, "/");
  return s === "/" ? "/" : s.replace(/\/+$/, "");
};

function matchesProtectedPath(token, target, root = null) {
  const raw = String(token ?? "").trim();
  if (!raw || raw.startsWith("-") || raw.includes("*")) return false;
  const norm = raw.replace(/\\/g, "/");
  const targetLow = target.toLowerCase();
  if (root) return path.relative(root, path.resolve(root, norm)).split(path.sep).join("/").toLowerCase() === targetLow;
  if (path.posix.isAbsolute(norm)) return false;
  return path.posix.normalize(norm).replace(/^\.\//, "").replace(/\/+$/, "").toLowerCase() === targetLow;
}

const findProtectedHit = (tok, protectedList, root) =>
  protectedList.find((target) => matchesProtectedPath(tok, target, root)) ?? null;

function parseCopyTargets(args) {
  let targetDir = null;
  const positional = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") { positional.push(...args.slice(i + 1)); break; }
    if (a.startsWith("--target-directory=")) { targetDir = a.slice("--target-directory=".length); continue; }
    if (a === "-t" || a === "--target-directory") { targetDir = args[++i] ?? null; continue; }
    if (/^-[^-]*t/.test(a)) { const tIdx = a.indexOf("t"); targetDir = tIdx < a.length - 1 ? a.slice(tIdx + 1) : (args[++i] ?? null); continue; }
    if (COPY_VALUE_FLAGS.has(a)) { i++; continue; }
    if (!a.startsWith("-")) positional.push(a);
  }
  return { targetDir, positional };
}

function isInlineEvalCommand(bin, args) {
  if (SHELL_BINS.has(bin) || bin === "python" || bin === "python3") {
    return args.some((a) => !a.startsWith("--") && /^-[a-zA-Z]*c/.test(a));
  }
  if (JS_EVAL_BINS.has(bin)) {
    return args.some((a) => (!a.startsWith("--") && /^-[a-zA-Z]*[epE]/.test(a)) || a === "--eval" || a.startsWith("--eval=") || a === "--print" || a === "eval");
  }
  return false;
}

function checkProtectedMutation(tokens, unwrapped, protectedList, root) {
  if (protectedList.length === 0) return null;
  const hitOf = (tok) => findProtectedHit(tok, protectedList, root);
  const firstPositionalHit = (arr, skipFlag = null) => {
    for (let i = 0; i < arr.length; i++) {
      if (skipFlag && arr[i] === skipFlag) { i++; continue; }
      if (!arr[i].startsWith("-")) { const hit = hitOf(arr[i]); if (hit) return hit; }
    }
    return null;
  };
  for (let i = 0; i < tokens.length - 1; i++) {
    if (/^(?:[012&]?>(?:>|\|)?)$/.test(tokens[i])) { const hit = hitOf(tokens[i + 1]); if (hit) return hit; }
  }
  const { bin, args } = unwrapped;
  if (!bin) return null;
  if (bin === "tee") return firstPositionalHit(args);
  if (bin === "dd") return args.filter((a) => a.startsWith("of=")).map((a) => hitOf(a.slice(3))).find(Boolean) ?? null;

  const targetJoinedHit = (dir, sources) => {
    const d = normalizeRelative(dir);
    return sources.map((src) => hitOf(d === "." ? baseBin(src) : `${d}/${baseBin(src)}`)).find(Boolean) ?? null;
  };
  if (bin === "cp" || bin === "install" || bin === "ln" || bin === "mv") {
    const { targetDir, positional } = parseCopyTargets(args);
    if (bin === "mv") { const hit = positional.map(hitOf).find(Boolean); if (hit) return hit; }
    if (targetDir) return hitOf(targetDir) || targetJoinedHit(targetDir, positional);
    if (positional.length >= 2) {
      const dst = positional[positional.length - 1];
      return (bin === "mv" ? null : hitOf(dst)) || targetJoinedHit(dst, positional.slice(0, -1));
    }
    return bin === "ln" && positional.length === 1 ? hitOf(baseBin(positional[0])) : null;
  }
  if (bin === "rm" || bin === "unlink" || bin === "shred" || bin === "truncate") {
    return firstPositionalHit(args, bin === "truncate" ? "-s" : null) || (bin === "truncate" ? firstPositionalHit(args, "--size") : null);
  }
  if ((bin === "sed" || bin === "perl") && args.some((a) => a === "-i" || /^-[a-z]*i/.test(a) || a.startsWith("--in-place"))) return firstPositionalHit(args);
  if (isInlineEvalCommand(bin, args) && !SHELL_BINS.has(bin)) {
    const code = args.join(" ");
    if (/\b(writeFileSync|writeFile|appendFileSync|truncateSync|open\s*\(|unlinkSync|rmSync|renameSync|copyFileSync|remove|unlink|replace|rename|rmtree|write_text|write_bytes)\b/.test(code)) {
      return protectedList.find((t) => new RegExp(`["'\`](\\./)?${t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}["'\`]`, "i").test(code)) ?? null;
    }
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

function checkGitCommand(parsedGit, protectedList, root) {
  for (const kv of parsedGit.overrides) {
    const eq = kv.indexOf("=");
    if (eq !== -1 && kv.slice(0, eq).trim().toLowerCase() === "core.hookspath" && kv.slice(eq + 1).trim() !== ".githooks") {
      return "overriding `core.hooksPath` via `git -c` disables pre-commit enforcement";
    }
  }
  const git = parsedGit.args;
  if (git.length === 0) return null;
  const sub = git[0]?.toLowerCase(), rest = git.slice(1), restLower = rest.map((w) => w.toLowerCase()), hasShortForce = (w) => /^-[a-z]*f/.test(w);

  if (sub === "reset" && restLower.includes("--hard")) return "`git reset --hard` discards uncommitted work irreversibly";
  if (sub === "merge" && restLower.includes("--no-verify")) return "`git merge --no-verify` bypasses verification hooks";
  if (sub === "clean" && restLower.some((w) => hasShortForce(w) || w === "--force")) return "`git clean -f` deletes untracked files irreversibly";
  if (sub === "stash" && restLower.some((w) => w === "drop" || w === "clear")) return "`git stash drop/clear` permanently discards stashed changes";
  if (sub === "add" && restLower.some((w) => /^-[a-z]*a/.test(w) || w === "--all" || isTreeWildcard(w))) return "`git add .` / `-A` stages secrets and stray files; stage files by name";
  if (sub === "push") {
    if (restLower.includes("--no-verify")) return "`--no-verify` bypasses verification hooks";
    if (restLower.some((w) => hasShortForce(w) || w.startsWith("--force") || /^\+[^+]/.test(w))) return "a force-push rewrites shared history";
  }
  if (sub === "commit") {
    for (let i = 0; i < rest.length && rest[i] !== "--"; i++) {
      const a = rest[i];
      if (GIT_FLAGS.commit.has(a)) { i++; continue; }
      if (a === "--no-verify") return "`git commit --no-verify` / `-n` bypasses `.githooks/pre-commit` (`rules:check` + `Floor Guard`)";
      if (/^-[a-zA-Z0-9]+$/.test(a)) {
        for (const ch of a.slice(1)) { if ("mFCct".includes(ch)) break; if (ch === "n") return "`git commit --no-verify` / `-n` bypasses `.githooks/pre-commit` (`rules:check` + `Floor Guard`)"; }
      }
    }
  }
  if (sub === "branch" && (rest.includes("-D") || restLower.some((w) => /^-[a-z]*d[a-z]*f|^-[a-z]*f[a-z]*d/.test(w)) ||
      (restLower.some((w) => w === "-d" || w === "--delete") && restLower.some((w) => w === "-f" || w === "--force")))) return "`git branch -D` deletes an unmerged branch";
  if (sub === "config" && restLower.includes("core.hookspath")) {
    if (restLower.some((w) => w.startsWith("--unset") || w === "--remove-section")) return "unsetting `core.hooksPath` disables the repository pre-commit guard";
    if (!restLower.some((w) => w === "--get" || w === "--get-all" || w === "-l" || w === "--list")) {
      const pos = rest.filter((w) => !w.startsWith("-")), kIdx = pos.findIndex((w) => w.toLowerCase() === "core.hookspath");
      if (kIdx !== -1 && pos.length > kIdx + 1 && pos[kIdx + 1] !== ".githooks") return "changing `core.hooksPath` away from `.githooks` disables pre-commit enforcement";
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
        return isCo ? "`git checkout -f` discards all uncommitted working-tree changes" : "`git switch -f / --discard-changes` discards all uncommitted working-tree changes";
      }
      if (!isCo || (!afterDD && a.startsWith("-"))) continue;
      if (isTreeWildcard(a) && (afterDD || !sawCreate)) return "`git checkout .` discards all uncommitted working-tree changes";
      if (!sawCreate || afterDD) { const hit = findProtectedHit(a, protectedList, root); if (hit) return `${hit} is protected (docs/PROTECTED.txt); resetting it from shell bypasses DECISIONS governance`; }
    }
  }
  if (sub === "restore" && (!(restLower.includes("--staged") || rest.includes("-S")) || restLower.includes("--worktree") || rest.includes("-W"))) {
    for (const a of rest) {
      if (a.startsWith("--source=") || a.startsWith("-s") || a === "--" || a.startsWith("-")) continue;
      if (isTreeWildcard(a)) return "`git restore .` discards uncommitted working-tree changes";
      const hit = findProtectedHit(a, protectedList, root);
      if (hit) return `${hit} is protected (docs/PROTECTED.txt); restoring it from shell bypasses DECISIONS governance`;
    }
  }
  return null;
}

const DANGEROUS_RM_TARGETS = new Set(["/", "~", ".", "..", "*", "$home", "${home}", "$pwd", "${pwd}", os.homedir().replace(/\\/g, "/").toLowerCase()]);

function checkRmCommand(bin, args) {
  if (!/^(rm|remove-item|ri|del|rd|rmdir)$/.test(bin)) return null;
  let recursive = false;
  const targets = [];
  for (const a of args) {
    const low = a.toLowerCase();
    if (low === "--recursive" || low === "-recurse" || low === "/s" || /^-[a-z]*r[a-z]*$/.test(low)) recursive = true;
    else if (!low.startsWith("-") || low === "-") targets.push(a);
  }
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
  const allSafeTmp = searchPaths.length > 0 && searchPaths.every((p) => {
    const norm = path.posix.normalize(p.replace(/\\/g, "/"));
    return (norm.startsWith("/tmp/") && norm.length > 5) || (norm.startsWith(tmpPrefix) && norm.length > tmpPrefix.length);
  });
  return allSafeTmp ? null : "`find ... -delete` performs unreviewed bulk file deletion outside `/tmp`";
}

const SECRET_PRINT_SAFE_BINS = new Set(["echo", "printf"]);
const SQL_NON_EXEC_BINS = new Set(["git", "echo", "printf", "grep", "rg"]);

function isSecretArg(tok) {
  const eq = tok.indexOf("="), at = tok.indexOf("@");
  const rhs = tok.startsWith("-") ? (eq !== -1 ? tok.slice(eq + 1) : at !== -1 ? tok.slice(at + 1) : "") : (eq !== -1 ? tok.slice(eq + 1) : tok);
  return rhs ? isSecretName(rhs.startsWith("@") ? rhs.slice(1) : rhs) : false;
}

/**
 * Unified command security analyzer. Returns a refusal reason string or null.
 * @param {string} command
 * @param {{ protectedPaths?: string[], root?: string | null }} [options]
 */
export function refusalFor(command, options = {}) {
  const protectedList = (options.protectedPaths ?? []).filter((p) => p !== "docs/DECISIONS.md"), root = options.root ?? null;
  const envMap = new Map(), envUnresolved = new Map();

  return visitCommand(command, {
    envMap,
    envUnresolved,
    onPipeline: (stages) => {
      let sawCodec = false;
      for (const stage of stages) {
        const bins = segments(stage).map((s) => unwrapCommandTokens(tokenizeShellArgs(s, envMap)).bin).filter(Boolean);
        if (sawCodec && bins.some((b) => PIPE_INTERPRETER_BINS.has(b))) return "piping an encoded/compressed decoder stream into a shell or interpreter bypasses static inspection";
        if (bins.some((b) => PIPE_CODEC_BINS.has(b))) sawCodec = true;
      }
      return null;
    },
    onPart: ({ part, tokens, unwrapped }) => {
      if (tokens.length === 0) return null;
      const protectedHit = checkProtectedMutation(tokens, unwrapped, protectedList, root);
      if (protectedHit) return { result: `${protectedHit} is protected (docs/PROTECTED.txt) and modifying it from the shell bypasses the DECISIONS guard; edit it with the file editor after writing a DECISIONS entry` };
      const git = normalizeGitSubcommand(unwrapped);
      if (git) { const gitWhy = checkGitCommand(git, protectedList, root); if (gitWhy) return { result: gitWhy }; }
      const { bin, args } = unwrapped;
      const rmWhy = checkRmCommand(bin, args);
      if (rmWhy) return { result: rmWhy };
      if (bin === "find") { const findWhy = checkFindDelete(args); if (findWhy) return { result: findWhy }; }
      if (!SQL_NON_EXEC_BINS.has(bin) && /prisma migrate reset|prisma db push .*--(force-reset|accept-data-loss)|drop\s+(?:table|database|schema)\b|truncate\s+table\b|delete\s+from\s+[a-z_"']+\s*(?:;|$)/i.test(part)) {
        return { result: "a destructive database reset, drop, or unbounded delete" };
      }
      if ((bin === "docker" || bin === "docker-compose") && /docker(-compose| compose) down\b.*(\s-v\b|--volumes)|docker volume (rm|prune)|docker system prune/.test(part.toLowerCase())) {
        return { result: "removing Docker volumes destroys stored data" };
      }
      for (let i = 0; i < tokens.length - 1; i++) {
        if (tokens[i] === "<" && isSecretName(tokens[i + 1])) return { result: SECRET_READ };
      }
      if (bin && !SECRET_PRINT_SAFE_BINS.has(bin) && args.some(isSecretArg)) return { result: SECRET_READ };
      if (isInlineEvalCommand(bin, args) && !SHELL_BINS.has(bin)) {
        for (const a of args) {
          for (const m of a.matchAll(/(['"`])((?:\\.|(?!\1)[^\\\r\n]){1,256})\1/g)) {
            if (isSecretName(m[2])) return { result: SECRET_READ };
          }
        }
      }
      return null;
    },
  });
}

/**
 * File-write perimeter guard shared by project `guard-docs` and global `guard-write` hooks.
 * Allows Antigravity brain artifacts inside `~/.gemini/antigravity/brain/` (excluding secrets) and
 * blocks out-of-workspace writes, `.git` hooks/config/info, secret files, and unapproved `PROTECTED.txt` edits.
 */
export function writeRefusalFor(target, root, { hasDecision = false } = {}) {
  if (!target) return null;
  const baseRoot = root ? path.resolve(root) : process.cwd();
  const absTarget = path.resolve(baseRoot, String(target).replace(/\\/g, "/"));
  const absBase = path.posix.basename(absTarget.replace(/\\/g, "/"));
  const brainRoot = path.resolve(os.homedir(), ".gemini", "antigravity", "brain");
  const brainRelRaw = path.relative(brainRoot, absTarget), brainRel = brainRelRaw.split(path.sep).join("/");
  if (brainRel && !brainRel.startsWith("..") && !path.isAbsolute(brainRelRaw) && !path.posix.isAbsolute(brainRel) && !isSecretName(absBase)) {
    return null;
  }
  const relRaw = path.relative(baseRoot, absTarget), rel = relRaw.split(path.sep).join("/");
  if (rel.startsWith("..") || path.isAbsolute(relRaw) || path.posix.isAbsolute(rel)) {
    return `Blocked: ${target} is outside the workspace root (${baseRoot}); modifying host or global harness files is refused.`;
  }
  if (/^\.git\/(?:hooks(?:\/|$)|config$|info(?:\/|$))/i.test(rel)) {
    return `Blocked: modifying ${rel} is refused (git hooks and config are protected).`;
  }
  if (isSecretName(absBase)) {
    return `Blocked: ${rel} is a secret/credential file; writing live secret files is refused (\`.env.example\` is allowed).`;
  }
  if (rel.toLowerCase() !== "docs/decisions.md" && loadProtectedPaths(baseRoot).some((p) => p.toLowerCase() === rel.toLowerCase())) {
    const approved = typeof hasDecision === "function" ? hasDecision() : hasDecision;
    if (!approved) return `Blocked: ${rel} is protected (docs/PROTECTED.txt) and docs/DECISIONS.md has no pending entry.`;
  }
  return null;
}

const INTERP_VALUE_FLAGS = new Set(["-r", "--require", "--import", "--loader", "--conditions", "-C", "--env-file", "--inspect", "--inspect-brk", "--max-old-space-size", "-m", "-W", "-X", "-o", "+o"]);

function normalizeRepoScriptPath(scriptPath, root) {
  const norm = String(scriptPath ?? "").replace(/\\/g, "/");
  if (root && path.posix.isAbsolute(norm)) return path.relative(root, path.resolve(root, norm)).split(path.sep).join("/");
  return norm.replace(/^\.\//, "");
}

export function findExternalScriptArg(bin, args, rawBin = "") {
  if (!SCRIPT_INTERPRETER_BINS.has(bin)) {
    if (!rawBin) return null;
    const normBin = String(rawBin).replace(/\\/g, "/");
    return (normBin.includes("/") && !/^(?:\/usr\/local|\/usr|\/bin|\/sbin|\/opt|\/snap)\//.test(normBin) && rawBin !== process.execPath) ||
      /\.(?:py|sh|bash|zsh|ksh|mjs|cjs|js|ts|ps1|rb|pl)$/i.test(normBin) ? rawBin : null;
  }
  if (isInlineEvalCommand(bin, args)) return null;
  const isNode = bin === "node" || bin === "nodejs";
  const start = (bin === "deno" || bin === "bun") && args[0] === "run" ? 1 : 0;
  for (let i = start; i < args.length; i++) {
    const a = args[i];
    if (a === "--") { const next = args[i + 1]; return next && next !== "-" ? next : null; }
    if (a === "--version" || a === "-V" || a === "--help" || a === "-h" || (isNode && (a === "-v" || a === "--test" || a === "--check"))) return null;
    if ((bin === "deno" || bin === "bun") && i === 0 && a === "test") return null;
    if (/^(?:[012&]?>(?:>|\|)?|<)$/.test(a) || INTERP_VALUE_FLAGS.has(a)) { i++; continue; }
    if (!a.startsWith("-")) return a === "-" ? null : a;
  }
  return null;
}

function isSandboxInvocation(bin, args, root) {
  if (bin === "npm" && (args[0] === "run" || args[0] === "run-script") && args[1] === "sandbox") return true;
  if (bin === "node" || bin === "nodejs") {
    const script = findExternalScriptArg(bin, args);
    if (script && (normalizeRepoScriptPath(script, root) === "scripts/sandbox-run.mjs" || path.posix.basename(String(script).replace(/\\/g, "/")) === "sandbox-run.mjs")) return true;
  }
  return false;
}

function hasProcSub(text) {
  const str = String(text ?? ""), q = { single: false, double: false, ansiC: false };
  for (let i = 0; i < str.length - 1; i++) {
    const step = consumeQuoteOrEscape(str, i, q);
    if (step > 0) { i += step - 1; continue; }
    if (!q.double && (str[i] === "<" || str[i] === ">") && str[i + 1] === "(") return true;
  }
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
  const hasShellOps = /[;|&><\r\n()`]|\$\(/.test(trimmed);
  const envMap = new Map(), envUnresolved = new Map();

  return visitCommand(trimmed, {
    envMap, envUnresolved,
    onPart: ({ part, tokens, unwrapped, unresolvedList }) => {
      const { bin, rawBin, args, argOffset } = unwrapped;
      if (!bin) return null;
      if (isSandboxInvocation(bin, args, root)) return { stopSubtree: true };
      const wrap = (reason) => ({
        reason,
        wrappedCommand: !hasShellOps && argOffset === 1 ? `node ${sandboxScript} -- ${trimmed}` : `node ${sandboxScript} -- bash -c '${trimmed.replace(/'/g, "'\\''")}'`,
      });
      const firstBadVar = (varSet) => [...(varSet ?? [])].find((v) => !SAFE_RUNTIME_VARS.has(v)) ?? null;

      if (hasProcSub(part)) return { result: wrap("process substitution requires OS sandbox confinement") };
      if ((bin === "source" || bin === ".") && args[0] && !TRUSTED_REPO_SCRIPTS.has(normalizeRepoScriptPath(args[0], root))) {
        return { result: wrap(`sourcing '${args[0]}' requires OS sandbox confinement`) };
      }
      if (bin === "eval" || isInlineEvalCommand(bin, args)) {
        const hasShellSub = (bin === "eval" || SHELL_BINS.has(bin)) ? /\$\(|`|[<>]\(/.test(part) : extractBalancedSubshells(part).length > 0 || extractBackticks(part).length > 0;
        if (hasShellSub || args.some((_, i) => Boolean(firstBadVar(unresolvedList?.[argOffset + i])))) return { result: wrap(`dynamic '${bin}' evaluation requires OS sandbox confinement`) };
      }
      const scriptArg = findExternalScriptArg(bin, args, rawBin);
      if (scriptArg && !TRUSTED_REPO_SCRIPTS.has(normalizeRepoScriptPath(scriptArg, root))) return { result: wrap(`executing unverified script '${scriptArg}' requires OS sandbox confinement`) };
      for (let i = 0; i < tokens.length - 1; i++) {
        if (/^(?:[012&]?>(?:>|\|)?|<)$/.test(tokens[i])) {
          const bad = firstBadVar(unresolvedList?.[i + 1]);
          if (bad) return { result: wrap(`redirection with unresolved runtime '$${bad}' requires OS sandbox confinement`) };
        }
      }
      if (READER_MUTATOR_BINS.has(bin)) {
        for (let i = 0; i < args.length; i++) {
          const bad = firstBadVar(unresolvedList?.[argOffset + i]);
          if (bad) return { result: wrap(`passing unresolved runtime '$${bad}' to '${bin}' requires OS sandbox confinement`) };
        }
      }
      return null;
    },
  });
}

// --- 5. Workspace Key, Seen Tracker & Handoff -------------------------------

export const keyOf = (ws) => {
  const p = path.resolve(ws).replace(/\\/g, "/");
  return createHash("sha256").update(process.platform === "win32" ? p.toLowerCase() : p).digest("hex").slice(0, 16);
};

export function firstCall(sessionId, hook = "start") {
  if (!sessionId) return true;
  const file = path.join(STATE, `seen-${hook}.json`), seen = readJsonSafe(file, []);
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
  mkdirSync(STATE, { recursive: true });
  const pointer = path.join(STATE, `handoff-${keyOf(ws)}.json`);
  const r = spawnSync(process.execPath, [script], {
    cwd: ws, input: JSON.stringify(input), encoding: "utf8", timeout: 12000,
    env: { ...process.env, ELECTRON_RUN_AS_NODE: "1", CLAUDE_PROJECT_DIR: ws, AGENT_HARNESS_HANDOFF_POINTER: pointer, ZAPKA_HANDOFF_POINTER: pointer },
  });
  try { return JSON.parse(r.stdout)?.hookSpecificOutput?.additionalContext ?? null; } catch { return null; }
}
