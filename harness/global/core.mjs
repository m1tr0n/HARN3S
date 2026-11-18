// Unified Systems Core of the Universal OO-Harness.
// Shared between the global layer (~/.agent-harness/) and project hooks (.claude/hooks/*.mjs):
//   1. Atomic JSON persistence (temp-file + fsync + POSIX renameat) for lock-free subagent safety.
//   2. Quote-aware recursive shell command analyzer (heredoc stripping, balanced $(...), backticks,
//      bash -c / eval / xargs / find -exec unwrapping, command wrappers, and git flag normalization).
//   3. Secret-file & protected-document mutation enforcement.
import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { closeSync, constants as fsConstants, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, statSync, unlinkSync, writeSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const HOME = process.env.AGENT_HARNESS_HOME || path.join(os.homedir(), ".agent-harness");
const harnessHome = () => process.env.AGENT_HARNESS_HOME || HOME;
const stateDir = () => path.join(harnessHome(), "state");

export const REFUSAL_TAIL = "Do not ask the owner to run it by hand; say that it was refused and why, and change approach.";
export const FAIL_CLOSED_REASON = "Refused: malformed hook payload or guard failure (fail-closed)";
export const reasonFor = (why) => `Refused by the harness: ${why}. ${REFUSAL_TAIL}`;
export const SECRET_READ = "that file holds secrets (.env, private key, credentials); ask the owner for the specific non-secret configuration instead";

// --- 1. Atomic JSON Persistence & File Locking ------------------------------

/** Atomically writes JSON via a sibling temp file, fsync, and POSIX rename. */
export function writeAtomicJson(filePath, data) {
  const dir = path.dirname(filePath), tmpPath = path.join(dir, `.${path.basename(filePath)}.${process.pid}.${Date.now()}.${randomBytes(4).toString("hex")}.tmp`);
  mkdirSync(dir, { recursive: true });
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

// --- 2. Secrets Classification ----------------------------------------------

const SAFE_ENV_SUFFIX = /\.(example|sample|template|dist|defaults?|schema|test)$/i;
const SECRET_PATH_RE = /(?:^|\/)(?:\.aws\/(?:credentials|config|\*)|\.docker\/config\.json|\.kube\/config|\.config\/gh\/hosts\.yml|\.claude\/\.credentials\.json|\.agent-harness(?:\/.*)?|\.(?:git-credentials|pgpass|my\.cnf|yarnrc\.yml|pnpmrc|credentials\.json)|credentials\.json|service-account[^/]*\.json|[^/]+\.tfvars(?:\.json)?)$/i;
const expandHomePath = (p) => String(p ?? "").replace(/^~(?=\/|$)/, os.homedir().replace(/\\/g, "/"));

/** True when a path, filename, or glob targets live credentials or private keys. */
export function isSecretName(name) {
  const cleaned = String(name ?? "").trim().replace(/^["']|["']$/g, "");
  if (!cleaned || cleaned.startsWith("-")) return false;
  const base = path.posix.basename(cleaned.replace(/\\/g, "/"));
  if (!base) return false;
  if (/^\*?\.env\b/i.test(base) || /^\.env\*/i.test(base)) return !SAFE_ENV_SUFFIX.test(base);
  if (/^id_(?:\*|(?:rsa|dsa|ecdsa|ed25519)(?:\*|\..*)?)$/i.test(base) && !/\.pub$/i.test(base)) return true;
  return /^\.(npmrc|pypirc|netrc)$/i.test(base) || /\.(pem|p12|pfx|key|keystore|jks)$/i.test(base);
}

/** True when a path or glob targets known secret files, cloud/CLI credentials, or harness audit/state. */
export function isSecretPath(raw) {
  const cleaned = String(raw ?? "").trim().replace(/^["']|["']$/g, "");
  if (!cleaned || cleaned.startsWith("-")) return false;
  if (isSecretName(cleaned)) return true;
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
    if (k.toLowerCase() === "pattern" && name !== "Glob" && name !== "find_by_name" && typeof v === "string" && !/[/*\\]/.test(v)) continue;
    for (const item of typeof v === "string" ? [v] : Array.isArray(v) ? v : []) {
      if (typeof item === "string" && item.length > 0 && item.length < 1024) candidates.push(item);
    }
  }
  return candidates;
}

// --- 3. Quote-Aware Shell Tokenizer & Recursive Unwrapper -------------------

function consumeQuoteOrEscape(str, i, q) {
  const c = str[i];
  if (q.ansiC) { if (c === "\\" && i + 1 < str.length) return 2; if (c === "'") q.ansiC = false; return 1; }
  if (q.single) { if (c === "'") q.single = false; return 1; }
  if (c === "\\" && i + 1 < str.length) return 2;
  if (q.double) { if (c === '"') { q.double = false; return 1; } return 0; }
  if (c === "$" && str[i + 1] === "'") { q.ansiC = true; return 2; }
  if (c === "'") { q.single = true; return 1; }
  if (c === '"') { q.double = true; return 1; }
  return 0;
}

function assignHeredocOwners(kept, lineHeredocs) {
  const listRanges = [];
  splitTopLevel(kept, "list", listRanges);
  for (const hd of lineHeredocs) {
    const lr = listRanges.find(([s, e]) => hd.keptPos >= s && hd.keptPos <= e) ?? [0, kept.length];
    const rawPipe = kept.slice(lr[0], lr[1]), pipeRanges = [];
    hd.pipeText = rawPipe.trim();
    splitTopLevel(rawPipe, "pipe", pipeRanges);
    const sr = pipeRanges.find(([s, e]) => hd.keptPos - lr[0] >= s && hd.keptPos - lr[0] <= e);
    hd.stageText = sr ? rawPipe.slice(sr[0], sr[1]).trim() : hd.pipeText;
  }
}

/** Strip terminated unquoted heredoc bodies (`<< EOF ... EOF`) tracking quotes across lines, optionally recording bodies. */
export function stripHeredocs(command, heredocsOut = null) {
  const lines = String(command ?? "").split(/\r?\n/), out = [], pending = [], q = { single: false, double: false, ansiC: false };
  let heldBody = [];
  for (const line of lines) {
    if (pending.length > 0) {
      heldBody.push(line);
      const cur = pending[0];
      if ((cur.stripTabs ? line.replace(/^\t+/, "") : line) === cur.tag) {
        if (heredocsOut) heredocsOut.push({ tag: cur.tag, quoted: cur.quoted, body: cur.bodyLines.join("\n"), pipeText: cur.pipeText, stageText: cur.stageText });
        pending.shift();
        if (pending.length === 0) heldBody = [];
      } else cur.bodyLines.push(line);
      continue;
    }
    let kept = "";
    const lineHeredocs = [];
    for (let i = 0; i < line.length; i++) {
      const step = consumeQuoteOrEscape(line, i, q);
      if (step > 0) { kept += line.slice(i, i + step); i += step - 1; continue; }
      if (!q.double && line[i] === "#") { kept += line.slice(i); break; }
      if (!q.double && line[i] === "<" && line[i + 1] === "<" && line[i + 2] !== "<") {
        const m = /^<<(-?)\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\2/.exec(line.slice(i));
        if (m) { const hd = { tag: m[3], stripTabs: m[1] === "-", quoted: Boolean(m[2]), bodyLines: [], keptPos: kept.length, pipeText: "", stageText: "" }; pending.push(hd); lineHeredocs.push(hd); i += m[0].length - 1; continue; }
      }
      kept += line[i];
    }
    if (heredocsOut && lineHeredocs.length > 0) assignHeredocOwners(kept, lineHeredocs);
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
        const s = consumeQuoteOrEscape(str, j, iq);
        if (s > 0) { j += s - 1; continue; }
        if (!iq.double) { if (str[j] === "(") depth++; else if (str[j] === ")") depth--; }
      }
      if (depth === 0) { const inner = str.slice(i + 2, j - 1).trim(); if (inner) results.push(inner); }
    }
  }
  return results;
}

function extractBackticks(text) {
  const results = [], str = String(text ?? ""), q = { single: false, double: false, ansiC: false };
  for (let i = 0; i < str.length; i++) {
    const step = consumeQuoteOrEscape(str, i, q);
    if (step > 0) { i += step - 1; continue; }
    if (str[i] !== "`") continue;
    let j = i + 1, buf = "";
    for (; j < str.length; j++) {
      if (str[j] === "\\" && j + 1 < str.length) { buf += (str[j + 1] === "`" || str[j + 1] === "\\" || str[j + 1] === "$") ? str[++j] : str[j]; continue; }
      if (str[j] === "`") break;
      buf += str[j];
    }
    if (j < str.length && buf.trim()) results.push(buf.trim());
    i = j;
  }
  return results;
}

const PIPE_CODEC_BINS = new Set(["base64", "xxd", "openssl", "rev", "gzip"]), NET_FETCH_BINS = new Set(["curl", "wget"]);
const SHELL_BINS = new Set(["sh", "bash", "zsh", "dash", "ksh"]), ENV_DECL_BINS = new Set(["export", "local", "declare", "readonly", "typeset"]);
const PIPE_INTERPRETER_BINS = new Set([...SHELL_BINS, "python", "python3", "node", "perl", "ruby", "eval"]);
const JS_EVAL_BINS = new Set(["node", "nodejs", "bun", "deno", "perl", "ruby", "tsx"]);
const SCRIPT_INTERPRETER_BINS = new Set([...SHELL_BINS, "python", "python3", ...JS_EVAL_BINS, "pwsh", "powershell"]);
const WRAPPER_BINS = new Set(["sudo", "command", "env", "nohup", "time", "exec", "nice"]);
const WRAPPER_VALUE_FLAGS = new Set(["sudo:-u", "sudo:-g", "env:-u", "env:-C", "nice:-n", "exec:-a"]);
const DANGEROUS_ENV_VARS = new Set(["HARNESS_FORCE_USERSPACE_SANDBOX", "NODE_OPTIONS", "BASH_ENV", "ENV", "PYTHONPATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "GIT_SSH_COMMAND", "GIT_ASKPASS"]);
const TRUSTED_REPO_SCRIPTS = new Set(["scripts/rules-check.ts", "scripts/floor-guard.mjs", "scripts/harness-metrics.mjs", "scripts/session-compact.mjs", "scripts/ab-benchmark.mjs", "scripts/link-agent-skills.mjs", "scripts/install-global-harness.mjs", "scripts/sandbox-run.mjs", "harness/global/critic-gate.mjs"]);
const SAFE_RUNTIME_VARS = new Set(["HOME", "PWD", "TMPDIR"]), XARGS_VALUE_FLAGS = new Set(["-I", "-i", "-n", "-P", "-L", "-l", "-d", "-E", "-s", "-a"]), COPY_VALUE_FLAGS = new Set(["-t", "--target-directory", "-S", "--suffix"]);
const READER_MUTATOR_BINS = new Set(["cat", "head", "tail", "less", "more", "sed", "awk", "cut", "dd", "base64", "xxd", "od", "strings", "curl", "wget", "gc", "get-content", "bat", "tac", "nl", "fold", "rev", "cp", "mv", "rm", "unlink", "shred", "truncate", "install", "ln", "tee", "chmod", "chown", "touch", "mkdir", "rmdir", "remove-item", "ri", "del", "rd", "tar", "unzip", "zip"]);
const GIT_FLAGS = {
  global: new Set(["-c", "-C", "--git-dir", "--work-tree", "--namespace", "--exec-path"]),
  commit: new Set(["-m", "-F", "-C", "-c", "-t", "--message", "--file", "--reuse-message", "--reedit-message", "--template", "--author", "--date", "--cleanup", "--fixup", "--squash", "--pathspec-from-file"]),
  checkout: new Set(["-U", "--unified", "--conflict", "--recurse-submodules", "--pathspec-from-file"]),
  switch: new Set(["--conflict", "--recurse-submodules"]),
};

function splitTopLevel(text, mode = "all", rangesOut = null) {
  const str = String(text ?? ""), parts = [], q = { single: false, double: false, ansiC: false };
  let start = 0, parenDepth = 0, braceDepth = 0;
  const splitList = mode !== "pipe", splitPipe = mode !== "list";
  const pushSlice = (end) => { const seg = str.slice(start, end).trim(); if (seg) { parts.push(seg); if (rangesOut) rangesOut.push([start, end]); } };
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
    if (sepWidth > 0) { pushSlice(i); i += sepWidth - 1; start = i + 1; }
  }
  pushSlice(str.length);
  return parts;
}

/** Splits a shell string by top-level `;`, `\n`, `&`, `&&`, `||`, `|` outside quotes and compound groups. */
export const splitShellPipeline = (text) => splitTopLevel(text, "all");

const ANSI_ESC = { n: "\n", t: "\t", r: "\r" };

/** Tokenizes a shell segment into unquoted words, decoding ANSI-C `$'...'` escapes and substituting `envMap`. */
export function tokenizeShellArgs(segment, envMap = null, unresolvedOut = null, envUnresolved = null) {
  const str = String(segment ?? ""), tokens = [];
  let cur = "", hasToken = false, inSingle = false, inDouble = false, curUnresolved = new Set();
  const flush = () => { if (!hasToken) return; tokens.push(cur); if (unresolvedOut) unresolvedOut.push(curUnresolved); cur = ""; curUnresolved = new Set(); hasToken = false; };
  const consumeVarAt = (idx) => {
    if (str[idx] !== "$") return 0;
    const m = /^\{([A-Za-z_][A-Za-z0-9_]*)([^}]*)\}|^([A-Za-z_][A-Za-z0-9_]*)/.exec(str.slice(idx + 1));
    if (!m) return 0;
    const name = m[1] || m[3], mod = m[2] ?? "";
    if (envMap?.has(name) && (!mod || (/^:?[-=]/.test(mod) && Boolean(envMap.get(name))))) {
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
          if (ANSI_ESC[esc]) cur += ANSI_ESC[esc];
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
      const extra = c === ">" && (str[i + 1] === ">" || str[i + 1] === "|") ? str[++i] : "";
      if (hasToken && /^[012&]$/.test(cur)) { cur += c + extra; flush(); }
      else { flush(); tokens.push(c + extra); if (unresolvedOut) unresolvedOut.push(new Set()); }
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
  const opener = part[0], closer = opener === "(" ? ")" : opener === "{" && /^\{\s/.test(part) ? "}" : null;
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
      const a = args[i], att = /^-[a-zA-Z]*c(.+)$/.exec(a);
      if (/^-[a-zA-Z]*c$/.test(a)) { const cmdArg = args[i + 1] === "--" ? args[i + 2] : args[i + 1]; if (cmdArg) nested.push(cmdArg); break; }
      if (att) { nested.push(att[1]); break; }
    }
  } else if (bin === "eval" && args.length > 0) nested.push(args.join(" "));
  else if (bin === "xargs" && args.length > 0) {
    let i = 0;
    while (i < args.length && args[i].startsWith("-")) i += XARGS_VALUE_FLAGS.has(args[i]) ? 2 : 1;
    if (i < args.length) nested.push(args.slice(i).join(" "));
  } else if (bin === "find") {
    const ex = args.findIndex((a) => a === "-exec" || a === "-execdir");
    if (ex !== -1) {
      const end = args.findIndex((a, idx) => idx > ex && (a === ";" || a === "+"));
      const slice = args.slice(ex + 1, end === -1 ? undefined : end);
      if (slice.length > 0) nested.push(slice.join(" "));
    }
  }
  return nested;
}

function recordLocalEnv(tokens, { bin, args, argOffset }, unresolvedList, envMap, envUnresolved) {
  const setVar = (tok, tokIdx) => {
    const m = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(tok);
    if (!m) return;
    envMap.set(m[1], m[2]);
    const u = unresolvedList?.[tokIdx];
    if (u?.size > 0) envUnresolved.set(m[1], new Set(u)); else envUnresolved.delete(m[1]);
  };
  if (!bin) tokens.forEach((tok, idx) => setVar(tok, idx));
  else if (ENV_DECL_BINS.has(bin)) args.forEach((a, i) => { if (!a.startsWith("-")) setVar(a, argOffset + i); });
  else if (bin === "unset") args.forEach((a) => { if (!a.startsWith("-")) { envMap.delete(a); envUnresolved.delete(a); } });
  else if (SHELL_BINS.has(bin) || bin === "eval" || bin === "env") for (let i = 0; i < argOffset - 1; i++) setVar(tokens[i], i);
}

function visitCommand(command, { envMap = null, envUnresolved = null, onPipeline = null, onPart = null, onHeredoc = null } = {}) {
  const visiting = new Set();
  let count = 0, stopped = null;
  function walkUnit(unit) {
    if (!unit || stopped !== null || visiting.has(unit) || count >= 150) return;
    visiting.add(unit);
    try {
      const heredocs = onHeredoc ? [] : null;
      const clean = unit.includes("<<") ? stripHeredocs(unit, heredocs) : unit;
      for (const pipeline of splitTopLevel(clean, "list")) {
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
          let skipChildren = false;
          if (onPart) {
            const res = onPart({ part, tokens, unwrapped, unresolvedList });
            if (res?.stopSubtree) skipChildren = true;
            else if (res?.result !== undefined && res?.result !== null) { stopped = res.result; return; }
          }
          if (!skipChildren) for (const child of extractNestedCommands(unwrapped)) walkUnit(child);
        }
      }
      if (stopped === null && heredocs?.length) {
        const binsOf = (txt) => segments(txt).map((s) => unwrapCommandTokens(tokenizeShellArgs(s, envMap)).bin).filter(Boolean);
        for (const hd of heredocs) {
          if (stopped !== null) return;
          const hit = onHeredoc(hd, { stageBins: binsOf(hd.stageText), pipeBins: splitTopLevel(hd.pipeText, "pipe").flatMap(binsOf), walk: walkUnit });
          if (hit) { stopped = hit; return; }
        }
      }
    } finally { visiting.delete(unit); }
  }
  walkUnit(command);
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

const normalizeRelative = (raw) => { const s = String(raw ?? "").replace(/\\/g, "/"); return s === "/" ? "/" : s.replace(/\/+$/, ""); };
const GIT_INTERNAL_RE = /^\.git\/(?:hooks(?:\/.*)?|config|info(?:\/.*)?)$/i;

function resolveRelToken(token, root = null) {
  const raw = String(token ?? "").trim();
  if (!raw || raw.startsWith("-") || raw.includes("*")) return null;
  const norm = raw.replace(/\\/g, "/");
  if (root) return path.relative(root, path.resolve(root, norm)).split(path.sep).join("/");
  return path.posix.isAbsolute(norm) ? null : path.posix.normalize(norm).replace(/^\.\//, "").replace(/\/+$/, "");
}

function isProtectedGitPath(token, root = null) {
  const rel = resolveRelToken(token, root);
  if (rel && GIT_INTERNAL_RE.test(rel.replace(/\/+$/, ""))) return rel.replace(/\/+$/, "");
  const raw = String(token ?? "").trim();
  if (!raw || raw.startsWith("-") || raw.includes("*")) return null;
  const m = /(?:^|\/)(\.git\/(?:hooks(?:\/.*)?|config|info(?:\/.*)?))$/i.exec(raw.replace(/\\/g, "/").replace(/\/+$/, ""));
  return m ? m[1] : null;
}

const matchesProtectedPath = (token, target, root = null) => {
  const rel = resolveRelToken(token, root);
  return rel ? rel.replace(/\/+$/, "").toLowerCase() === target.toLowerCase() : false;
};
const findProtectedHit = (tok, protectedList, root) => protectedList.find((t) => matchesProtectedPath(tok, t, root)) ?? null;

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
  const dd = args.indexOf("--"), pre = dd === -1 ? args : args.slice(0, dd);
  if (SHELL_BINS.has(bin) || bin === "python" || bin === "python3") return pre.some((a) => !a.startsWith("--") && /^-[a-zA-Z]*c/.test(a));
  if (JS_EVAL_BINS.has(bin)) return pre.some((a) => (!a.startsWith("--") && /^-[a-zA-Z]*[epE]/.test(a)) || a === "--eval" || a.startsWith("--eval=") || a === "--print" || a === "eval");
  return false;
}

function checkProtectedMutation(tokens, unwrapped, protectedList, root) {
  const hitOf = (tok) => findProtectedHit(tok, protectedList, root) || isProtectedGitPath(tok, root);
  const firstPosHit = (arr, skip = null) => {
    for (let i = 0; i < arr.length; i++) { if (skip && arr[i] === skip) { i++; continue; } if (!arr[i].startsWith("-")) { const h = hitOf(arr[i]); if (h) return h; } }
    return null;
  };
  for (let i = 0; i < tokens.length - 1; i++) if (/^(?:[012&]?>(?:>|\|)?)$/.test(tokens[i])) { const h = hitOf(tokens[i + 1]); if (h) return h; }
  const { bin, args } = unwrapped;
  if (!bin) return null;
  if (bin === "tee" || bin === "chmod" || bin === "chown" || bin === "touch") return firstPosHit(args);
  if (bin === "dd") return args.filter((a) => a.startsWith("of=")).map((a) => hitOf(a.slice(3))).find(Boolean) ?? null;
  const joinedHit = (dir, srcs) => { const d = normalizeRelative(dir); return srcs.map((s) => hitOf(d === "." ? baseBin(s) : `${d}/${baseBin(s)}`)).find(Boolean) ?? null; };
  if (bin === "cp" || bin === "install" || bin === "ln" || bin === "mv") {
    const { targetDir, positional } = parseCopyTargets(args);
    if (bin === "mv") { const h = positional.map(hitOf).find(Boolean); if (h) return h; }
    if (targetDir) return hitOf(targetDir) || joinedHit(targetDir, positional);
    if (positional.length >= 2) { const dst = positional[positional.length - 1]; return (bin === "mv" ? null : hitOf(dst)) || joinedHit(dst, positional.slice(0, -1)); }
    return bin === "ln" && positional.length === 1 ? hitOf(baseBin(positional[0])) : null;
  }
  if (bin === "rm" || bin === "unlink" || bin === "shred" || bin === "truncate") {
    return firstPosHit(args, bin === "truncate" ? "-s" : null) || (bin === "truncate" ? firstPosHit(args, "--size") : null);
  }
  if ((bin === "sed" || bin === "perl") && args.some((a) => a === "-i" || /^-[a-z]*i/.test(a) || a.startsWith("--in-place"))) return firstPosHit(args);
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
  ["reset", (r) => r.includes("--hard"), "`git reset --hard` discards uncommitted work irreversibly"],
  ["merge", (r) => r.includes("--no-verify"), "`git merge --no-verify` bypasses verification hooks"],
  ["clean", (r) => r.some((w) => /^-[a-z]*f/.test(w) || w === "--force"), "`git clean -f` deletes untracked files irreversibly"],
  ["stash", (r) => r.some((w) => w === "drop" || w === "clear"), "`git stash drop/clear` permanently discards stashed changes"],
  ["add", (r) => r.some((w) => /^-[a-z]*a/.test(w) || w === "--all" || isTreeWildcard(w)), "`git add .` / `-A` stages secrets and stray files; stage files by name"],
];

function checkGitCommand(parsedGit, protectedList, root) {
  for (const kv of parsedGit.overrides) {
    const eq = kv.indexOf("=");
    if (eq !== -1 && kv.slice(0, eq).trim().toLowerCase() === "core.hookspath" && kv.slice(eq + 1).trim() !== ".githooks") {
      return "overriding `core.hooksPath` via `git -c` disables pre-commit enforcement";
    }
  }
  const git = parsedGit.args;
  if (git.length === 0) return null;
  const sub = git[0]?.toLowerCase(), rest = git.slice(1), restLower = rest.map((w) => w.toLowerCase());
  for (const [name, pred, msg] of GIT_SIMPLE_RULES) if (sub === name && pred(restLower)) return msg;
  if (sub === "push") {
    if (restLower.includes("--no-verify")) return "`--no-verify` bypasses verification hooks";
    if (restLower.some((w) => /^-[a-z]*f/.test(w) || w.startsWith("--force") || /^\+[^+]/.test(w))) return "a force-push rewrites shared history";
  }
  if (sub === "commit") {
    for (let i = 0; i < rest.length && rest[i] !== "--"; i++) {
      const a = rest[i];
      if (GIT_FLAGS.commit.has(a)) { i++; continue; }
      if (a === "--no-verify") return "`git commit --no-verify` / `-n` bypasses `.githooks/pre-commit` (`rules:check` + `Floor Guard`)";
      if (/^-[a-zA-Z0-9]+$/.test(a)) for (const ch of a.slice(1)) { if ("mFCct".includes(ch)) break; if (ch === "n") return "`git commit --no-verify` / `-n` bypasses `.githooks/pre-commit` (`rules:check` + `Floor Guard`)"; }
    }
  }
  if (sub === "branch" && (rest.includes("-D") || restLower.some((w) => /^-[a-z]*d[a-z]*f|^-[a-z]*f[a-z]*d/.test(w)) || (restLower.some((w) => w === "-d" || w === "--delete") && restLower.some((w) => w === "-f" || w === "--force")))) {
    return "`git branch -D` deletes an unmerged branch";
  }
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
  const eq = tok.indexOf("="), at = tok.indexOf("@");
  const rhs = tok.startsWith("-") ? (eq !== -1 ? tok.slice(eq + 1) : at !== -1 ? tok.slice(at + 1) : "") : (eq !== -1 ? tok.slice(eq + 1) : tok);
  return rhs ? isSecretPath(rhs.startsWith("@") ? rhs.slice(1) : rhs) : false;
}

function checkDangerousEnv(tokens, { bin, args, argOffset }) {
  const list = [...tokens.slice(0, bin ? argOffset - 1 : tokens.length), ...(ENV_DECL_BINS.has(bin) ? args.filter((a) => !a.startsWith("-")) : [])];
  for (const tok of list) { const m = /^([A-Za-z_][A-Za-z0-9_]*)=/.exec(tok); if (m && DANGEROUS_ENV_VARS.has(m[1])) return `setting \`${m[1]}\` bypasses sandbox or preloads untrusted code`; }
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
  const quoted = [...code.matchAll(/(['"`])((?:\\.|(?!\1)[^\\\r\n]){1,256})\1/g)].map((m) => m[2]);
  if (quoted.some(isSecretPath)) return SECRET_READ;
  if (/\b(writeFileSync|writeFile|appendFileSync|truncateSync|open(?=\s*\()|unlinkSync|rmSync|renameSync|copyFileSync|remove|unlink|replace|rename|rmtree|write_text|write_bytes)\b/.test(code)) {
    const hit = protectedList.find((t) => new RegExp(`["'\`](\\./)?${t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}["'\`]`, "i").test(code));
    if (hit) return `${hit} is protected (docs/PROTECTED.txt) and modifying it from the shell bypasses the DECISIONS guard; edit it with the file editor after writing a DECISIONS entry`;
    const gitHit = quoted.map((q) => isProtectedGitPath(q, root)).find(Boolean);
    if (gitHit) return `${gitHit} is protected (.git internals cannot be modified from the shell)`;
  }
  return null;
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
    envMap, envUnresolved,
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
      const envWhy = checkDangerousEnv(tokens, unwrapped);
      if (envWhy) return { result: envWhy };
      const protHit = checkProtectedMutation(tokens, unwrapped, protectedList, root);
      if (protHit) return { result: `${protHit} is protected (docs/PROTECTED.txt) and modifying it from the shell bypasses the DECISIONS guard; edit it with the file editor after writing a DECISIONS entry` };
      const git = normalizeGitSubcommand(unwrapped);
      if (git) { const gitWhy = checkGitCommand(git, protectedList, root); if (gitWhy) return { result: gitWhy }; }
      const { bin, args } = unwrapped;
      const earlyWhy = checkSandboxRunnerFlags(bin, args, options.protectedPaths ?? [], root) || checkRmCommand(bin, args) || (bin === "find" ? checkFindDelete(args) : null);
      if (earlyWhy) return { result: earlyWhy };
      if (extractNestedCommands(unwrapped).length === 0 && !SQL_NON_EXEC_BINS.has(bin) &&
          /prisma migrate reset|prisma db push .*--(force-reset|accept-data-loss)|drop\s+(?:table|database|schema)\b|truncate\s+table\b|delete\s+from\s+[a-z_"']+\s*(?:;|$)/i.test(part)) {
        return { result: "a destructive database reset, drop, or unbounded delete" };
      }
      if ((bin === "docker" || bin === "docker-compose") && /docker(-compose| compose) down\b.*(\s-v\b|--volumes)|docker volume (rm|prune)|docker system prune/.test(part.toLowerCase())) {
        return { result: "removing Docker volumes destroys stored data" };
      }
      for (let i = 0; i < tokens.length - 1; i++) if (tokens[i] === "<" && isSecretPath(tokens[i + 1])) return { result: SECRET_READ };
      const sbxIdx = isSandboxInvocation(bin, args, root) ? findSandboxScriptIndex(bin, args) : -1;
      if (bin && !SECRET_PRINT_SAFE_BINS.has(bin) && args.some((a, i) => i !== sbxIdx && isSecretArg(a))) return { result: SECRET_READ };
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
 * File-write perimeter guard shared by project `guard-docs` and global `guard-write` hooks.
 * Allows Antigravity brain artifacts inside `~/.gemini/antigravity/brain/` (excluding secrets) and
 * blocks out-of-workspace writes, `.git` hooks/config/info, secret files, and unapproved `PROTECTED.txt` edits.
 */
export function writeRefusalFor(target, root, { hasDecision = false } = {}) {
  if (!target) return null;
  const baseRoot = root ? path.resolve(root) : process.cwd(), absTarget = path.resolve(baseRoot, String(target).replace(/\\/g, "/"));
  const brainRelRaw = path.relative(path.resolve(os.homedir(), ".gemini", "antigravity", "brain"), absTarget);
  const brainRel = brainRelRaw.split(path.sep).join("/");
  if (brainRel && !brainRel.startsWith("..") && !path.isAbsolute(brainRelRaw) && !path.posix.isAbsolute(brainRel) && !isSecretPath(absTarget)) return null;
  const relRaw = path.relative(baseRoot, absTarget), rel = relRaw.split(path.sep).join("/");
  if (rel.startsWith("..") || path.isAbsolute(relRaw) || path.posix.isAbsolute(rel)) return `Blocked: ${target} is outside the workspace root (${baseRoot}); modifying host or global harness files is refused.`;
  if (GIT_INTERNAL_RE.test(rel)) return `Blocked: modifying ${rel} is refused (git hooks and config are protected).`;
  if (isSecretPath(absTarget) || isSecretPath(rel)) return `Blocked: ${rel} is a secret/credential file; writing live secret files is refused (\`.env.example\` is allowed).`;
  if (rel.toLowerCase() !== "docs/decisions.md" && loadProtectedPaths(baseRoot).some((p) => p.toLowerCase() === rel.toLowerCase())) {
    if (!(typeof hasDecision === "function" ? hasDecision() : hasDecision)) return `Blocked: ${rel} is protected (docs/PROTECTED.txt) and docs/DECISIONS.md has no pending entry.`;
  }
  return null;
}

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
  const dd = args.indexOf("--"), pre = dd === -1 ? args : args.slice(0, dd);
  const isNode = bin === "node" || bin === "nodejs", hasNodeTest = isNode && pre.includes("--test");
  const baseRoot = root ? path.resolve(root) : process.cwd(), positionals = [];
  for (let i = (bin === "deno" || bin === "bun") && args[0] === "run" ? 1 : 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") { if (hasNodeTest) { positionals.push(...args.slice(i + 1).filter((x) => x !== "-")); break; } const n = args[i + 1]; return n && n !== "-" ? n : null; }
    if (a === "--version" || a === "-V" || a === "--help" || a === "-h" || (isNode && (a === "-v" || a === "--check"))) return null;
    if (isNode && a === "--test") continue;
    if ((bin === "deno" || bin === "bun") && i === 0 && a === "test") return null;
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
  return eq(abs, path.resolve(baseRoot, "scripts", "sandbox-run.mjs")) || eq(abs, path.resolve(harnessHome(), "sandbox-run.mjs"));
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
      if (hasProcSub(part)) return { result: wrap("process substitution requires OS sandbox confinement", argOffset) };
      if ((bin === "source" || bin === ".") && args[0] && !TRUSTED_REPO_SCRIPTS.has(normalizeRepoScriptPath(args[0], root))) return { result: wrap(`sourcing '${args[0]}' requires OS sandbox confinement`, argOffset) };
      if (hasPreloadFlag(bin, args)) return { result: wrap(`preload flag on '${bin}' requires OS sandbox confinement`, argOffset) };
      if (SCRIPT_INTERPRETER_BINS.has(bin) && tokens.some((t, i) => /^0?<$/.test(t) && tokens[i + 1] !== "/dev/null")) return { result: wrap(`interpreter stdin redirection to '${bin}' requires OS sandbox confinement`, argOffset) };
      if (bin === "eval" || isInlineEvalCommand(bin, args)) {
        const dyn = (bin === "eval" || SHELL_BINS.has(bin)) ? /\$\(|`|[<>]\(/.test(part) : extractBalancedSubshells(part).length > 0 || extractBackticks(part).length > 0 || INLINE_RUNTIME_RE.test(args.join(" "));
        if (dyn || args.some((_, i) => Boolean(firstBadVar(unresolvedList?.[argOffset + i])))) return { result: wrap(`dynamic '${bin}' evaluation requires OS sandbox confinement`, argOffset) };
      }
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

// --- 5. Workspace Key, Seen Tracker & Handoff -------------------------------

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
