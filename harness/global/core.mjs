// Unified Systems Core of the Universal OO-Harness.
// Shared between the global layer (~/.agent-harness/) and project hooks (.claude/hooks/*.mjs):
//   1. Atomic JSON persistence (temp-file + fsync + POSIX renameat) for lock-free subagent safety.
//   2. Quote-aware recursive shell command analyzer (heredoc stripping, balanced $(...), backticks,
//      bash -c / eval / xargs / find -exec unwrapping, command wrappers, and git flag normalization).
//   3. Secret-file & protected-document mutation enforcement.
import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import {
  closeSync,
  constants as fsConstants,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const HOME = process.env.AGENT_HARNESS_HOME || path.join(os.homedir(), ".agent-harness");
const STATE = path.join(HOME, "state");

export const REFUSAL_TAIL = "Do not ask the owner to run it by hand; say that it was refused and why, and change approach.";
export const reasonFor = (why) => `Refused by the harness: ${why}. ${REFUSAL_TAIL}`;
export const SECRET_READ = "that file holds secrets (.env, private key, credentials); ask the owner for the specific non-secret configuration instead";

// --- 1. Atomic JSON Persistence ---------------------------------------------

/**
 * Atomically writes JSON to `filePath` via a sibling temporary file, fsync, and POSIX rename.
 * Prevents partial-read JSON corruption and interleaving across concurrent subagents.
 */
export function writeAtomicJson(filePath, data) {
  const dir = path.dirname(filePath);
  mkdirSync(dir, { recursive: true });
  const suffix = `${process.pid}.${Date.now()}.${randomBytes(4).toString("hex")}.tmp`;
  const tmpPath = path.join(dir, `.${path.basename(filePath)}.${suffix}`);
  let fd = null;
  try {
    const payload = JSON.stringify(data) + "\n";
    fd = openSync(tmpPath, "w", 0o600);
    writeSync(fd, payload, 0, "utf8");
    fsyncSync(fd);
    closeSync(fd);
    fd = null;
    renameSync(tmpPath, filePath);
  } catch (err) {
    if (fd !== null) {
      try { closeSync(fd); } catch {}
    }
    try {
      if (existsSync(tmpPath)) unlinkSync(tmpPath);
    } catch {}
    throw err;
  }
}

export function readJsonSafe(filePath, fallback = {}) {
  try {
    return JSON.parse(readFileSync(filePath, "utf8"));
  } catch {
    return fallback;
  }
}

const WAIT_SAB = new Int32Array(new SharedArrayBuffer(4));
const sleepMs = (ms) => {
  try { Atomics.wait(WAIT_SAB, 0, 0, ms); } catch {}
};

function acquireLock(lockPath, timeoutMs = 500, staleMs = 5000) {
  try {
    mkdirSync(path.dirname(lockPath), { recursive: true });
  } catch {
    return null;
  }
  const token = `${process.pid}:${Date.now()}:${randomBytes(6).toString("hex")}`;
  const deadline = Date.now() + timeoutMs;
  while (true) {
    try {
      const fd = openSync(lockPath, fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY, 0o600);
      try {
        writeSync(fd, `${token}\n`, 0, "utf8");
      } finally {
        try { closeSync(fd); } catch {}
      }
      return token;
    } catch (err) {
      if (err?.code !== "EEXIST") return null;
      try {
        if (Date.now() - statSync(lockPath).mtimeMs > staleMs) {
          // Atomic rename-claim before unlink avoids deleting another waiter's newly created lock.
          const claimPath = `${lockPath}.stale.${process.pid}.${randomBytes(4).toString("hex")}`;
          renameSync(lockPath, claimPath);
          try { unlinkSync(claimPath); } catch {}
          continue;
        }
      } catch {
        /* Lock disappeared or stat/rename raced; fall through to deadline & backoff */
      }
      if (Date.now() >= deadline) return null;
      sleepMs(4);
    }
  }
}

export function updateJsonState(filePath, mutator, fallback = {}) {
  const lockPath = `${filePath}.lock`;
  const lockToken = acquireLock(lockPath);
  try {
    const current = readJsonSafe(filePath, fallback);
    const next = mutator(current);
    try {
      writeAtomicJson(filePath, next);
    } catch {
      /* non-fatal best-effort state write */
    }
    return next;
  } finally {
    if (lockToken) {
      try {
        if (readFileSync(lockPath, "utf8").trim() === lockToken) unlinkSync(lockPath);
      } catch {}
    }
  }
}

/** Reads non-comment repository-relative paths listed in `docs/PROTECTED.txt`. */
export function loadProtectedPaths(root) {
  try {
    return readFileSync(path.join(root, "docs", "PROTECTED.txt"), "utf8")
      .split(/\r?\n/)
      .map((line) => line.replace(/#.*/, "").trim())
      .filter(Boolean);
  } catch {
    return [];
  }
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
  const name = String(toolName ?? "");
  const candidates = [];
  for (const [k, v] of Object.entries(input ?? {})) {
    if (k === "Query" || k === "query") continue;
    if (
      k.toLowerCase() === "pattern" &&
      name !== "Glob" &&
      name !== "find_by_name" &&
      typeof v === "string" &&
      !v.includes("/") &&
      !v.includes("*")
    ) {
      continue;
    }
    if (typeof v === "string" && v.length > 0 && v.length < 1024) candidates.push(v);
    else if (Array.isArray(v)) {
      for (const item of v) {
        if (typeof item === "string" && item.length > 0 && item.length < 1024) candidates.push(item);
      }
    }
  }
  return candidates;
}

// --- 3. Quote-Aware Shell Tokenizer & Recursive Unwrapper -------------------

/**
 * Advances quote/escape state across shell scanners (`single`, `double`, `ansiC` `$'...'`).
 * Returns chars consumed (`> 0`) if `str[i]` is quote syntax, an escape, or inactive single-quoted
 * text; returns `0` when the caller should inspect `str[i]` (unquoted or inside double quotes).
 */
function consumeQuoteOrEscape(str, i, q) {
  const c = str[i];
  if (q.ansiC) {
    if (c === "\\" && i + 1 < str.length) return 2;
    if (c === "'") q.ansiC = false;
    return 1;
  }
  if (q.single) {
    if (c === "'") q.single = false;
    return 1;
  }
  if (c === "\\" && i + 1 < str.length) return 2;
  if (q.double) {
    if (c === '"') q.double = false;
    else return 0;
    return 1;
  }
  if (c === "$" && str[i + 1] === "'") { q.ansiC = true; return 2; }
  if (c === "'") { q.single = true; return 1; }
  if (c === '"') { q.double = true; return 1; }
  return 0;
}

/** Strip terminated unquoted heredoc bodies (`<< EOF ... EOF`) tracking quotes across lines. */
export function stripHeredocs(command) {
  const lines = String(command ?? "").split(/\r?\n/);
  const out = [];
  const pending = [];
  let heldBody = [];
  const q = { single: false, double: false, ansiC: false };

  for (const line of lines) {
    if (pending.length > 0) {
      heldBody.push(line);
      const { tag, stripTabs } = pending[0];
      const norm = stripTabs ? line.replace(/^\t+/, "") : line;
      if (norm === tag) {
        pending.shift();
        if (pending.length === 0) heldBody = [];
      }
      continue;
    }

    let kept = "";
    for (let i = 0; i < line.length; i++) {
      const step = consumeQuoteOrEscape(line, i, q);
      if (step > 0) {
        kept += line.slice(i, i + step);
        i += step - 1;
        continue;
      }
      if (!q.double && line[i] === "#") {
        kept += line.slice(i);
        break;
      }
      if (!q.double && line[i] === "<" && line[i + 1] === "<" && line[i + 2] !== "<") {
        const m = /^<<(-?)\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\2/.exec(line.slice(i));
        if (m) {
          pending.push({ tag: m[3], stripTabs: m[1] === "-" });
          i += m[0].length - 1;
          continue;
        }
      }
      kept += line[i];
    }
    out.push(kept);
  }

  // Never drop commands when a delimiter lacks a closing terminator line.
  if (pending.length > 0 && heldBody.length > 0) out.push(...heldBody);
  return out.join("\n");
}

/**
 * Extracts all balanced `$(...)`, `<(...)`, and `>(...)` subshell expressions outside single/`$'...'` quotes.
 */
export function extractBalancedSubshells(text) {
  const results = [];
  const str = String(text ?? "");
  const q = { single: false, double: false, ansiC: false };

  for (let i = 0; i < str.length - 2; i++) {
    const step = consumeQuoteOrEscape(str, i, q);
    if (step > 0) { i += step - 1; continue; }

    if ((str[i] === "$" || (!q.double && (str[i] === "<" || str[i] === ">"))) && str[i + 1] === "(") {
      const iq = { single: false, double: false, ansiC: false };
      let depth = 1;
      let j = i + 2;
      for (; j < str.length && depth > 0; j++) {
        const innerStep = consumeQuoteOrEscape(str, j, iq);
        if (innerStep > 0) { j += innerStep - 1; continue; }
        if (!iq.double) {
          if (str[j] === "(") depth++;
          else if (str[j] === ")") depth--;
        }
      }
      if (depth === 0) {
        const inner = str.slice(i + 2, j - 1).trim();
        if (inner) results.push(inner);
      }
    }
  }
  return results;
}

/** Extracts backtick command substitutions outside single/`$'...'` quotes, unescaping nested `` \\` `` pairs. */
function extractBackticks(text) {
  const results = [];
  const str = String(text ?? "");
  const q = { single: false, double: false, ansiC: false };
  for (let i = 0; i < str.length; i++) {
    const step = consumeQuoteOrEscape(str, i, q);
    if (step > 0) { i += step - 1; continue; }
    if (str[i] !== "`") continue;
    let j = i + 1;
    let buf = "";
    for (; j < str.length; j++) {
      if (str[j] === "\\" && j + 1 < str.length) {
        if (str[j + 1] === "`" || str[j + 1] === "\\" || str[j + 1] === "$") buf += str[++j];
        else buf += str[j];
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

/** Splits a shell string by top-level `;`, `\n`, `&`, `&&`, `||`, `|` outside quotes and compound groups. */
export function splitShellPipeline(text) {
  const str = String(text ?? "");
  const parts = [];
  let start = 0;
  const q = { single: false, double: false, ansiC: false };
  let parenDepth = 0;
  let braceDepth = 0;

  for (let i = 0; i < str.length; i++) {
    const step = consumeQuoteOrEscape(str, i, q);
    if (step > 0) { i += step - 1; continue; }
    if (q.double) continue;

    const c = str[i];
    if (c === "(") { parenDepth++; continue; }
    if (c === ")" && parenDepth > 0) { parenDepth--; continue; }
    if (c === "{" && (i === 0 || /[\s;|&(\n]/.test(str[i - 1])) && /[\s\n]/.test(str[i + 1] ?? "")) {
      braceDepth++;
      continue;
    }
    if (c === "}" && braceDepth > 0 && /[\s;\n]/.test(str[i - 1] ?? "")) {
      braceDepth--;
      continue;
    }
    if (parenDepth > 0 || braceDepth > 0) continue;

    if (c === ";" || c === "\n" || c === "\r") {
      const seg = str.slice(start, i).trim();
      if (seg) parts.push(seg);
      start = i + 1;
    } else if ((c === "&" && str[i + 1] === "&") || (c === "|" && str[i + 1] === "|")) {
      const seg = str.slice(start, i).trim();
      if (seg) parts.push(seg);
      i++;
      start = i + 1;
    } else if ((c === "|" && str[i - 1] !== ">") || (c === "&" && str[i - 1] !== ">" && str[i - 1] !== "<" && str[i + 1] !== ">")) {
      const seg = str.slice(start, i).trim();
      if (seg) parts.push(seg);
      start = i + 1;
    }
  }
  const tail = str.slice(start).trim();
  if (tail) parts.push(tail);
  return parts;
}

/**
 * Tokenizes a shell command segment into unquoted words, collapsing adjacent quotes
 * (e.g., `.e""nv` -> `.env`) and splitting unquoted redirection tokens (`>`, `>>`, `<`).
 */
export function tokenizeShellArgs(segment) {
  const str = String(segment ?? "");
  const tokens = [];
  let cur = "";
  let hasToken = false;
  let inSingle = false;
  let inDouble = false;

  const flush = () => {
    if (hasToken) {
      tokens.push(cur);
      cur = "";
      hasToken = false;
    }
  };

  for (let i = 0; i < str.length; i++) {
    const c = str[i];
    if (inSingle) {
      if (c === "'") inSingle = false;
      else cur += c;
      hasToken = true;
      continue;
    }
    if (inDouble) {
      if (c === "\\" && i + 1 < str.length && /["\\$`\n]/.test(str[i + 1])) {
        cur += str[++i];
      } else if (c === '"') {
        inDouble = false;
      } else {
        cur += c;
      }
      hasToken = true;
      continue;
    }
    if (c === "\\" && i + 1 < str.length) {
      cur += str[++i];
      hasToken = true;
      continue;
    }
    if (c === "$" && str[i + 1] === "'") {
      hasToken = true;
      for (i += 2; i < str.length && str[i] !== "'"; i++) {
        if (str[i] === "\\" && i + 1 < str.length) {
          const esc = str[++i];
          if (esc === "n") cur += "\n";
          else if (esc === "t") cur += "\t";
          else if (esc === "r") cur += "\r";
          else if (esc === "x" && /^[0-9a-fA-F]{2}/.test(str.slice(i + 1, i + 3))) {
            cur += String.fromCharCode(parseInt(str.slice(i + 1, i + 3), 16));
            i += 2;
          } else {
            cur += esc;
          }
        } else {
          cur += str[i];
        }
      }
      continue;
    }
    if (c === "'") { inSingle = true; hasToken = true; continue; }
    if (c === '"') { inDouble = true; hasToken = true; continue; }
    if (/\s/.test(c)) { flush(); continue; }

    // Split unquoted redirection operators (>>, >|, >, <, 1>, 2>, &>) cleanly
    if (c === ">" || c === "<") {
      if (hasToken && /^[012&]$/.test(cur)) {
        cur += c;
        if (c === ">" && (str[i + 1] === ">" || str[i + 1] === "|")) cur += str[++i];
        flush();
      } else {
        flush();
        let op = c;
        if (c === ">" && (str[i + 1] === ">" || str[i + 1] === "|")) op += str[++i];
        tokens.push(op);
      }
      continue;
    }

    cur += c;
    hasToken = true;
  }
  flush();
  return tokens;
}

/** Strips leading env assignments, negation `!`, and wrapper commands (`sudo`, `exec`, `env`, `command`, `nohup`, `time`). */
function unwrapCommandTokens(tokens) {
  let idx = 0;
  let envSplitCmd = null;
  while (idx < tokens.length) {
    const tok = tokens[idx];
    if (tok === "!" || /^[A-Za-z_][A-Za-z0-9_]*=/.test(tok)) {
      idx++;
      continue;
    }
    const base = path.posix.basename(tok.replace(/\\/g, "/")).toLowerCase();
    if (base === "sudo" || base === "command" || base === "env" || base === "nohup" || base === "time" || base === "exec" || base === "nice") {
      idx++;
      while (idx < tokens.length && tokens[idx].startsWith("-")) {
        const fl = tokens[idx];
        if (base === "env" && (fl === "-S" || fl === "--split-string") && tokens[idx + 1]) {
          envSplitCmd = tokens[idx + 1];
          idx += 2;
        } else if (
          (base === "sudo" && (fl === "-u" || fl === "-g")) ||
          (base === "env" && (fl === "-u" || fl === "-C")) ||
          (base === "nice" && fl === "-n") ||
          (base === "exec" && fl === "-a")
        ) {
          idx += 2;
        } else {
          idx++;
        }
      }
      continue;
    }
    break;
  }
  if (idx >= tokens.length) return { bin: "", args: [], all: [], envSplitCmd };
  const bin = path.posix.basename(tokens[idx].replace(/\\/g, "/")).toLowerCase();
  return { bin, args: tokens.slice(idx + 1), all: tokens.slice(idx), envSplitCmd };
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
        return !rest || /^[012&]?[><]/.test(rest) ? part.slice(1, i).trim() : null;
      }
    }
  }
  return null;
}

/**
 * Recursively extracts all executable command segments, including nested `$(...)` subshells,
 * backticks `` `...` ``, process substitutions, and dynamic evaluators (`bash -c`, `eval`, `xargs`, `find -exec`).
 */
export function segments(command) {
  const clean = stripHeredocs(command);
  const queue = [clean];
  const seen = new Set();
  const result = [];

  while (queue.length > 0 && result.length < 150) {
    const current = queue.shift();
    if (!current || seen.has(current)) continue;
    seen.add(current);

    for (const inner of extractBalancedSubshells(current)) queue.push(inner);
    for (const inner of extractBackticks(current)) queue.push(inner);

    for (const part of splitShellPipeline(current)) {
      const compoundInner = extractCompoundBody(part);
      if (compoundInner) queue.push(compoundInner);
      result.push(part);
      const tokens = tokenizeShellArgs(part);
      const { bin, args, envSplitCmd } = unwrapCommandTokens(tokens);
      if (envSplitCmd) queue.push(envSplitCmd);

      if (/^(?:ba|z|da|k)?sh$/.test(bin)) {
        for (let i = 0; i < args.length; i++) {
          const a = args[i];
          if (/^-[a-zA-Z]*c$/.test(a)) {
            let cmdArg = args[i + 1];
            if (cmdArg === "--") cmdArg = args[i + 2];
            if (cmdArg) queue.push(cmdArg);
            break;
          }
          const attached = /^-[a-zA-Z]*c(.+)$/.exec(a);
          if (attached) {
            queue.push(attached[1]);
            break;
          }
        }
      } else if (bin === "eval" && args.length > 0) {
        queue.push(args.join(" "));
      } else if (bin === "xargs" && args.length > 0) {
        let i = 0;
        const VALUE_FLAGS = new Set(["-I", "-i", "-n", "-P", "-L", "-l", "-d", "-E", "-s", "-a"]);
        while (i < args.length && args[i].startsWith("-")) {
          if (VALUE_FLAGS.has(args[i])) i += 2;
          else i++;
        }
        if (i < args.length) queue.push(args.slice(i).join(" "));
      } else if (bin === "find") {
        const exIdx = args.findIndex((a) => a === "-exec" || a === "-execdir");
        if (exIdx !== -1) {
          const endIdx = args.findIndex((a, idx) => idx > exIdx && (a === ";" || a === "+"));
          const slice = args.slice(exIdx + 1, endIdx === -1 ? undefined : endIdx);
          if (slice.length > 0) queue.push(slice.join(" "));
        }
      }
    }
  }
  return result;
}

// --- 4. Protected Path Matching & Git / FS Guard Rules ----------------------

function normalizeRelative(raw) {
  const s = String(raw ?? "").replace(/\\/g, "/");
  return s === "/" ? "/" : s.replace(/\/+$/, "");
}

function matchesProtectedPath(token, target, root = null) {
  const raw = String(token ?? "").trim();
  if (!raw || raw.startsWith("-") || raw.includes("*")) return false;
  const norm = raw.replace(/\\/g, "/");
  const targetLow = target.toLowerCase();
  if (root) {
    const rel = path.relative(root, path.resolve(root, norm)).split(path.sep).join("/");
    return rel.toLowerCase() === targetLow;
  }
  if (path.posix.isAbsolute(norm)) return false;
  const cleanRel = path.posix.normalize(norm).replace(/^\.\//, "").replace(/\/+$/, "");
  return cleanRel.toLowerCase() === targetLow;
}

function parseCopyTargets(args) {
  const VALUE_FLAGS = new Set(["-t", "--target-directory", "-S", "--suffix"]);
  let targetDir = null;
  const positional = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") {
      positional.push(...args.slice(i + 1));
      break;
    }
    if (a.startsWith("--target-directory=")) {
      targetDir = a.slice("--target-directory=".length);
      continue;
    }
    if (a === "-t" || a === "--target-directory") {
      targetDir = args[++i] ?? null;
      continue;
    }
    if (/^-[^-]*t/.test(a)) {
      const tIdx = a.indexOf("t");
      targetDir = tIdx < a.length - 1 ? a.slice(tIdx + 1) : (args[++i] ?? null);
      continue;
    }
    if (VALUE_FLAGS.has(a)) {
      i++;
      continue;
    }
    if (a.startsWith("-")) continue;
    positional.push(a);
  }
  return { targetDir, positional };
}

function checkProtectedMutation(tokens, text, protectedSet, root) {
  if (protectedSet.size === 0) return null;
  const protectedList = [...protectedSet];
  const hitOf = (tok) => protectedList.find((target) => matchesProtectedPath(tok, target, root)) ?? null;

  // 1. Shell output redirections (outside quotes — handled by tokenizeShellArgs)
  for (let i = 0; i < tokens.length - 1; i++) {
    if (/^(?:[012&]?>(?:>|\|)?)$/.test(tokens[i])) {
      const hit = hitOf(tokens[i + 1]);
      if (hit) return hit;
    }
  }

  const { bin, args } = unwrapCommandTokens(tokens);
  if (!bin) return null;

  // 2. tee / dd of=
  if (bin === "tee") {
    for (const a of args) {
      if (!a.startsWith("-")) {
        const hit = hitOf(a);
        if (hit) return hit;
      }
    }
  }
  if (bin === "dd") {
    for (const a of args) {
      if (a.startsWith("of=")) {
        const hit = hitOf(a.slice(3));
        if (hit) return hit;
      }
    }
  }

  const targetJoinedHit = (dir, sources) => {
    const d = normalizeRelative(dir);
    for (const src of sources) {
      const base = path.posix.basename(src.replace(/\\/g, "/"));
      const hit = hitOf(d === "." ? base : `${d}/${base}`);
      if (hit) return hit;
    }
    return null;
  };

  // 3. cp / install / ln: only destination paths count (never block reading source like `cp AGENTS.md /tmp/backup.md`)
  if (bin === "cp" || bin === "install" || bin === "ln") {
    const { targetDir, positional } = parseCopyTargets(args);
    if (targetDir) {
      return hitOf(targetDir) || targetJoinedHit(targetDir, positional);
    }
    if (positional.length >= 2) {
      const dst = positional[positional.length - 1];
      return hitOf(dst) || targetJoinedHit(dst, positional.slice(0, -1));
    }
    if (bin === "ln" && positional.length === 1) {
      return hitOf(path.posix.basename(positional[0].replace(/\\/g, "/")));
    }
    return null;
  }

  // 4. mv: both source (removal) and destination (overwrite / dir join) affect protected paths
  if (bin === "mv") {
    const { targetDir, positional } = parseCopyTargets(args);
    for (const p of positional) {
      const hit = hitOf(p);
      if (hit) return hit;
    }
    if (targetDir) {
      return hitOf(targetDir) || targetJoinedHit(targetDir, positional);
    }
    if (positional.length >= 2) {
      return targetJoinedHit(positional[positional.length - 1], positional.slice(0, -1));
    }
    return null;
  }

  // 5. rm / unlink / shred / truncate / chmod
  if (bin === "rm" || bin === "unlink" || bin === "shred" || bin === "truncate") {
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      if (bin === "truncate" && (a === "-s" || a === "--size")) { i++; continue; }
      if (a.startsWith("-")) continue;
      const hit = hitOf(a);
      if (hit) return hit;
    }
  }

  // 6. sed -i / perl -i
  if (bin === "sed" || bin === "perl") {
    const inPlace = args.some((a) => a === "-i" || /^-[a-z]*i/.test(a) || a.startsWith("--in-place"));
    if (inPlace) {
      for (const a of args) {
        if (a.startsWith("-")) continue;
        const hit = hitOf(a);
        if (hit) return hit;
      }
    }
  }

  // 7. Inline script writers
  const isInlineEval =
    /^(node|python3?|ruby|perl|bun|deno)$/.test(bin) &&
    args.some((a) => /^-(?:e|c)/.test(a) || a === "--eval" || a.startsWith("--eval=") || a === "eval");
  if (isInlineEval) {
    if (
      /\b(writeFileSync|writeFile|appendFileSync|truncateSync|open\s*\(|unlinkSync|rmSync|renameSync|copyFileSync|remove|unlink|replace|rename|rmtree|write_text|write_bytes)\b/.test(
        text
      )
    ) {
      for (const target of protectedList) {
        const escaped = target.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        if (new RegExp(`["'\`](\\./)?${escaped}["'\`]`, "i").test(text)) return target;
      }
    }
  }

  return null;
}

/** Strips global git flags (`-C <dir>`, `-c k=v`, `--no-pager`) while recording `-c` config overrides. */
function normalizeGitSubcommand(tokens) {
  const { bin, args } = unwrapCommandTokens(tokens);
  if (bin !== "git") return null;
  let idx = 0;
  const overrides = [];
  const FLAGS_WITH_VALUE = new Set(["-c", "-C", "--git-dir", "--work-tree", "--namespace", "--exec-path"]);
  while (idx < args.length && args[idx].startsWith("-")) {
    const flag = args[idx];
    if (flag === "-c" && args[idx + 1]) {
      overrides.push(args[idx + 1]);
      idx += 2;
    } else if (flag.startsWith("-c") && flag.length > 2) {
      overrides.push(flag.slice(2));
      idx += 1;
    } else if (!flag.includes("=") && FLAGS_WITH_VALUE.has(flag)) {
      idx += 2;
    } else {
      idx += 1;
    }
  }
  return idx < args.length || overrides.length > 0 ? { args: args.slice(idx), overrides } : null;
}

function checkGitCommand(parsedGit, protectedSet, root) {
  for (const kv of parsedGit.overrides) {
    const eq = kv.indexOf("=");
    if (eq !== -1 && kv.slice(0, eq).trim().toLowerCase() === "core.hookspath") {
      if (kv.slice(eq + 1).trim() !== ".githooks") {
        return "overriding `core.hooksPath` via `git -c` disables pre-commit enforcement";
      }
    }
  }
  const git = parsedGit.args;
  if (git.length === 0) return null;
  const sub = git[0]?.toLowerCase();
  const rest = git.slice(1);
  const restLower = rest.map((w) => w.toLowerCase());
  const isTreeWildcard = (w) => {
    if (w === ":/") return true;
    const c = w.replace(/\\/g, "/").replace(/\/+$/, "");
    return c === "." || c === ".." || c === "*";
  };

  if (sub === "reset" && restLower.includes("--hard")) {
    return "`git reset --hard` discards uncommitted work irreversibly";
  }
  if (sub === "push") {
    if (restLower.includes("--no-verify")) return "`--no-verify` bypasses verification hooks";
    if (restLower.some((w) => /^-[a-z]*f/.test(w) || w.startsWith("--force") || /^\+[^+]/.test(w))) {
      return "a force-push rewrites shared history";
    }
  }
  if (sub === "commit") {
    const VALUE_FLAGS = new Set(["-m", "-F", "-C", "-c", "-t", "--message", "--file", "--reuse-message", "--reedit-message", "--template", "--author", "--date", "--cleanup", "--fixup", "--squash", "--pathspec-from-file"]);
    for (let i = 0; i < rest.length; i++) {
      const a = rest[i];
      if (a === "--") break;
      if (VALUE_FLAGS.has(a)) { i++; continue; }
      if (a === "--no-verify") {
        return "`git commit --no-verify` / `-n` bypasses `.githooks/pre-commit` (`rules:check` + `Floor Guard`)";
      }
      if (/^-[a-zA-Z0-9]+$/.test(a)) {
        for (const ch of a.slice(1)) {
          if ("mFCct".includes(ch)) break; // attached argument (e.g. `-mnew`), not another flag
          if (ch === "n") {
            return "`git commit --no-verify` / `-n` bypasses `.githooks/pre-commit` (`rules:check` + `Floor Guard`)";
          }
        }
      }
    }
  }
  if (sub === "merge" && restLower.includes("--no-verify")) {
    return "`git merge --no-verify` bypasses verification hooks";
  }
  if (sub === "clean" && restLower.some((w) => /^-[a-z]*f/.test(w) || w === "--force")) {
    return "`git clean -f` deletes untracked files irreversibly";
  }
  if (sub === "stash" && restLower.some((w) => w === "drop" || w === "clear")) {
    return "`git stash drop/clear` permanently discards stashed changes";
  }
  if (sub === "add" && restLower.some((w) => /^-[a-z]*a/.test(w) || w === "--all" || w === ":/" || isTreeWildcard(w))) {
    return "`git add .` / `-A` stages secrets and stray files; stage files by name";
  }
  if (
    sub === "branch" &&
    (rest.includes("-D") ||
      restLower.some((w) => /^-[a-z]*d[a-z]*f|^-[a-z]*f[a-z]*d/.test(w)) ||
      (restLower.some((w) => w === "-d" || w === "--delete") && restLower.some((w) => w === "-f" || w === "--force")))
  ) {
    return "`git branch -D` deletes an unmerged branch";
  }
  if (sub === "config" && restLower.includes("core.hookspath")) {
    const isRead = restLower.includes("--get") || restLower.includes("--get-all") || restLower.includes("-l") || restLower.includes("--list");
    const isUnset = restLower.some((w) => w.startsWith("--unset") || w === "--remove-section");
    if (isUnset) return "unsetting `core.hooksPath` disables the repository pre-commit guard";
    if (!isRead) {
      const pos = rest.filter((w) => !w.startsWith("-"));
      const kIdx = pos.findIndex((w) => w.toLowerCase() === "core.hookspath");
      if (kIdx !== -1 && pos.length > kIdx + 1 && pos[kIdx + 1] !== ".githooks") {
        return "changing `core.hooksPath` away from `.githooks` disables pre-commit enforcement";
      }
    }
  }
  if (sub === "checkout") {
    const CREATING = new Set(["-b", "-B", "--orphan"]);
    const VALUE_FLAGS = new Set(["-U", "--unified", "--conflict", "--recurse-submodules", "--pathspec-from-file"]);
    let sawBranchCreate = false;
    let afterDashDash = false;
    for (let i = 0; i < rest.length; i++) {
      const a = rest[i];
      if (a === "--") { afterDashDash = true; continue; }
      if (!afterDashDash && CREATING.has(a)) { sawBranchCreate = true; i++; continue; }
      if (!afterDashDash && /^-[bB]./.test(a)) { sawBranchCreate = true; continue; }
      if (!afterDashDash && VALUE_FLAGS.has(a)) { i++; continue; }
      if (!afterDashDash && (a === "--force" || (!a.startsWith("--") && /^-[a-zA-Z]*f/.test(a)))) {
        return "`git checkout -f` discards all uncommitted working-tree changes";
      }
      if (!afterDashDash && a.startsWith("-")) continue;
      if (isTreeWildcard(a) && (afterDashDash || !sawBranchCreate)) {
        return "`git checkout .` discards all uncommitted working-tree changes";
      }
      if (!sawBranchCreate || afterDashDash) {
        const hit = [...protectedSet].find((target) => matchesProtectedPath(a, target, root));
        if (hit) return `${hit} is protected (docs/PROTECTED.txt); resetting it from shell bypasses DECISIONS governance`;
      }
    }
  }
  if (sub === "switch") {
    const CREATING = new Set(["-c", "-C", "--orphan"]);
    const VALUE_FLAGS = new Set(["--conflict", "--recurse-submodules"]);
    for (let i = 0; i < rest.length; i++) {
      const a = rest[i];
      if (a === "--") break;
      if (CREATING.has(a) || VALUE_FLAGS.has(a)) { i++; continue; }
      if (/^-[cC]./.test(a)) continue;
      if (a === "--force" || a === "--discard-changes" || (!a.startsWith("--") && /^-[a-zA-Z]*f/.test(a))) {
        return "`git switch -f / --discard-changes` discards all uncommitted working-tree changes";
      }
    }
  }
  if (sub === "restore") {
    const hasStaged = restLower.includes("--staged") || rest.includes("-S");
    const hasWorktree = restLower.includes("--worktree") || rest.includes("-W");
    if (!hasStaged || hasWorktree) {
      for (const a of rest) {
        if (a.startsWith("--source=") || a.startsWith("-s")) continue;
        if (a === "--" || a.startsWith("-")) continue;
        if (isTreeWildcard(a)) return "`git restore .` discards uncommitted working-tree changes";
        const hit = [...protectedSet].find((target) => matchesProtectedPath(a, target, root));
        if (hit) return `${hit} is protected (docs/PROTECTED.txt); restoring it from shell bypasses DECISIONS governance`;
      }
    }
  }
  return null;
}

const DANGEROUS_RM_TARGETS = new Set([
  "/", "~", ".", "..", "*", "$home", "${home}", "$pwd", "${pwd}",
  os.homedir().replace(/\\/g, "/").toLowerCase(),
]);

function checkRmCommand(bin, args) {
  if (!/^(rm|remove-item|ri|del|rd|rmdir)$/.test(bin)) return null;
  let recursive = false;
  const targets = [];
  for (const a of args) {
    const low = a.toLowerCase();
    if (low === "--recursive" || low === "-recurse" || low === "/s" || /^-[a-z]*r[a-z]*$/.test(low)) {
      recursive = true;
      continue;
    }
    if (low.startsWith("-") && low !== "-") continue;
    targets.push(a);
  }
  if (!recursive) return null;
  for (const t of targets) {
    let norm = t.replace(/\\/g, "/");
    if (norm === "/*") norm = "/";
    else if (norm.endsWith("/*")) norm = norm.slice(0, -2) || "/";
    if (norm !== "~" && !norm.startsWith("$")) norm = path.posix.normalize(norm);
    if (norm.length > 1) norm = norm.replace(/\/+$/, "");
    const low = norm.toLowerCase();
    if (DANGEROUS_RM_TARGETS.has(low) || /^[a-z]:[\\/]?$/.test(low)) {
      return "a recursive delete of a root, the home directory or the whole project";
    }
  }
  return null;
}

function checkFindDelete(args) {
  if (!args.includes("-delete")) return null;
  const searchPaths = [];
  for (const a of args) {
    if (a.startsWith("-") || a === "(" || a === "!") break;
    searchPaths.push(a);
  }
  const tmpPrefix = os.tmpdir().replace(/\\/g, "/").replace(/\/+$/, "") + "/";
  const allSafeTmp =
    searchPaths.length > 0 &&
    searchPaths.every((p) => {
      const norm = path.posix.normalize(p.replace(/\\/g, "/"));
      return (norm.startsWith("/tmp/") && norm.length > 5) || (norm.startsWith(tmpPrefix) && norm.length > tmpPrefix.length);
    });
  if (!allSafeTmp) {
    return "`find ... -delete` performs unreviewed bulk file deletion outside `/tmp`";
  }
  return null;
}

/**
 * Unified command security analyzer. Returns a refusal reason string or null.
 * @param {string} command
 * @param {{ protectedPaths?: string[], root?: string | null }} [options]
 */
export function refusalFor(command, options = {}) {
  const protectedSet = new Set((options.protectedPaths ?? []).filter((p) => p !== "docs/DECISIONS.md"));
  const root = options.root ?? null;
  const allSegments = segments(command);

  for (const seg of allSegments) {
    const tokens = tokenizeShellArgs(seg);
    if (tokens.length === 0) continue;

    // 1. Protected file mutation / deletion check (excludes DECISIONS.md, excludes read-only `cp src /tmp/dst`)
    const protectedHit = checkProtectedMutation(tokens, seg, protectedSet, root);
    if (protectedHit) {
      return `${protectedHit} is protected (docs/PROTECTED.txt) and modifying it from the shell bypasses the DECISIONS guard; edit it with the file editor after writing a DECISIONS entry`;
    }

    // 2. Normalized git command rules
    const git = normalizeGitSubcommand(tokens);
    if (git) {
      const gitWhy = checkGitCommand(git, protectedSet, root);
      if (gitWhy) return gitWhy;
    }

    // 3. Unwrapped non-git binary rules
    const { bin, args } = unwrapCommandTokens(tokens);
    const rmWhy = checkRmCommand(bin, args);
    if (rmWhy) return rmWhy;

    if (bin === "find") {
      const findWhy = checkFindDelete(args);
      if (findWhy) return findWhy;
    }

    const SQL_NON_EXEC_BINS = new Set(["git", "echo", "printf", "grep", "rg"]);
    if (!SQL_NON_EXEC_BINS.has(bin) && /prisma migrate reset|prisma db push .*--(force-reset|accept-data-loss)|drop\s+(?:table|database|schema)\b|truncate\s+table\b|delete\s+from\s+[a-z_"']+\s*(?:;|$)/i.test(seg)) {
      return "a destructive database reset, drop, or unbounded delete";
    }
    if (bin === "docker" || bin === "docker-compose") {
      const low = seg.toLowerCase();
      if (/docker(-compose| compose) down\b.*(\s-v\b|--volumes)|docker volume (rm|prune)|docker system prune/.test(low)) {
        return "removing Docker volumes destroys stored data";
      }
    }

    // 4. Secret reads (positional args, k=v, @v, flag --data=@.env/-d@.env, or `< .env` input redirection)
    const SECRET_PRINT_SAFE_BINS = new Set(["echo", "printf"]);
    const isSecretArg = (tok) => {
      if (tok.startsWith("-")) {
        const eq = tok.indexOf("=");
        const at = tok.indexOf("@");
        const rhs = eq !== -1 ? tok.slice(eq + 1) : at !== -1 ? tok.slice(at + 1) : "";
        return rhs ? isSecretName(rhs.startsWith("@") ? rhs.slice(1) : rhs) : false;
      }
      const eq = tok.indexOf("=");
      const rhs = eq !== -1 ? tok.slice(eq + 1) : tok;
      return isSecretName(rhs.startsWith("@") ? rhs.slice(1) : rhs);
    };
    for (let i = 0; i < tokens.length - 1; i++) {
      if (tokens[i] === "<" && isSecretName(tokens[i + 1])) return SECRET_READ;
    }
    if (bin && !SECRET_PRINT_SAFE_BINS.has(bin) && args.some(isSecretArg)) {
      return SECRET_READ;
    }
    if (
      /^(node|python3?|ruby|perl|bun|deno)$/.test(bin) &&
      args.some((a) => /^-(?:e|c)/.test(a) || a === "--eval" || a.startsWith("--eval=") || a === "eval")
    ) {
      for (const a of args) {
        for (const m of a.matchAll(/(['"`])((?:\\.|(?!\1)[^\\\r\n]){1,256})\1/g)) {
          if (isSecretName(m[2])) return SECRET_READ;
        }
      }
    }
  }
  return null;
}

// --- 5. Workspace Key, Seen Tracker & Handoff -------------------------------

export const keyOf = (ws) => {
  const p = path.resolve(ws).replace(/\\/g, "/");
  return createHash("sha256").update(process.platform === "win32" ? p.toLowerCase() : p).digest("hex").slice(0, 16);
};

export function firstCall(sessionId, hook = "start") {
  if (!sessionId) return true;
  const file = path.join(STATE, `seen-${hook}.json`);
  const seen = readJsonSafe(file, []);
  if (Array.isArray(seen) && seen.includes(sessionId)) return false;
  updateJsonState(file, (prev) => {
    const list = Array.isArray(prev) ? prev : [];
    return list.includes(sessionId) ? list : [...list, sessionId].slice(-200);
  });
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
    cwd: ws,
    input: JSON.stringify(input),
    encoding: "utf8",
    timeout: 12000,
    env: {
      ...process.env,
      ELECTRON_RUN_AS_NODE: "1",
      CLAUDE_PROJECT_DIR: ws,
      AGENT_HARNESS_HANDOFF_POINTER: pointer,
      ZAPKA_HANDOFF_POINTER: pointer,
    },
  });
  try { return JSON.parse(r.stdout)?.hookSpecificOutput?.additionalContext ?? null; } catch { return null; }
}
