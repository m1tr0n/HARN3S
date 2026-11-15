// Unified Systems Core of the Universal OO-Harness v3.0.
// Shared between the global layer (~/.agent-harness/) and project hooks (.claude/hooks/*.mjs):
//   1. Atomic JSON persistence (temp-file + fsync + POSIX renameat) for lock-free subagent safety.
//   2. Recursive shell command analyzer (heredoc stripping, $(...), backticks, bash -c / eval / xargs
//      unwrapping, and git global flag normalization).
//   3. Secret-file & protected-document mutation enforcement.
import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import {
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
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

// --- 1. Atomic JSON Persistence (Race-Free across Parallel Subagents) -------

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

export function updateJsonState(filePath, mutator, fallback = {}) {
  const current = readJsonSafe(filePath, fallback);
  const next = mutator(current);
  try {
    writeAtomicJson(filePath, next);
  } catch {
    /* non-fatal state write */
  }
  return next;
}

// --- 2. Secrets Classification ----------------------------------------------

const SAFE_ENV_SUFFIX = /\.(example|sample|template|dist|defaults?|schema|test)$/i;

/** True when a path or filename refers to live credentials or private keys. */
export function isSecretName(name) {
  const cleaned = String(name ?? "").trim().replace(/^["']|["']$/g, "");
  if (!cleaned || cleaned.startsWith("-")) return false;
  const base = cleaned.split(/[\\/]/).pop();
  if (!base) return false;
  if (/^\.env(\..+)?$/i.test(base)) return !SAFE_ENV_SUFFIX.test(base);
  if (/^id_(rsa|dsa|ecdsa|ed25519)$/i.test(base)) return true;
  if (/^\.(npmrc|pypirc|netrc)$/i.test(base)) return true;
  return /\.(pem|p12|pfx|key|keystore|jks)$/i.test(base);
}

// --- 3. Recursive Shell Command Analyzer ------------------------------------

const READERS = new Set([
  "cat", "type", "more", "less", "head", "tail", "get-content", "gc", "bat", "nl", "strings", "xxd", "od",
  "base64", "sed", "awk", "grep", "rg", "findstr", "select-string", "cp", "copy", "scp", "curl", "iwr", "irm",
  "source", ".",
]);

/** Strip heredoc bodies (`<< EOF ... EOF`) so literal text inside heredocs never triggers false positives. */
export function stripHeredocs(command) {
  const opener = /<<-?\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\1/;
  let kept = "";
  let rest = String(command ?? "");
  for (let i = 0; i < 20; i++) {
    const found = opener.exec(rest);
    if (!found) break;
    kept += rest.slice(0, found.index) + "\n";
    const body = rest.slice(found.index + found[0].length);
    const terminator = new RegExp("\n[ \t]*" + found[2] + "[ \t]*(?:\n|$)");
    const end = terminator.exec(body);
    if (!end) return kept;
    rest = body.slice(end.index + end[0].length);
  }
  return kept + rest;
}

/**
 * Extracts all balanced `$(...)`, `<(...)`, and `>(...)` subshell expressions from `text`,
 * correctly handling nested parentheses such as `$(node -e "fs.writeFileSync('AGENTS.md', 'x')")`.
 */
export function extractBalancedSubshells(text) {
  const results = [];
  const str = String(text ?? "");
  for (let i = 0; i < str.length - 2; i++) {
    const ch = str[i];
    if ((ch === "$" || ch === "<" || ch === ">") && str[i + 1] === "(") {
      // Skip arithmetic expansion $(( ... )) opener
      if (ch === "$" && str[i + 2] === "(") continue;
      let depth = 1;
      let inSingle = false;
      let inDouble = false;
      let j = i + 2;
      for (; j < str.length && depth > 0; j++) {
        const c = str[j];
        if (c === "\\" && !inSingle) {
          j++;
          continue;
        }
        if (c === "'" && !inDouble) inSingle = !inSingle;
        else if (c === '"' && !inSingle) inDouble = !inDouble;
        else if (!inSingle && !inDouble) {
          if (c === "(") depth++;
          else if (c === ")") depth--;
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

/**
 * Recursively extracts all executable command segments, including nested `$(...)` subshells,
 * backticks `` `...` ``, process substitutions `<(...)`, and dynamic evaluators (`bash -c`, `sh -c`, `eval`, `xargs`, `find -exec`).
 */
export function segments(command) {
  const clean = stripHeredocs(command);
  const queue = [clean];
  const seen = new Set();
  const result = [];

  while (queue.length > 0 && result.length < 120) {
    const current = queue.shift();
    if (!current || seen.has(current)) continue;
    seen.add(current);

    // 1. Extract balanced $(...) and <(...) / >(...) subshells (supports nested parens)
    for (const inner of extractBalancedSubshells(current)) {
      queue.push(inner);
    }
    // 2. Extract `...` backtick subshells
    for (const match of current.matchAll(/`([^`]+)`/g)) {
      if (match[1]) queue.push(match[1]);
    }

    // 3. Split by shell control operators
    const parts = current
      .split(/&&|\|\||;|\||\r?\n/)
      .map((s) => s.trim().replace(/\s+/g, " "))
      .filter(Boolean);

    for (const part of parts) {
      result.push(part);

      // 4. Unwrap `bash -c "..."`, `sh -c '...'`, `zsh -c "..."`, `eval "..."`
      const shellEval = part.match(/^(?:(?:\/usr\/bin\/|\/bin\/)?(?:ba|z|da|k)?sh|eval)\s+(?:-[a-zA-Z]*c\s+)?(["'])(.+)\1$/);
      if (shellEval?.[2]) queue.push(shellEval[2]);

      // 5. Unwrap `xargs <cmd>` and `find ... -exec <cmd>`
      const xargsMatch = part.match(/^xargs\s+(?:-[a-zA-Z0-9]+\s+(?:\S+\s+)?)*(.+)$/);
      if (xargsMatch?.[1]) queue.push(xargsMatch[1]);
      const findExecMatch = part.match(/^find\s+.*\s-exec(?:dir)?\s+(.+?)\s*(?:\\;|;\s*$|\+\s*$)/);
      if (findExecMatch?.[1]) queue.push(findExecMatch[1]);
    }
  }
  return result;
}

/**
 * Strips global git flags (`-C <dir>`, `-c <key=val>`, `--git-dir=...`, `--work-tree=...`, `--no-pager`)
 * so `git -C . reset --hard` or `git --no-pager push -f` cannot bypass subcommand inspection.
 */
function normalizeGitSubcommand(words) {
  let idx = 0;
  if (words[idx] === "env") {
    idx++;
    while (idx < words.length && /^[a-z_][a-z0-9_]*=/i.test(words[idx])) idx++;
  }
  const bin = (words[idx] ?? "").split("/").pop();
  if (bin !== "git") return null;
  idx++;
  const FLAGS_WITH_VALUE = new Set(["-c", "-C", "--git-dir", "--work-tree", "--namespace", "--exec-path"]);
  while (idx < words.length && words[idx].startsWith("-")) {
    const flag = words[idx];
    if (FLAGS_WITH_VALUE.has(flag)) {
      idx += 2;
    } else {
      idx += 1;
    }
  }
  return idx < words.length ? words.slice(idx) : null;
}

/**
 * Unified command security analyzer. Returns a refusal reason string or null.
 * @param {string} command
 * @param {{ protectedPaths?: string[] }} [options]
 */
export function refusalFor(command, options = {}) {
  const executable = stripHeredocs(command);
  const protectedPaths = options.protectedPaths ?? [];
  const allSegments = segments(command);
  const candidateTexts = [executable, ...allSegments];

  // Check protected paths against shell redirection, in-place mutation, deletion, git checkout/restore,
  // or inline script writes across both the outer command and all recursively unwrapped subshells.
  for (const target of protectedPaths) {
    if (target === "docs/DECISIONS.md") continue;
    const escaped = target.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const redirectRe = new RegExp(`(>>?|\\btee\\b(\\s+-a)?|\\bdd\\b[^;|&\\n]*\\bof=)\\s*["']?(\\./)?${escaped}(\\b|$)`);
    const inPlaceRe = new RegExp(
      `\\b(sed\\s+-i|perl\\s+-i|cp\\b.*\\s|mv\\b.*\\s|install\\b.*\\s|rm\\b|unlink\\b|shred\\b|truncate\\b|git\\s+(?:[^;|&\\n]*\\s)?(?:checkout|restore)\\b)[^;|&\\n]*["']?(\\./)?${escaped}(\\b|$)`
    );
    const scriptNameRe = new RegExp(`["'](\\./)?${escaped}["']`);

    for (const text of candidateTexts) {
      const redirectHit = redirectRe.test(text);
      const inPlaceOrCopyHit = inPlaceRe.test(text);
      const inlineScriptWriteHit =
        /\b(node|python3?|ruby|perl|bun|deno)\s+(-e|-c|eval)\b/.test(text) &&
        /\b(writeFileSync|writeFile|appendFileSync|open\s*\(|unlinkSync|rmSync|renameSync|copyFileSync)\b/.test(text) &&
        scriptNameRe.test(text);
      if (redirectHit || inPlaceOrCopyHit || inlineScriptWriteHit) {
        return `${target} is protected (docs/PROTECTED.txt) and modifying it from the shell bypasses the DECISIONS guard; edit it with the file editor after writing a DECISIONS entry`;
      }
    }
  }

  for (const seg of allSegments) {
    const s = seg.toLowerCase();
    const rawWords = seg.split(" ");
    const words = s.split(" ");
    const git = normalizeGitSubcommand(rawWords);
    if (git) {
      const sub = git[0]?.toLowerCase();
      const rest = git.slice(1);
      const restLower = rest.map((w) => w.toLowerCase());
      if (sub === "reset" && restLower.includes("--hard")) return "`git reset --hard` discards uncommitted work irreversibly";
      if (sub === "push" && restLower.some((w) => w === "-f" || w.startsWith("--force") || /^\+\S/.test(w))) return "a force-push rewrites shared history";
      if (sub === "clean" && restLower.some((w) => /^-[a-z]*f/.test(w) || w === "--force")) return "`git clean -f` deletes untracked files irreversibly";
      if ((sub === "checkout" && restLower.includes("--") && restLower.includes(".")) || (sub === "restore" && restLower.includes(".") && !restLower.includes("--staged"))) {
        return "discarding every change in the tree is irreversible";
      }
      if (sub === "add" && restLower.some((w) => w === "." || w === "-a" || w === "--all" || w === ":/")) {
        return "`git add .` / `-A` stages secrets and stray files; stage files by name";
      }
      if (sub === "branch" && rest.includes("-D")) return "`git branch -D` deletes an unmerged branch";
    }

    if (/^(?:sudo\s+)?(rm|remove-item|ri|del|rd|rmdir)\b/.test(s)) {
      const recursive = /(\s-[a-z]*r[a-z]*\b|\s--recursive\b|\s-recurse\b|\s\/s\b)/.test(s);
      const target = /\s(\/|~|\.|\.\.|\*|\$home|[a-z]:[\\/]?|~[\\/])(\s|$)/.test(s + " ");
      if (recursive && target) return "a recursive delete of a root, the home directory or the whole project";
    }

    if (/prisma migrate reset|prisma db push .*--(force-reset|accept-data-loss)|drop\s+(?:table|database|schema)\b|truncate\s+table\b|delete\s+from\s+[a-z_"']+\s*(?:;|$)/i.test(seg)) {
      return "a destructive database reset, drop, or unbounded delete";
    }

    if (/docker(-compose| compose) down\b.*(\s-v\b|--volumes)|docker volume (rm|prune)|docker system prune/.test(s)) {
      return "removing Docker volumes destroys stored data";
    }

    // Secret file read via reader binary or shell redirection (`< .env`)
    const cmdBin = words[0]?.split("/").pop();
    if (READERS.has(cmdBin) && rawWords.slice(1).some((w) => isSecretName(w))) {
      return SECRET_READ;
    }
    if (/(?:^|[\s<])\.env(?!\.(?:example|sample|template|dist|defaults?|schema|test)\b)(\.[A-Za-z0-9_-]+)?(?=$|[\s"';|&)])/.test(seg)) {
      return SECRET_READ;
    }
  }
  return null;
}

// --- 4. Workspace Key, Seen Tracker & Handoff -------------------------------

export const keyOf = (ws) => {
  const p = path.resolve(ws).replace(/\\/g, "/");
  return createHash("sha256").update(process.platform === "win32" ? p.toLowerCase() : p).digest("hex").slice(0, 16);
};

export function firstCall(sessionId) {
  if (!sessionId) return false;
  const file = path.join(STATE, "seen.json");
  const seen = readJsonSafe(file, []);
  if (Array.isArray(seen) && seen.includes(sessionId)) return false;
  try {
    writeAtomicJson(file, [...(Array.isArray(seen) ? seen : []), sessionId].slice(-200));
  } catch { /* non-fatal */ }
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
  const r = spawnSync(process.execPath, [script], {
    cwd: ws,
    input: JSON.stringify(input),
    encoding: "utf8",
    timeout: 12000,
    env: {
      ...process.env,
      ELECTRON_RUN_AS_NODE: "1",
      CLAUDE_PROJECT_DIR: ws,
      ZAPKA_HANDOFF_POINTER: path.join(STATE, `handoff-${keyOf(ws)}.json`),
    },
  });
  try { return JSON.parse(r.stdout)?.hookSpecificOutput?.additionalContext ?? null; } catch { return null; }
}
