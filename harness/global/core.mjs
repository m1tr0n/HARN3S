// The shared core of the global harness (DECISIONS 2026-09-24): what is refused,
// what counts as a secret, and the handoff between sessions. Both entry points —
// agy-global.mjs (Antigravity) and claude-global.mjs (Claude Code) — use it, so
// the two shells refuse the same things and share one handoff pointer per
// workspace: a limit in one shell, and the other one picks the task up.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const HOME = process.env.AGENT_HARNESS_HOME || path.join(os.homedir(), ".agent-harness");
const STATE = path.join(HOME, "state");

export const REFUSAL_TAIL = "Do not ask the owner to run it by hand; say that it was refused and why, and change approach.";
export const reasonFor = (why) => `Refused by the global harness: ${why}. ${REFUSAL_TAIL}`;
export const SECRET_READ = "that file holds secrets (.env, private key); ask the owner for the one value instead";

// --- secrets ----------------------------------------------------------------

const SAFE_ENV_SUFFIX = /\.(example|sample|template|dist|defaults?)$/i;
/** A file name that holds secrets: .env and .env.* (not the examples), private keys. */
export function isSecretName(name) {
  const base = String(name).split(/[\\/]/).pop().replace(/["']/g, "");
  if (/^\.env(\..+)?$/i.test(base)) return !SAFE_ENV_SUFFIX.test(base);
  if (/^id_(rsa|dsa|ecdsa|ed25519)$/i.test(base)) return true;
  return /\.(pem|p12|pfx)$/i.test(base);
}

// --- commands ---------------------------------------------------------------

const READERS = new Set([
  "cat", "type", "more", "less", "head", "tail", "get-content", "gc", "bat", "nl", "strings", "xxd", "od",
  "base64", "sed", "awk", "grep", "rg", "findstr", "select-string", "cp", "copy", "scp", "curl", "iwr", "irm",
]);

/** The shell segments of a command line, so `a && b` is judged part by part. */
export function segments(command) {
  return String(command)
    .split(/&&|\|\||;|\||\r?\n/)
    .map((s) => s.trim().replace(/\s+/g, " "))
    .filter(Boolean);
}

/** Why a command must be refused, or null. Deliberately about outcomes, not tools. */
export function refusalFor(command) {
  for (const seg of segments(command)) {
    const s = seg.toLowerCase();
    const words = s.split(" ");
    const git = words[0] === "git" ? words.slice(1) : null;
    if (git) {
      const [sub, ...rest] = git;
      if (sub === "reset" && rest.includes("--hard")) return "`git reset --hard` discards uncommitted work irreversibly";
      if (sub === "push" && rest.some((w) => w === "-f" || w.startsWith("--force") || /^\+\S/.test(w))) return "a force-push rewrites shared history";
      if (sub === "clean" && rest.some((w) => /^-[a-z]*f/.test(w) || w === "--force")) return "`git clean -f` deletes untracked files irreversibly";
      if ((sub === "checkout" && rest.includes("--") && rest.includes(".")) || (sub === "restore" && rest.includes(".") && !rest.includes("--staged"))) return "discarding every change in the tree is irreversible";
      if (sub === "add" && rest.some((w) => w === "." || w === "-a" || w === "--all" || w === ":/")) return "`git add .` / `-A` stages secrets and stray files; stage files by name";
      if (sub === "branch" && rest.includes("-d") && /\s-D(\s|$)/.test(seg)) return "`git branch -D` deletes an unmerged branch";
    }
    if (/^(rm|remove-item|ri|del|rd|rmdir)\b/.test(s)) {
      const recursive = /(\s-[a-z]*r[a-z]*\b|\s--recursive\b|\s-recurse\b|\s\/s\b)/.test(s);
      const target = /\s(\/|~|\.|\.\.|\*|\$home|[a-z]:[\\/]?|~[\\/])(\s|$)/.test(s + " ");
      if (recursive && target) return "a recursive delete of a root, the home directory or the whole project";
    }
    if (/prisma migrate reset|prisma db push .*--(force-reset|accept-data-loss)|drop\s+database|drop\s+schema/.test(s)) return "a database reset or drop destroys data";
    if (/docker(-compose| compose) down\b.*(\s-v\b|--volumes)|docker volume (rm|prune)|docker system prune/.test(s)) return "removing Docker volumes destroys stored data";
    if (READERS.has(words[0]) && words.slice(1).some((w) => isSecretName(w))) return "reading a secrets file (.env, private key); ask the owner for the one value instead";
  }
  return null;
}

// --- workspace, state, handoff ----------------------------------------------

/**
 * One key per workspace, the same whichever shell spells the path. Windows paths are
 * case-insensitive (Antigravity sends `d:/x`, Claude Code `D:\x`); elsewhere case is
 * part of the path, and folding it would merge two different folders.
 */
export const keyOf = (ws) => {
  const p = path.resolve(ws).replace(/\\/g, "/");
  return createHash("sha256").update(process.platform === "win32" ? p.toLowerCase() : p).digest("hex").slice(0, 16);
};

/** True the first time a session id is seen (Antigravity fires its start hook before every model call). */
export function firstCall(sessionId) {
  if (!sessionId) return false;
  const file = path.join(STATE, "seen.json");
  let seen = [];
  try { seen = JSON.parse(readFileSync(file, "utf8")); } catch { /* first run */ }
  if (seen.includes(sessionId)) return false;
  try {
    mkdirSync(STATE, { recursive: true });
    writeFileSync(file, JSON.stringify([...seen, sessionId].slice(-200)));
  } catch { /* a repeated note is the worst case */ }
  return true;
}

export function gitLine(ws) {
  const run = (args) => spawnSync("git", args, { cwd: ws, encoding: "utf8", timeout: 5000 });
  // `rev-parse` fails on a repository with no commit yet; `symbolic-ref` still names the branch.
  let branch = run(["rev-parse", "--abbrev-ref", "HEAD"]);
  if (branch.status !== 0) branch = run(["symbolic-ref", "--short", "HEAD"]);
  if (branch.status !== 0) return null;
  const dirty = (run(["status", "--porcelain"]).stdout || "").split("\n").filter(Boolean).length;
  return `${path.basename(ws)} — branch ${branch.stdout.trim()}, ${dirty} uncommitted file(s).`;
}

/**
 * Run the handoff hook installed beside this file with this workspace's pointer.
 * `input` is the handoff payload (hook_event_name, session_id, transcript_path, shell, …).
 * Returns the note for a SessionStart, or null.
 */
export function handoff(input, ws) {
  const script = path.join(HERE, "handoff.mjs");
  if (!existsSync(script)) return null;
  mkdirSync(STATE, { recursive: true });
  const r = spawnSync(process.execPath, [script], {
    cwd: ws,
    input: JSON.stringify(input),
    encoding: "utf8",
    timeout: 12000,
    env: { ...process.env, CLAUDE_PROJECT_DIR: ws, ZAPKA_HANDOFF_POINTER: path.join(STATE, `handoff-${keyOf(ws)}.json`) },
  });
  try { return JSON.parse(r.stdout)?.hookSpecificOutput?.additionalContext ?? null; } catch { return null; }
}
