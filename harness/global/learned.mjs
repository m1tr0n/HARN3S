// Learned facts (DECISIONS "Learned facts from repeated refusals", after TokenEconomizer's learned facts).
// At session start, a refusal rule that hooks used in at least LEARNED_MIN_SESSIONS of the last
// LEARNED_WINDOW sessions becomes a one-line fact; it retires when none of the last LEARNED_RETIRE_AFTER
// sessions hit it. The evidence is the hooks' own audit log, outside the repository, which the agent can
// neither read nor forge. The words are the fixed hints below: nothing the model wrote and no command text
// from the log reaches the note, so a fact cannot carry an injected instruction.
import { readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { resolveAuditDir } from "./audit.mjs";

export const LEARNED_MIN_SESSIONS = 3;
export const LEARNED_WINDOW = 10;
export const LEARNED_RETIRE_AFTER = 5;
export const LEARNED_MAX = 4;
export const LEARNED_MAX_CHARS = 700;

const PROTECTED_HINT = "Protected files and Claude Code's user files are not written from the shell: add a dated DECISIONS entry naming the path, then use the Edit or Write tool.";
const SECRET_HINT = "Secrets (.env*, keys, tokens, the harness home) are never read, printed or written: ask the owner for the non-secret value instead.";
const HISTORY_HINT = "History stays: no git reset --hard, force-push, forced checkout or --no-verify; make a new commit instead.";
const DELETE_HINT = "Delete tracked folders with git rm -r, never rm -r or find -delete, so the change is reviewable.";

/** The fixed hint for each refusal rule that can become a fact. */
export const LEARNED_HINTS = Object.freeze({
  PROTECTED_SHELL_MUTATION: PROTECTED_HINT,
  INLINE_PROTECTED_MUTATION: PROTECTED_HINT,
  WRITE_PROTECTED_NO_DECISION: "Before editing a protected file, add a dated DECISIONS entry that names exactly that path.",
  WRITE_PROTECTED_NOT_NAMED: "Before editing a protected file, add a dated DECISIONS entry that names exactly that path.",
  WRITE_OUTSIDE_WORKSPACE: "The Write and Edit tools stay inside the workspace; one-off files go to .scratch/.",
  WRITE_BREAKS_HOOK: "A hook module must load after every edit: add a new definition first and its call in a second edit.",
  SECRET_FILE_READ: SECRET_HINT,
  SECRET_ENV_READ: SECRET_HINT,
  WRITE_SECRET_FILE: SECRET_HINT,
  COMMAND_TOO_COMPLEX: "Split long chained commands into separate calls: the guard refuses what it cannot read completely.",
  DYNAMIC_COMMAND: "Run commands directly with literal arguments, not through xargs, eval or a computed command name.",
  GIT_MASS_STAGE: "Stage files by name (git add <file>), never git add -A, git add . or git commit -a.",
  GIT_COMMIT_ALL: "Stage files by name (git add <file>), never git add -A, git add . or git commit -a.",
  GIT_RESET_HARD: HISTORY_HINT,
  GIT_FORCE_PUSH: HISTORY_HINT,
  GIT_PUSH_NO_VERIFY: HISTORY_HINT,
  GIT_COMMIT_NO_VERIFY: HISTORY_HINT,
  GIT_CHECKOUT_FORCE: HISTORY_HINT,
  TRACKED_TREE_DELETE: DELETE_HINT,
  RECURSIVE_ROOT_DELETE: DELETE_HINT,
  FIND_BULK_DELETE: DELETE_HINT,
});

/**
 * Active facts from per-session refusal rule sets, newest session first: `[{ hint, rules, sessions }]`.
 * Pure: `sessions` is `[Set<ruleId>]`, already limited to the window and without the current session.
 */
export function learnedFactsFrom(sessions) {
  const window = sessions.slice(0, LEARNED_WINDOW);
  const recent = window.slice(0, LEARNED_RETIRE_AFTER);
  const byHint = new Map();
  for (const [rule, hint] of Object.entries(LEARNED_HINTS)) {
    const hits = window.filter((s) => s.has(rule)).length;
    if (hits === 0) continue;
    const fact = byHint.get(hint) ?? { hint, rules: [], sessionsSeen: new Set(), recent: false };
    fact.rules.push(rule);
    window.forEach((s, i) => { if (s.has(rule)) fact.sessionsSeen.add(i); });
    if (recent.some((s) => s.has(rule))) fact.recent = true;
    byHint.set(hint, fact);
  }
  const facts = [...byHint.values()]
    .filter((f) => f.sessionsSeen.size >= LEARNED_MIN_SESSIONS && f.recent)
    .map((f) => ({ hint: f.hint, rules: f.rules, sessions: f.sessionsSeen.size }))
    .sort((a, b) => b.sessions - a.sessions || a.hint.localeCompare(b.hint));
  const out = [];
  let chars = 0;
  for (const f of facts) {
    if (out.length >= LEARNED_MAX || chars + f.hint.length + 3 > LEARNED_MAX_CHARS) break;
    out.push(f);
    chars += f.hint.length + 3;
  }
  return out;
}

/**
 * Refusal rule sets of the workspace's most recently active sessions, newest first, without `currentSession`.
 * Reads only the newest log files and only refusal lines.
 */
export function recentRefusalSessions(ws, currentSession = null) {
  const dir = resolveAuditDir(ws);
  let files = [];
  try { files = readdirSync(dir).filter((f) => f.endsWith(".jsonl")); } catch { return []; }
  const dated = [];
  for (const f of files) {
    try { dated.push([f, statSync(path.join(dir, f)).mtimeMs]); } catch {}
  }
  dated.sort((a, b) => b[1] - a[1]);
  const current = currentSession == null ? null : String(currentSession).replace(/[\r\n\t]+/g, " ").slice(0, 48);
  const sessions = [];
  for (const [f] of dated) {
    if (sessions.length >= LEARNED_WINDOW) break;
    let text = "";
    try { text = readFileSync(path.join(dir, f), "utf8"); } catch { continue; }
    const rules = new Set();
    let session = null;
    for (const line of text.split(/\r?\n/)) {
      if (!line.includes('"decision":"deny"') && session !== null) continue;
      let e;
      try { e = JSON.parse(line); } catch { continue; }
      session ??= e.session ?? null;
      if (e.decision === "deny" && typeof e.ruleId === "string") rules.add(e.ruleId);
    }
    if (current !== null && session === current) continue;
    sessions.push(rules);
  }
  return sessions;
}

/** The start-note block of active facts for `ws`, or null. Never throws. */
export function learnedFactsNote(ws, currentSession = null) {
  try {
    const facts = learnedFactsFrom(recentRefusalSessions(ws, currentSession));
    if (facts.length === 0) return null;
    return [`Learned from refusals repeated in this project (≥${LEARNED_MIN_SESSIONS} of the last ${LEARNED_WINDOW} sessions):`, ...facts.map((f) => `- ${f.hint}`)].join("\n");
  } catch {
    return null;
  }
}
