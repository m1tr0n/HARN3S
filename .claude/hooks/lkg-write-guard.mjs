// Fallback write guard (DECISIONS 2026-12-07 "Fallback write guard for a self-locked guard-docs").
//
// Runs only when guard-docs cannot answer (it throws on import or on its first call), and only
// from the last-known-good copy that session-start keeps outside the repository. It imports Node
// built-ins only, so a broken harness module cannot break it. It allows one thing: a Write, Edit
// or MultiEdit of a `.mjs` module directly in `.claude/hooks/` or `harness/global/` that an added
// dated DECISIONS entry names in backticks, when the new text passes `node --check`. Everything
// else is refused.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { lstatSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";

export const LKG_FILE = "lkg-write-guard.mjs";
const MODULE_RE = /^(?:\.claude\/hooks|harness\/global)\/[^/]+\.mjs$/;
// The fallback path itself is never repaired through the fallback.
const NOT_THROUGH_FALLBACK = new Set([".claude/hooks/guard-docs-entry.mjs", `.claude/hooks/${LKG_FILE}`]);

/** Folder of the last-known-good copy for the repository at `root` (outside the repository). */
export function lkgDir(root, env = process.env) {
  const home = env.AGENT_HARNESS_HOME || path.join(os.homedir(), ".agent-harness");
  return path.join(home, "lkg", createHash("sha256").update(path.resolve(root)).digest("hex").slice(0, 16));
}

/** Dated DECISIONS entries added since HEAD that carry Decision, Why and Status. */
export function pendingEntries(root) {
  const r = spawnSync("git", ["diff", "HEAD", "--unified=0", "--no-color", "--", "docs/DECISIONS.md"], { cwd: root, encoding: "utf8", timeout: 5000 });
  if (r.status !== 0) return [];
  const added = String(r.stdout).split("\n").filter((l) => l.startsWith("+") && !l.startsWith("+++")).map((l) => l.slice(1)).join("\n");
  return added.split(/^(?=## \d{4}-\d{2}-\d{2}\b)/m)
    .filter((e) => /^## \d{4}-\d{2}-\d{2}\b/.test(e) && e.includes("**Decision:**") && e.includes("**Why:**") && e.includes("**Status:**"));
}

/** Text the call leaves in `abs`, or null when it cannot be known exactly. */
export function newText(abs, toolName, input = {}) {
  if (toolName === "Write") {
    const t = typeof input.content === "string" ? input.content : input.CodeContent;
    return typeof t === "string" ? t : null;
  }
  if (toolName !== "Edit" && toolName !== "MultiEdit") return null;
  let text;
  try { text = readFileSync(abs, "utf8"); } catch { return null; }
  const edits = Array.isArray(input.edits) ? input.edits : [input];
  for (const e of edits) {
    const oldS = e?.old_string, newS = e?.new_string;
    if (typeof oldS !== "string" || typeof newS !== "string" || !oldS) return null;
    const i = text.indexOf(oldS);
    if (i < 0) return null;
    if (e.replace_all === true) { text = text.split(oldS).join(newS); continue; }
    if (text.indexOf(oldS, i + 1) >= 0) return null;
    text = text.slice(0, i) + newS + text.slice(i + oldS.length);
  }
  return text;
}

/** True when `text` parses as an ES module (`node --check`). */
export function parses(text) {
  let dir = null;
  try {
    dir = mkdtempSync(path.join(os.tmpdir(), "lkg-check-"));
    const file = path.join(dir, "module.mjs");
    writeFileSync(file, text);
    return spawnSync(process.execPath, ["--check", file], { encoding: "utf8", timeout: 10_000 }).status === 0;
  } catch {
    return false;
  } finally {
    if (dir) try { rmSync(dir, { recursive: true, force: true }); } catch {}
  }
}

/** The fallback verdict for a Claude-format PreToolUse payload: { allow, reason }. */
export function decideFallback(payload = {}, root) {
  const refuse = (why) => ({ allow: false, reason: `Refused by the fallback write guard (guard-docs failed): ${why}` });
  try {
    const tool = String(payload?.tool_name ?? "");
    const input = payload?.tool_input ?? {};
    if (!["Write", "Edit", "MultiEdit"].includes(tool) || input.isPatch === true) return refuse("only Write, Edit and MultiEdit of a hook module are allowed until guard-docs works again.");
    const target = String(input.file_path ?? "");
    if (!target) return refuse("the call names no file.");
    const realRoot = realpathSync(root);
    const abs = path.resolve(realRoot, target);
    const rel = path.relative(realRoot, abs).split(path.sep).join("/");
    if (!MODULE_RE.test(rel) || NOT_THROUGH_FALLBACK.has(rel)) return refuse(`${rel} is not a module in .claude/hooks/ or harness/global/ the fallback may repair.`);
    if (realpathSync(path.dirname(abs)) !== path.join(realRoot, path.dirname(rel))) return refuse(`${rel} resolves outside the repository.`);
    try { if (lstatSync(abs).isSymbolicLink()) return refuse(`${rel} is a symbolic link.`); } catch { /* a new module */ }
    if (!pendingEntries(realRoot).some((e) => e.includes(`\`${rel}\``))) return refuse(`no added dated DECISIONS entry names \`${rel}\`; the owner must approve the repair first.`);
    const text = newText(abs, tool, input);
    if (text === null) return refuse(`the new text of ${rel} cannot be known exactly (an Edit must match once).`);
    if (!parses(text)) return refuse(`the new text of ${rel} does not parse (node --check).`);
    return { allow: true, reason: `Allowed by the fallback write guard: guard-docs failed, and ${rel} is named by an added DECISIONS entry and parses. Fix guard-docs now.` };
  } catch {
    return refuse("the fallback check itself failed.");
  }
}
