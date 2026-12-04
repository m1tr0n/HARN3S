#!/usr/bin/env node
// PreToolUse guard for Read|Grep|Glob in Claude Code and Antigravity (`guard-read`).
// Blocks reading secret files (`isSecretName`: `.env*` except examples, private keys,
// `.npmrc`, `.netrc`, `*.pem`, `*.key`) and paths listed in `.claude/settings.json`
// `permissions.deny` `Read(...)`.
import { readFileSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { appendHookAudit, trackSessionAnomaly } from "../../harness/global/audit.mjs";
import { FAIL_CLOSED_REASON, REFUSAL_RULES, SECRET_READ, extractReadCandidates, isSecretName, isSecretPath, reasonFor, stripNtfsArtifacts, treeHasSecret } from "../../harness/global/core.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_ROOT = process.env.CLAUDE_PROJECT_DIR || path.resolve(HERE, "..", "..");

const denyOutput = (reason) => ({
  hookSpecificOutput: {
    hookEventName: "PreToolUse",
    permissionDecision: "deny",
    permissionDecisionReason: reason,
  },
});

const safeAudit = (event, root) => { try { appendHookAudit(event, root); } catch {} };
const safeAnomaly = (root, sessionId, event) => { try { return trackSessionAnomaly(root, sessionId, event); } catch { return null; } };

function loadReadDenyRules(root) {
  try {
    const settings = JSON.parse(readFileSync(path.join(root, ".claude", "settings.json"), "utf8"));
    const deny = settings?.permissions?.deny ?? [];
    return deny
      .filter((r) => r.startsWith("Read(") && r.endsWith(")"))
      .map((r) => r.slice(5, -1).replace(/^\.\//, ""));
  } catch {
    return [];
  }
}

export function checkReadPaths(candidates, root = DEFAULT_ROOT) {
  const deniedList = loadReadDenyRules(root).map((d) => d.toLowerCase());
  for (const val of candidates) {
    if (typeof val !== "string" || !val.trim()) continue;
    const norm = stripNtfsArtifacts(val).replace(/\\/g, "/");
    if (!norm) continue;
    if (isSecretPath(norm)) return isSecretName(norm) ? path.posix.basename(norm) : norm;
    try {
      const rel = path.relative(root, path.resolve(root, norm)).split(path.sep).join("/");
      const hit = deniedList.find((d) => rel.toLowerCase() === d);
      if (hit) return hit;
    } catch {}
  }
  return null;
}

/**
 * Audit F25, Grep tool (DECISIONS 2026-12-04 fix 14): matching lines from a whole tree that holds a
 * secret file, with no file filter, would print secret values. Names-only output stays allowed.
 * Returns the searched directory (relative to root) or null.
 */
export function grepOverSecretTree(toolName, input = {}, root = DEFAULT_ROOT, cwd = null) {
  const claude = toolName === "Grep", agy = toolName === "grep_search";
  if (!claude && !agy) return null;
  const lines = claude ? input.output_mode === "content" : input.MatchPerLine === true;
  const filtered = claude ? Boolean(input.glob || input.type) : (Array.isArray(input.Includes) ? input.Includes.length > 0 : Boolean(input.Includes));
  if (!lines || filtered) return null;
  const base = cwd ? path.resolve(root, String(cwd)) : root;
  const dir = path.resolve(base, String((claude ? input.path : input.SearchPath) || "."));
  try { if (!statSync(dir).isDirectory()) return null; } catch { return null; }
  return treeHasSecret(dir) ? (path.relative(root, dir).split(path.sep).join("/") || ".") : null;
}

/**
 * Pure synchronous Query function (Command-Query Separation).
 * Computes the read guard verdict with zero disk/audit/anomaly side effects.
 */
export function decide(payload = {}, root = DEFAULT_ROOT, _opts = {}) {
  const sessionId = payload?.session_id || payload?.conversationId || "default";
  const shell = payload?.shell || "claude-code";
  const input = payload?.tool_input ?? payload?.toolCall?.args ?? {};
  const toolName = String(payload?.tool_name ?? payload?.toolCall?.name ?? "");
  const tool = toolName || "Read";
  const candidates = extractReadCandidates(toolName, input);
  const hit = checkReadPaths(candidates, root);
  const targetRel = candidates[0] || hit || "";
  const tree = hit ? null : grepOverSecretTree(toolName, input, root, payload?.cwd);
  if (tree) {
    return {
      decision: "deny",
      status: 0,
      ruleId: REFUSAL_RULES.SECRET_FILE_READ,
      reason: reasonFor(`matching lines from '${tree}', a tree that holds secret files — ${SECRET_READ} Add a \`glob\` or \`type\` filter, search a narrower path, or list file names only (output_mode files_with_matches).`),
      rawReason: `${tree} — tree-wide grep over secret files`,
      hit: tree,
      targetRel: tree,
      sessionId,
      shell,
      tool,
    };
  }

  if (!hit) {
    return {
      decision: "allow",
      status: 0,
      ruleId: null,
      reason: null,
      rawReason: null,
      hit: null,
      targetRel,
      sessionId,
      shell,
      tool,
    };
  }

  return {
    decision: "deny",
    status: 0,
    ruleId: REFUSAL_RULES.SECRET_FILE_READ,
    reason: reasonFor(`${hit} — ${SECRET_READ}`),
    rawReason: `${hit} — secret read`,
    hit,
    targetRel,
    sessionId,
    shell,
    tool,
  };
}

export function evaluate(payload = {}, root = DEFAULT_ROOT, opts = {}) {
  const t0 = performance.now();
  const shouldAudit = opts?.audit !== false;
  const verdict = decide(payload, root, opts);

  if (verdict.decision === "allow") {
    if (shouldAudit) {
      safeAnomaly(root, verdict.sessionId, { hook: "guard-read", tool: verdict.tool, decision: "allow", targetRel: verdict.targetRel });
      safeAudit({ session: verdict.sessionId, shell: verdict.shell, hook: "guard-read", tool: verdict.tool, decision: "allow", ruleId: verdict.ruleId, targetRel: verdict.targetRel, durationMs: performance.now() - t0 }, root);
    }
    return { status: 0, output: {} };
  }

  let reason = verdict.reason;
  if (shouldAudit) {
    const anomaly = safeAnomaly(root, verdict.sessionId, { hook: "guard-read", tool: verdict.tool, decision: "deny", targetRel: verdict.targetRel });
    if (anomaly?.warning) reason = `${reason}\n${anomaly.warning}`;
    safeAudit({ session: verdict.sessionId, shell: verdict.shell, hook: "guard-read", tool: verdict.tool, decision: "deny", ruleId: verdict.ruleId, reason: verdict.rawReason, targetRel: verdict.targetRel, durationMs: performance.now() - t0 }, root);
  }
  return {
    status: 0,
    output: denyOutput(reason),
    ...(verdict.ruleId ? { ruleId: verdict.ruleId } : {}),
  };
}

function failClosed() {
  safeAudit({ hook: "guard-read", shell: "claude-code", tool: "Read", decision: "deny", reason: FAIL_CLOSED_REASON }, DEFAULT_ROOT);
  process.stdout.write(JSON.stringify(denyOutput(FAIL_CLOSED_REASON)));
  process.stderr.write(FAIL_CLOSED_REASON);
  process.exitCode = 2;
}

async function main() {
  let raw = "";
  for await (const chunk of process.stdin) raw += chunk;
  try {
    if (!raw.trim()) {
      failClosed();
      return;
    }
    const payload = JSON.parse(raw);
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
      failClosed();
      return;
    }
    const { output } = evaluate(payload);
    process.stdout.write(JSON.stringify(output));
  } catch {
    failClosed();
  }
}

if (import.meta.main ?? (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)) {
  main().catch(failClosed);
}
