#!/usr/bin/env node
// PreToolUse guard for MCP tool calls (`mcp__.*` in Claude Code, `beforeMCPExecution` in Cursor,
// `mcp__*` in Codex/Antigravity). Prevents secret-file reads, inline credential/private-key leaks,
// out-of-workspace or unapproved protected file mutations, and cloud-metadata/localhost SSRF.
// Silent on clean calls (`{}`), pure synchronous `decide()` (Command-Query Separation).
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { appendHookAudit, trackSessionAnomaly } from "../../harness/global/audit.mjs";
import {
  FAIL_CLOSED_REASON,
  REFUSAL_RULES,
  SECRET_READ,
  classifyWriteRefusal,
  isSecretName,
  isSecretPath,
  pendingDecisionText,
  reasonFor,
  stripNtfsArtifacts,
} from "../../harness/global/core.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_ROOT = process.env.CLAUDE_PROJECT_DIR || path.resolve(HERE, "..", "..");
const MAX_WALK_DEPTH = 12;
const MAX_WALK_NODES = 500;

const INLINE_SECRET_RE =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|\b(?:sk-(?:proj-|ant-)[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9_]{24,}|github_pat_[A-Za-z0-9_]{24,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{32,}|xox[baprs]-[A-Za-z0-9-]{20,})\b/;
const PATH_KEY_RE = /(?:^|[_-])(?:file|path|dir|directory|folder|target|source|src|dest|destination|config|cert|key|filename|filepath)(?:$|[_-])/i;
const WRITE_KEY_RE = /^(?:file_?path|path|target(?:_?file|_?path)?|dest(?:ination)?|to_?path|filename)$/i;
const MUTATING_TOOL_RE = /(?:^|[_:-])(?:write|edit|patch|update|create|delete|remove|move|rename|copy|append|save|put)(?:$|[_:-])/i;
const URL_SCHEME_RE = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//;

const METADATA_HOSTS = new Set([
  "169.254.169.254",
  "169.254.170.2",
  "100.100.100.200",
  "metadata.google.internal",
  "metadata.goog",
  "instance-data",
  "[fd00:ec2::254]",
  "fd00:ec2::254",
  "[::ffff:a9fe:a9fe]",
  "[::ffff:169.254.169.254]",
]);

const denyOutput = (reason) => ({
  hookSpecificOutput: {
    hookEventName: "PreToolUse",
    permissionDecision: "deny",
    permissionDecisionReason: reason,
  },
});

const safeAudit = (event, root) => { try { appendHookAudit(event, root); } catch {} };
const safeAnomaly = (root, sessionId, event) => { try { return trackSessionAnomaly(root, sessionId, event); } catch { return null; } };

function isLoopbackHost(hostname) {
  const h = String(hostname ?? "").toLowerCase().replace(/\.$/, "");
  if (!h) return false;
  if (h === "localhost" || h.endsWith(".localhost") || h === "0.0.0.0") return true;
  if (h === "[::1]" || h === "::1" || h === "[::]" || h === "::" || h === "[::ffff:7f00:1]" || h === "[::ffff:127.0.0.1]") return true;
  return /^127(?:\.\d{1,3}){3}$/.test(h);
}

function isMetadataHost(hostname) {
  const h = String(hostname ?? "").toLowerCase().replace(/\.$/, "");
  if (METADATA_HOSTS.has(h)) return true;
  return /^169\.254\.\d{1,3}\.\d{1,3}$/.test(h) || h.startsWith("[::ffff:a9fe:");
}

function inspectUrlValue(raw, allowLocal) {
  const m = URL_SCHEME_RE.exec(raw);
  if (!m) return null;
  const scheme = m[1].toLowerCase();
  if (scheme === "gopher" || scheme === "dict") {
    return {
      ruleId: REFUSAL_RULES.MCP_SSRF_TARGET,
      rawReason: `unsafe URL scheme ${scheme}:// in MCP call`,
      reason: reasonFor(`MCP URL uses unsafe scheme '${scheme}://' (SSRF risk)`),
    };
  }
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    return null;
  }
  if (scheme === "file") {
    let filePath = parsed.pathname || "";
    try { filePath = decodeURIComponent(filePath); } catch {}
    if (/^\/[A-Za-z]:\//.test(filePath)) filePath = filePath.slice(1);
    const norm = stripNtfsArtifacts(filePath).replace(/\\/g, "/");
    if (norm && isSecretPath(norm)) {
      const hit = isSecretName(norm) ? path.posix.basename(norm) : norm;
      return {
        ruleId: REFUSAL_RULES.SECRET_FILE_READ,
        rawReason: `${hit} — secret file:// in MCP call`,
        reason: reasonFor(`${hit} — ${SECRET_READ}`),
      };
    }
    return { fileUrlPath: filePath };
  }
  if (scheme === "http" || scheme === "https" || scheme === "ws" || scheme === "wss") {
    if (isMetadataHost(parsed.hostname)) {
      return {
        ruleId: REFUSAL_RULES.MCP_SSRF_TARGET,
        rawReason: `${parsed.hostname} — cloud metadata SSRF in MCP call`,
        reason: reasonFor(`MCP call targets cloud metadata endpoint '${parsed.hostname}' (SSRF blocked)`),
      };
    }
    if (!allowLocal && isLoopbackHost(parsed.hostname)) {
      return {
        ruleId: REFUSAL_RULES.MCP_SSRF_TARGET,
        rawReason: `${parsed.hostname} — loopback SSRF in MCP call`,
        reason: reasonFor(`MCP call targets local loopback '${parsed.hostname}' (set HARNESS_MCP_ALLOW_LOCAL=1 only when approved by the owner)`),
      };
    }
  }
  return null;
}

function isRemoteRepositoryCall(input) {
  if (!input || typeof input !== "object" || Array.isArray(input)) return false;
  return (typeof input.owner === "string" && typeof input.repo === "string") ||
    (typeof input.repository === "string" && input.repository.includes("/"));
}

/**
 * Pure synchronous Query function (Command-Query Separation).
 * Inspects MCP tool arguments with zero disk/audit/anomaly writes.
 */
export function decide(payload = {}, root = DEFAULT_ROOT, opts = {}) {
  const sessionId = payload?.session_id || payload?.conversationId || "default";
  const shell = payload?.shell || "claude-code";
  const tool = String(payload?.tool_name ?? payload?.toolName ?? payload?.toolCall?.name ?? payload?.server_name ?? "mcp");
  const rawInput = payload?.tool_input ?? payload?.toolInput ?? payload?.toolCall?.args ?? payload?.arguments ?? payload?.parameters ?? {};
  const allowLocal = opts?.allowLocal !== undefined ? Boolean(opts.allowLocal) : process.env.HARNESS_MCP_ALLOW_LOCAL === "1";
  const hasDecision = opts?.hasDecision !== undefined ? opts.hasDecision : () => pendingDecisionText(root);

  let input = rawInput;
  if (typeof rawInput === "string" && rawInput.trim()) {
    try {
      input = JSON.parse(rawInput);
    } catch {
      input = { value: rawInput };
    }
  }
  if (!input || typeof input !== "object") {
    return { decision: "allow", status: 0, ruleId: null, reason: null, rawReason: null, sessionId, shell, tool };
  }

  const isMutating = MUTATING_TOOL_RE.test(tool);
  const remoteRepo = isRemoteRepositoryCall(input);
  let visited = 0;

  const walk = (node, keyName, depth) => {
    if (depth > MAX_WALK_DEPTH || ++visited > MAX_WALK_NODES) {
      return {
        ruleId: REFUSAL_RULES.COMMAND_TOO_COMPLEX,
        rawReason: "MCP argument tree exceeded inspection limits",
        reason: reasonFor("MCP payload is too deeply nested or large to inspect safely; split the request"),
      };
    }
    if (typeof node === "string") {
      if (INLINE_SECRET_RE.test(node)) {
        return {
          ruleId: REFUSAL_RULES.MCP_SECRET_EXPOSURE,
          rawReason: "inline credential or private key in MCP arguments",
          reason: reasonFor("passing live API keys, tokens or private keys in MCP tool arguments is forbidden"),
        };
      }
      const trimmed = node.trim();
      if (!trimmed) return null;

      const urlCheck = inspectUrlValue(trimmed, allowLocal);
      if (urlCheck?.ruleId) return urlCheck;

      const candidatePath = urlCheck?.fileUrlPath ?? trimmed;
      const singleLine = candidatePath.length <= 512 && !/[\r\n]/.test(candidatePath);
      if (singleLine && !URL_SCHEME_RE.test(trimmed)) {
        const norm = stripNtfsArtifacts(candidatePath).replace(/\\/g, "/");
        if (norm && (PATH_KEY_RE.test(keyName) || !/\s/.test(norm)) && isSecretPath(norm)) {
          const hit = isSecretName(norm) ? path.posix.basename(norm) : norm;
          return {
            ruleId: REFUSAL_RULES.SECRET_FILE_READ,
            rawReason: `${hit} — secret path in MCP arguments`,
            reason: reasonFor(`${hit} — ${SECRET_READ}`),
          };
        }
      }

      if (isMutating && singleLine && (urlCheck?.fileUrlPath || (!URL_SCHEME_RE.test(trimmed) && WRITE_KEY_RE.test(keyName)))) {
        const checkWrite = !remoteRepo || /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(candidatePath);
        if (checkWrite) {
          const writeHit = classifyWriteRefusal(candidatePath, root, { hasDecision });
          if (writeHit) {
            return {
              ruleId: writeHit.ruleId,
              rawReason: writeHit.reason,
              reason: writeHit.reason.length <= 380 ? writeHit.reason : `${writeHit.reason.slice(0, 377)}...`,
            };
          }
        }
      }
      return null;
    }
    if (Array.isArray(node)) {
      for (const item of node) {
        const hit = walk(item, keyName, depth + 1);
        if (hit) return hit;
      }
      return null;
    }
    if (node && typeof node === "object") {
      for (const [k, v] of Object.entries(node)) {
        const hit = walk(v, k, depth + 1);
        if (hit) return hit;
      }
    }
    return null;
  };

  const hit = walk(input, "", 0);
  if (!hit) {
    return { decision: "allow", status: 0, ruleId: null, reason: null, rawReason: null, sessionId, shell, tool };
  }
  return {
    decision: "deny",
    status: 0,
    ruleId: hit.ruleId,
    reason: hit.reason,
    rawReason: hit.rawReason,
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
      safeAudit({ session: verdict.sessionId, shell: verdict.shell, hook: "guard-mcp", tool: verdict.tool, decision: "allow", durationMs: performance.now() - t0 }, root);
    }
    return { status: 0, output: {} };
  }
  let reason = verdict.reason;
  if (shouldAudit) {
    const anomaly = safeAnomaly(root, verdict.sessionId, { hook: "guard-mcp", tool: verdict.tool, decision: "deny", command: verdict.tool });
    if (anomaly?.warning && reason.length + anomaly.warning.length + 1 <= 400) reason = `${reason}\n${anomaly.warning}`;
    safeAudit({ session: verdict.sessionId, shell: verdict.shell, hook: "guard-mcp", tool: verdict.tool, decision: "deny", ruleId: verdict.ruleId, reason: verdict.rawReason, durationMs: performance.now() - t0 }, root);
  }
  return {
    status: 0,
    output: denyOutput(reason),
    ...(verdict.ruleId ? { ruleId: verdict.ruleId } : {}),
  };
}

function failClosed() {
  safeAudit({ hook: "guard-mcp", shell: "claude-code", tool: "mcp", decision: "deny", reason: FAIL_CLOSED_REASON }, DEFAULT_ROOT);
  process.stdout.write(JSON.stringify(denyOutput(FAIL_CLOSED_REASON)));
  process.stderr.write(FAIL_CLOSED_REASON);
  process.exitCode = 2;
}

async function main() {
  let raw = "";
  for await (const chunk of process.stdin) raw += chunk;
  try {
    if (!raw.trim()) return failClosed();
    const payload = JSON.parse(raw);
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) return failClosed();
    const { output } = evaluate(payload);
    process.stdout.write(JSON.stringify(output));
  } catch {
    failClosed();
  }
}

if (import.meta.main ?? (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)) {
  main().catch(failClosed);
}
