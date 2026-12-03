#!/usr/bin/env node
// PostToolUse on Bash. Keeps a redacted 0o600 spool of large command outputs on disk,
// emits a compact verified structural digest, and signals `verifiedPass: true` to AutoRL Perceptor.
import { mkdirSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { appendHookAudit, trackSessionAnomaly } from "../../harness/global/audit.mjs";
import { buildCompactBashDigest } from "../../harness/global/output-compressor.mjs";
import { consumeQuoteOrEscape, tokenizeShellArgs, unwrapCommandTokens } from "../../harness/global/shell-parser.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_ROOT = process.env.CLAUDE_PROJECT_DIR || path.resolve(HERE, "..", "..");
const LOUD_CHARS = 8_000;
const KEEP = 40;

const safeAudit = (event, root) => { try { appendHookAudit(event, root); } catch {} };
const safeAnomaly = (root, sessionId, event) => { try { return trackSessionAnomaly(root, sessionId, event); } catch { return null; } };

function sanitizeSpoolText(raw) {
  return String(raw ?? "")
    .replace(/-----BEGIN [A-Z0-9 ]+-----[\s\S]*?-----END [A-Z0-9 ]+-----/g, "[REDACTED_PRIVATE_KEY]")
    .replace(/-----BEGIN [A-Z0-9 ]+-----/g, "[REDACTED_KEY]")
    .replace(/\b(?:sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9_]{8,}|AKIA[0-9A-Z]{8,}|xox[baprs]-[A-Za-z0-9-]{8,}|AIza[0-9A-Za-z_-]{8,})\b/g, "[REDACTED]")
    .replace(/\b(Bearer)\s+[A-Za-z0-9._+/=-]{8,}/gi, "$1 [REDACTED]")
    .replace(/([a-z][a-z0-9+.-]*:\/\/)([^:@/\s]+):([^@/\s]+)@/gi, "$1[REDACTED]@")
    .replace(/\b([A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|DSN|AUTH|CREDENTIAL)[A-Z0-9_]*)=("[^"]*"|'[^']*'|[^\s;]+)/gi, "$1=[REDACTED]");
}

function textOf(response, depth = 0) {
  if (typeof response === "string") return response;
  if (!response || typeof response !== "object" || depth > 3) return "";
  if (Array.isArray(response)) return response.map((item) => textOf(item, depth + 1)).filter(Boolean).join("\n");
  const parts = [];
  for (const key of ["stdout", "stderr", "output", "content", "text"]) {
    const v = response[key];
    if (typeof v === "string") parts.push(v);
    else if (v && typeof v === "object") { const sub = textOf(v, depth + 1); if (sub) parts.push(sub); }
  }
  return parts.join("\n");
}

function splitAndOnlyStages(command) {
  const str = String(command ?? "").trim(), stages = [], q = { single: false, double: false, ansiC: false };
  if (!str) return null;
  let start = 0;
  for (let i = 0; i < str.length; i++) {
    const step = consumeQuoteOrEscape(str, i, q);
    if (step > 0) { i += step - 1; continue; }
    if (q.double) continue;
    const c = str[i];
    if (c === ";" || c === "\n" || c === "\r") return null;
    if (c === "|" && str[i - 1] !== ">") return null;
    if (c === "&" && str[i + 1] === "&") {
      stages.push(str.slice(start, i).trim());
      i += 1;
      start = i + 1;
    } else if (c === "&" && str[i - 1] !== ">" && str[i - 1] !== "<" && str[i + 1] !== ">") {
      return null;
    }
  }
  stages.push(str.slice(start).trim());
  return stages.every(Boolean) ? stages : null;
}

function isSingleVerificationStage(stage) {
  const toks = tokenizeShellArgs(stage);
  if (toks.includes("!")) return false;
  const { bin, args } = unwrapCommandTokens(toks);
  if (!bin) return false;
  if (bin === "npm" || bin === "pnpm" || bin === "yarn" || bin === "bun") {
    if (args[0] === "test" || args[0] === "t") return true;
    return (args[0] === "run" || args[0] === "run-script") && /^(?:test(?::[a-z0-9_-]+)?|rules:check|floor:check|verify)$/i.test(String(args[1] ?? ""));
  }
  if (bin === "node" || bin === "nodejs") {
    return args.includes("--test") || args.some((a) => /^(?:\.\/)?scripts\/(?:rules-check|floor-guard)\.mjs$/i.test(a.replace(/\\/g, "/")));
  }
  if (bin === "pytest") return true;
  if ((bin === "python" || bin === "python3") && args[0] === "-m" && args[1] === "pytest") return true;
  return (bin === "go" || bin === "cargo" || bin === "flutter") && args[0] === "test";
}

export function isVerificationCommand(command) {
  const stages = splitAndOnlyStages(command);
  return Boolean(stages && stages.some(isSingleVerificationStage));
}

function responseSucceeded(response, text) {
  if (response && typeof response === "object") {
    for (const k of ["exitCode", "exit_code", "status", "returncode"]) {
      if (response[k] !== undefined && response[k] !== null) return Number(response[k]) === 0;
    }
    if (response.is_error === true || response.interrupted === true || Boolean(response.error)) return false;
    if (/\bexited with code ([1-9]\d*)\b/i.test(text)) return false;
    if (/(?:^|\n)\s*(?:FAIL\b|# fail [1-9]|FAILED\b|✖|not ok\b)|===\s*\d+\s+failed\b/m.test(text)) return false;
    if ("stdout" in response || "stderr" in response || "output" in response || "content" in response) return true;
  }
  if (/\bexited with code ([1-9]\d*)\b/i.test(text)) return false;
  return /\bexited with code 0\b/i.test(text);
}

function prune(spoolDir) {
  try {
    const files = readdirSync(spoolDir)
      .filter((f) => f.endsWith(".txt"))
      .map((f) => ({ f, t: statSync(path.join(spoolDir, f)).mtimeMs }))
      .sort((a, b) => b.t - a.t);
    for (const { f } of files.slice(KEEP)) rmSync(path.join(spoolDir, f), { force: true });
  } catch {
    /* ignore */
  }
}

function spool(command, safeText, root = DEFAULT_ROOT) {
  try {
    const spoolDir = path.join(root, ".claude", "hooks", ".observations");
    mkdirSync(spoolDir, { recursive: true, mode: 0o700 });
    const stamp = new Date().toISOString().replace(/[-:]/g, "").replace(/\..+$/, "");
    let h = 0;
    for (const ch of `${stamp}|${command}|${safeText.length}`) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
    const file = path.join(spoolDir, `${stamp}-${h.toString(36)}.txt`);
    writeFileSync(file, `$ ${sanitizeSpoolText(command)}\n\n${safeText}`, { encoding: "utf8", mode: 0o600 });
    prune(spoolDir);
    return path.relative(root, file).split(path.sep).join("/");
  } catch {
    return null;
  }
}

export function evaluate(parsed = {}, root = DEFAULT_ROOT, opts = {}) {
  const t0 = performance.now();
  const sessionId = parsed?.session_id || parsed?.conversationId || "default";
  const shell = parsed?.shell || "claude-code";
  const command = String(parsed?.tool_input?.command ?? "");
  const text = textOf(parsed?.tool_response);

  if (isVerificationCommand(command) && responseSucceeded(parsed?.tool_response, text)) {
    safeAnomaly(root, sessionId, { hook: "after-bash", tool: "Bash", verifiedPass: true });
  }

  if (text.length < LOUD_CHARS) return { status: 0, output: {} };

  const safeText = sanitizeSpoolText(text);
  const rawBytes = Buffer.byteLength(safeText, "utf8");
  const kb = Math.round(rawBytes / 1000);
  const tokens = Math.round(rawBytes / 4);
  const saved = spool(command, safeText, root);
  const digest = buildCompactBashDigest(safeText, { maxErrorLines: 5 });
  const errNote = digest.errSnippets.length > 0 ? `\nKey errors:\n${digest.errSnippets.join("\n")}` : "";
  const ctx =
    `Output ~${kb} KB (~${tokens} tok, basis: inferred) | shape=${digest.shape} | ${digest.summary}${errNote}` +
    (saved ? `\nSpool: \`${saved}\` — inspect via \`node scripts/rlm-slice.mjs ${saved} --ask "<query>"\` or \`--toc\` instead of re-running.` : "");
  const keptBytes = Buffer.byteLength(ctx, "utf8");

  if (opts?.audit !== false) {
    safeAudit({
      session: sessionId,
      shell,
      hook: "after-bash",
      tool: "Bash",
      decision: "warn",
      command,
      truncated: Boolean(saved),
      rawBytes,
      keptBytes,
      elidedBytes: Math.max(0, rawBytes - keptBytes),
      evidenceBasis: "observed_bytes",
      reason: `spooled ~${kb}KB (${digest.shape})`,
      durationMs: performance.now() - t0,
    }, root);
  }

  return {
    status: 0,
    output: {
      hookSpecificOutput: {
        hookEventName: "PostToolUse",
        additionalContext: ctx,
      },
    },
  };
}

async function main() {
  let payload = "";
  for await (const chunk of process.stdin) payload += chunk;

  let parsed = {};
  try {
    parsed = JSON.parse(payload);
  } catch {
    return process.stdout.write("{}");
  }

  const { output } = evaluate(parsed, DEFAULT_ROOT);
  process.stdout.write(JSON.stringify(output));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(() => process.stdout.write("{}"));
}
