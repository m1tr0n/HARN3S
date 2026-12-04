#!/usr/bin/env node
// Sanitized Cross-PC Harness Incident Collector & Privacy Scrubber (v5.0).
// Writes 1 immutable JSON file per incident under `benchmarks/incidents/` (zero merge conflicts across PCs)
// after stripping all host home/workspace paths, local usernames, and credential patterns.
//
// Usage:
//   node scripts/harness-incident.mjs --hook <name> --reason "<text>" [--severity COLD|ERROR|FP] [--repro "<hint>"] [--scope universal|repo-calibrated|model-specific] [--json]
import { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CORE_URL = existsSync(new URL("./core.mjs", import.meta.url))
  ? new URL("./core.mjs", import.meta.url)
  : new URL("../harness/global/core.mjs", import.meta.url);
const { writeAtomicText } = await import(CORE_URL);

const VALID_SCOPES = new Set(["universal", "repo-calibrated", "model-specific"]);
const VALID_SEVERITIES = new Set(["HOT", "COLD", "ERROR", "FP", "ROLLBACK"]);

/** Anonymous 8-hex machine fingerprint (never exposes hostname or username). */
export function machineHash(salt = "") {
  const raw = `${os.hostname()}:${process.platform}:${os.arch()}:${salt}`;
  return createHash("sha256").update(raw, "utf8").digest("hex").slice(0, 8);
}

function escapeRegExp(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Strips absolute host/home/workspace paths and secrets from incident telemetry text. */
export function scrubIncidentText(raw, { workspacePath = null, homeDir = os.homedir() } = {}) {
  let out = String(raw ?? "");
  if (workspacePath) {
    const normWs = path.resolve(String(workspacePath)).replace(/\\/g, "/").replace(/\/+$/, "");
    const winWs = normWs.replace(/\//g, "\\");
    if (normWs.length >= 3) out = out.replace(new RegExp(escapeRegExp(normWs), "gi"), "<WORKSPACE>");
    if (winWs.length >= 3 && winWs !== normWs) out = out.replace(new RegExp(escapeRegExp(winWs), "gi"), "<WORKSPACE>");
  }
  if (homeDir) {
    const normHome = path.resolve(String(homeDir)).replace(/\\/g, "/").replace(/\/+$/, "");
    const winHome = normHome.replace(/\//g, "\\");
    if (normHome.length >= 3) out = out.replace(new RegExp(escapeRegExp(normHome), "gi"), "<HOME>");
    if (winHome.length >= 3 && winHome !== normHome) out = out.replace(new RegExp(escapeRegExp(winHome), "gi"), "<HOME>");
  }
  return out
    .replace(/[\r\n\t]+/g, " ")
    .replace(/(?:\/home|\/Users)\/[A-Za-z0-9._-]+/g, "<HOME>")
    .replace(/[A-Za-z]:(?:\\+|\/)Users(?:\\+|\/)[A-Za-z0-9._-]+/gi, "<HOME>")
    .replace(/-----BEGIN [A-Z0-9 ]+-----/g, "[REDACTED_KEY]")
    .replace(/\b(?:sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9_]{8,}|AKIA[0-9A-Z]{8,}|xox[baprs]-[A-Za-z0-9-]{8,}|AIza[0-9A-Za-z_-]{8,})\b/g, "[REDACTED]")
    .replace(/\b(Bearer)\s+[A-Za-z0-9._+/=-]{8,}/gi, "$1 [REDACTED]")
    .replace(/([a-z][a-z0-9+.-]*:\/\/)([^:@/\s]+):([^@/\s]+)@/gi, "$1[REDACTED]@")
    .replace(/\b([A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|DSN|AUTH|CREDENTIAL|DATABASE_URL|POSTGRES(?:QL)?_URL|REDIS_URL|MONGO(?:DB)?_UR[IL])[A-Z0-9_]*)=("[^"]*"|'[^']*'|[^\s;]+)/gi, "$1=[REDACTED]")
    .replace(/\s+/g, " ")
    .trim();
}

const PRIVACY_LEAK_RULES = [
  { id: "posix-home-path", re: /(?:^|[\s"'`(=:])(?:\/home|\/Users)\/[A-Za-z0-9._-]+(?:\/|[\s"'`),;:]|$)/g, label: "host POSIX home path (/home/<user> or /Users/<user>)" },
  { id: "windows-user-path", re: /[A-Za-z]:(?:\\+|\/)Users(?:\\+|\/)[A-Za-z0-9._-]+/gi, label: "host Windows user path (C:\\Users\\<user>)" },
  { id: "private-key-header", re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g, label: "private key header" },
  { id: "provider-token", re: /\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,})\b/g, label: "API/provider token" },
  { id: "bearer-token", re: /\bBearer\s+(?!\[REDACTED\])[A-Za-z0-9._+/=-]{8,}/gi, label: "Bearer token" },
  { id: "secret-assignment", re: /\b[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|DSN|DATABASE_URL|POSTGRES(?:QL)?_URL|REDIS_URL|MONGO(?:DB)?_UR[IL])[A-Z0-9_]*=(?!\[REDACTED\]|""|''|\s*$)(?:"[^"]{4,}"|'[^']{4,}'|[^\s;,"']{4,})/gi, label: "secret env assignment" },
  { id: "credential-url", re: /[a-z][a-z0-9+.-]*:\/\/[^:@/\s]{2,}:(?!\[REDACTED\])[^@/\s]{4,}@/gi, label: "embedded URL credentials" },
];

/** Scans text (incident JSON or git diff added lines) for leaked host paths or raw credentials. */
export function scanTextForPrivacyLeaks(text, { allowPatterns = [] } = {}) {
  const findings = [];
  const lines = String(text ?? "").split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (allowPatterns.some((re) => re.test(line))) continue;
    for (const rule of PRIVACY_LEAK_RULES) {
      rule.re.lastIndex = 0;
      const m = rule.re.exec(line);
      if (m) {
        findings.push({ line: i + 1, rule: rule.id, label: rule.label, sample: m[0].trim().slice(0, 48) });
      }
    }
  }
  return findings;
}

function currentCommit(cwd) {
  try {
    return execFileSync("git", ["rev-parse", "--short", "HEAD"], { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim() || "unknown";
  } catch {
    return "unknown";
  }
}

/** Builds a normalized, privacy-scrubbed incident record ready for cross-PC Git sync. */
export function scrubIncidentData(raw = {}, opts = {}) {
  const hook = scrubIncidentText(raw.hook || "unknown", opts).slice(0, 32) || "unknown";
  const shell = scrubIncidentText(raw.shell || "unknown", opts).slice(0, 24) || "unknown";
  const platform = String(raw.platform || process.platform).slice(0, 16);
  const nodeVersion = String(raw.nodeVersion || `v${process.versions.node.split(".")[0]}.x`).slice(0, 16);
  const severityRaw = String(raw.severity || "ERROR").toUpperCase();
  const severity = VALID_SEVERITIES.has(severityRaw) ? severityRaw : "ERROR";
  const scopeRaw = String(raw.transferScope || raw.scope || "universal").toLowerCase();
  const transferScope = VALID_SCOPES.has(scopeRaw) ? scopeRaw : "universal";
  const sanitizedReason = scrubIncidentText(raw.reason || raw.sanitizedReason || "unspecified harness error", opts).slice(0, 280);
  const reproHint = scrubIncidentText(raw.reproHint || raw.repro || "", opts).slice(0, 280);
  const mHash = String(raw.machineHash || machineHash(opts.machineSalt || "")).replace(/[^0-9a-f]/gi, "").slice(0, 8) || machineHash();
  const fingerprint = createHash("sha256")
    .update(`${hook}|${platform}|${severity}|${sanitizedReason.toLowerCase()}`, "utf8")
    .digest("hex")
    .slice(0, 16);
  const stamp = new Date().toISOString();
  const ymd = stamp.slice(0, 10).replace(/-/g, "");
  const shortId = randomBytes(3).toString("hex");
  const safeCustomId = raw.id ? String(raw.id).replace(/[^A-Za-z0-9_-]/g, "").slice(0, 48) : "";
  const id = safeCustomId || `INC-${ymd}-${mHash.slice(0, 4)}-${shortId}`;

  return {
    schemaVersion: "1.0.0",
    id,
    fingerprint,
    createdAt: stamp,
    machineHash: mHash,
    platform,
    nodeVersion,
    shell,
    harnessCommit: String(raw.harnessCommit || currentCommit(opts.repoRoot || path.resolve(HERE, ".."))).slice(0, 16),
    hook,
    severity,
    transferScope,
    sanitizedReason,
    reproHint,
    status: String(raw.status || "open"),
  };
}

/** Lists all incident JSON records inside `incidentsDir`. */
export function listIncidents(incidentsDir) {
  if (!incidentsDir || !existsSync(incidentsDir)) return [];
  const files = readdirSync(incidentsDir).filter((f) => f.endsWith(".json")).sort();
  const out = [];
  for (const f of files) {
    try {
      const fullPath = path.join(incidentsDir, f);
      const data = JSON.parse(readFileSync(fullPath, "utf8"));
      if (data && typeof data === "object") out.push({ file: f, filePath: fullPath, data });
    } catch {}
  }
  return out;
}

/**
 * Persists a privacy-scrubbed incident to `benchmarks/incidents/<YYYYMMDD>-<machineHash>-<shortId>.json`.
 * Deduplicates against existing open incidents with the same `fingerprint` in `incidentsDir`.
 */
export function recordIncident(raw = {}, opts = {}) {
  const repoRoot = path.resolve(opts.repoRoot || path.resolve(HERE, ".."));
  const incidentsDir = path.resolve(opts.incidentsDir || path.join(repoRoot, "benchmarks", "incidents"));
  const incident = scrubIncidentData(raw, { ...opts, repoRoot });

  mkdirSync(incidentsDir, { recursive: true });
  const existing = listIncidents(incidentsDir).find(
    (entry) => entry.data?.fingerprint === incident.fingerprint && entry.data?.status === "open"
  );
  if (existing && !opts.allowDuplicate) {
    return { created: false, deduplicated: true, filePath: existing.filePath, incident: existing.data };
  }

  const ymd = incident.createdAt.slice(0, 10).replace(/-/g, "");
  const rawSuffix = String(incident.id.split("-").pop() || "").replace(/[^A-Za-z0-9_]/g, "").slice(0, 16);
  const suffix = rawSuffix || randomBytes(3).toString("hex");
  const fileName = `${ymd}-${incident.machineHash}-${suffix}.json`;
  const filePath = path.resolve(incidentsDir, fileName);
  const rel = path.relative(incidentsDir, filePath);
  if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error(`Refused unsafe incident path: ${fileName}`);
  }
  writeAtomicText(filePath, JSON.stringify(incident, null, 2) + "\n", 0o644);
  return { created: true, deduplicated: false, filePath, incident };
}

function parseCliArgs(argv) {
  const opts = { hook: "unknown", reason: "", repro: "", severity: "ERROR", scope: "universal", shell: "cli", json: false, list: false, repoRoot: path.resolve(HERE, "..") };
  const val = (i, f) => {
    if (i + 1 >= argv.length) throw new Error(`Missing value for ${f}`);
    return argv[i + 1];
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--json") opts.json = true;
    else if (a === "--list") opts.list = true;
    else if (a === "--hook") opts.hook = val(i++, a);
    else if (a === "--reason" || a === "--title") opts.reason = val(i++, a);
    else if (a === "--repro") opts.repro = val(i++, a);
    else if (a === "--severity") opts.severity = val(i++, a);
    else if (a === "--scope" || a === "--transfer-scope") opts.scope = val(i++, a);
    else if (a === "--shell") opts.shell = val(i++, a);
    else if (a === "--repo") opts.repoRoot = path.resolve(val(i++, a));
  }
  return opts;
}

if (import.meta.main ?? (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href)) {
  const opts = parseCliArgs(process.argv.slice(2));
  const incidentsDir = path.join(opts.repoRoot, "benchmarks", "incidents");
  if (opts.list) {
    const items = listIncidents(incidentsDir);
    if (opts.json) console.log(JSON.stringify(items.map((x) => ({ file: x.file, ...x.data })), null, 2));
    else {
      console.log(`Incidents (${items.length}) in ${incidentsDir}:`);
      for (const item of items) {
        console.log(`  [${item.data.status}] ${item.data.id} (${item.data.platform}/${item.data.hook}/${item.data.severity}): ${item.data.sanitizedReason}`);
      }
    }
    process.exit(0);
  }
  if (!opts.reason.trim()) {
    console.error("Usage: node scripts/harness-incident.mjs --hook <name> --reason \"<text>\" [--severity COLD|ERROR|FP] [--repro \"<hint>\"] [--scope universal|repo-calibrated|model-specific]");
    process.exit(2);
  }
  const res = recordIncident(
    { hook: opts.hook, reason: opts.reason, reproHint: opts.repro, severity: opts.severity, transferScope: opts.scope, shell: opts.shell },
    { repoRoot: opts.repoRoot, workspacePath: process.cwd() }
  );
  if (opts.json) console.log(JSON.stringify(res, null, 2));
  else console.log(`${res.created ? "Recorded" : "Deduplicated"} incident ${res.incident.id} -> ${res.filePath}`);
}
