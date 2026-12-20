#!/usr/bin/env node
// Zero-dependency SelfSearch & Context Economy Profiler (replaces token-report.ts & self-search).
//
// 1. Static Context Budget Audit:
//    - Measures byte and estimated token footprint of always-on rules (AGENTS.md, CLAUDE.md,
//      GEMINI.md, docs/MODEL-RULES.md, .cursor/rules/*.mdc, .claude/rules/*.md) plus
//      docs/SESSION.md, docs/DECISIONS.md, and agents/*.md against 24 KB & token ceilings.
//    - Audits all skills in .agents/skills/ for progressive disclosure (`disable-model-invocation`
//      in YAML frontmatter and Codex `agents/openai.yaml`).
// 2. Empirical Trajectory Mining:
//    - Reads `~/.agent-harness/audit/<keyOf(ROOT)>/*.jsonl` first (falling back to workspace-matched
//      `transcript_full.jsonl` / `transcript.jsonl` filtered by `cwd` / `workspacePaths`),
//      deduplicating edit churn by workspace-relative path and counting `updatedInput` wraps &
//      `agy-adapter` denials.
//
// Usage:
//   node scripts/harness-metrics.mjs [--strict]
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { summarizeActorTelemetry } from "../harness/global/audit.mjs";
import { keyOf } from "../harness/global/core.mjs";

const ROOT = process.env.CLAUDE_PROJECT_DIR || process.cwd();
const strict = process.argv.includes("--strict");

export const BUDGET_CAPS = Object.freeze({
  STATIC_RULES_MAX_TOKENS: 4500,
  IDLE_SKILLS_MAX_TOKENS: 500,
  SINGLE_RULE_FILE_MAX_BYTES: 24_000,
  SINGLE_SKILL_MAX_BYTES: 8_500,
});

export const STATIC_RULE_FILES = Object.freeze([
  "AGENTS.md",
  "CLAUDE.md",
  "GEMINI.md",
  "docs/MODEL-RULES.md",
  ".cursor/rules/harness.mdc",
]);

const EDIT_TOOL_RE =
  /^(Write|Edit|MultiEdit|write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content)$/i;

export const estimateTokens = (text) => Math.ceil(Buffer.byteLength(text, "utf8") / 4);

/** In-process hook budget from docs/CONSTRAINTS.md; audit `durationMs` is measured inside the hook process. */
export const HOOK_P95_BUDGET_MS = 25;

/** Computes latency summary (`count`, `p50Ms`, `p95Ms`, `maxMs`) rounded to 2 decimals (Pattern 27). */
export function computeLatencyStats(samples = []) {
  const valid = (Array.isArray(samples) ? samples : [])
    .map((v) => Number(v))
    .filter((v) => Number.isFinite(v) && v >= 0)
    .sort((a, b) => a - b);
  const count = valid.length;
  if (count === 0) {
    return { count: 0, p50Ms: 0, p95Ms: 0, maxMs: 0 };
  }
  const round2 = (n) => Math.round(n * 100) / 100;
  const pct = (p) => valid[Math.min(count - 1, Math.max(0, Math.ceil(p * count) - 1))];
  return {
    count,
    p50Ms: round2(pct(0.5)),
    p95Ms: round2(pct(0.95)),
    maxMs: round2(valid[count - 1]),
  };
}

function extractFrontmatter(content) {
  const m = content.match(/^---\r?\n([\s\S]*?)\r?\n---/);
  return m ? m[1] : "";
}

function inspectTextFile(root, rel) {
  const abs = path.join(root, rel);
  if (!existsSync(abs)) return null;
  const content = readFileSync(abs, "utf8");
  const bytes = Buffer.byteLength(content, "utf8");
  return {
    rel,
    content,
    lines: content.split(/\r?\n/).length,
    chars: content.length,
    bytes,
    tokens: estimateTokens(content),
  };
}

function listFilesByExt(root, relDir, ext) {
  const dir = path.join(root, relDir);
  if (!existsSync(dir)) return [];
  try {
    return readdirSync(dir)
      .filter((f) => f.endsWith(ext))
      .sort()
      .map((f) => `${relDir}/${f}`);
  } catch {
    return [];
  }
}

export function measureStaticBudget(root = ROOT) {
  const failures = [];
  const staticFiles = [];
  const seenRuleFiles = new Set();
  let staticTokens = 0;

  const checkRuleFile = (rel, { alwaysOn = true } = {}) => {
    if (seenRuleFiles.has(rel)) return;
    seenRuleFiles.add(rel);
    const info = inspectTextFile(root, rel);
    if (!info) return;
    const { content, ...summary } = info;
    if (alwaysOn) {
      staticFiles.push(summary);
      staticTokens += summary.tokens;
    }
    if (summary.bytes > BUDGET_CAPS.SINGLE_RULE_FILE_MAX_BYTES) {
      failures.push(`${rel} is ${summary.bytes} B (cap ${BUDGET_CAPS.SINGLE_RULE_FILE_MAX_BYTES} B)`);
    }
  };

  for (const rel of STATIC_RULE_FILES) {
    checkRuleFile(rel, { alwaysOn: true });
  }
  for (const rel of listFilesByExt(root, ".cursor/rules", ".mdc")) {
    const abs = path.join(root, rel);
    const fm = existsSync(abs) ? extractFrontmatter(readFileSync(abs, "utf8")) : "";
    const alwaysOn = !/^alwaysApply:\s*false\s*$/m.test(fm);
    checkRuleFile(rel, { alwaysOn });
  }
  for (const rel of listFilesByExt(root, ".claude/rules", ".md")) {
    checkRuleFile(rel, { alwaysOn: true });
  }

  if (staticTokens > BUDGET_CAPS.STATIC_RULES_MAX_TOKENS) {
    failures.push(
      `static always-on rules total ~${staticTokens} tokens (cap ${BUDGET_CAPS.STATIC_RULES_MAX_TOKENS})`
    );
  }

  const sessionFileRaw = inspectTextFile(root, "docs/SESSION.md");
  const sessionFile = sessionFileRaw ? (({ content: _c, ...rest }) => rest)(sessionFileRaw) : null;
  if (sessionFile && sessionFile.bytes > BUDGET_CAPS.SINGLE_RULE_FILE_MAX_BYTES) {
    failures.push(`docs/SESSION.md is ${sessionFile.bytes} B (cap ${BUDGET_CAPS.SINGLE_RULE_FILE_MAX_BYTES} B)`);
  }

  const decisionsFileRaw = inspectTextFile(root, "docs/DECISIONS.md");
  const decisionsFile = decisionsFileRaw ? (({ content: _c, ...rest }) => rest)(decisionsFileRaw) : null;

  const agentFiles = [];
  for (const rel of [...listFilesByExt(root, "agents", ".md"), ...listFilesByExt(root, ".agents/agents", ".md")]) {
    const infoRaw = inspectTextFile(root, rel);
    if (!infoRaw) continue;
    const { content: _c, ...info } = infoRaw;
    const overBudget = info.bytes > BUDGET_CAPS.SINGLE_SKILL_MAX_BYTES;
    if (overBudget) {
      failures.push(`${rel} is ${info.bytes} B (cap ${BUDGET_CAPS.SINGLE_SKILL_MAX_BYTES} B)`);
    }
    agentFiles.push({ ...info, overBudget });
  }

  const skills = [];
  let idleSkillTokens = 0;
  const skillsDir = path.join(root, ".agents", "skills");
  if (existsSync(skillsDir)) {
    for (const name of readdirSync(skillsDir).sort()) {
      const skillFile = path.join(skillsDir, name, "SKILL.md");
      if (!existsSync(skillFile)) continue;
      const content = readFileSync(skillFile, "utf8");
      const bytes = Buffer.byteLength(content, "utf8");
      const frontmatter = extractFrontmatter(content);
      const userOnly = /^disable-model-invocation:\s*true\s*$/m.test(frontmatter);
      const hasCodexYaml = existsSync(path.join(skillsDir, name, "agents", "openai.yaml"));
      const descMatch = frontmatter.match(/^description:\s*(.+)$/m);
      const descTokens = descMatch ? estimateTokens(descMatch[1]) : 20;
      if (!userOnly) idleSkillTokens += descTokens;
      const overBudget = bytes > BUDGET_CAPS.SINGLE_SKILL_MAX_BYTES;
      if (overBudget) {
        failures.push(`skill ${name} SKILL.md is ${bytes} B (cap ${BUDGET_CAPS.SINGLE_SKILL_MAX_BYTES} B)`);
      }
      skills.push({ name, bytes, userOnly, hasCodexYaml, descTokens, overBudget });
    }
  }

  if (idleSkillTokens > BUDGET_CAPS.IDLE_SKILLS_MAX_TOKENS) {
    failures.push(
      `idle model-invoked skills catalog ~${idleSkillTokens} tokens (cap ${BUDGET_CAPS.IDLE_SKILLS_MAX_TOKENS})`
    );
  }

  return {
    staticFiles,
    staticTokens,
    sessionFile,
    decisionsFile,
    agentFiles,
    skills,
    idleSkillTokens,
    failures,
    violations: failures.length,
  };
}

function auditStaticBudget(root = ROOT) {
  const report = measureStaticBudget(root);
  console.log("=== 1. Static Context Budget Audit (HarnessTax & Antigravity Limits) ===");
  for (const f of report.staticFiles) {
    const status = f.bytes > BUDGET_CAPS.SINGLE_RULE_FILE_MAX_BYTES ? "❌ OVER 24KB CAP" : "✓";
    console.log(
      `  ${status} ${f.rel.padEnd(28)} ${String(f.lines).padStart(4)} lines | ${String(f.bytes).padStart(6)} B | ~${String(f.tokens).padStart(4)} tokens`
    );
  }
  const budgetMark = report.staticTokens <= BUDGET_CAPS.STATIC_RULES_MAX_TOKENS ? "✓" : "❌";
  console.log(
    `  ${budgetMark} Static Always-On Rules Total: ~${report.staticTokens} tokens (Hard cap: ${BUDGET_CAPS.STATIC_RULES_MAX_TOKENS}; AGY cap: 20,000)`
  );
  if (report.sessionFile) {
    const sf = report.sessionFile;
    const mark = sf.bytes > BUDGET_CAPS.SINGLE_RULE_FILE_MAX_BYTES ? "❌" : "•";
    console.log(
      `  ${mark} docs/SESSION.md (dynamic)   ${String(sf.lines).padStart(4)} lines | ${String(sf.bytes).padStart(6)} B | ~${String(sf.tokens).padStart(4)} tokens (4,000-char handoff cap)`
    );
  }
  if (report.decisionsFile) {
    const df = report.decisionsFile;
    console.log(
      `  • docs/DECISIONS.md (log)       ${String(df.lines).padStart(4)} lines | ${String(df.bytes).padStart(6)} B | ~${String(df.tokens).padStart(4)} tokens (append-only ADR log)`
    );
  }
  for (const af of report.agentFiles) {
    console.log(
      `  ${af.overBudget ? "❌" : "✓"} ${af.rel.padEnd(28)} ${String(af.lines).padStart(4)} lines | ${String(af.bytes).padStart(6)} B | ~${String(af.tokens).padStart(4)} tokens (critic/agent cap: ${BUDGET_CAPS.SINGLE_SKILL_MAX_BYTES} B)`
    );
  }
  console.log();

  console.log("=== 2. Skills Progressive Disclosure Audit (.agents/skills/*) ===");
  for (const s of report.skills) {
    const modeTag = s.userOnly ? "[user-invoked: 0 idle tok]" : `[model-invoked: ~${s.descTokens} tok]`;
    const codexTag = s.hasCodexYaml ? "codex:✓" : "codex:missing";
    console.log(
      `  ${s.overBudget ? "❌" : "✓"} ${s.name.padEnd(22)} ${String(s.bytes).padStart(5)} B | ${modeTag.padEnd(28)} | ${codexTag}`
    );
  }
  const idleMark = report.idleSkillTokens <= BUDGET_CAPS.IDLE_SKILLS_MAX_TOKENS ? "✓" : "❌";
  console.log(
    `  ${idleMark} Idle Skill Catalog Footprint: ~${report.idleSkillTokens} tokens (Hard cap: ${BUDGET_CAPS.IDLE_SKILLS_MAX_TOKENS})\n`
  );
  return report.violations;
}

const unquotePath = (raw) => String(raw ?? "").trim().replace(/^["']|["']$/g, "");

function toWorkspaceRel(rawTarget, root) {
  const norm = unquotePath(rawTarget).replace(/\\/g, "/");
  if (!norm) return "";
  const absRoot = path.resolve(root);
  const abs = path.resolve(absRoot, norm);
  const rel = path.relative(absRoot, abs).split(path.sep).join("/");
  if (rel && !rel.startsWith("..") && !path.isAbsolute(rel) && !path.posix.isAbsolute(rel)) return rel;
  return norm;
}

function pathMatchesRoot(candidatePath, resolvedRoot) {
  const cleaned = unquotePath(candidatePath);
  if (!cleaned) return false;
  const resolvedCand = path.resolve(cleaned);
  if (resolvedCand === resolvedRoot) return true;
  const sep = path.sep;
  return resolvedCand.startsWith(resolvedRoot.endsWith(sep) ? resolvedRoot : `${resolvedRoot}${sep}`);
}

function transcriptMatchesWorkspace(filePath, resolvedRoot) {
  let lines;
  try {
    lines = readFileSync(filePath, "utf8").split(/\r?\n/).filter(Boolean);
  } catch {
    return false;
  }
  let sawExplicitWorkspaceField = false;
  let explicitMatch = false;
  let implicitMatch = false;

  for (const line of lines) {
    let step;
    try {
      step = JSON.parse(line);
    } catch {
      continue;
    }
    if (typeof step.cwd === "string" && step.cwd.trim()) {
      sawExplicitWorkspaceField = true;
      if (pathMatchesRoot(step.cwd, resolvedRoot)) explicitMatch = true;
    }
    if (Array.isArray(step.workspacePaths) && step.workspacePaths.length > 0) {
      sawExplicitWorkspaceField = true;
      if (step.workspacePaths.some((w) => pathMatchesRoot(w, resolvedRoot))) explicitMatch = true;
    }
    if (explicitMatch) return true;

    const calls = step.tool_calls || step.message?.content?.filter?.((c) => c.type === "tool_use") || [];
    for (const c of calls) {
      const args = c.arguments || c.input || c.args || {};
      for (const k of ["Path", "AbsolutePath", "file_path", "TargetFile", "path", "SearchPath", "DirectoryPath", "TargetDirectory", "Cwd"]) {
        const cleaned = unquotePath(args[k]);
        if (cleaned && path.isAbsolute(cleaned) && pathMatchesRoot(cleaned, resolvedRoot)) {
          implicitMatch = true;
        }
      }
    }
    if (!implicitMatch && typeof step.content === "string" && step.content.includes("Active Workspaces:")) {
      const escaped = resolvedRoot.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      if (new RegExp(`(?<![A-Za-z0-9_/-])${escaped}(?![A-Za-z0-9_.-])`).test(step.content)) {
        implicitMatch = true;
      }
    }
  }
  return sawExplicitWorkspaceField ? explicitMatch : implicitMatch;
}

function findAuditLogs(root) {
  const harnessHome = process.env.AGENT_HARNESS_HOME || path.join(os.homedir(), ".agent-harness");
  const auditDir = path.join(harnessHome, "audit", keyOf(path.resolve(root)));
  if (!existsSync(auditDir)) return null;
  try {
    const files = readdirSync(auditDir)
      .filter((f) => f.endsWith(".jsonl"))
      .map((f) => {
        const p = path.join(auditDir, f);
        return { path: p, mtime: statSync(p).mtimeMs };
      })
      .sort((a, b) => b.mtime - a.mtime);
    return files.length > 0 ? { auditDir, files } : null;
  } catch {
    return null;
  }
}

export function findLatestTranscript(root, homeDir = process.env.HOME || os.homedir()) {
  const resolvedRoot = path.resolve(root);
  const candidates = [];
  const walkBrain = (dir, depth) => {
    const logsDir = path.join(dir, ".system_generated", "logs");
    const full = path.join(logsDir, "transcript_full.jsonl");
    const compact = path.join(logsDir, "transcript.jsonl");
    const found = existsSync(full) ? full : existsSync(compact) ? compact : null;
    if (found) {
      try {
        candidates.push({ shell: "antigravity", path: found, mtime: statSync(found).mtimeMs });
      } catch {
        /* Best-effort telemetry discovery when sandboxed or rotating logs */
      }
      return;
    }
    if (depth >= 5) return;
    try {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        if (entry.name === ".system_generated" || entry.name.startsWith(".") || !entry.isDirectory()) continue;
        walkBrain(path.join(dir, entry.name), depth + 1);
      }
    } catch {
      /* Best-effort telemetry discovery: sandboxed environments may deny external transcript dirs */
    }
  };
  for (const app of ["antigravity", "jetski"]) {
    const brainDir = path.join(homeDir, ".gemini", app, "brain");
    if (existsSync(brainDir)) walkBrain(brainDir, 0);
  }
  const claudeProjects = path.join(homeDir, ".claude", "projects");
  if (existsSync(claudeProjects)) {
    try {
      for (const proj of readdirSync(claudeProjects)) {
        const dir = path.join(claudeProjects, proj);
        try {
          for (const f of readdirSync(dir)) {
            if (f.endsWith(".jsonl")) {
              const p = path.join(dir, f);
              candidates.push({ shell: "claude-code", path: p, mtime: statSync(p).mtimeMs });
            }
          }
        } catch {
          /* Best-effort telemetry discovery: unreadable project log dir */
        }
      }
    } catch {
      /* Best-effort telemetry discovery: sandboxed environments may deny external transcript dirs */
    }
  }
  candidates.sort((a, b) => b.mtime - a.mtime);
  return candidates.find((c) => transcriptMatchesWorkspace(c.path, resolvedRoot)) || null;
}

export function mineTrajectory(root = ROOT, { quiet = false } = {}) {
  const log = (msg) => {
    if (!quiet) console.log(msg);
  };
  log("=== 3. Empirical Trajectory Miner (SelfSearch / OO-Harness) ===");

  const auditInfo = findAuditLogs(root);
  if (auditInfo) {
    let events = 0;
    let denials = 0;
    let agyDenials = 0;
    let sandboxWraps = 0;
    let warnings = 0;
    const editedFiles = new Map();
    const parsedEvents = [];

    for (const fileInfo of auditInfo.files) {
      const lines = readFileSync(fileInfo.path, "utf8").split(/\r?\n/).filter(Boolean);
      for (const line of lines) {
        let ev;
        try {
          ev = JSON.parse(line);
        } catch {
          continue;
        }
        parsedEvents.push(ev);
        events++;
        const decision = String(ev.decision || "").toLowerCase();
        const shell = String(ev.shell || "").toLowerCase();
        const hook = String(ev.hook || "").toLowerCase();
        const tool = String(ev.tool || "");
        if (decision === "deny") {
          denials++;
          if (shell === "antigravity" || shell === "agy") agyDenials++;
        } else if (decision === "sandbox") {
          sandboxWraps++;
        } else if (decision === "warn") {
          warnings++;
        }

        const isGuard = hook.startsWith("guard-");
        if (ev.targetRel && (hook === "after-docs" || (!isGuard && EDIT_TOOL_RE.test(tool) && decision !== "deny"))) {
          const rel = toWorkspaceRel(ev.targetRel, root);
          const sessionKey = `${ev.session || path.basename(fileInfo.path)}::${rel}`;
          editedFiles.set(sessionKey, {
            rel,
            count: (editedFiles.get(sessionKey)?.count || 0) + 1,
          });
        }
      }
    }

    const hotspotsMap = new Map();
    for (const { rel, count } of editedFiles.values()) {
      if (count >= 4 && count > (hotspotsMap.get(rel) || 0)) hotspotsMap.set(rel, count);
    }
    const churnHotspots = [...hotspotsMap.entries()].sort((a, b) => b[1] - a[1]);
    const actorTelemetry = summarizeActorTelemetry(parsedEvents);
    const durations = parsedEvents
      .map((ev) => ev?.durationMs)
      .filter((d) => typeof d === "number" && Number.isFinite(d) && d >= 0);
    const latency = computeLatencyStats(durations);
    // Per hook (DECISIONS 2026-12-11): one mixed p95 hides which hook exceeds the 25 ms budget.
    const byHook = new Map();
    for (const ev of parsedEvents) {
      const d = ev?.durationMs;
      if (typeof d !== "number" || !Number.isFinite(d) || d < 0) continue;
      const hook = String(ev?.hook || "unknown");
      if (!byHook.has(hook)) byHook.set(hook, []);
      byHook.get(hook).push(d);
    }
    const latencyByHook = Object.fromEntries(
      [...byHook.entries()].map(([hook, ds]) => [hook, computeLatencyStats(ds)]).sort((a, b) => b[1].p95Ms - a[1].p95Ms)
    );

    log(`  Audit logs (${auditInfo.files.length} session file(s)): ${auditInfo.auditDir}`);
    log(
      `  Events: ${events} | Hook denials: ${denials} (agy-adapter: ${agyDenials}) | Sandbox wraps: ${sandboxWraps} | Warnings: ${warnings}`
    );
    log(
      `  Actors (Condition 1/2): root=${actorTelemetry.root.events} (${actorTelemetry.root.denials} deny) | subagent=${actorTelemetry.sub.events} (${actorTelemetry.sub.denials} deny) | Output offloads: ${actorTelemetry.truncations}`
    );
    log(
      `  Hook latency (Pattern 27): p50=${latency.p50Ms}ms | p95=${latency.p95Ms}ms | max=${latency.maxMs}ms (${latency.count} samples)`
    );
    for (const [hook, s] of Object.entries(latencyByHook)) {
      log(`    ${hook}: p50=${s.p50Ms}ms | p95=${s.p95Ms}ms | max=${s.maxMs}ms (${s.count})${s.p95Ms > HOOK_P95_BUDGET_MS ? ` over the ${HOOK_P95_BUDGET_MS} ms budget` : ""}`);
    }
    if (churnHotspots.length > 0) {
      log(`  Edit-churn hotspots (>=4 edits): ${churnHotspots.map(([f, n]) => `${f} (${n}x)`).join(", ")}`);
    } else {
      log("  Edit-churn hotspots (>=4 edits): none (clean trajectory)");
    }
    log(
      "  OO-Harness Prescription Rule: If a failure occurred, distil a <=180-char landmine in AGENTS.md or a critic check in docs/CODING-STANDARDS.md."
    );
    return {
      source: "audit",
      auditDir: auditInfo.auditDir,
      files: auditInfo.files.length,
      events,
      denials,
      agyDenials,
      sandboxWraps,
      warnings,
      actorTelemetry,
      latency,
      latencyByHook,
      churnHotspots,
    };
  }

  const latest = findLatestTranscript(root);
  if (!latest) {
    log(`  No workspace-matched audit log or transcript found for ${path.resolve(root)}.`);
    return {
      source: "none",
      events: 0,
      denials: 0,
      agyDenials: 0,
      sandboxWraps: 0,
      warnings: 0,
      latency: computeLatencyStats([]),
      churnHotspots: [],
    };
  }

  log(`  Latest workspace transcript (${latest.shell}): ${latest.path}`);
  const lines = readFileSync(latest.path, "utf8").split(/\r?\n/).filter(Boolean);
  let toolCalls = 0;
  let denials = 0;
  let agyDenials = 0;
  let sandboxWraps = 0;
  const editedFiles = new Map();
  const seenCallIds = new Set();

  for (const line of lines) {
    try {
      const step = JSON.parse(line);
      const calls = step.tool_calls || step.message?.content?.filter?.((c) => c.type === "tool_use") || [];
      for (const c of calls) {
        if (c.id && seenCallIds.has(c.id)) continue;
        if (c.id) seenCallIds.add(c.id);
        toolCalls++;
        const name = c.name || c.tool_name || "";
        const args = c.arguments || c.input || c.args || {};
        if (EDIT_TOOL_RE.test(name)) {
          const target = unquotePath(args.Path || args.file_path || args.TargetFile || args.path || "");
          if (target) {
            const rel = toWorkspaceRel(target, root);
            editedFiles.set(rel, (editedFiles.get(rel) || 0) + 1);
          }
        }
      }
      const contentStr = typeof step.content === "string" ? step.content : "";
      const isReadOutput = /^Created At:[\s\S]*?\nShowing lines \d+(?:-| to )\d+/m.test(contentStr);
      const isHookDeniedErr =
        step.status === "ERROR" && /tool call denied by pre-tool hook:/i.test(contentStr);
      if (isHookDeniedErr) {
        denials++;
        agyDenials++;
        if (/Sandboxed by harness|scripts\/sandbox-run\.mjs/i.test(contentStr)) sandboxWraps++;
      } else if (!isReadOutput) {
        if (/"updatedInput"\s*:|Sandboxed by harness/i.test(line)) sandboxWraps++;
        if (/"decision"\s*:\s*"deny"/.test(line)) {
          denials++;
          agyDenials++;
        } else if (
          /"permissionDecision"\s*:\s*"deny"|Refused by the harness:|Refused: matches the deny rule/i.test(line)
        ) {
          denials++;
        }
      }
    } catch {}
  }

  const churnHotspots = [...editedFiles.entries()]
    .filter(([, count]) => count >= 4)
    .sort((a, b) => b[1] - a[1]);

  log(
    `  Steps: ${lines.length} | Tool calls: ${toolCalls} | Hook denials: ${denials} (agy-adapter: ${agyDenials}) | updatedInput/sandbox wraps: ${sandboxWraps}`
  );
  if (churnHotspots.length > 0) {
    log(`  Edit-churn hotspots (>=4 edits): ${churnHotspots.map(([f, n]) => `${f} (${n}x)`).join(", ")}`);
  } else {
    log("  Edit-churn hotspots (>=4 edits): none (clean trajectory)");
  }
  log(
    "  OO-Harness Prescription Rule: If a failure occurred, distil a <=180-char landmine in AGENTS.md or a critic check in docs/CODING-STANDARDS.md."
  );
  return {
    source: "transcript",
    path: latest.path,
    shell: latest.shell,
    events: lines.length,
    toolCalls,
    denials,
    agyDenials,
    sandboxWraps,
    warnings: 0,
    latency: computeLatencyStats([]),
    churnHotspots,
  };
}

const VALID_TRANSFER_SCOPES = new Set(["universal", "repo-calibrated", "model-specific"]);
const VALID_INTERVENTION_TYPES = new Set(["HOT", "COLD"]);
const isPlainObject = (v) => Boolean(v) && typeof v === "object" && !Array.isArray(v);
const isStringArray = (v) => Array.isArray(v) && v.every((item) => typeof item === "string");

export function summarizeSimMemory(root = ROOT) {
  const simPath = path.join(root, "benchmarks", "sim-memory.json");
  const byScope = { universal: 0, "repo-calibrated": 0, "model-specific": 0 };
  const emptyHotCold = { hotAccepted: 0, hotRejected: 0, coldAccepted: 0, coldRejected: 0, untagged: 0 };
  if (!existsSync(simPath)) {
    return {
      exists: false,
      valid: true,
      path: simPath,
      schemaVersion: null,
      problems: 0,
      attempts: 0,
      acceptedAttempts: 0,
      rejectedAttempts: 0,
      revertedCount: 0,
      reversionRate: 0,
      hotColdBreakdown: { ...emptyHotCold },
      byScope,
      modelSpecific: [],
      repoCalibrated: [],
      errors: [],
    };
  }

  let data;
  try {
    data = JSON.parse(readFileSync(simPath, "utf8"));
  } catch (err) {
    return {
      exists: true,
      valid: false,
      path: simPath,
      schemaVersion: null,
      problems: 0,
      attempts: 0,
      acceptedAttempts: 0,
      rejectedAttempts: 0,
      revertedCount: 0,
      reversionRate: 0,
      hotColdBreakdown: { ...emptyHotCold },
      byScope,
      modelSpecific: [],
      repoCalibrated: [],
      errors: [`invalid JSON in benchmarks/sim-memory.json: ${err instanceof Error ? err.message : String(err)}`],
    };
  }

  const errors = [];
  if (!isPlainObject(data)) {
    errors.push("benchmarks/sim-memory.json root must be a JSON object");
    return {
      exists: true,
      valid: false,
      path: simPath,
      schemaVersion: null,
      problems: 0,
      attempts: 0,
      acceptedAttempts: 0,
      rejectedAttempts: 0,
      revertedCount: 0,
      reversionRate: 0,
      hotColdBreakdown: { ...emptyHotCold },
      byScope,
      modelSpecific: [],
      repoCalibrated: [],
      errors,
    };
  }

  if (!Array.isArray(data.problems) || data.problems.length === 0) {
    errors.push("problems must be a non-empty array");
  }

  const seenIds = new Set();
  const modelSpecific = [];
  const repoCalibrated = [];
  const hotColdBreakdown = { ...emptyHotCold };
  let attempts = 0;
  let acceptedAttempts = 0;
  let rejectedAttempts = 0;
  let revertedCount = 0;

  for (let i = 0; i < (Array.isArray(data.problems) ? data.problems.length : 0); i++) {
    const p = data.problems[i];
    if (!isPlainObject(p)) {
      errors.push(`problems[${i}] must be an object`);
      continue;
    }
    const pid = typeof p.id === "string" && p.id.trim() ? p.id.trim() : "";
    if (!pid) {
      errors.push(`problems[${i}] missing non-empty id`);
    } else if (seenIds.has(pid)) {
      errors.push(`duplicate problem id '${pid}'`);
    } else {
      seenIds.add(pid);
    }

    const pname = typeof p.name === "string" && p.name.trim() ? p.name.trim() : "";
    if (!pname) errors.push(`problem '${pid || i}' missing non-empty name`);

    if (!VALID_TRANSFER_SCOPES.has(p.transferScope)) {
      errors.push(`problem '${pid || i}' has invalid transferScope '${String(p.transferScope)}'`);
    } else {
      byScope[p.transferScope]++;
      if (pname) {
        if (p.transferScope === "model-specific") modelSpecific.push(pname);
        else if (p.transferScope === "repo-calibrated") repoCalibrated.push(pname);
      }
    }

    if (!Array.isArray(p.attempts)) {
      errors.push(`problem '${pid || i}' missing attempts array`);
      continue;
    }

    for (let j = 0; j < p.attempts.length; j++) {
      const a = p.attempts[j];
      const label = `${pid || i}.attempts[${j}]`;
      if (!isPlainObject(a)) {
        errors.push(`${label} must be an object`);
        continue;
      }
      attempts++;
      if (typeof a.accepted !== "boolean") errors.push(`${label}.accepted must be boolean`);
      else if (a.accepted) acceptedAttempts++;
      else rejectedAttempts++;

      if (typeof a.round !== "number" || !Number.isFinite(a.round)) {
        errors.push(`${label}.round must be a finite number`);
      }
      if (typeof a.what !== "string" || !a.what.trim()) {
        errors.push(`${label}.what must be a non-empty string`);
      }
      for (const arrKey of ["predicted", "fixed", "missed", "regressed"]) {
        if (!isStringArray(a[arrKey])) errors.push(`${label}.${arrKey} must be a string array`);
      }
      if (!isPlainObject(a.provenance) || Object.keys(a.provenance).length === 0) {
        errors.push(`${label}.provenance must be a non-empty object`);
      }
      if (a.interventionType !== undefined && !VALID_INTERVENTION_TYPES.has(a.interventionType)) {
        errors.push(`${label}.interventionType must be 'HOT' or 'COLD'`);
      } else if (a.interventionType === "HOT") {
        if (a.accepted) hotColdBreakdown.hotAccepted++;
        else hotColdBreakdown.hotRejected++;
      } else if (a.interventionType === "COLD") {
        if (a.accepted) hotColdBreakdown.coldAccepted++;
        else hotColdBreakdown.coldRejected++;
      } else {
        hotColdBreakdown.untagged++;
      }
      if (a.reverted !== undefined && typeof a.reverted !== "boolean") {
        errors.push(`${label}.reverted must be boolean`);
      } else if (a.reverted === true) {
        revertedCount++;
      }
    }
  }

  const reversionRate = attempts > 0 ? Math.round((revertedCount / attempts) * 10000) / 10000 : 0;

  return {
    exists: true,
    valid: errors.length === 0,
    path: simPath,
    schemaVersion: typeof data.schemaVersion === "string" ? data.schemaVersion : null,
    problems: Array.isArray(data.problems) ? data.problems.length : 0,
    attempts,
    acceptedAttempts,
    rejectedAttempts,
    revertedCount,
    reversionRate,
    hotColdBreakdown,
    byScope,
    modelSpecific,
    repoCalibrated,
    errors,
  };
}

function auditSimMemory(root = ROOT) {
  const sim = summarizeSimMemory(root);
  console.log("\n=== 4. Self-Improvement Memory (SIM / CRSI arXiv:2611.18856) ===");
  if (!sim.exists) {
    console.log("  No benchmarks/sim-memory.json found (run node scripts/ab-benchmark.mjs --record-sim to initialize).");
    return 0;
  }
  console.log(
    `  Problems: ${sim.problems} | Attempts: ${sim.attempts} (accepted: ${sim.acceptedAttempts}, rejected: ${sim.rejectedAttempts})`
  );
  const hc = sim.hotColdBreakdown;
  console.log(
    `  Interventions (AutoRL HOT/COLD): HOT=${hc.hotAccepted} ok/${hc.hotRejected} rej | ` +
      `COLD=${hc.coldAccepted} ok/${hc.coldRejected} rej | Reversion Rate=${sim.revertedCount}/${sim.attempts} (${(sim.reversionRate * 100).toFixed(1)}%)`
  );
  console.log(
    `  Transfer Scope (Table 8): universal=${sim.byScope.universal} | repo-calibrated=${sim.byScope["repo-calibrated"]} | model-specific=${sim.byScope["model-specific"]}`
  );
  if (sim.modelSpecific.length > 0) {
    console.log(`  Model-specific recalibration items (${sim.modelSpecific.length}): ${sim.modelSpecific.join("; ")}`);
  }
  if (sim.repoCalibrated.length > 0) {
    console.log(`  Repo-calibrated recalibration items (${sim.repoCalibrated.length}): ${sim.repoCalibrated.join("; ")}`);
  }
  if (!sim.valid) {
    const tail = sim.errors.length > 5 ? ` (+${sim.errors.length - 5} more)` : "";
    console.log(`  ❌ Invalid benchmarks/sim-memory.json: ${sim.errors.slice(0, 5).join("; ")}${tail}`);
    return sim.errors.length;
  }
  console.log(`  ✓ Valid SIM schema (${sim.schemaVersion || "unversioned"}; Appendix D.3 & Table 8 ready)`);
  return 0;
}

// Token and cache economy (DECISIONS "Token and cache metrics per session").
export const TOKEN_SESSIONS = 10;
export const LOW_CACHE_SHARE = 0.8;

/** Claude Code's transcript folder for a workspace: the absolute path with every other character as "-". */
export function claudeProjectDir(root = ROOT, configDir = process.env.CLAUDE_CONFIG_DIR || path.join(os.homedir(), ".claude")) {
  return path.join(configDir, "projects", path.resolve(root).replace(/[^A-Za-z0-9]/g, "-"));
}

const tokenCount = (v) => (typeof v === "number" && Number.isFinite(v) && v > 0 ? v : 0);

/**
 * Token totals of one transcript's text. Claude Code repeats a request's usage on each content-block line,
 * so a request counts once, by request id (the line with the most output wins).
 */
export function transcriptTokenUsage(text) {
  const byRequest = new Map();
  for (const line of String(text).split(/\r?\n/)) {
    if (!line.includes('"usage"')) continue;
    let e;
    try {
      e = JSON.parse(line);
    } catch {
      continue;
    }
    const u = e?.message?.usage;
    if (e?.type !== "assistant" || !u || typeof u !== "object") continue;
    const key = e.requestId || e.message.id || `line-${byRequest.size}`;
    const prev = byRequest.get(key);
    if (!prev || tokenCount(u.output_tokens) >= tokenCount(prev.output_tokens)) byRequest.set(key, u);
  }
  const t = { requests: 0, input: 0, cacheWrite: 0, cacheRead: 0, output: 0, rebuilds: 0, startContext: 0 };
  for (const u of byRequest.values()) {
    const input = tokenCount(u.input_tokens);
    const write = tokenCount(u.cache_creation_input_tokens);
    const read = tokenCount(u.cache_read_input_tokens);
    if (input + write + read === 0) continue; // a synthetic message, not an API request
    if (t.requests === 0) t.startContext = input + write + read;
    else if (write > read) t.rebuilds++;
    t.requests++;
    t.input += input;
    t.cacheWrite += write;
    t.cacheRead += read;
    t.output += tokenCount(u.output_tokens);
  }
  return t;
}

/** Cache reads over all input tokens (uncached + cache writes + cache reads), or null without input. */
export function cacheReadShare(t) {
  const all = t.input + t.cacheWrite + t.cacheRead;
  return all > 0 ? t.cacheRead / all : null;
}

function addTokens(a, b) {
  for (const k of ["requests", "input", "cacheWrite", "cacheRead", "output", "rebuilds"]) a[k] += b[k];
  return a;
}

/** The newest `limit` sessions of the workspace, newest first: `{ session, mtime, main, subagents, subagentFiles }`. */
export function sessionTokenReport(root = ROOT, { limit = TOKEN_SESSIONS, configDir } = {}) {
  const dir = claudeProjectDir(root, configDir);
  let files = [];
  try {
    files = readdirSync(dir)
      .filter((f) => f.endsWith(".jsonl"))
      .map((f) => ({ f, mtime: statSync(path.join(dir, f)).mtimeMs }))
      .sort((a, b) => b.mtime - a.mtime)
      .slice(0, limit);
  } catch {
    return []; // no transcripts for this workspace, or a sandbox that may not read them
  }
  const rows = [];
  for (const { f, mtime } of files) {
    const session = f.slice(0, -".jsonl".length);
    let main;
    try {
      main = transcriptTokenUsage(readFileSync(path.join(dir, f), "utf8"));
    } catch {
      continue;
    }
    const subagents = { requests: 0, input: 0, cacheWrite: 0, cacheRead: 0, output: 0, rebuilds: 0 };
    let subagentFiles = 0;
    const subDir = path.join(dir, session, "subagents");
    try {
      for (const s of readdirSync(subDir)) {
        if (!s.endsWith(".jsonl")) continue;
        try {
          addTokens(subagents, transcriptTokenUsage(readFileSync(path.join(subDir, s), "utf8")));
          subagentFiles++;
        } catch {}
      }
    } catch {}
    rows.push({ session, mtime, main, subagents, subagentFiles });
  }
  return rows;
}

const humanTokens = (n) => (n >= 1e6 ? `${(n / 1e6).toFixed(1)}M` : n >= 1e3 ? `${(n / 1e3).toFixed(1)}k` : String(n));
const percent = (s) => (s === null ? "—" : `${(s * 100).toFixed(1)}%`);

/** The printed lines of section 5 for `rows` from sessionTokenReport. */
export function formatTokenReport(rows) {
  const out = [`\n=== 5. Token and Cache Economy (last ${TOKEN_SESSIONS} Claude Code sessions of this workspace) ===`];
  if (rows.length === 0) {
    out.push("  No Claude Code transcripts found for this workspace.");
    return out;
  }
  out.push("  session   date        requests  all input  cache read  rebuilds  start ctx  output   sub-agents");
  const shares = [];
  for (const r of rows) {
    const m = r.main;
    const share = cacheReadShare(m);
    if (share !== null) shares.push(share);
    const mark = share !== null && share < LOW_CACHE_SHARE ? " ⚠" : "";
    const sub = r.subagentFiles > 0 ? `${humanTokens(r.subagents.input + r.subagents.cacheWrite + r.subagents.cacheRead)} in ${r.subagentFiles} file(s), ${percent(cacheReadShare(r.subagents))} cached` : "none";
    out.push(
      `  ${r.session.slice(0, 8).padEnd(8)}  ${new Date(r.mtime).toISOString().slice(0, 10)}  ${String(m.requests).padStart(8)}  ${humanTokens(m.input + m.cacheWrite + m.cacheRead).padStart(9)}  ${(percent(share) + mark).padStart(10)}  ${String(m.rebuilds).padStart(8)}  ${humanTokens(m.startContext).padStart(9)}  ${humanTokens(m.output).padStart(6)}   ${sub}`
    );
  }
  const sorted = [...shares].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  const median = sorted.length === 0 ? null : sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
  const low = shares.filter((s) => s < LOW_CACHE_SHARE).length;
  out.push(`  Cache read over all input: median ${percent(median)} | sessions under ${LOW_CACHE_SHARE * 100}%: ${low || "none"}`);
  out.push("  A rebuild is a request after the first that wrote more to the cache than it read (a changed prefix or an expired cache).");
  return out;
}

if (import.meta.main ?? (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href)) {
  const violations = auditStaticBudget();
  mineTrajectory();
  const simViolations = auditSimMemory();
  console.log(formatTokenReport(sessionTokenReport()).join("\n"));
  if (strict && violations + simViolations > 0) process.exit(1);
}
