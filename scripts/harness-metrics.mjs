#!/usr/bin/env node
// Zero-dependency SelfSearch & Context Economy Profiler (replaces token-report.ts & self-search).
//
// 1. Static Context Budget Audit:
//    - Measures byte and estimated token footprint of always-on rules (AGENTS.md, CLAUDE.md,
//      GEMINI.md, docs/MODEL-RULES.md, docs/SESSION.md) against Antigravity's 24 KB file cap
//      and 20,000-token defaultRulesBudget, plus UC Berkeley HarnessTax (<800 token BaseHarness goal).
//    - Audits all skills in .agents/skills/ for progressive disclosure (`disable-model-invocation`
//      and Codex `agents/openai.yaml`).
// 2. Empirical Trajectory Mining:
//    - Reads the latest live session transcript (Antigravity brain transcript.jsonl or Claude Code JSONL)
//      to detect hook refusals, edit-churn hotspots (>=4 edits to the same file), and retry spirals.
//
// Usage:
//   node scripts/harness-metrics.mjs [--strict]
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";

const ROOT = process.env.CLAUDE_PROJECT_DIR || process.cwd();
const strict = process.argv.includes("--strict");

export const BUDGET_CAPS = Object.freeze({
  STATIC_RULES_MAX_TOKENS: 1100,
  IDLE_SKILLS_MAX_TOKENS: 150,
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

export const estimateTokens = (text) => Math.ceil(Buffer.byteLength(text, "utf8") / 4);

function inspectTextFile(root, rel) {
  const abs = path.join(root, rel);
  if (!existsSync(abs)) return null;
  const content = readFileSync(abs, "utf8");
  const bytes = Buffer.byteLength(content, "utf8");
  return {
    rel,
    lines: content.split(/\r?\n/).length,
    chars: content.length,
    bytes,
    tokens: estimateTokens(content),
  };
}

export function measureStaticBudget(root = ROOT) {
  const failures = [];
  const staticFiles = [];
  let staticTokens = 0;

  for (const rel of STATIC_RULE_FILES) {
    const info = inspectTextFile(root, rel);
    if (!info) continue;
    staticFiles.push(info);
    staticTokens += info.tokens;
    if (info.bytes > BUDGET_CAPS.SINGLE_RULE_FILE_MAX_BYTES) {
      failures.push(`${rel} is ${info.bytes} B (cap ${BUDGET_CAPS.SINGLE_RULE_FILE_MAX_BYTES} B)`);
    }
  }

  if (staticTokens > BUDGET_CAPS.STATIC_RULES_MAX_TOKENS) {
    failures.push(
      `static always-on rules total ~${staticTokens} tokens (cap ${BUDGET_CAPS.STATIC_RULES_MAX_TOKENS})`
    );
  }

  const sessionFile = inspectTextFile(root, "docs/SESSION.md");
  if (sessionFile && sessionFile.bytes > BUDGET_CAPS.SINGLE_RULE_FILE_MAX_BYTES) {
    failures.push(`docs/SESSION.md is ${sessionFile.bytes} B (cap ${BUDGET_CAPS.SINGLE_RULE_FILE_MAX_BYTES} B)`);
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
      const userOnly = /disable-model-invocation:\s*true/.test(content);
      const hasCodexYaml = existsSync(path.join(skillsDir, name, "agents", "openai.yaml"));
      const descMatch = content.match(/description:\s*(.+)/);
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

  return { staticFiles, staticTokens, sessionFile, skills, idleSkillTokens, failures, violations: failures.length };
}

function auditStaticBudget(root = ROOT) {
  const report = measureStaticBudget(root);
  console.log("=== 1. Static Context Budget Audit (HarnessTax & Antigravity Limits) ===");
  for (const f of report.staticFiles) {
    const status = f.bytes > BUDGET_CAPS.SINGLE_RULE_FILE_MAX_BYTES ? "❌ OVER 24KB CAP" : "✓";
    console.log(`  ${status} ${f.rel.padEnd(26)} ${String(f.lines).padStart(4)} lines | ${String(f.bytes).padStart(6)} B | ~${String(f.tokens).padStart(4)} tokens`);
  }
  const budgetMark = report.staticTokens <= BUDGET_CAPS.STATIC_RULES_MAX_TOKENS ? "✓" : "❌";
  console.log(`  ${budgetMark} Static Always-On Rules Total: ~${report.staticTokens} tokens (Hard cap: ${BUDGET_CAPS.STATIC_RULES_MAX_TOKENS}; AGY cap: 20,000)`);
  if (report.sessionFile) {
    const sf = report.sessionFile;
    console.log(`  • docs/SESSION.md (dynamic)   ${String(sf.lines).padStart(4)} lines | ${String(sf.bytes).padStart(6)} B | ~${String(sf.tokens).padStart(4)} tokens (4,000-char handoff cap)\n`);
  } else {
    console.log();
  }

  console.log("=== 2. Skills Progressive Disclosure Audit (.agents/skills/*) ===");
  for (const s of report.skills) {
    const modeTag = s.userOnly ? "[user-invoked: 0 idle tok]" : `[model-invoked: ~${s.descTokens} tok]`;
    const codexTag = s.hasCodexYaml ? "codex:✓" : "codex:missing";
    console.log(`  ${s.overBudget ? "❌" : "✓"} ${s.name.padEnd(22)} ${String(s.bytes).padStart(5)} B | ${modeTag.padEnd(28)} | ${codexTag}`);
  }
  const idleMark = report.idleSkillTokens <= BUDGET_CAPS.IDLE_SKILLS_MAX_TOKENS ? "✓" : "❌";
  console.log(`  ${idleMark} Idle Skill Catalog Footprint: ~${report.idleSkillTokens} tokens (Hard cap: ${BUDGET_CAPS.IDLE_SKILLS_MAX_TOKENS})\n`);
  return report.violations;
}

function findLatestTranscript() {
  const candidates = [];
  const agyBrain = path.join(os.homedir(), ".gemini", "antigravity", "brain");
  if (existsSync(agyBrain)) {
    for (const conv of readdirSync(agyBrain)) {
      const p = path.join(agyBrain, conv, ".system_generated", "logs", "transcript.jsonl");
      if (existsSync(p)) {
        try {
          candidates.push({ shell: "antigravity", path: p, mtime: statSync(p).mtimeMs });
        } catch {}
      }
    }
  }
  const claudeProjects = path.join(os.homedir(), ".claude", "projects");
  if (existsSync(claudeProjects)) {
    for (const proj of readdirSync(claudeProjects)) {
      const dir = path.join(claudeProjects, proj);
      try {
        for (const f of readdirSync(dir)) {
          if (f.endsWith(".jsonl")) {
            const p = path.join(dir, f);
            candidates.push({ shell: "claude-code", path: p, mtime: statSync(p).mtimeMs });
          }
        }
      } catch {}
    }
  }
  candidates.sort((a, b) => b.mtime - a.mtime);
  return candidates[0] || null;
}

function mineTrajectory() {
  console.log("=== 3. Empirical Trajectory Miner (SelfSearch / OO-Harness) ===");
  const latest = findLatestTranscript();
  if (!latest) {
    console.log("  No live session transcript found on this machine yet.");
    return;
  }
  console.log(`  Latest transcript (${latest.shell}): ${latest.path}`);
  const lines = readFileSync(latest.path, "utf8").split(/\r?\n/).filter(Boolean);
  let toolCalls = 0;
  let refusals = 0;
  const editedFiles = new Map();

  for (const line of lines) {
    try {
      const step = JSON.parse(line);
      const calls = step.tool_calls || step.message?.content?.filter?.((c) => c.type === "tool_use") || [];
      for (const c of calls) {
        toolCalls++;
        const name = c.name || c.tool_name || "";
        const args = c.arguments || c.input || {};
        if (/write_file|edit_file|Write|Edit|replace_file_content/.test(name)) {
          const target = args.Path || args.file_path || args.TargetFile || "";
          if (target) {
            const base = path.basename(String(target));
            editedFiles.set(base, (editedFiles.get(base) || 0) + 1);
          }
        }
      }
      if (/Refused by|Blocked:|permissionDecisionReason/i.test(line)) refusals++;
    } catch {}
  }

  const churnHotspots = [...editedFiles.entries()]
    .filter(([, count]) => count >= 4)
    .sort((a, b) => b[1] - a[1]);

  console.log(`  Steps: ${lines.length} | Tool calls: ${toolCalls} | Hook refusals caught: ${refusals}`);
  if (churnHotspots.length > 0) {
    console.log(`  Edit-churn hotspots (>=4 edits): ${churnHotspots.map(([f, n]) => `${f} (${n}x)`).join(", ")}`);
  } else {
    console.log("  Edit-churn hotspots (>=4 edits): none (clean trajectory)");
  }
  console.log(
    "  OO-Harness Prescription Rule: If a failure occurred, distil a <=180-char landmine in AGENTS.md or a critic check in docs/CODING-STANDARDS.md."
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const violations = auditStaticBudget();
  mineTrajectory();
  if (strict && violations > 0) process.exit(1);
}
