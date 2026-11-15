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

const ROOT = process.env.CLAUDE_PROJECT_DIR || process.cwd();
const strict = process.argv.includes("--strict");

const AGY_FILE_CAP_BYTES = 24_000;
const SKILL_BUDGET_BYTES = 8_500;
const ALWAYS_ON_FILES = [
  "AGENTS.md",
  "CLAUDE.md",
  "GEMINI.md",
  "docs/MODEL-RULES.md",
  "docs/SESSION.md",
];

const estimateTokens = (text) => Math.ceil(Buffer.byteLength(text, "utf8") / 4);

function auditStaticBudget() {
  console.log("=== 1. Static Context Budget Audit (HarnessTax & Antigravity Limits) ===");
  let totalAlwaysOnTokens = 0;
  let violations = 0;

  for (const rel of ALWAYS_ON_FILES) {
    const abs = path.join(ROOT, rel);
    if (!existsSync(abs)) continue;
    const content = readFileSync(abs, "utf8");
    const bytes = Buffer.byteLength(content, "utf8");
    const lines = content.split(/\r?\n/).length;
    const tokens = estimateTokens(content);
    totalAlwaysOnTokens += tokens;

    const status = bytes > AGY_FILE_CAP_BYTES ? "❌ OVER 24KB CAP" : "✓";
    if (bytes > AGY_FILE_CAP_BYTES) violations++;
    console.log(`  ${status} ${rel.padEnd(22)} ${String(lines).padStart(4)} lines | ${String(bytes).padStart(6)} B | ~${String(tokens).padStart(4)} tokens`);
  }

  console.log(`  → Total BaseHarness Always-On Footprint: ~${totalAlwaysOnTokens} tokens (Target: <1,200 tokens; AGY cap: 20,000)\n`);

  console.log("=== 2. Skills Progressive Disclosure Audit (.agents/skills/*) ===");
  const skillsDir = path.join(ROOT, ".agents", "skills");
  let idleDescTokens = 0;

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
      if (!userOnly) idleDescTokens += descTokens;

      const overBudget = bytes > SKILL_BUDGET_BYTES;
      if (overBudget) violations++;
      const modeTag = userOnly ? "[user-invoked: 0 idle tok]" : `[model-invoked: ~${descTokens} tok]`;
      const codexTag = hasCodexYaml ? "codex:✓" : "codex:missing";
      console.log(`  ${overBudget ? "❌" : "✓"} ${name.padEnd(22)} ${String(bytes).padStart(5)} B | ${modeTag.padEnd(28)} | ${codexTag}`);
    }
  }
  console.log(`  → Idle Skill Catalog Footprint (Claude/Codex): ~${idleDescTokens} tokens\n`);
  return violations;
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

const violations = auditStaticBudget();
mineTrajectory();
if (strict && violations > 0) process.exit(1);
