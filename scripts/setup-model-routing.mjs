#!/usr/bin/env node
/**
 * 1-Click Cross-Platform Installer & Project Deployer for Quota-Aware Model Routing
 * (Argon Brain -> Flash-Lite / Neon / Hydrogen High & XHigh Executors).
 *
 * Usage:
 *   node scripts/setup-model-routing.mjs                   # Verify local repo & link skills
 *   node scripts/setup-model-routing.mjs --apply <dir>     # Copy routing rules & subagents to <dir>
 */
import { execFileSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

export const MODEL_ROUTING_FILES = [
  ".agents/rules/model-routing.md",
  ".agents/agents/flash-explorer.md",
  ".agents/agents/flash-worker.md",
  ".agents/agents/argon-critic.md",
];

const VERIFY_FILES = [
  ...MODEL_ROUTING_FILES,
];

export function applyModelRoutingToProject(targetDir, sourceRoot = ROOT) {
  const target = path.resolve(targetDir);
  const srcRoot = path.resolve(sourceRoot);
  const copied = [];
  const missing = [];

  for (const rel of MODEL_ROUTING_FILES) {
    const src = path.join(srcRoot, rel);
    const dst = path.join(target, rel);
    if (!existsSync(src)) {
      missing.push(rel);
      continue;
    }
    mkdirSync(path.dirname(dst), { recursive: true });
    if (path.resolve(src) !== path.resolve(dst)) {
      copyFileSync(src, dst);
    }
    copied.push(rel);
  }
  return { ok: missing.length === 0, targetDir: target, copied, missing };
}

function parseApplyTarget(argv) {
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--apply" && i + 1 < argv.length) return argv[i + 1];
    if (arg.startsWith("--apply=")) return arg.slice("--apply=".length);
  }
  return null;
}

function main() {
  const applyTarget = parseApplyTarget(process.argv.slice(2));
  if (applyTarget) {
    const res = applyModelRoutingToProject(applyTarget, ROOT);
    for (const rel of res.copied) {
      console.log(`copy ${rel} -> ${res.targetDir}`);
    }
    for (const rel of res.missing) {
      console.error(`MISS ${rel}`);
    }
    if (!res.ok) process.exit(1);
    console.log(
      `\nQuota-Aware Model Routing (Argon Brain -> Flash-Lite / Neon / Hydrogen Executors) applied to ${res.targetDir}.`
    );
    return;
  }

  for (const d of [
    path.join(ROOT, ".agents", "agents"),
    path.join(ROOT, ".agents", "rules"),
    path.join(ROOT, ".agents", "skills"),
  ]) {
    mkdirSync(d, { recursive: true });
  }

  const buildSkills = [
    ".agents/skills/autopilot-build/SKILL.md",
    ".agents/skills/zan-build/SKILL.md",
  ].filter((rel) => existsSync(path.join(ROOT, rel)));

  let allPresent = true;
  for (const rel of [...VERIFY_FILES, ...buildSkills]) {
    const full = path.join(ROOT, rel);
    if (existsSync(full)) {
      console.log(`ok   ${rel}`);
    } else {
      console.error(`MISS ${rel}`);
      allPresent = false;
    }
  }
  if (buildSkills.length === 0) {
    console.error("MISS .agents/skills/{autopilot-build,zan-build}/SKILL.md");
    allPresent = false;
  }

  // The routing lives in its own rule file (DECISIONS 2026-12-04, phase 1B), so a Claude session does
  // not load it; GEMINI.md points Gemini sessions at it.
  const routingPath = path.join(ROOT, ".agents", "rules", "model-routing.md");
  const routing = existsSync(routingPath) ? readFileSync(routingPath, "utf8") : "";
  if (routing.includes("Quota-Aware Model Routing") && routing.includes("flash_lite")) {
    console.log("ok   .agents/rules/model-routing.md (Argon -> Flash-Lite / Neon / Hydrogen routing + invariants)");
  } else {
    console.warn("WARN .agents/rules/model-routing.md is missing the model routing matrix");
  }
  const geminiPath = path.join(ROOT, "GEMINI.md");
  if (existsSync(geminiPath) && !readFileSync(geminiPath, "utf8").includes(".agents/rules/model-routing.md")) {
    console.warn("WARN GEMINI.md does not point Gemini sessions at .agents/rules/model-routing.md");
  }

  // Link skills to .claude/skills/ as well
  const linkScript = path.join(ROOT, "scripts", "link-agent-skills.mjs");
  if (existsSync(linkScript)) {
    const out = execFileSync(process.execPath, [linkScript], { cwd: ROOT, encoding: "utf8" });
    console.log("ok   link-agent-skills:", out.trim());
  }

  if (!allPresent) {
    process.exit(1);
  }
  console.log("\nQuota-Aware Model Routing (Argon Brain -> Flash-Lite / Neon / Hydrogen Executors) is installed and ready.");
}

if (import.meta.main ?? (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href)) {
  main();
}
