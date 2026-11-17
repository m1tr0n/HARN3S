#!/usr/bin/env node
// Makes the skills in `.agents/skills/` visible to Claude Code.
//
// Antigravity reads `.agents/skills/` and does NOT follow a junction; Claude
// Code reads `.claude/skills/` and does. So the files live, committed, in
// `.agents/skills/` and this links each skill into `.claude/skills/` — one
// copy, read by both shells. The first version linked the other way and
// Antigravity's Customizations panel listed none of the project's skills
// (DECISIONS 2026-09-23). A junction on Windows needs no administrator rights
// and no Developer Mode, which a symlink would; elsewhere it is a symlink.
//
// Idempotent: an existing link or directory is left alone. Run once per clone:
//   npm run skills:link
import { execFileSync } from "node:child_process";
import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, readlinkSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SOURCE = path.join(ROOT, ".agents", "skills");
const TARGET = path.join(ROOT, ".claude", "skills");

if (!existsSync(SOURCE)) {
  console.log("no .agents/skills — nothing to link");
  process.exit(0);
}
mkdirSync(TARGET, { recursive: true });

let linked = 0;
let present = 0;
let codexSynced = 0;

for (const name of readdirSync(SOURCE)) {
  const from = path.join(SOURCE, name);
  const skillMd = path.join(from, "SKILL.md");
  // Real directories with a SKILL.md only: a link here would be a link to a link.
  if (lstatSync(from).isSymbolicLink() || !existsSync(skillMd)) continue;

  // 1. Sync OpenAI Codex CLI metadata (agents/openai.yaml) from YAML frontmatter only
  const content = readFileSync(skillMd, "utf8");
  const fmMatch = content.match(/^---\r?\n([\s\S]*?)\r?\n---/);
  const frontmatter = fmMatch ? fmMatch[1] : "";
  const disableImplicit = /^disable-model-invocation:\s*true\s*$/m.test(frontmatter);
  const descMatch = frontmatter.match(/^description:\s*(.+)$/m);
  const shortDesc = (descMatch ? descMatch[1].trim().replace(/^["']|["']$/g, "") : name).slice(0, 120);
  const codexDir = path.join(from, "agents");
  const codexYamlPath = path.join(codexDir, "openai.yaml");
  const codexYaml = [
    "interface:",
    `  display_name: "${name}"`,
    `  short_description: "${shortDesc.replace(/"/g, '\\"')}"`,
    "policy:",
    `  allow_implicit_invocation: ${!disableImplicit}`,
    "",
  ].join("\n");
  mkdirSync(codexDir, { recursive: true });
  if (!existsSync(codexYamlPath) || readFileSync(codexYamlPath, "utf8") !== codexYaml) {
    writeFileSync(codexYamlPath, codexYaml, "utf8");
    codexSynced++;
  }

  // 2. Link into .claude/skills/<name>
  const to = path.join(TARGET, name);
  const linkTarget = process.platform === "win32" ? from : path.relative(TARGET, from);
  let exists = false;
  try {
    const st = lstatSync(to);
    if (process.platform !== "win32" && st.isSymbolicLink()) {
      const cur = readlinkSync(to);
      if (cur !== linkTarget && path.resolve(TARGET, cur) === from) {
        unlinkSync(to);
      } else {
        exists = true;
      }
    } else {
      exists = true;
    }
  } catch {
    /* not there yet */
  }
  if (exists) {
    present++;
    continue;
  }
  symlinkSync(linkTarget, to, process.platform === "win32" ? "junction" : "dir");
  console.log(`linked .claude/skills/${name} -> .agents/skills/${name}`);
  linked++;
}

// 3. Wire universal .githooks/pre-commit if in a git repo
if (existsSync(path.join(ROOT, ".git")) && existsSync(path.join(ROOT, ".githooks", "pre-commit"))) {
  try {
    execFileSync("git", ["config", "core.hooksPath", ".githooks"], { cwd: ROOT, stdio: "ignore" });
  } catch {}
}

console.log(`${linked} linked, ${present} already present, ${codexSynced} Codex openai.yaml updated`);
