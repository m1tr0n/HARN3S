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
import { existsSync, lstatSync, mkdirSync, readdirSync, symlinkSync } from "node:fs";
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
for (const name of readdirSync(SOURCE)) {
  const from = path.join(SOURCE, name);
  // Real directories with a SKILL.md only: a link here would be a link to a link.
  if (lstatSync(from).isSymbolicLink() || !existsSync(path.join(from, "SKILL.md"))) continue;
  const to = path.join(TARGET, name);
  let exists = false;
  try {
    lstatSync(to);
    exists = true;
  } catch {
    /* not there yet */
  }
  if (exists) {
    present++;
    continue;
  }
  symlinkSync(from, to, process.platform === "win32" ? "junction" : "dir");
  console.log(`linked .claude/skills/${name} -> .agents/skills/${name}`);
  linked++;
}
console.log(`${linked} linked, ${present} already present`);
