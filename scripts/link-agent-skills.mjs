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
import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, readlinkSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const DEFAULT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

/** LF-normalized SHA-256 hex digest of a skill's `SKILL.md` so Windows CRLF checkouts match Linux/macOS. */
export function skillDigest(text) {
  return createHash("sha256").update(String(text ?? "").replace(/\r\n/g, "\n"), "utf8").digest("hex");
}

/** Verifies `.agents/skills/<name>/SKILL.md` against `skills-lock.json` `"digests"` when present. */
export function verifySkillsLock(root = DEFAULT_ROOT) {
  const lockPath = path.join(root, "skills-lock.json");
  const skillsDir = path.join(root, ".agents", "skills");
  if (!existsSync(lockPath) || !existsSync(skillsDir)) return { ok: true, checked: 0, errors: [] };
  let lock;
  try {
    lock = JSON.parse(readFileSync(lockPath, "utf8"));
  } catch {
    return { ok: false, checked: 0, errors: ["skills-lock.json is not valid JSON"] };
  }
  if (!lock || typeof lock !== "object" || !lock.digests || typeof lock.digests !== "object" || Array.isArray(lock.digests)) {
    return { ok: false, checked: 0, errors: ["skills-lock.json is missing the SHA-256 \"digests\" map (run `node scripts/link-agent-skills.mjs --update-lock`)"] };
  }
  const errors = [];
  const onDisk = readdirSync(skillsDir)
    .filter((name) => {
      const from = path.join(skillsDir, name);
      return !lstatSync(from).isSymbolicLink() && existsSync(path.join(from, "SKILL.md"));
    })
    .sort();
  for (const name of onDisk) {
    const expected = lock.digests[name];
    if (typeof expected !== "string" || !/^[0-9a-f]{64}$/.test(expected)) {
      errors.push(`skills-lock.json missing SHA-256 digest for '${name}'`);
      continue;
    }
    const actual = skillDigest(readFileSync(path.join(skillsDir, name, "SKILL.md"), "utf8"));
    if (actual !== expected) {
      errors.push(`.agents/skills/${name}/SKILL.md SHA-256 mismatch (expected ${expected.slice(0, 12)}…, got ${actual.slice(0, 12)}…)`);
    }
  }
  for (const locked of Object.keys(lock.digests)) {
    if (!onDisk.includes(locked)) {
      errors.push(`skills-lock.json lists digest for missing skill '${locked}'`);
    }
  }
  return { ok: errors.length === 0, checked: onDisk.length, errors };
}

export function linkAgentSkills(root = DEFAULT_ROOT, { updateLock = false, quiet = false } = {}) {
  const source = path.join(root, ".agents", "skills");
  const target = path.join(root, ".claude", "skills");
  const lockPath = path.join(root, "skills-lock.json");
  const log = quiet ? () => {} : (...a) => console.log(...a);

  if (!existsSync(source)) {
    log("no .agents/skills — nothing to link");
    return { ok: true, linked: 0, present: 0, codexSynced: 0 };
  }

  const skillNames = readdirSync(source)
    .filter((name) => {
      const from = path.join(source, name);
      return !lstatSync(from).isSymbolicLink() && existsSync(path.join(from, "SKILL.md"));
    })
    .sort();

  if (updateLock) {
    let prev = { version: 2, skills: [] };
    if (existsSync(lockPath)) {
      try { prev = JSON.parse(readFileSync(lockPath, "utf8")); } catch {}
    }
    const ordered = Array.isArray(prev.skills) && prev.skills.length
      ? [...prev.skills.filter((s) => skillNames.includes(s)), ...skillNames.filter((s) => !prev.skills.includes(s))]
      : skillNames;
    const digests = {};
    for (const name of ordered) {
      digests[name] = skillDigest(readFileSync(path.join(source, name, "SKILL.md"), "utf8"));
    }
    writeFileSync(lockPath, `${JSON.stringify({ version: 2, skills: ordered, digests }, null, 2)}\n`, "utf8");
  } else if (existsSync(lockPath)) {
    const check = verifySkillsLock(root);
    if (!check.ok) {
      return { ok: false, linked: 0, present: 0, codexSynced: 0, errors: check.errors };
    }
  }

  mkdirSync(target, { recursive: true });
  let linked = 0;
  let present = 0;
  let codexSynced = 0;

  for (const name of skillNames) {
    const from = path.join(source, name);
    const skillMd = path.join(from, "SKILL.md");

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
    const to = path.join(target, name);
    const linkTarget = process.platform === "win32" ? from : path.relative(target, from);
    let exists = false;
    try {
      const st = lstatSync(to);
      if (process.platform !== "win32" && st.isSymbolicLink()) {
        const cur = readlinkSync(to);
        if (cur !== linkTarget && path.resolve(target, cur) === from) {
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
    log(`linked .claude/skills/${name} -> .agents/skills/${name}`);
    linked++;
  }

  // 3. Wire universal .githooks/pre-commit if in a git repo
  if (existsSync(path.join(root, ".git")) && existsSync(path.join(root, ".githooks", "pre-commit"))) {
    try {
      execFileSync("git", ["config", "core.hooksPath", ".githooks"], { cwd: root, stdio: "ignore" });
    } catch {}
  }

  log(`${linked} linked, ${present} already present, ${codexSynced} Codex openai.yaml updated${updateLock ? " (skills-lock.json digests updated)" : ""}`);
  return { ok: true, linked, present, codexSynced };
}

if (import.meta.main ?? (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href)) {
  const args = process.argv.slice(2);
  const rootIdx = args.indexOf("--root");
  const cliRoot = rootIdx !== -1 && args[rootIdx + 1] ? path.resolve(args[rootIdx + 1]) : DEFAULT_ROOT;
  const res = linkAgentSkills(cliRoot, { updateLock: args.includes("--update-lock") });
  if (!res.ok) {
    for (const err of res.errors || []) console.error(`skills-lock error: ${err}`);
    process.exit(1);
  }
}
