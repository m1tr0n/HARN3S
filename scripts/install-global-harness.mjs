#!/usr/bin/env node
// Installs the harness every Antigravity workspace gets (DECISIONS 2026-09-24).
//
//   node scripts/install-global-harness.mjs            install or update
//   node scripts/install-global-harness.mjs --check    say what is installed, change nothing
//   node scripts/install-global-harness.mjs --uninstall
//
// What it writes, and nothing else:
//   ~/.agent-harness/core.mjs, audit.mjs, critic-gate.mjs, agy-global.mjs, claude-global.mjs, handoff.mjs, sandbox-run.mjs, VERSION
//                                   (copies from this repository)
//   ~/.gemini/config/hooks.json   — adds or replaces ONE group, "agent-harness-global";
//                                   every other group is kept; a backup is made first
//   ~/.claude/skills/port-harness/          — the same skill for Claude Code, so
//                                   `/port-harness` works in any project in both shells
//   ~/.gemini/config/skills/port-harness/   — a real copy (Antigravity does not follow
//                                   a junction)
//   ~/.claude/settings.json       — adds or replaces only the hook entries whose command
//                                   runs ~/.agent-harness/claude-global.mjs; every other
//                                   setting and hook is kept; a backup is made first
// The source of truth stays in git: harness/global/*.mjs and .claude/hooks/handoff.mjs,
// all tested. Re-run after changing any of them.
// `AGENT_HARNESS_HOME`, `GEMINI_CONFIG_DIR` and `CLAUDE_SETTINGS` override the targets
// (tests use them — a test must never touch the real user settings).
import { execFileSync } from "node:child_process";
import { copyFileSync, cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { writeAtomicJson } from "../harness/global/core.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const HOME = process.env.AGENT_HARNESS_HOME || path.join(os.homedir(), ".agent-harness");
const GEMINI = process.env.GEMINI_CONFIG_DIR || path.join(os.homedir(), ".gemini", "config");
const HOOKS = path.join(GEMINI, "hooks.json");
const SKILL_DST = path.join(GEMINI, "skills", "port-harness");
const CLAUDE_SETTINGS = process.env.CLAUDE_SETTINGS || path.join(os.homedir(), ".claude", "settings.json");
// Beside the settings file, so a test that points CLAUDE_SETTINGS at a temp dir
// never touches the real ~/.claude/skills.
const CLAUDE_SKILL_DST = path.join(path.dirname(CLAUDE_SETTINGS), "skills", "port-harness");
export const GROUP = "agent-harness-global";
const FILES = [
  ["harness/global/paths.mjs", "paths.mjs"],
  ["harness/global/shell-parser.mjs", "shell-parser.mjs"],
  ["harness/global/core.mjs", "core.mjs"],
  ["harness/global/version.mjs", "version.mjs"],
  ["harness/global/audit.mjs", "audit.mjs"],
  ["harness/global/critic-gate.mjs", "critic-gate.mjs"],
  ["harness/global/agy-global.mjs", "agy-global.mjs"],
  ["harness/global/claude-global.mjs", "claude-global.mjs"],
  [".claude/hooks/handoff.mjs", "handoff.mjs"],
  ["scripts/sandbox-run.mjs", "sandbox-run.mjs"],
  ["scripts/harness-incident.mjs", "harness-incident.mjs"],
  ["scripts/harness-sync.mjs", "harness-sync.mjs"],
  ["scripts/adopt.mjs", "adopt.mjs"],
  ["scripts/rlm-slice.mjs", "rlm-slice.mjs"],
];
// Our entries are the ones that run this installation's claude-global.mjs.
const MARK = path.join(HOME, "claude-global.mjs").replace(/\\/g, "/");

/** Claude Code user-settings hooks, by event. Our entries are recognised by MARK in the command. */
export function claudeHooks(home = HOME) {
  const cmd = (hook) => `node "${path.join(home, "claude-global.mjs").replace(/\\/g, "/")}" ${hook}`;
  // Guards fail closed: `|| exit 2` blocks when node or the guard cannot start or crashes,
  // `onFailure: "block"` (Claude Code >= 2.1.295) also on timeout and invalid output (audit F09).
  const guard = (hook) => ({ type: "command", command: `${cmd(hook)} || exit 2`, onFailure: "block", timeout: 10 });
  return {
    SessionStart: [{ hooks: [{ type: "command", command: cmd("start"), timeout: 20 }] }],
    PreToolUse: [
      // Monitor (background scripts) and PowerShell (native Windows) also run shell commands.
      { matcher: "Bash|Monitor|PowerShell", hooks: [guard("guard-command")] },
      { matcher: "Read|Grep|Glob", hooks: [guard("guard-read")] },
      { matcher: "Write|Edit|MultiEdit", hooks: [guard("guard-write")] },
    ],
    Stop: [{ hooks: [{ type: "command", command: cmd("stop"), timeout: 20 }] }],
  };
}

const ours = (g) => (g.hooks || []).some((h) => String(h.command || "").replace(/\\/g, "/").includes(MARK));

/** Settings with our entries removed, then (unless removing) added back fresh. */
export function mergeClaude(settings, add) {
  const out = { ...settings, hooks: { ...(settings.hooks || {}) } };
  for (const [event, groups] of Object.entries(out.hooks)) {
    const kept = groups.filter((g) => !ours(g));
    if (kept.length) out.hooks[event] = kept;
    else delete out.hooks[event];
  }
  if (add) for (const [event, groups] of Object.entries(claudeHooks())) out.hooks[event] = [...(out.hooks[event] || []), ...groups];
  return out;
}

function readClaude() {
  return existsSync(CLAUDE_SETTINGS) ? JSON.parse(readFileSync(CLAUDE_SETTINGS, "utf8")) : {};
}

/** The hooks.json group, with absolute paths: a global hook's working directory is not documented. */
export function group(home = HOME) {
  // Antigravity splits on whitespace and runs no shell: quotes reach node
  // literally, so none are written (DECISIONS 2026-09-24).
  const file = path.join(home, "agy-global.mjs").replace(/\\/g, "/");
  if (/\s/.test(file)) throw new Error(`Antigravity cannot run a hook from a path with spaces: ${file}. Set AGENT_HARNESS_HOME to one without.`);
  const cmd = (hook) => `node ${file} ${hook}`;
  return {
    SessionStart: [{ type: "command", command: cmd("start"), timeout: 15 }],
    PreInvocation: [{ type: "command", command: cmd("start"), timeout: 15 }],
    PreToolUse: [
      { matcher: "run_command", hooks: [{ type: "command", command: cmd("guard-command"), timeout: 10 }] },
      { matcher: "read_file|view_file|grep_search|find_by_name|list_dir", hooks: [{ type: "command", command: cmd("guard-read"), timeout: 10 }] },
      { matcher: "write_file|edit_file|write_to_file|replace_file_content|multi_replace_file_content", hooks: [{ type: "command", command: cmd("guard-write"), timeout: 10 }] },
    ],
    Stop: [{ type: "command", command: cmd("stop"), timeout: 20 }],
  };
}

function readHooks() {
  if (!existsSync(HOOKS)) return {};
  return JSON.parse(readFileSync(HOOKS, "utf8"));
}

function install() {
  mkdirSync(HOME, { recursive: true });
  for (const [src, dst] of FILES) copyFileSync(path.join(ROOT, src), path.join(HOME, dst));
  let commit = "unknown";
  try { commit = execFileSync("git", ["rev-parse", "--short", "HEAD"], { cwd: ROOT, encoding: "utf8" }).trim(); } catch { /* not a git checkout */ }
  writeFileSync(path.join(HOME, "VERSION"), `${commit} ${new Date().toISOString()}\n`);

  mkdirSync(GEMINI, { recursive: true });
  const hooks = readHooks();
  if (existsSync(HOOKS) && !existsSync(`${HOOKS}.before-agent-harness`)) copyFileSync(HOOKS, `${HOOKS}.before-agent-harness`);
  hooks[GROUP] = group();
  writeAtomicJson(HOOKS, hooks);

  for (const dst of [SKILL_DST, CLAUDE_SKILL_DST]) {
    rmSync(dst, { recursive: true, force: true });
    cpSync(path.join(ROOT, ".agents", "skills", "port-harness"), dst, { recursive: true, dereference: true });
  }

  mkdirSync(path.dirname(CLAUDE_SETTINGS), { recursive: true });
  if (existsSync(CLAUDE_SETTINGS) && !existsSync(`${CLAUDE_SETTINGS}.before-agent-harness`)) copyFileSync(CLAUDE_SETTINGS, `${CLAUDE_SETTINGS}.before-agent-harness`);
  writeAtomicJson(CLAUDE_SETTINGS, mergeClaude(readClaude(), true));
  console.log(`installed ${commit}: ${HOME}; Antigravity group "${GROUP}" in ${HOOKS}; skill ${SKILL_DST} and ${CLAUDE_SKILL_DST}; Claude Code hooks in ${CLAUDE_SETTINGS}`);
}

function uninstall() {
  const hooks = readHooks();
  if (hooks[GROUP]) {
    delete hooks[GROUP];
    writeAtomicJson(HOOKS, hooks);
  }
  rmSync(SKILL_DST, { recursive: true, force: true });
  rmSync(CLAUDE_SKILL_DST, { recursive: true, force: true });
  if (existsSync(CLAUDE_SETTINGS)) writeAtomicJson(CLAUDE_SETTINGS, mergeClaude(readClaude(), false));
  for (const [, f] of FILES) rmSync(path.join(HOME, f), { force: true });
  rmSync(path.join(HOME, "VERSION"), { force: true });
  console.log(`removed group "${GROUP}", the Claude Code hooks, the skill copy and the scripts; state in ${HOME}/state is kept`);
}

function check() {
  const hooks = readHooks();
  const wired = JSON.stringify(hooks[GROUP] ?? null) === JSON.stringify(group());
  const version = existsSync(path.join(HOME, "VERSION")) ? readFileSync(path.join(HOME, "VERSION"), "utf8").trim() : "not installed";
  const same = (a, b) => existsSync(a) && existsSync(b) && readFileSync(a, "utf8") === readFileSync(b, "utf8");
  const current = FILES.every(([src, dst]) => same(path.join(ROOT, src), path.join(HOME, dst)));
  const claude = readClaude();
  const claudeWired = JSON.stringify(mergeClaude(claude, true).hooks) === JSON.stringify(claude.hooks || {});
  const skillSrc = path.join(ROOT, ".agents", "skills", "port-harness", "SKILL.md");
  const skills = [SKILL_DST, CLAUDE_SKILL_DST].every((d) => same(skillSrc, path.join(d, "SKILL.md")));
  console.log(`version: ${version}\nAntigravity hooks group wired: ${wired}\nClaude Code hooks wired: ${claudeWired}\nscripts match this checkout: ${current}\n/port-harness in both shells, current: ${skills}`);
  process.exit(wired && claudeWired && current && skills ? 0 : 1);
}

// Run only as a script: importing this module (tests read `claudeHooks`) must not install anything.
if (import.meta.main ?? (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url))) {
  const arg = process.argv[2];
  if (arg === "--uninstall") uninstall();
  else if (arg === "--check") check();
  else install();
}
