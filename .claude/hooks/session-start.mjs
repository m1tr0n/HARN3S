#!/usr/bin/env node
// SessionStart hook. Baseline tracker for session.
import { execFileSync } from "node:child_process";
import { writeFileSync, readFileSync } from "node:fs";
import path from "node:path";

const ROOT = process.env.CLAUDE_PROJECT_DIR || process.cwd();
const STATE = path.join(ROOT, ".claude", "hooks", ".stop-state.json");

const run = (cmd, args) => {
  try {
    return execFileSync(cmd, args, { cwd: ROOT, stdio: "pipe", timeout: 15_000 }).toString().trim();
  } catch {
    return null;
  }
};

async function main() {
  let previous = {};
  try {
    previous = JSON.parse(readFileSync(STATE, "utf8"));
  } catch {}

  const untrackedAtStart = (run("git", ["status", "--porcelain", "--untracked-files=all"]) ?? "")
    .split("\n")
    .filter((l) => l.startsWith("??"))
    .map((l) => l.slice(3).trim())
    .filter(Boolean);

  try {
    writeFileSync(
      STATE,
      JSON.stringify({ ...previous, untrackedAtStart, startedAt: Date.now() })
    );
  } catch {}

  const branch = run("git", ["rev-parse", "--abbrev-ref", "HEAD"]) ?? "main";
  const dirty = (run("git", ["status", "--porcelain"]) ?? "").split("\n").filter(Boolean).length;

  process.stdout.write(
    JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "SessionStart",
        additionalContext: `Project environment — branch: ${branch}, ${dirty} uncommitted file(s).`,
      },
    })
  );
}

main().catch(() => process.stdout.write("{}"));
