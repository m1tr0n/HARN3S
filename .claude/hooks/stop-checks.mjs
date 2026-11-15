#!/usr/bin/env node
// Stop hook. Checks state when work is finished.
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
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

  const untrackedNow = (run("git", ["status", "--porcelain", "--untracked-files=all"]) ?? "")
    .split("\n")
    .filter((l) => l.startsWith("??"))
    .map((l) => l.slice(3).trim())
    .filter(Boolean);

  const startSet = new Set(previous.untrackedAtStart || []);
  const leftBehind = untrackedNow.filter((p) => !startSet.has(p));

  const messages = [];
  if (leftBehind.length > 0) {
    messages.push(`New untracked files left: ${leftBehind.slice(0, 5).join(", ")}${leftBehind.length > 5 ? "..." : ""}`);
  }

  process.stdout.write(
    JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "Stop",
        additionalContext: messages.length ? messages.join("; ") : "Session clean.",
      },
    })
  );
}

main().catch(() => process.stdout.write("{}"));
