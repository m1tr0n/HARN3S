#!/usr/bin/env node
// SessionStart hook. Records baseline untracked files using atomic JSON persistence
// and exports `evaluate(payload, root)` for zero-spawn in-process dispatch.
import { execFileSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { updateJsonState } from "../../harness/global/core.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_ROOT = process.env.CLAUDE_PROJECT_DIR || path.resolve(HERE, "..", "..");

const run = (cmd, args, cwd) => {
  try {
    return execFileSync(cmd, args, { cwd, stdio: "pipe", timeout: 10_000 }).toString().trim();
  } catch {
    return null;
  }
};

export function evaluate(_payload = {}, root = DEFAULT_ROOT) {
  const stateFile = path.join(root, ".claude", "hooks", ".stop-state.json");
  const statusOut = run("git", ["status", "--porcelain", "--untracked-files=all"], root) ?? "";
  const lines = statusOut.split("\n").filter(Boolean);
  const untrackedAtStart = lines
    .filter((l) => l.startsWith("??"))
    .map((l) => l.slice(3).trim())
    .filter(Boolean);

  updateJsonState(stateFile, (prev) => ({
    ...prev,
    untrackedAtStart,
    startedAt: Date.now(),
  }));

  const branch = run("git", ["rev-parse", "--abbrev-ref", "HEAD"], root) ?? "main";
  const dirty = lines.length;

  return {
    status: 0,
    output: {
      hookSpecificOutput: {
        hookEventName: "SessionStart",
        additionalContext: `Project environment — branch: ${branch}, ${dirty} uncommitted file(s).`,
      },
    },
  };
}

async function main() {
  const { output } = evaluate();
  process.stdout.write(JSON.stringify(output));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch(() => process.stdout.write("{}"));
}
