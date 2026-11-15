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

  // Run Floor Guard to ensure no linter/type/test suppressions were added in the diff
  let floorFailure = null;
  try {
    execFileSync(process.execPath, [path.join(ROOT, "scripts", "floor-guard.mjs")], {
      cwd: ROOT,
      stdio: "pipe",
      timeout: 10_000,
      env: { ...process.env, ELECTRON_RUN_AS_NODE: "1" },
    });
  } catch (e) {
    floorFailure = String(e.stderr || e.stdout || "Floor Guard failed").trim();
    messages.push(floorFailure);
  }

  // Deterministic Two-Attempt Loop Detector (MODEL-RULES §5)
  const failureSig = floorFailure ? `floor:${floorFailure.slice(0, 120)}` : null;
  const repeatCount = failureSig && previous.lastFailureSig === failureSig ? (previous.repeatCount || 1) + 1 : failureSig ? 1 : 0;
  try {
    writeFileSync(STATE, JSON.stringify({ ...previous, lastFailureSig: failureSig, repeatCount }));
  } catch {}
  if (repeatCount >= 2) {
    messages.push(
      "LOOP DETECTOR (MODEL-RULES §5): 2 consecutive stops hit the same check failure. Stop repeating the same hypothesis, record the blocker in docs/SESSION.md, and change approach."
    );
  }

  process.stdout.write(
    JSON.stringify({
      ...(floorFailure ? { decision: "block", reason: messages.join("\n") } : {}),
      hookSpecificOutput: {
        hookEventName: "Stop",
        additionalContext: messages.length ? messages.join("; ") : "Session clean.",
      },
    })
  );
}

main().catch(() => process.stdout.write("{}"));
