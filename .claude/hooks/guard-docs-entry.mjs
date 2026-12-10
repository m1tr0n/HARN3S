#!/usr/bin/env node
// Write/Edit hook entry (DECISIONS 2026-12-07 "Fallback write guard for a self-locked guard-docs").
//
// Imports Node built-ins only. It runs guard-docs and returns its answer unchanged, a refusal
// included. Only when guard-docs cannot answer (its import throws, its evaluate throws, or it
// answers with the fail-closed reason) does it ask the last-known-good fallback guard that
// session-start keeps outside the repository; without that copy it fails closed, as before.
import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdirSync } from "node:fs";
import nodeModule from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

try {
  if (typeof nodeModule.enableCompileCache === "function") {
    const base = path.resolve(process.env.AGENT_HARNESS_HOME || path.join(os.homedir(), ".agent-harness"));
    if (existsSync(base)) {
      const uid = typeof process.getuid === "function" ? process.getuid() : null;
      const baseSt = lstatSync(base);
      if (!baseSt.isSymbolicLink() && baseSt.isDirectory() && (uid === null || baseSt.uid === uid)) {
        const dir = path.join(base, "compile-cache");
        mkdirSync(dir, { recursive: true, mode: 0o700 });
        const dirSt = lstatSync(dir);
        if (!dirSt.isSymbolicLink() && dirSt.isDirectory() && (uid === null || dirSt.uid === uid)) {
          nodeModule.enableCompileCache(dir);
        }
      }
    }
  }
} catch {}

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_ROOT = process.env.CLAUDE_PROJECT_DIR || path.resolve(HERE, "..", "..");
// The same text as core.mjs FAIL_CLOSED_REASON (a test keeps them equal); not imported, so a
// broken core.mjs cannot break this entry.
export const FAIL_CLOSED_REASON = "Refused: malformed hook payload or guard failure (fail-closed)";

/** The last-known-good fallback guard for the repository at `root` (same rule as lkg-write-guard.mjs lkgDir). */
export function lkgFile(root, env = process.env) {
  const home = env.AGENT_HARNESS_HOME || path.join(os.homedir(), ".agent-harness");
  return path.join(home, "lkg", createHash("sha256").update(path.resolve(root)).digest("hex").slice(0, 16), "lkg-write-guard.mjs");
}

const refusal = (reason) => ({
  status: 2,
  stdout: JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: reason } }),
  stderr: reason,
});

/** The hook's answer for the raw stdin `raw`: { status, stdout, stderr, fallback }. */
export async function decideEntry(raw, root = DEFAULT_ROOT, opts = {}) {
  let payload = null;
  try { payload = JSON.parse(String(raw ?? "")); } catch {}
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return { ...refusal(FAIL_CLOSED_REASON), fallback: false };

  let res = null;
  try {
    const guard = await import(opts.guardUrl ?? pathToFileURL(path.join(HERE, "guard-docs.mjs")).href);
    res = guard.evaluate(payload, root);
  } catch {
    res = null;
  }
  if (res?.status === 0) return { status: 0, stdout: "", stderr: "", fallback: false };
  if (res?.status === 2 && res.stderr !== FAIL_CLOSED_REASON) {
    return { status: 2, stdout: "", stderr: String(res.stderr ?? "Blocked by guard-docs"), fallback: false };
  }

  // guard-docs could not answer: the last-known-good copy decides, or nothing is allowed.
  const file = opts.lkgFile ?? lkgFile(root);
  if (!existsSync(file)) return { ...refusal(FAIL_CLOSED_REASON), fallback: false };
  try {
    const { decideFallback } = await import(pathToFileURL(file).href);
    const v = decideFallback(payload, root);
    if (v?.allow === true) return { status: 0, stdout: JSON.stringify({ systemMessage: String(v.reason) }), stderr: "", fallback: true };
    return { ...refusal(String(v?.reason ?? FAIL_CLOSED_REASON)), fallback: true };
  } catch {
    return { ...refusal(FAIL_CLOSED_REASON), fallback: true };
  }
}

async function main() {
  let raw = "";
  for await (const chunk of process.stdin) raw += chunk;
  const out = await decideEntry(raw);
  if (out.stdout) process.stdout.write(out.stdout);
  if (out.stderr) process.stderr.write(out.stderr);
  process.exitCode = out.status;
}

if (import.meta.main ?? (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)) {
  main().catch(() => {
    const r = refusal(FAIL_CLOSED_REASON);
    process.stdout.write(r.stdout);
    process.stderr.write(r.stderr);
    process.exitCode = 2;
  });
}
