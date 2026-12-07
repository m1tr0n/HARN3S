#!/usr/bin/env node
// Universal Cross-OS 1-Command Bootstrap for Universal OO-Harness (v5.5).
// Clones/updates a private or public GitHub repository into `~/.agent-harness/repo` (space-free path),
// wires skills + Antigravity/Claude Code global hooks, writes `~/.agent-harness/config.json`,
// and runs refusal smoke checks.
//
// Usage:
//   node scripts/bootstrap.mjs --remote <git-url> [--branch main] [--no-auto-pull] [--non-interactive]
//   node scripts/bootstrap.mjs --local <checkout-dir> [--no-auto-pull] [--non-interactive]
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { HOME } from "../harness/global/core.mjs";
import { machineHash } from "./harness-incident.mjs";
import { saveSyncConfig, validateStagedCheckout } from "./harness-sync.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_REMOTE_URL = "https://github.com/m1tr0n/HARN3S.git";
const DEFAULT_HOME = () => process.env.AGENT_HARNESS_HOME || HOME || path.join(os.homedir(), ".agent-harness");

function run(cmd, args, opts = {}) {
  const nonInteractive = Boolean(opts.nonInteractive) || process.env.CI === "true";
  const env = { ...process.env, ...(opts.env || {}) };
  if (nonInteractive) env.GIT_TERMINAL_PROMPT = "0";
  else delete env.GIT_TERMINAL_PROMPT;
  return spawnSync(cmd, args, {
    encoding: "utf8",
    timeout: opts.timeout ?? 30_000,
    cwd: opts.cwd,
    env,
  });
}

function validateGitUrlOrRef(val, label) {
  const s = String(val ?? "").trim();
  if (!s || s.startsWith("-") || /^(?:ext|fd)::/i.test(s) || /[\r\n\0]/.test(s)) {
    return `Refused unsafe ${label}: ${s}`;
  }
  return null;
}

export function bootstrapHarness({
  remoteUrl = null,
  localDir = null,
  branch = "main",
  harnessHome = DEFAULT_HOME(),
  autoPull = true,
  checkIntervalHours = 6,
  nonInteractive = process.argv.includes("--non-interactive") || process.env.CI === "true",
  installEnv = {},
} = {}) {
  const home = path.resolve(harnessHome);
  if (/\s/.test(home)) {
    return { ok: false, reason: `AGENT_HARNESS_HOME must not contain spaces (Antigravity hook contract): ${home}` };
  }
  const badBranch = validateGitUrlOrRef(branch, "branch");
  if (badBranch) return { ok: false, reason: badBranch };
  if (remoteUrl) {
    const badRemote = validateGitUrlOrRef(remoteUrl, "remoteUrl");
    if (badRemote) return { ok: false, reason: badRemote };
  }
  mkdirSync(home, { recursive: true });
  const repoDir = localDir ? path.resolve(localDir) : path.join(home, "repo");
  const effectiveRemote = remoteUrl || (!localDir ? DEFAULT_REMOTE_URL : null);

  if (!localDir) {
    if (!effectiveRemote) {
      return { ok: false, reason: "Provide --remote <git-url> or --local <checkout-dir>" };
    }
    if (!existsSync(path.join(repoDir, ".git"))) {
      const cl = run("git", ["clone", "--branch", branch, "--", effectiveRemote, repoDir], { timeout: 60_000, nonInteractive });
      if (cl.status !== 0) {
        return { ok: false, reason: `git clone failed: ${(cl.stderr || cl.stdout || "").trim()}` };
      }
    } else {
      const pull = run("git", ["pull", "--ff-only", "origin", "--", branch], { cwd: repoDir, timeout: 30_000, nonInteractive });
      if (pull.status !== 0) {
        return { ok: false, reason: `git pull --ff-only failed: ${(pull.stderr || "").trim()}` };
      }
    }
  }

  const smoke = validateStagedCheckout(repoDir);
  if (!smoke.ok) return { ok: false, reason: `bootstrap validation failed: ${smoke.reason}` };

  const linkScript = path.join(repoDir, "scripts", "link-agent-skills.mjs");
  if (existsSync(linkScript)) run(process.execPath, [linkScript], { cwd: repoDir, nonInteractive: true });

  const instScript = path.join(repoDir, "scripts", "install-global-harness.mjs");
  const inst = run(process.execPath, [instScript], {
    cwd: repoDir,
    nonInteractive: true,
    env: { AGENT_HARNESS_HOME: home, ...installEnv },
  });
  if (inst.status !== 0) {
    return { ok: false, reason: `install-global-harness.mjs failed: ${(inst.stderr || inst.stdout || "").trim()}` };
  }

  const cfg = saveSyncConfig(home, {
    remote: "origin",
    branch,
    remoteUrl: effectiveRemote || null,
    repoDir,
    autoPull: Boolean(autoPull),
    checkIntervalHours,
    machineHash: machineHash(),
  });

  return { ok: true, harnessHome: home, repoDir, config: cfg };
}

if (import.meta.main ?? (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href)) {
  const argv = process.argv.slice(2);
  const has = (f) => argv.includes(f);
  const val = (f) => {
    const i = argv.indexOf(f);
    return i !== -1 && i + 1 < argv.length ? argv[i + 1] : null;
  };
  const explicitLocal = val("--local");
  const explicitRemote = val("--remote");
  const res = bootstrapHarness({
    remoteUrl: explicitRemote || (!explicitLocal ? DEFAULT_REMOTE_URL : null),
    localDir: explicitLocal || null,
    branch: val("--branch") || "main",
    harnessHome: val("--home") ? path.resolve(val("--home")) : DEFAULT_HOME(),
    autoPull: !has("--no-auto-pull"),
    nonInteractive: has("--non-interactive") || process.env.CI === "true",
  });
  console.log(JSON.stringify(res, null, 2));
  if (!res.ok) process.exit(1);
}
