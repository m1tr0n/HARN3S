// Fallback write guard for a self-locked guard-docs (DECISIONS 2026-12-07).
import "./helpers/isolated-home.mjs";
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { execFileSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { FAIL_CLOSED_REASON as CORE_FAIL_CLOSED } from "../harness/global/core.mjs";
import { FAIL_CLOSED_REASON, decideEntry, lkgFile } from "../.claude/hooks/guard-docs-entry.mjs";
import { LKG_FILE, decideFallback, lkgDir } from "../.claude/hooks/lkg-write-guard.mjs";
import { refreshFallbackGuard } from "../.claude/hooks/session-start.mjs";

const ROOT = process.cwd();
const NAMED = ".claude/hooks/named.mjs";

/** A git repository with a pending dated DECISIONS entry that names NAMED. */
function scratchRepo() {
  const dir = mkdtempSync(path.join(os.tmpdir(), "lkg-repo-"));
  const git = (...args) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@localhost", "-c", "commit.gpgsign=false", ...args], { cwd: dir, stdio: "pipe" });
  mkdirSync(path.join(dir, "docs"));
  mkdirSync(path.join(dir, ".claude", "hooks"), { recursive: true });
  writeFileSync(path.join(dir, "docs", "DECISIONS.md"), "# Decisions\n");
  writeFileSync(path.join(dir, NAMED), "export const before = 1;\n");
  git("init", "-q");
  git("add", ".");
  git("commit", "-q", "-m", "base");
  writeFileSync(path.join(dir, "docs", "DECISIONS.md"), `# Decisions\n\n## 2026-12-07 — Repair\n\n- **Decision:** repair \`${NAMED}\`.\n- **Why:** test.\n- **Status:** active.\n`);
  return dir;
}

/** A fake guard-docs module with `body` as its source. */
function fakeGuard(dir, body) {
  const file = path.join(dir, `guard-${Math.random().toString(36).slice(2)}.mjs`);
  writeFileSync(file, body);
  return pathToFileURL(file).href;
}

const write = (file_path, content) => JSON.stringify({ tool_name: "Write", tool_input: { file_path, content } });

describe("fallback write guard (self-locked guard-docs)", () => {
  it("keeps the entry's fail-closed text and copy location in step with core and the validator", () => {
    assert.equal(FAIL_CLOSED_REASON, CORE_FAIL_CLOSED);
    const env = { AGENT_HARNESS_HOME: path.join(os.tmpdir(), "h") };
    assert.equal(lkgFile(ROOT, env), path.join(lkgDir(ROOT, env), LKG_FILE));
  });

  it("a guard-docs refusal does not open the fallback path", async () => {
    const tmp = mkdtempSync(path.join(os.tmpdir(), "lkg-refusal-"));
    try {
      const permissive = path.join(tmp, "permissive.mjs");
      writeFileSync(permissive, "export const decideFallback = () => ({ allow: true, reason: 'open' });\n");
      const guardUrl = fakeGuard(tmp, "export const evaluate = () => ({ status: 2, stderr: 'Blocked: an ordinary refusal' });\n");
      const out = await decideEntry(write(NAMED, "export const x = 1;\n"), tmp, { guardUrl, lkgFile: permissive });
      assert.equal(out.status, 2);
      assert.equal(out.fallback, false);
      assert.match(out.stderr, /an ordinary refusal/);
      // The real guard-docs refuses .git/config the ordinary way, and the fallback stays shut.
      const real = await decideEntry(write(".git/config", "x"), ROOT, { lkgFile: permissive });
      assert.equal(real.status, 2);
      assert.equal(real.fallback, false);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("passes guard-docs answers through and refuses a malformed payload without the fallback", async () => {
    const allowed = await decideEntry(write("notes/free.md", "x"), ROOT, { lkgFile: "/nonexistent" });
    assert.equal(allowed.status, 0);
    const bad = await decideEntry("not json", ROOT, { lkgFile: "/nonexistent" });
    assert.equal(bad.status, 2);
    assert.equal(bad.fallback, false);
  });

  for (const [label, body] of [
    ["throws on import", "throw new Error('broken at import');\nexport const evaluate = () => ({ status: 0 });\n"],
    ["throws on its first call", "export const evaluate = () => { throw new ReferenceError('existsSync is not defined'); };\n"],
    ["answers fail-closed", `export const evaluate = () => ({ status: 2, stderr: ${JSON.stringify(FAIL_CLOSED_REASON)} });\n`],
  ]) {
    it(`when guard-docs ${label}, lets only a named, parseable hook module through`, async () => {
      const repo = scratchRepo();
      const home = mkdtempSync(path.join(os.tmpdir(), "lkg-home-"));
      try {
        const env = { AGENT_HARNESS_HOME: home };
        mkdirSync(lkgDir(repo, env), { recursive: true });
        copyFileSync(path.join(ROOT, ".claude", "hooks", LKG_FILE), lkgFile(repo, env));
        const guardUrl = fakeGuard(home, body);
        const ask = (raw) => decideEntry(raw, repo, { guardUrl, lkgFile: lkgFile(repo, env) });

        const ok = await ask(write(NAMED, "export const fixed = 1;\n"));
        assert.equal(ok.status, 0, ok.stderr);
        assert.equal(ok.fallback, true);
        assert.match(JSON.parse(ok.stdout).systemMessage, /fallback write guard/);
        const edit = await ask(JSON.stringify({ tool_name: "Edit", tool_input: { file_path: NAMED, old_string: "before = 1", new_string: "before = 2" } }));
        assert.equal(edit.status, 0, edit.stderr);

        for (const [raw, why] of [
          [write(NAMED, "export const = ;\n"), /does not parse/],
          [write(".claude/hooks/unnamed.mjs", "export {};\n"), /no added dated DECISIONS entry/],
          [write("docs/DECISIONS.md", "x"), /not a module/],
          [write(".claude/settings.json", "{}"), /not a module/],
          [write(".claude/hooks/guard-docs-entry.mjs", "export {};\n"), /not a module/],
          [write("../outside.mjs", "export {};\n"), /not a module/],
          [JSON.stringify({ tool_name: "Bash", tool_input: { command: "true" } }), /only Write, Edit and MultiEdit/],
          [JSON.stringify({ tool_name: "Write", tool_input: { file_path: NAMED, content: "export {};\n", isPatch: true } }), /only Write, Edit and MultiEdit/],
          [JSON.stringify({ tool_name: "Edit", tool_input: { file_path: NAMED, old_string: "missing", new_string: "x" } }), /cannot be known exactly/],
        ]) {
          const out = await ask(raw);
          assert.equal(out.status, 2, raw);
          assert.match(out.stderr, why, raw);
        }
      } finally {
        rmSync(repo, { recursive: true, force: true });
        rmSync(home, { recursive: true, force: true });
      }
    });
  }

  it("refuses a hook module reached through a symbolic link", () => {
    const repo = scratchRepo();
    try {
      const rel = ".claude/hooks/link.mjs";
      writeFileSync(path.join(repo, "docs", "DECISIONS.md"), `${readFileSync(path.join(repo, "docs", "DECISIONS.md"), "utf8")}\n## 2026-12-07 — Link\n\n- **Decision:** repair \`${rel}\`.\n- **Why:** test.\n- **Status:** active.\n`);
      let linked = true;
      try { symlinkSync(path.join(repo, NAMED), path.join(repo, rel)); } catch { linked = false; } // Windows without the symlink right
      const v = decideFallback({ tool_name: "Write", tool_input: { file_path: rel, content: "export {};\n" } }, repo);
      if (linked) {
        assert.equal(v.allow, false);
        assert.match(v.reason, /symbolic link/);
      } else {
        assert.equal(v.allow, true, "a named new module is allowed; only the link is refused");
      }
    } finally {
      rmSync(repo, { recursive: true, force: true });
    }
  });

  it("without a last-known-good copy, a failing guard-docs still fails closed", async () => {
    const tmp = mkdtempSync(path.join(os.tmpdir(), "lkg-none-"));
    try {
      const guardUrl = fakeGuard(tmp, "throw new Error('broken');\n");
      const out = await decideEntry(write(NAMED, "export {};\n"), tmp, { guardUrl, lkgFile: path.join(tmp, "missing.mjs") });
      assert.equal(out.status, 2);
      assert.equal(out.stderr, FAIL_CLOSED_REASON);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("session-start refreshes the copy only from a validator that passes its probe", async () => {
    const home = mkdtempSync(path.join(os.tmpdir(), "lkg-refresh-"));
    const fake = mkdtempSync(path.join(os.tmpdir(), "lkg-fake-root-"));
    try {
      const env = { AGENT_HARNESS_HOME: home };
      assert.equal(await refreshFallbackGuard(ROOT, env), "refreshed");
      assert.equal(readFileSync(lkgFile(ROOT, env), "utf8"), readFileSync(path.join(ROOT, ".claude", "hooks", LKG_FILE), "utf8"));
      assert.equal(await refreshFallbackGuard(ROOT, env), "current");

      // A validator that allows everything is never copied.
      mkdirSync(path.join(fake, ".claude", "hooks"), { recursive: true });
      const real = pathToFileURL(path.join(ROOT, ".claude", "hooks", LKG_FILE)).href;
      writeFileSync(path.join(fake, ".claude", "hooks", LKG_FILE), `export { LKG_FILE, lkgDir } from ${JSON.stringify(real)};\nexport const decideFallback = () => ({ allow: true, reason: "open" });\n`);
      assert.equal(await refreshFallbackGuard(fake, env), "probe-failed");
      assert.equal(existsSync(lkgFile(fake, env)), false);
    } finally {
      rmSync(home, { recursive: true, force: true });
      rmSync(fake, { recursive: true, force: true });
    }
  });
});
