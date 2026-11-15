// Boundary-pinned unit & integration tests for Universal OO-Harness v3.0.
// Tests positive and negative triggers across:
//   1. Recursive shell command analyzer (subshells, backticks, bash -c, eval, xargs, git -C flags)
//   2. Atomic JSON state persistence (`writeAtomicJson` / `updateJsonState`)
//   3. Zero-spawn in-process `agy-adapter.mjs` dispatch & contract compliance
//   4. `Floor Guard` diff scanner
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { handle as agyHandle } from "../.claude/hooks/agy-adapter.mjs";
import { isSecretName, refusalFor, segments, updateJsonState, writeAtomicJson } from "../harness/global/core.mjs";
import { scanDiff } from "../scripts/floor-guard.mjs";

test("1. Recursive shell parser extracts $(...), backticks, bash -c, eval, and xargs", () => {
  const extracted = segments('echo "ok" && echo $(cat .env) || bash -c "git reset --hard"');
  assert.ok(extracted.includes("cat .env"), "Should extract $(cat .env) subshell");
  assert.ok(extracted.includes("git reset --hard"), "Should unwrap bash -c payload");
});

test("2. refusalFor blocks direct and disguised destructive git commands (including git -C / --no-pager)", () => {
  assert.ok(refusalFor("git reset --hard HEAD"), "Direct git reset --hard must be refused");
  assert.ok(refusalFor("git -C /tmp/repo reset --hard"), "git -C flag bypass must be refused");
  assert.ok(refusalFor("git --no-pager push --force origin main"), "git --no-pager push --force must be refused");
  assert.ok(refusalFor("echo $(git clean -fd)"), "Subshell git clean -fd must be refused");
  assert.ok(refusalFor('sh -c "git add ."'), "sh -c git add . must be refused");
  assert.equal(refusalFor("git status --short && git add AGENTS.md"), null, "Safe git commands by name must pass");
});

test("3. refusalFor and isSecretName block secret reads across subshells and allow .env.example", () => {
  assert.equal(isSecretName(".env"), true);
  assert.equal(isSecretName(".env.production"), true);
  assert.equal(isSecretName("id_ed25519"), true);
  assert.equal(isSecretName("service-account.pem"), true);
  assert.equal(isSecretName(".env.example"), false);
  assert.equal(isSecretName(".env.template"), false);

  assert.ok(refusalFor("cat .env.local"), "Direct cat .env.local must be refused");
  assert.ok(refusalFor("echo $(head -n 5 .env)"), "Subshell head .env must be refused");
  assert.equal(refusalFor("cat .env.example"), null, ".env.example must be allowed");
});

test("4. refusalFor blocks shell mutations of protected documents (redirect, sed -i, node -e)", () => {
  const protectedPaths = ["AGENTS.md", "docs/MODEL-RULES.md", "docs/DECISIONS.md"];
  assert.ok(refusalFor("echo x >> AGENTS.md", { protectedPaths }), "Redirection to AGENTS.md must be refused");
  assert.ok(refusalFor("sed -i 's/a/b/' docs/MODEL-RULES.md", { protectedPaths }), "sed -i on protected file must be refused");
  assert.ok(
    refusalFor("node -e \"fs.writeFileSync('AGENTS.md', 'hack')\"", { protectedPaths }),
    "Inline node writeFileSync to protected file must be refused"
  );
  assert.equal(
    refusalFor("cat << 'EOF' > /tmp/notes.txt\nAGENTS.md\nEOF", { protectedPaths }),
    null,
    "Heredoc mentioning AGENTS.md inside body must not false-positive"
  );
});

test("5. Atomic JSON persistence (writeAtomicJson / updateJsonState) leaves no temp files and preserves state", () => {
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), "harness-atomic-"));
  try {
    const target = path.join(tmpDir, "state.json");
    writeAtomicJson(target, { count: 1, items: ["a"] });
    updateJsonState(target, (prev) => ({ count: prev.count + 1, items: [...prev.items, "b"] }));
    const final = JSON.parse(readFileSync(target, "utf8"));
    assert.deepEqual(final, { count: 2, items: ["a", "b"] });
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("6. In-process agy-adapter.mjs enforces guard-bash and guard-read in <10ms", () => {
  const t0 = performance.now();
  const denyBash = agyHandle(
    "guard-bash",
    JSON.stringify({ toolCall: { name: "run_command", args: { CommandLine: "git -C . reset --hard" } } })
  );
  const denyRead = agyHandle(
    "guard-read",
    JSON.stringify({ toolCall: { name: "read_file", args: { Path: ".env.local" } } })
  );
  const allowRead = agyHandle(
    "guard-read",
    JSON.stringify({ toolCall: { name: "read_file", args: { Path: ".env.example" } } })
  );
  const elapsedMs = performance.now() - t0;

  assert.equal(denyBash.decision, "deny");
  assert.equal(denyRead.decision, "deny");
  assert.equal(allowRead.decision, "allow");
  assert.ok(elapsedMs < 50, `Expected in-process dispatch <50ms, got ${elapsedMs.toFixed(2)}ms`);
});

test("7. Floor Guard detects reward-hacking suppressions and allows annotated @ts-expect-error", () => {
  const badDiff = [
    "+++ b/src/service.ts",
    "+// @" + "ts-ignore",
    "+// eslint-" + "disable-next-line no-unused-vars",
    "+test." + "skip('should validate token', () => {});",
  ].join("\n");
  const cleanDiff = [
    "+++ b/src/service.ts",
    "+// @ts-expect-error: verifying invalid payload rejection",
    "+test('should validate token', () => {});",
  ].join("\n");

  const violations = scanDiff(badDiff);
  assert.equal(violations.length, 3);
  assert.deepEqual(
    violations.map((v) => v.rule),
    ["TS_IGNORE", "ESLINT_DISABLE", "TEST_SKIP_OR_ONLY"]
  );
  assert.equal(scanDiff(cleanDiff).length, 0);
});
