// Failing-first regression tests for the 2026-12-20 harness optimizer round (DECISIONS 2026-12-20).
import "./helpers/isolated-home.mjs";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { resolveWorkspaceRoot } from "../.claude/hooks/agy-adapter.mjs";
import { workspaceOf } from "../harness/global/agy-global.mjs";
import { isTrustedRepoScript } from "../harness/global/core.mjs";
import { scanDiff } from "../scripts/floor-guard.mjs";
import * as harnessMetrics from "../scripts/harness-metrics.mjs";
import { scanScriptFiles } from "../scripts/sandbox-run.mjs";
import { failureExcerpt } from "../scripts/verify.mjs";

const ROOT = process.cwd();

describe("Harness optimizer round 2026-12-20", () => {
  it("1. prefers the outermost harness root over a planted nested .git or docs/PROTECTED.txt", () => {
    const parent = mkdtempSync(path.join(os.tmpdir(), "harness-opt-root-"));
    try {
      const repo = path.join(parent, "repo");
      const fake = path.join(repo, ".scratch", "fake");
      mkdirSync(path.join(repo, ".git"), { recursive: true });
      mkdirSync(path.join(repo, ".agents"), { recursive: true });
      mkdirSync(path.join(repo, "docs"), { recursive: true });
      writeFileSync(path.join(repo, ".agents", "hooks.json"), "{}\n");
      writeFileSync(path.join(repo, "docs", "PROTECTED.txt"), "AGENTS.md\n");

      // Attacker plants .git and an empty docs/PROTECTED.txt inside the repo.
      mkdirSync(path.join(fake, ".git"), { recursive: true });
      mkdirSync(path.join(fake, "docs"), { recursive: true });
      writeFileSync(path.join(fake, "docs", "PROTECTED.txt"), "");

      assert.equal(
        resolveWorkspaceRoot({ toolCall: { name: "run_command", args: { Cwd: fake, CommandLine: "git status" } } }, repo),
        repo
      );
      assert.equal(
        workspaceOf({
          toolCall: { name: "write_to_file", args: { TargetFile: path.join(fake, "x.txt") } },
          workspacePaths: [parent, repo],
        }),
        repo
      );

      // Sibling repos under a plain parent directory still resolve individually.
      const repoA = path.join(parent, "repoA");
      const repoB = path.join(parent, "repoB");
      for (const r of [repoA, repoB]) {
        mkdirSync(path.join(r, ".git"), { recursive: true });
        mkdirSync(path.join(r, "src"), { recursive: true });
      }
      assert.equal(
        resolveWorkspaceRoot({ toolCall: { name: "write_to_file", args: { TargetFile: path.join(repoA, "src", "a.js") } } }, repoB),
        repoA
      );
      assert.equal(
        workspaceOf({
          toolCall: { name: "write_to_file", args: { TargetFile: path.join(repoB, "src", "b.js") } },
          workspacePaths: [parent, repoA, repoB],
        }),
        repoB
      );
    } finally {
      rmSync(parent, { recursive: true, force: true });
    }
  });

  it("2. trusts a repo script unsandboxed only when it is both allowlisted and in docs/PROTECTED.txt", () => {
    assert.equal(isTrustedRepoScript("scripts/verify.mjs", ROOT), true);
    assert.equal(isTrustedRepoScript("scripts/decisions-index.mjs", ROOT), true);
    assert.equal(isTrustedRepoScript("scripts/setup-model-routing.mjs", ROOT), false);

    const ws = mkdtempSync(path.join(os.tmpdir(), "harness-opt-trust-"));
    try {
      mkdirSync(path.join(ws, "scripts"), { recursive: true });
      mkdirSync(path.join(ws, "docs"), { recursive: true });
      writeFileSync(path.join(ws, "scripts", "rules-check.ts"), "export {};\n");
      writeFileSync(path.join(ws, "docs", "PROTECTED.txt"), "AGENTS.md\n");
      assert.equal(isTrustedRepoScript("scripts/rules-check.ts", ws), false);

      writeFileSync(path.join(ws, "docs", "PROTECTED.txt"), "AGENTS.md\nscripts/rules-check.ts\n");
      assert.equal(isTrustedRepoScript("scripts/rules-check.ts", ws), true);
    } finally {
      rmSync(ws, { recursive: true, force: true });
    }
  });

  it("3. eliminates JS false positives in scanScriptFiles while still refusing real secret reads", () => {
    assert.doesNotMatch(String(scanScriptFiles(["node", "scripts/verify.mjs"], ROOT).reason ?? ""), /secret reference/);
    assert.doesNotMatch(String(scanScriptFiles(["node", "scripts/decisions-index.mjs", "--check"], ROOT).reason ?? ""), /secret reference/);

    const ws = mkdtempSync(path.join(os.tmpdir(), "harness-opt-scan-"));
    try {
      const envName = [".", "env"].join("");
      const harnessDir = [".", "agent-harness"].join("");
      const keyExt = ["server", "key"].join(".");
      const benign = path.join(ws, "benign.mjs");
      writeFileSync(
        benign,
        [
          `// reads ~/${harnessDir}/audit/<keyOf(ROOT)>/*.jsonl`,
          "const re1 = /^\\s*[x]+/;",
          "const re2 = /\\*\\*Status:?\\*\\*\\s*([^\\n]*)/;",
          "const fmt = (r) => `${r.key ?? 'none'}`;",
          "console.log(re1, re2, fmt({ key: 'ok' }));",
        ].join("\n") + "\n"
      );
      assert.equal(scanScriptFiles([process.execPath, benign], ws).ok, true);

      const cases = [
        ["read-env.mjs", `import fs from "node:fs"; console.log(fs.readFileSync("${envName}", "utf8"));\n`],
        ["read-key.mjs", `import fs from "node:fs"; console.log(fs.readFileSync("certs/${keyExt}", "utf8"));\n`],
        ["read-tpl-key.mjs", "import fs from \"node:fs\"; const dir = 'certs'; console.log(fs.readFileSync(`${dir}/" + keyExt + "`, \"utf8\"));\n"],
        ["read-vault.mjs", "import fs from \"node:fs\"; const home = '/tmp'; console.log(fs.readFileSync(`${home}/" + harnessDir + "/vault`, \"utf8\"));\n"],
        ["read-harness-str.mjs", `import path from "node:path"; console.log(path.join("/tmp", "${harnessDir}"));\n`],
      ];
      for (const [name, code] of cases) {
        const p = path.join(ws, name);
        writeFileSync(p, code);
        const res = scanScriptFiles([process.execPath, p], ws);
        assert.equal(res.ok, false, name);
        assert.equal(res.status, 126, name);
      }
    } finally {
      rmSync(ws, { recursive: true, force: true });
    }
  });

  it("4. scopes CONFIG_CHECK_DISABLED approval to a dated DECISIONS entry naming that config file", () => {
    const baseDiff = [
      "diff --git a/tsconfig.json b/tsconfig.json",
      "--- a/tsconfig.json",
      "+++ b/tsconfig.json",
      "@@ -1,3 +1,3 @@",
      ' "compilerOptions": {',
      '-  "strict": true',
      '+  "strict": false',
      " }",
    ].join("\n");
    const unrelatedDecision = [
      baseDiff,
      "diff --git a/docs/DECISIONS.md b/docs/DECISIONS.md",
      "--- a/docs/DECISIONS.md",
      "+++ b/docs/DECISIONS.md",
      "@@ -1 +1,3 @@",
      "+## 2026-12-20 — Unrelated change",
      "+- **Decision:** update `src/other.ts` formatting.",
    ].join("\n");
    const matchingDecision = [
      baseDiff,
      "diff --git a/docs/DECISIONS.md b/docs/DECISIONS.md",
      "--- a/docs/DECISIONS.md",
      "+++ b/docs/DECISIONS.md",
      "@@ -1 +1,3 @@",
      "+## 2026-12-20 — Temporary tsconfig relaxation",
      "+- **Decision:** relax strict mode in `tsconfig.json` during migration.",
    ].join("\n");

    assert.equal(scanDiff(unrelatedDecision).some((v) => v.rule === "CONFIG_CHECK_DISABLED"), true);
    assert.equal(scanDiff(matchingDecision).some((v) => v.rule === "CONFIG_CHECK_DISABLED"), false);
    assert.equal(scanDiff(baseDiff, { hasDecision: true }).some((v) => v.rule === "CONFIG_CHECK_DISABLED"), false);
    assert.equal(scanDiff(baseDiff, { hasDecision: false }).some((v) => v.rule === "CONFIG_CHECK_DISABLED"), true);
  });

  it("5. extracts Node 24/26 spec-reporter failure blocks and error stacks in failureExcerpt", () => {
    const passing = Array.from({ length: 80 }, (_, i) => `✔ passing test ${i + 1} (1.0ms)`);
    const specOutput = [
      "▶ Suite A",
      "  ✖ tests/broken.test.mjs (45.2ms)",
      "    SyntaxError: Unexpected token '}'",
      "        at file:///repo/tests/broken.test.mjs:12:1",
      ...passing,
      "✖ failing tests:",
      "",
      "test at tests/broken.test.mjs:1:1",
      "✖ tests/broken.test.mjs (45.2ms)",
      "  'test failed'",
    ].join("\n");
    const excerpt = failureExcerpt(specOutput);
    assert.match(excerpt, /SyntaxError: Unexpected token '\}'/);
    assert.match(excerpt, /✖ tests\/broken\.test\.mjs/);

    const tapOutput = [
      "TAP version 13",
      "not ok 1 - broken assertion",
      "  ---",
      "  error: 'expected 1 to equal 2'",
      "  ...",
      ...passing.map((_, i) => `ok ${i + 2} - pass`),
    ].join("\n");
    assert.match(failureExcerpt(tapOutput), /not ok 1 - broken assertion/);
  });

  it("6. discovers nested Antigravity jetski transcripts in findLatestTranscript", () => {
    assert.equal(typeof harnessMetrics.findLatestTranscript, "function");
    const homeDir = mkdtempSync(path.join(os.tmpdir(), "harness-opt-home-"));
    const wsRoot = mkdtempSync(path.join(os.tmpdir(), "harness-opt-ws-"));
    try {
      const logsDir = path.join(
        homeDir,
        ".gemini",
        "jetski",
        "brain",
        "v1",
        "default",
        "jetski_remote_agents_3p_devbox",
        "conv-123",
        ".system_generated",
        "logs"
      );
      mkdirSync(logsDir, { recursive: true });
      const transcriptPath = path.join(logsDir, "transcript.jsonl");
      writeFileSync(
        transcriptPath,
        JSON.stringify({ tool_calls: [{ id: "1", name: "view_file", args: { AbsolutePath: path.join(wsRoot, "src", "index.js") } }] }) + "\n"
      );
      const found = harnessMetrics.findLatestTranscript(wsRoot, homeDir);
      assert.equal(found?.shell, "antigravity");
      assert.equal(found?.path, transcriptPath);
    } finally {
      rmSync(homeDir, { recursive: true, force: true });
      rmSync(wsRoot, { recursive: true, force: true });
    }
  });
});
