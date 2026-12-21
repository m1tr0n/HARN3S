// Failing-first regression test for sibling TLA dynamic-import TDZ crash on Node 26.15.0 (DECISIONS 2026-12-21).
import "./helpers/isolated-home.mjs";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";
import { pathToFileURL } from "node:url";

const ROOT = process.cwd();

describe("Node 26.15 sibling TLA static ESM graph", () => {
  it("uses static ESM imports instead of top-level await import() between sibling TLA scripts", () => {
    const adoptSrc = readFileSync(path.join(ROOT, "scripts", "adopt.mjs"), "utf8");
    const syncSrc = readFileSync(path.join(ROOT, "scripts", "harness-sync.mjs"), "utf8");

    assert.match(adoptSrc, /^import\s+\{[^}]*\bCLAUDE_AGENT_FILES\b[^}]*\}\s+from\s+"\.\/harness-sync\.mjs";/m);
    assert.doesNotMatch(adoptSrc, /await\s+import\s*\(\s*SYNC_URL\s*\)|await\s+import\s*\(\s*["']\.\/harness-sync\.mjs["']\s*\)/);

    assert.match(syncSrc, /^import\s+\{[^}]*\blistIncidents\b[^}]*\}\s+from\s+"\.\/harness-incident\.mjs";/m);
    assert.doesNotMatch(syncSrc, /await\s+import\s*\(\s*INCIDENT_URL\s*\)|await\s+import\s*\(\s*["']\.\/harness-incident\.mjs["']\s*\)/);
  });

  it("initializes sibling exports cleanly in either static import order", () => {
    const url = (name) => JSON.stringify(pathToFileURL(path.join(ROOT, "scripts", name)).href);
    const scripts = [
      `import { adoptProject } from ${url("adopt.mjs")};
       import { applyHarnessToProject, CLAUDE_AGENT_FILES } from ${url("harness-sync.mjs")};
       import { listIncidents } from ${url("harness-incident.mjs")};
       if (typeof adoptProject !== "function" || typeof applyHarnessToProject !== "function" || !Array.isArray(CLAUDE_AGENT_FILES) || typeof listIncidents !== "function") process.exit(1);`,
      `import { listIncidents } from ${url("harness-incident.mjs")};
       import { applyHarnessToProject, CLAUDE_AGENT_FILES } from ${url("harness-sync.mjs")};
       import { adoptProject } from ${url("adopt.mjs")};
       if (typeof adoptProject !== "function" || typeof applyHarnessToProject !== "function" || !Array.isArray(CLAUDE_AGENT_FILES) || typeof listIncidents !== "function") process.exit(1);`,
      `import ${url("bootstrap.mjs")};
       import { adoptProject } from ${url("adopt.mjs")};
       if (typeof adoptProject !== "function") process.exit(1);`,
    ];
    for (const [idx, code] of scripts.entries()) {
      const res = spawnSync(process.execPath, ["--input-type=module", "-e", code], { cwd: ROOT, encoding: "utf8" });
      assert.equal(res.status, 0, `case ${idx}: ${res.stderr}`);
    }
  });
});
