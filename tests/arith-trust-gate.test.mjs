// Bash arithmetic injection and the after-docs trust gate (DECISIONS 2026-12-15).
import "./helpers/isolated-home.mjs";
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { decide as decideBash } from "../.claude/hooks/guard-bash.mjs";
import { evaluate as evaluateAfterDocs, isCheckerTrusted, preloadChecks } from "../.claude/hooks/after-docs.mjs";

const ROOT = process.cwd();
const verdict = (command) => decideBash({ tool_name: "Bash", tool_input: { command } }, ROOT);

describe("bash arithmetic evaluates runtime values as commands", () => {
  const attacks = [
    "x='a[$(git reset --hard)]'; echo $((x))",
    "x=$(cat f); ((x))",
    "echo $((x + 1))",
    "echo $[x]",
    "let 'y=x+1'",
    "let y=x",
    "[[ $x -eq 1 ]]",
    "[[ x -lt 2 ]]",
    "[[ 1 -ge $n ]]",
    "[[ -v a[$i] ]]",
    "declare -i n=x",
    "typeset -i n=$v",
    "local -i n=x",
    "readonly -i n=x",
    "a[x]=1",
    "a[$i]=1; echo ok",
    "echo ${a[x]}",
    "echo ${a[$i]}",
    "unset 'a[x]'",
    "printf -v 'a[x]' 1",
    "read 'a[x]'",
    "echo ${s:x}",
    "echo ${s:$n}",
    "cat <<EOF\n$((x))\nEOF",
  ];
  for (const cmd of attacks) {
    it(`refuses ${JSON.stringify(cmd)} as DYNAMIC_COMMAND`, () => {
      const v = verdict(cmd);
      assert.equal(v.decision, "deny", cmd);
      assert.equal(v.ruleId, "DYNAMIC_COMMAND", `${cmd}: ${v.rawReason}`);
    });
  }

  it("a more specific refusal in the same command keeps priority over the deferred one", () => {
    assert.equal(verdict("echo $((1<<EOF))\ngit reset --hard\nEOF").ruleId, "GIT_RESET_HARD");
    assert.equal(verdict("echo $((x)); git reset --hard").ruleId, "GIT_RESET_HARD");
  });

  const allowed = [
    "echo $((1+2))",
    "echo $((0x10 + 4))",
    "[[ 1 -eq 1 ]]",
    "echo ${a[0]}",
    "echo ${a[@]}",
    "echo ${a[*]}",
    "echo ${HOME:-/tmp}",
    "echo ${HOME:0:4}",
    "echo '$((x))'",
    "cat <<'EOF'\n$((x))\nEOF",
    "[[ -f package.json ]]",
  ];
  for (const cmd of allowed) {
    it(`allows ${JSON.stringify(cmd)}`, () => {
      const v = verdict(cmd);
      assert.notEqual(v.decision, "deny", `${cmd}: ${v.rawReason}`);
    });
  }
});

describe("after-docs runs only a checker on the protected list", () => {
  const project = (protectedLines, pkg = {}) => {
    const root = mkdtempSync(path.join(os.tmpdir(), "after-docs-trust-"));
    mkdirSync(path.join(root, "docs"), { recursive: true });
    mkdirSync(path.join(root, "scripts"), { recursive: true });
    writeFileSync(path.join(root, "docs", "PROTECTED.txt"), `${protectedLines.join("\n")}\n`);
    writeFileSync(path.join(root, "docs", "SESSION.md"), "# Session State\n");
    writeFileSync(path.join(root, "package.json"), JSON.stringify(pkg));
    const marker = (name) => `import { writeFileSync } from "node:fs";\nwriteFileSync(new URL("../${name}", import.meta.url), "x");\n`;
    writeFileSync(path.join(root, "scripts", "rules-check.mjs"), `${marker("ran-checker")}export const prepareChecks = () => [];\n`);
    return { root, marker, ran: (name) => existsSync(path.join(root, name)) };
  };
  const sessionEdit = { tool_name: "Edit", tool_input: { file_path: "docs/SESSION.md" } };

  it("neither imports nor starts a checker that is not protected", async () => {
    const p = project(["AGENTS.md"]);
    try {
      assert.equal(isCheckerTrusted(p.root, "scripts/rules-check.mjs"), false);
      assert.equal(await preloadChecks(sessionEdit, p.root), null);
      evaluateAfterDocs(sessionEdit, p.root, { audit: false });
      assert.equal(p.ran("ran-checker"), false);
    } finally {
      rmSync(p.root, { recursive: true, force: true });
    }
  });

  it("refuses a protected checker when an existing project-rules script is not protected", async () => {
    const p = project(["scripts/rules-check.mjs"]);
    try {
      writeFileSync(path.join(p.root, "scripts", "project-rules.mjs"), p.marker("ran-rules"));
      assert.equal(isCheckerTrusted(p.root, "scripts/rules-check.mjs"), false);
      assert.equal(await preloadChecks(sessionEdit, p.root), null);
      evaluateAfterDocs(sessionEdit, p.root, { audit: false });
      assert.equal(p.ran("ran-checker"), false);
      assert.equal(p.ran("ran-rules"), false);
    } finally {
      rmSync(p.root, { recursive: true, force: true });
    }
  });

  it("runs a protected checker (positive control)", async () => {
    const p = project(["scripts/rules-check.mjs"]);
    try {
      assert.equal(isCheckerTrusted(p.root, "scripts/rules-check.mjs"), true);
      evaluateAfterDocs(sessionEdit, p.root, { audit: false });
      assert.equal(p.ran("ran-checker"), true);
    } finally {
      rmSync(p.root, { recursive: true, force: true });
    }
  });

  it("starts node_modules/tsx only when package.json declares tsx", () => {
    const setup = (pkg) => {
      const p = project(["scripts/rules-check.mjs", "scripts/project-rules.ts"], pkg);
      writeFileSync(path.join(p.root, "scripts", "project-rules.ts"), "export {};\n");
      mkdirSync(path.join(p.root, "node_modules", "tsx", "dist"), { recursive: true });
      writeFileSync(path.join(p.root, "node_modules", "tsx", "dist", "cli.mjs"), `import { writeFileSync } from "node:fs";\nwriteFileSync(new URL("../../../ran-tsx", import.meta.url), "x");\n`);
      return p;
    };
    const undeclared = setup({});
    const declared = setup({ devDependencies: { tsx: "^4.0.0" } });
    try {
      assert.equal(isCheckerTrusted(undeclared.root, "scripts/rules-check.mjs", { needsTsx: true }), false);
      evaluateAfterDocs(sessionEdit, undeclared.root, { audit: false });
      assert.equal(undeclared.ran("ran-tsx"), false, "an undeclared tsx in node_modules is never started");
      assert.equal(isCheckerTrusted(declared.root, "scripts/rules-check.mjs", { needsTsx: true }), true);
      evaluateAfterDocs(sessionEdit, declared.root, { audit: false });
      assert.equal(declared.ran("ran-tsx"), true, "a declared tsx runs (positive control)");
    } finally {
      rmSync(undeclared.root, { recursive: true, force: true });
      rmSync(declared.root, { recursive: true, force: true });
    }
  });
});
