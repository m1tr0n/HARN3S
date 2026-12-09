// C13 of docs/PLAN-OPUS-5-5.md: what the hooks put in front of the model, with budgets.
// A clean edit adds no message; a refusal is one short message; the start note stays bounded.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { evaluate as guardDocs } from "../.claude/hooks/guard-docs.mjs";
import { evaluate as guardBash } from "../.claude/hooks/guard-bash.mjs";
import { evaluate as guardRead } from "../.claude/hooks/guard-read.mjs";
import { evaluate as guardMcp } from "../.claude/hooks/guard-mcp.mjs";
import { evaluate as afterDocs } from "../.claude/hooks/after-docs.mjs";
import { evaluate as afterBash } from "../.claude/hooks/after-bash.mjs";
import { evaluate as stopChecks } from "../.claude/hooks/stop-checks.mjs";
import { evaluate as sessionStart } from "../.claude/hooks/session-start.mjs";
import { evaluate as handoff } from "../.claude/hooks/handoff.mjs";

const ROOT = process.cwd();
const MESSAGE_MAX = 400; // one hook message the model reads
const START_MAX = 5_000; // the session start note, docs/SESSION.md included

/** Every text in a hook output that the model reads (systemMessage goes to the owner only). */
function modelTexts(output = {}) {
  const h = output.hookSpecificOutput ?? {};
  return [h.additionalContext, h.permissionDecisionReason, output.decision === "block" ? output.reason : undefined]
    .filter((t) => typeof t === "string" && t.trim());
}

/** A committed repository and a private harness state, both removed afterwards. */
function inRepo(fn) {
  const dir = mkdtempSync(path.join(os.tmpdir(), "surface-repo-"));
  const home = mkdtempSync(path.join(os.tmpdir(), "surface-home-"));
  const before = process.env.AGENT_HARNESS_HOME;
  process.env.AGENT_HARNESS_HOME = home;
  try {
    const g = (...args) => execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", ...args], { cwd: dir, stdio: "pipe" });
    g("init", "-q");
    mkdirSync(path.join(dir, "src"));
    writeFileSync(path.join(dir, "src", "a.mjs"), "export const a = 1;\n");
    g("add", "-A");
    g("commit", "-qm", "init");
    return fn(dir);
  } finally {
    if (before === undefined) delete process.env.AGENT_HARNESS_HOME;
    else process.env.AGENT_HARNESS_HOME = before;
    rmSync(dir, { recursive: true, force: true });
    rmSync(home, { recursive: true, force: true });
  }
}

const opts = { audit: false };

describe("C13: the model surface of the hooks", () => {
  it("a clean read, edit, test run and stop add no message for the model", () => inRepo((dir) => {
    const read = { session_id: "s", tool_name: "Read", tool_input: { file_path: "src/a.mjs" } };
    const edit = { session_id: "s", tool_name: "Edit", tool_input: { file_path: "src/a.mjs", old_string: "1", new_string: "2" } };
    const test = { session_id: "s", tool_name: "Bash", tool_input: { command: "git status" } };
    const mcp = { session_id: "s", tool_name: "mcp__docs__search", tool_input: { query: "Node 24" } };
    const steps = [
      ["guard-read", () => guardRead(read, dir, opts).output],
      ["guard-docs", () => guardDocs(edit, dir, opts).output],
      ["guard-mcp", () => guardMcp(mcp, dir, opts).output],
      ["after-docs", () => {
        writeFileSync(path.join(dir, "src", "a.mjs"), "export const a = 2;\n");
        return afterDocs({ ...edit, tool_response: { filePath: path.join(dir, "src", "a.mjs") } }, dir, opts).output;
      }],
      ["guard-bash", () => guardBash(test, dir, opts).output],
      ["after-bash", () => afterBash({ ...test, tool_response: { stdout: "On branch main\n" } }, dir, { ...opts, sensorOnly: true }).output],
      ["stop", () => stopChecks({ session_id: "s" }, dir, opts).output],
    ];
    for (const [hook, run] of steps) assert.deepEqual(modelTexts(run()), [], `${hook} spoke on a clean step`);
  }));

  it("a refusal is one message of at most 400 characters", () => inRepo((dir) => {
    const refusals = [
      guardBash({ session_id: "s", tool_name: "Bash", tool_input: { command: "git reset --hard" } }, dir, opts).output,
      guardBash({ session_id: "s", tool_name: "Bash", tool_input: { command: "git push --force origin main" } }, dir, opts).output,
      guardRead({ session_id: "s", tool_name: "Read", tool_input: { file_path: ".env" } }, dir, opts).output,
      guardMcp({ session_id: "s", tool_name: "mcp__fetch__get", tool_input: { url: "http://169.254.169.254/latest/meta-data/" } }, dir, opts).output,
      guardMcp({ session_id: "s", tool_name: "mcp__fs__read", tool_input: { path: ".env" } }, dir, opts).output,
    ];
    for (const out of refusals) {
      const texts = modelTexts(out);
      assert.equal(texts.length, 1, JSON.stringify(out));
      assert.ok(texts[0].length <= MESSAGE_MAX, `${texts[0].length} chars: ${texts[0]}`);
    }
  }));

  it("a fresh session start note of this repository stays under 5,000 characters", () => {
    const home = mkdtempSync(path.join(os.tmpdir(), "surface-start-"));
    const before = process.env.AGENT_HARNESS_HOME;
    process.env.AGENT_HARNESS_HOME = home; // no earlier session to summarise
    try {
      const payload = { session_id: "surface", source: "startup", hook_event_name: "SessionStart" };
      const note = [
        ...modelTexts(sessionStart(payload, ROOT, { ...opts, brokenGuards: [], hookDisable: [], hooksPathWarning: null, startKey: null }).output),
        ...modelTexts(handoff(payload, ROOT, opts).output),
      ].join("\n");
      assert.ok(note.includes("docs/SESSION.md, the live handoff"), "the note carries the handoff");
      assert.ok(note.length <= START_MAX, `${note.length} chars`);
      const session = readFileSync(path.join(ROOT, "docs", "SESSION.md"), "utf8");
      assert.ok(note.length - session.length <= 1_000, `${note.length - session.length} chars around SESSION.md`);
    } finally {
      if (before === undefined) delete process.env.AGENT_HARNESS_HOME;
      else process.env.AGENT_HARNESS_HOME = before;
      rmSync(home, { recursive: true, force: true });
    }
  });
});

describe("Antigravity agents declare the host's tool names (audit 2026-12-07)", () => {
  const HOST_TOOLS = new Set(["view_file", "replace_file_content", "multi_replace_file_content", "write_to_file", "run_command",
    "manage_task", "send_message", "grep_search", "find_by_name", "list_dir"]);
  for (const dir of [".agents/agents", "harness/templates/agents"]) {
    it(`${dir}: every listed tool is an Antigravity tool`, () => {
      for (const name of ["argon-critic.md", "flash-explorer.md", "flash-worker.md"]) {
        const head = readFileSync(path.join(dir, name), "utf8").split("\n---")[0];
        const tools = [...head.matchAll(/^ {2}- (\S+)$/gm)].map((m) => m[1]);
        assert.ok(tools.length > 0, `${dir}/${name} lists no tools`);
        for (const t of tools) assert.ok(HOST_TOOLS.has(t), `${dir}/${name}: ${t} is not an Antigravity tool`);
      }
    });
  }
});
