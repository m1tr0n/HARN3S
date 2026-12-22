// Failing-first tests for the 2026-12-22 round (DECISIONS 2026-12-22): Codex edits and sandbox.
import "./helpers/isolated-home.mjs";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { handle as handleAgy } from "../.claude/hooks/agy-adapter.mjs";
import { decideHost, render, toChecks } from "../.claude/hooks/host-adapter.mjs";
import { decisionCoversPath, loadProtectedPaths, pendingDecisionText } from "../harness/global/core.mjs";

const ROOT = process.cwd();
// A protected root document that no pending DECISIONS entry names (see tests/audit-fixes.test.mjs).
const UNAPPROVED_DOC = loadProtectedPaths(ROOT).find((p) => /^[^/]+\.md$/.test(p) && existsSync(path.join(ROOT, p)) && !decisionCoversPath(pendingDecisionText(ROOT), p));
const NEEDS_SANDBOX = "node /tmp/untrusted-host.mjs";

// The fields and values a live Codex 0.179.0 sent to the hook (2026-12-22); ids and paths are replaced.
const codexPayload = (tool_name, tool_input, extra = {}) => ({
  session_id: "01a29e4d-0000-7000-8000-000000000001",
  turn_id: "01a29e4d-0000-7000-8000-000000000002",
  transcript_path: null,
  cwd: ROOT,
  hook_event_name: "PreToolUse",
  model: "gpt-5.2-codex",
  permission_mode: "default",
  tool_name,
  tool_input,
  tool_use_id: "call_-qHMif5pULnDC6Oi",
  ...extra,
});
const codexPatch = (body) => codexPayload("apply_patch", { command: body }, {
  tool_use_id: "01a29e4d-0000-7000-8000-000000000003",
  parent_tool_use_id: "call_-qHMif5pULnDC6Oi",
  workspace_cwd: ROOT,
  tool_target_is_remote: false,
});
const codex = (payload) => decideHost("codex", "pre-tool", JSON.stringify(payload));

describe("Codex on its real payloads (2026-12-22)", () => {
  const add = (file) => `*** Begin Patch\n*** Add File: ${file}\n+hello\n*** End Patch`;
  const update = (file) => `*** Begin Patch\n*** Update File: ${file}\n@@\n-a\n+b\n*** End Patch`;

  it("judges an apply_patch call by the files it changes", () => {
    assert.ok(UNAPPROVED_DOC, "the refusal checks need a protected root document no pending entry names");
    assert.deepEqual(codex(codexPatch(add("notes.txt"))), { allow: true });
    assert.deepEqual(codex(codexPatch(update("src/app.js"))), { allow: true });
    assert.match(codex(codexPatch(update(UNAPPROVED_DOC))).deny, /is protected/);
    assert.match(codex(codexPatch(add(".env"))).deny, /secret/);
    const both = `*** Begin Patch\n*** Add File: notes.txt\n+hello\n*** Update File: ${UNAPPROVED_DOC}\n@@\n-a\n+b\n*** End Patch`;
    assert.match(codex(codexPatch(both)).deny, /is protected/);
    const moved = `*** Begin Patch\n*** Update File: notes.txt\n*** Move to: ${UNAPPROVED_DOC}\n@@\n-a\n+b\n*** End Patch`;
    assert.match(codex(codexPatch(moved)).deny, /is protected/);
    // The shell call Codex reports first, before it turns it into the apply_patch call above.
    const viaShell = (file) => codexPayload("Bash", { command: `apply_patch <<'EOF'\n${add(file)}\nEOF` });
    assert.deepEqual(codex(viaShell("notes.txt")), { allow: true });
    assert.match(codex(viaShell(UNAPPROVED_DOC)).deny, /is protected/);
    // Nothing that names a file: refused, as before.
    assert.ok(codex(codexPatch("")).deny);
    assert.ok(codex(codexPayload("apply_patch", {})).deny);
  });

  it("resolves the names in a patch from the folder Codex resolves them from", () => {
    const docs = { cwd: path.join(ROOT, "docs"), workspace_cwd: ROOT };
    const inDocs = (body) => codex(codexPayload("apply_patch", { command: body }, docs));
    assert.match(inDocs(update("CONSTRAINTS.md")).deny, /docs\/CONSTRAINTS\.md is protected/);
    assert.match(inDocs(update(`../${UNAPPROVED_DOC}`)).deny, /is protected/);
    assert.match(inDocs(update(path.join(path.parse(ROOT).root, "outside.txt"))).deny, /outside the workspace/);
    assert.deepEqual(inDocs(update("BACKLOG.md")), { allow: true });
    assert.deepEqual(inDocs(update(UNAPPROVED_DOC)), { allow: true }, "docs/ holds no protected file of that name");
    // The checks that rebuild the patched file still find it under its name.
    const argsAt = (file) => toChecks("codex", "pre-tool", codexPayload("apply_patch", { command: update(file) }, { cwd: path.join(ROOT, "scripts") })).at(-1)[1].toolCall.args;
    const check = argsAt("verify.mjs");
    assert.equal(check.file_path, "scripts/verify.mjs");
    assert.match(check.patchText, /^\*\*\* Update File: scripts\/verify\.mjs$/m);
    assert.equal(check.content, "b");
    assert.equal(argsAt("~/outside.txt").file_path, path.join(os.homedir(), "outside.txt"), "Codex 0.128 writes `~/x` into the home folder");
    // A linked folder is read both ways: Codex joins the path as written, its helper program follows the link.
    const dir = mkdtempSync(path.join(ROOT, ".scratch", "link-"));
    try {
      const cwd = path.join(dir, "linked");
      symlinkSync(path.join(ROOT, ".agents", "skills"), cwd, process.platform === "win32" ? "junction" : "dir");
      const inLinked = (file) => codex(codexPayload("apply_patch", { command: update(file) }, { cwd }));
      assert.match(inLinked(`../../../${UNAPPROVED_DOC}`).deny, /is protected/, "as written: the repository root");
      assert.match(inLinked("../hooks.json").deny, /\.agents\/hooks\.json is protected/, "through the link: .agents/");
      assert.deepEqual(inLinked("../../notes.txt"), { allow: true });
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  it("reads the header lines of a patch as Codex reads them", () => {
    // Checked against the patch program of Codex 0.128, 0.144 and 0.179.
    const edit = (...lines) => codex(codexPatch(["*** Begin Patch", ...lines, "*** End Patch"].join("\n")));
    assert.match(edit(`  *** Add File: ${UNAPPROVED_DOC}\t`, "+x").deny, /is protected/);
    assert.match(edit("*** Add File: notes.txt", "+x", `   *** Delete File: ${UNAPPROVED_DOC}`).deny, /is protected/);
    assert.match(edit(`\u0085*** Add File: ${UNAPPROVED_DOC}`, "+x").deny, /is protected/);
    assert.match(edit("*** Environment ID: local", `*** Update File: ${UNAPPROVED_DOC}`, "@@", "-a", "+b").deny, /is protected/);
    // Codex reads `x<CR>/../name` as `name`; no editor writes such a name, so it is refused whatever it leads to.
    for (const c of ["\r", "\u000b", "\u2028", "\u0085"]) assert.ok(edit(`*** Add File: x${c}/../${UNAPPROVED_DOC}`, "+x").deny, JSON.stringify(c));
    // A slow hook runs into the host's timeout, so a line of white space must not cost quadratic time.
    const blank = " ".repeat(300_000), t0 = Date.now();
    assert.match(edit("*** Add File: notes.txt", `+${blank}x`, `${blank}x`, `${blank}*** Delete File: ${UNAPPROVED_DOC}${blank}`).deny, /is protected/);
    assert.ok(Date.now() - t0 < 3000, `${Date.now() - t0} ms`);
    // CRLF text and a header quoted inside a changed file name nothing more.
    assert.deepEqual(edit("*** Add File: notes.txt\r", "+x\r"), { allow: true });
    assert.deepEqual(edit("*** Update File: notes.txt", "@@", ` *** Update File: ${UNAPPROVED_DOC}`, "-a", "+b", `+*** Add File: ${UNAPPROVED_DOC}`), { allow: true });
  });

  it("judges a shell call that runs apply_patch as a command and by the files it changes", () => {
    const shell = (command, extra = {}) => codex(codexPayload("Bash", { command }, extra));
    const heredoc = (file, name = "apply_patch") => `${name} <<'PATCH'\n${update(file)}\nPATCH`;
    // The form Codex turns into an edit, alone or after `cd dir &&`.
    assert.deepEqual(shell(heredoc("src/app.js")), { allow: true });
    assert.deepEqual(shell(`cd ${ROOT.replaceAll("\\", "/")} && ${heredoc("src/app.js").replace(" <<", "<<")}\n`), { allow: true });
    assert.deepEqual(shell(heredoc("src/app.js", "applypatch")), { allow: true });
    assert.match(shell(heredoc(UNAPPROVED_DOC, "applypatch")).deny, /is protected/);
    assert.match(shell(`cd docs && ${heredoc("CONSTRAINTS.md")}`).deny, /docs\/CONSTRAINTS\.md is protected/);
    assert.match(shell(`cd "docs" && ${heredoc("CONSTRAINTS.md")}`).deny, /is protected/);
    assert.match(shell(heredoc("CONSTRAINTS.md"), { cwd: path.join(ROOT, "docs") }).deny, /is protected/);
    // Codex's helper program edits files from any other form, and what stands after the patch runs too.
    const good = heredoc("src/app.js");
    for (const command of [
      `${good}\ngit reset --hard`,
      `${good}\ngit reset --hard\nPATCH`,
      `apply_patch <<'PATCH' && git reset --hard\n${update("src/app.js")}\nPATCH`,
      `true; ${heredoc(UNAPPROVED_DOC)}`,
      `cd docs; ${heredoc("CONSTRAINTS.md")}`,
      `cat <<'PATCH' | apply_patch\n${update(UNAPPROVED_DOC)}\nPATCH`,
      `apply_patch '${update(UNAPPROVED_DOC)}'`,
      `/usr/bin/env apply_patch < change.diff`,
      `x=apply_patch; $x < change.diff`,
      `ls *.diff | xargs -n 1 apply_patch`,
      `bash -c 'apply_patch < change.diff'`,
      `apply_patch "$(cat change.diff)"`,
      `apply_patch <<'PATCH'\n${update("src/app.js")}`,
      `apply_patch <<PATCH\n${update("src/app.js").replace("+b", "+$(git reset --hard)")}\nPATCH`,
      `apply_patch <<-'PATCH'\n${update("src/app.js")}\n\t*** Delete File: ${UNAPPROVED_DOC}\nPATCH`,
      `cd ~ && ${heredoc("notes.txt")}`,
      `cd "$DIR" && ${heredoc("notes.txt")}`,
      `cd -\n${good}`,
      "/home/me/.codex/tmp/arg0/codex-arg0Ab12/apply_patch < change.diff",
      `codex --codex-run-as-apply-patch '${update(UNAPPROVED_DOC)}'`,
      "codex --codex-run-as-fs-helper < request.json",
      `exec -a apply_patch codex '${update(UNAPPROVED_DOC)}'`,
      "ap\"ply\"_patch < change.diff",
      ["apply_patch"],
      ["apply_patch", update(UNAPPROVED_DOC)],
      ["applypatch", update(UNAPPROVED_DOC)],
      ["bash", "-lc", `${good}\ngit reset --hard`],
    ]) assert.ok(shell(command).deny, String(command));
    assert.deepEqual(shell(["apply_patch", update("src/app.js")]), { allow: true });
    assert.deepEqual(shell(["bash", "-lc", good]), { allow: true });
    assert.match(shell(`true; ${good}`).deny, /apply_patch <<'EOF'/, "the refusal names the form that works");
    // Words that only mention it stay ordinary commands.
    for (const command of ["grep -rn apply_patch src", "git log --grep=apply_patch", "echo 'use apply_patch here'"]) {
      assert.deepEqual(shell(command), { allow: true }, command);
    }
  });

  it("gives Codex the sandboxed command only where Codex runs it, and refuses it elsewhere", () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), "harness-codex-"));
    try {
      const file = path.join(dir, "rollout.jsonl");
      const session = (firstLine) => {
        writeFileSync(file, `${typeof firstLine === "string" ? firstLine : JSON.stringify(firstLine)}\n${JSON.stringify({ type: "event_msg", payload: { cli_version: "0.179.0" } })}\n`);
        return file;
      };
      const meta = (cli_version, text = "You are a coding agent.") => ({ timestamp: "2026-12-22T16:39:13.677Z", ordinal: 0, type: "session_meta", payload: { id: "x", cwd: ROOT, originator: "codex_exec", ...(cli_version === undefined ? {} : { cli_version }), base_instructions: { text } } });
      const at = (transcript_path, extra = {}, input = { command: NEEDS_SANDBOX }) => codex(codexPayload("Bash", input, { transcript_path, ...extra }));

      for (const version of ["0.145.0", "0.179.0", "0.180.0-alpha.3", "1.0.0"]) {
        const d = at(session(meta(version)), {}, { command: NEEDS_SANDBOX, timeout_ms: 5000 });
        if (process.platform === "win32") {
          assert.match(d.deny, /Rerun using/, "no kernel sandbox and no POSIX shell on Windows: refused as before");
          continue;
        }
        assert.equal(d.deny, undefined, `${version}: ${d.deny}`);
        assert.match(d.rewrite.command, /^node scripts\/sandbox-run\.mjs --no-net-if-supported -- node \/tmp\/untrusted-host\.mjs$/, version);
        assert.equal(d.rewrite.timeout_ms, 5000, "the other fields of the call are kept");
        assert.match(d.note, /harness sandbox/);
        const out = render("codex", d);
        assert.equal(out.code, 0);
        assert.equal(out.stderr, "");
        assert.deepEqual(JSON.parse(out.stdout), {
          hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "allow", updatedInput: d.rewrite, additionalContext: d.note },
        });
      }
      // 0.124.0 and 0.128.0 run the original command whatever the hook returns.
      for (const version of ["0.124.0", "0.128.0", "0.144.5", "0.0.0", "", null, undefined, 179, "garbage", "v0.179.0"]) {
        const d = at(session(meta(version)));
        assert.match(String(d.deny), /Rerun using/, `version ${version}`);
        assert.equal(d.rewrite, undefined, `version ${version}`);
      }
      const refused = {
        "no session file named": at(null),
        "a file that is not there": at(path.join(dir, "missing.jsonl")),
        "a folder": at(dir),
        "a first line that is not JSON": at(session("not json")),
        "a first line of another type": at(session({ type: "event_msg", payload: { cli_version: "0.179.0" } })),
        "a first line longer than the part that is read": at(session(meta("0.179.0", "x".repeat(300_000)))),
        "no working directory": at(session(meta("0.179.0")), { cwd: undefined }),
        "a command that is not a string": at(session(meta("0.179.0")), {}, { command: ["node", "/tmp/untrusted-host.mjs"] }),
      };
      for (const [why, d] of Object.entries(refused)) {
        assert.ok(d.deny, why);
        assert.equal(d.rewrite, undefined, why);
      }
      // The guard's own answers do not change with the version.
      session(meta("0.179.0"));
      assert.match(at(file, {}, { command: "git reset --hard" }).deny, /^Refused/);
      assert.deepEqual(at(file, {}, { command: "git status" }), { allow: true });
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  it("runs the replaced command in the folder Codex runs it in", () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), "harness-codex-"));
    try {
      const file = path.join(dir, "rollout.jsonl");
      writeFileSync(file, `${JSON.stringify({ type: "session_meta", payload: { cli_version: "0.179.0" } })}\n`);
      const cwd = path.join(ROOT, "tests");
      const command = `node -e "console.log(require('node:path').basename(process.cwd()), 'a b')"; pwd`;
      const d = codex(codexPayload("Bash", { command }, { transcript_path: file, cwd }));
      if (process.platform === "win32") assert.match(d.deny, /Rerun using/);
      else {
        assert.ok(d.rewrite, d.deny);
        const res = spawnSync("bash", ["-c", d.rewrite.command], { cwd, encoding: "utf8" });
        assert.equal(res.status, 0, res.stderr);
        assert.match(res.stdout, /^tests a b\n.*\/tests\n$/, res.stderr);
      }
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  it("keeps skill front matter readable for a strict YAML parser", () => {
    // Codex 0.128 does not load a skill whose unquoted description holds `: `.
    const skills = path.join(ROOT, ".agents", "skills");
    for (const name of readdirSync(skills)) {
      const [, front = ""] = readFileSync(path.join(skills, name, "SKILL.md"), "utf8").split(/^---\r?$/m);
      for (const line of front.split("\n")) assert.doesNotMatch(line, /^[\w-]+: +[^"'|>[{\s].*(?:: | #)/, `${name}: quote this value: ${line}`);
    }
  });

  it("leaves the answers for Antigravity and Cursor as they were", () => {
    const agy = handleAgy("guard-bash", JSON.stringify({ toolCall: { name: "run_command", args: { CommandLine: NEEDS_SANDBOX } }, conversationId: "c1" }));
    assert.deepEqual(Object.keys(agy).sort(), ["decision", "reason"]);
    assert.equal(agy.decision, "deny");
    assert.match(agy.reason, /Rerun using: node scripts\/sandbox-run\.mjs/);
    const dir = mkdtempSync(path.join(os.tmpdir(), "harness-codex-"));
    try {
      const file = path.join(dir, "rollout.jsonl");
      writeFileSync(file, `${JSON.stringify({ type: "session_meta", payload: { cli_version: "0.179.0" } })}\n`);
      const cursor = decideHost("cursor", "beforeShellExecution", JSON.stringify({ command: NEEDS_SANDBOX, cwd: ROOT, transcript_path: file, tool_input: { command: NEEDS_SANDBOX } }));
      assert.match(cursor.deny, /Rerun using/);
      assert.equal(cursor.rewrite, undefined);
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});
