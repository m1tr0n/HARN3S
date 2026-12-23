// Failing-first tests for the 2026-12-22 round (DECISIONS 2026-12-22): Codex edits and sandbox.
import "./helpers/isolated-home.mjs";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { handle as handleAgy } from "../.claude/hooks/agy-adapter.mjs";
import { decide as decideBash } from "../.claude/hooks/guard-bash.mjs";
import { decideHost, render, toChecks } from "../.claude/hooks/host-adapter.mjs";
import { classifyCommandRefusal, decisionCoversPath, loadProtectedPaths, pendingDecisionText } from "../harness/global/core.mjs";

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

describe("Commands are read as bash reads them (2026-12-22)", () => {
  // What each text runs was checked in bash 5.2 with stub programs.
  const RESET = "git reset --hard";
  const ruleOf = (command, extra = {}) => classifyCommandRefusal(command, { root: ROOT, protectedPaths: loadProtectedPaths(ROOT), ...extra })?.ruleId ?? null;

  it("sees a command after a comment, a heredoc or a nested quote", () => {
    for (const command of [
      `echo hi # don't\n${RESET}`,
      `# don't stop\n${RESET} # it's`,
      `echo "a" # "b\n${RESET}`,
      `echo a;#don't\n${RESET}`,
      `(#don't\n${RESET})`,
      `a=(x # don't\ny); ${RESET}`,
      `echo hi # \\\n${RESET}`,
      `echo "\${x:-"a"}" # "\n${RESET}`,
      `echo \${x:-'}'} # '\n${RESET}`,
      `echo $'it\\'s' # '\n${RESET}`,
      `cat <<EOF # don't\nx\nEOF\n${RESET}`,
      `x=$(ls # don't\n${RESET})`,
      `x="$(ls # don't\n${RESET})"`,
      `x="$(ls # say "x\n)"; ${RESET}; echo ""`,
      `git commit -m "$(cat <<'EOF'\ndon't\nEOF\n${RESET})"`,
      `git commit -m "$(cat <<'EOF'\nsay "hi\nEOF\n)"; ${RESET}; echo ""`,
      `cat <<'END-1'\ndon't\nEND-1\n${RESET}`,
      `cat <<\\EOF\ndon't\nEOF\n${RESET}`,
      `cat <<''\ndon't\n\n${RESET}`,
      `cat <<A <<B\ndon't\nA\nit's\nB\n${RESET}`,
      `cat <<<foo\n${RESET}\nfoo`,
      `cat <<EOF\nE\\\nOF\n${RESET}\nEOF`,
      `x=$(cat <<EOF\nit's\nEOF)\n${RESET}`,
      `cat <<EOF\ndon't $(${RESET})\nEOF`,
      `cat <<EOF\ndon't \`${RESET}\`\nEOF`,
      `echo a#"b\ncat <<'X'\n"; ${RESET}\nX`,
      `echo a \\\r\n${RESET}`,
      // Read right before this change as well.
      `ls a\\\n#b; ${RESET}`,
      `echo $(ls)#x; ${RESET}`,
      `y=$(echo $(ls)#x; ${RESET})`,
      `echo \${x/ #/}; ${RESET}`,
      `echo \`date # now\`; ${RESET}`,
      `echo "$(echo "x # y"; ${RESET})"`,
      `echo "$(${RESET} # note)"`,
      `cat <<EOF\ntext\n${RESET}`,
      `echo "a'b" "$(echo ')')"; ${RESET}`,
    ]) assert.equal(ruleOf(command), "GIT_RESET_HARD", JSON.stringify(command));
    assert.equal(ruleOf(`git commit -m "$(cat <<'EOF'\nsay "hi\nEOF\n)" --no-verify`), "GIT_COMMIT_NO_VERIFY");
  });

  it("walks a heredoc as code when a shell reads it, wherever the shell stands", () => {
    for (const command of [
      `( bash <<'EOF'\n${RESET}\nEOF\n)`,
      `x=$(bash <<'EOF'\n${RESET}\nEOF\n)`,
      `echo "a\nb" | bash <<'EOF'\n${RESET}\nEOF`,
    ]) assert.equal(ruleOf(command), "GIT_RESET_HARD", JSON.stringify(command));
  });

  it("does not take the words of a comment or a heredoc for commands", () => {
    const bash = { ps: false };
    for (const command of [
      "ls # note; if needed",
      "ls # note (see docs; then go)",
      `echo hi # then; ${RESET}`,
      `cat > notes.txt <<'END-1'\n${RESET}\nEND-1`,
      `cat > notes.txt <<\\EOF\ndon't; ${RESET}\nEOF`,
      `git commit -m "$(cat <<'EOF'\ndon't run ${RESET}; it's "bad\nif so; then ask\nEOF\n)"`,
      "x=$(ls # for a while; do not stop\n)",
    ]) assert.equal(ruleOf(command, bash), null, JSON.stringify(command));
  });

  it("keeps the words of a comment for a shell that is not a POSIX one", () => {
    // cmd.exe has no `#` comment; PowerShell has more quotes than bash.
    assert.equal(ruleOf(`cmd /c "echo x # & ${RESET}"`, { ps: false }), "GIT_RESET_HARD");
    assert.equal(ruleOf(`Write-Output “ # ”; ${RESET}`), "GIT_RESET_HARD");
  });

  it("stays fast on text whose quotes never close", () => {
    for (const unit of ["$(", '"$(', "<<a ", "((", "${", "`", "'\""]) {
      const text = unit.repeat(Math.floor(60_000 / unit.length)), t0 = Date.now();
      classifyCommandRefusal(text, { root: ROOT });
      assert.ok(Date.now() - t0 < 1_500, `${unit}: ${Date.now() - t0} ms`);
    }
  });

  it("stays fast on a command that may give thousands of variables a value", () => {
    const words = Array.from({ length: 6_000 }, (_, i) => `a${i}`).join(" ");
    for (const command of [`read x y <<< ${words}; git log $x $y`, `printf -v x %s ${words}; git log $x`, `declare ${words}; git log $a1`, `git log $(echo ${words})`]) {
      const t0 = Date.now();
      classifyCommandRefusal(command, { root: ROOT });
      assert.ok(Date.now() - t0 < 1_900, `${command.slice(0, 20)}: ${Date.now() - t0} ms`);
    }
  });

  /** What the command guard answers: the rule that refuses, or its decision. */
  const answer = (command, tool_name = "Bash", extra = {}, options = {}) => {
    const d = decideBash({ tool_name, tool_input: { command }, cwd: ROOT, ...extra }, ROOT, options);
    return d.ruleId ?? d.decision;
  };
  const { posix, powershell } = JSON.parse(readFileSync(new URL("./fixtures/shell-reading.json", import.meta.url), "utf8"));

  it("refuses or confines every example that some shell runs as a destructive git command", () => {
    const texts = Object.values(posix.runs).flat();
    assert.ok(texts.length > 400 && powershell.runs.length > 40, "the examples are there");
    assert.deepEqual(texts.filter((c) => answer(c) === "allow"), []);
    assert.deepEqual(powershell.runs.filter((c) => answer(c, "PowerShell") === "allow"), []);
  });

  it("lets the examples pass that no shell runs that way", () => {
    assert.ok(posix.quiet.length > 25 && powershell.quiet.length > 12, "the examples are there");
    assert.deepEqual(posix.quiet.filter((c) => answer(c) !== "allow"), []);
    assert.deepEqual(powershell.quiet.filter((c) => answer(c, "PowerShell") !== "allow"), []);
  });

  // A secret variable's name, in parts so that this file does not hold it.
  const TOKEN = ["GITHUB", "TOKEN"].join("_");
  it("applies the other rules to the same reading", () => {
    const expected = {
      PROTECTED_SHELL_MUTATION: [
        "cp x.txt AGENTS.md >/dev/null", "install x.txt AGENTS.md 2>&1", "echo x >&AGENTS.md", "echo x >& AGENTS.md", "echo x 3>AGENTS.md",
        "ls # don't\ncp x.txt AGENTS.md",
        // A pattern that fits no file may be gone.
        "cp x.txt AGENTS.md zz*", "cp x.txt AGENTS.md zz*(N)", "install x.txt AGENTS.md zz*", "rsync x.txt AGENTS.md zz*", "cp AGENTS.md CLAUDE.md build-*",
      ],
      SECRET_ENV_READ: [
        "printenv >x", "printenv 2>&1", "env >x", "env 2>&1 | head", "export >x", "export -p >x", "declare -p 2>/dev/null", "set 2>&1", `echo "don't $${TOKEN}, won't"`,
      ],
      SECRET_FILE_READ: ["cat a >.env", "sort <.env", "cat 0<.env", "exec 3<.env", "read x <.env", "ls # don't\ncat .env"],
      SANDBOX_FLAGS_INVALID: ["$(cat n)", "`cat n`", "\"${x}\"", "$d"].map((value) => `d=$(mktemp -d); node scripts/sandbox-run.mjs --root ${value} -- ls`),
      DANGEROUS_ENV_VAR: ["env 'BASH_FUNC_g%%=() { git reset --hard; }' bash -c g", "SHELLOPTS=keyword bash -c 'git status'"],
      DYNAMIC_COMMAND: [
        "bash -k -c 'git x=1 reset --hard'", "echo reset --hard | xargs git", "ls | xargs -I{} bash -c '{}'", "ls | xargs git -C .", "zz* rm -rf /", "git $(cat x) --hard", "git `cat x`",
      ],
      GIT_RESET_HARD: [
        "env -S 'git reset' --hard", "bash -c 'git reset $1' x --hard", "ls | xargs bash -c 'git reset --hard'", "find . -name x -exec bash -c 'git reset --hard' \\;",
        "find . -exec true \\; -exec git reset --hard \\;", "find . -ok git reset --hard \\;", "find . -okdir git reset --hard \\;", "zz* git reset --hard",
      ],
      sandbox: [
        "cat x | bash 2>&1", "cat x | bash >/dev/null", "/bin/bash -s <\\\n<< 'git reset --hard'", "n=$(grep -n x f); sed -n \"${n}p\" f", "x=$(cat n); rm -rf \"$x\"",
        "x=a; x+=$(cat n); rm -rf \"$x\"", "trap \"a $(cat n)\" EXIT",
        // dash compares files with `==` and `||` there, bash compares words.
        "[[ $a == 1 || $b == 2 ]] && echo yes",
      ],
      allow: [
        "echo 'a > AGENTS.md'", `echo '$${TOKEN}'`, `echo "it's" '$${TOKEN}'`, `cat <<'EOF'\n$${TOKEN}\nEOF`, "git status 2>&1 | head", "ls | xargs -n1 node --check",
        "ls | xargs -I{} git log --oneline -- {}", "echo f1 | xargs cat", "env -S 'node --version'", "bash -c 'git status \"$1\"' x src", "find . -name '*.mjs' -exec grep -l x {} \\;",
      ],
    };
    for (const [rule, commands] of Object.entries(expected)) for (const command of commands) assert.equal(answer(command), rule, JSON.stringify(command));
    assert.equal(answer(`Write-Output "don't $env:${TOKEN}, won't"`, "PowerShell"), "SECRET_ENV_READ");
    assert.equal(answer(`Write-Output '$env:${TOKEN}'`, "PowerShell"), "allow");
  });

  it("judges a command with every value its text gives a variable", () => {
    const expected = {
      GIT_RESET_HARD: [
        "x=--soft; x=--hard; git reset $x", "x=--soft; true && x=--hard; git reset $x", "readonly x=--hard; x=--soft; git reset $x", "x=(--soft --hard); git reset ${x[1]}",
        "set -- --hard; git reset $1", "bash -c 'git reset \"$@\"' _ --hard", "x=$(echo --hard); git reset $x", "git reset `echo --hard`", "git reset \"$(echo -n '--hard')\"",
        "read -r x <<< --hard; git reset $x", "printf -v x %s --hard; git reset $x", "trap \"a $(echo ';git reset --hard')\" EXIT",
      ],
      GIT_CLEAN_FORCE: ["git clean $(echo -fd)", "x=-f; y=$x; git clean $y"],
      SECRET_FILE_READ: ["x=.env; grep KEY $x", "grep KEY $(echo .env)", "read x <<< .env; grep KEY $x", "x=a; x=.env; cat \"$x\""],
      PROTECTED_SHELL_MUTATION: ["f=AGENTS.md; echo x > $f", "f=x; f=AGENTS.md; cp y $f", "sed $(echo -i) s/a/b/ AGENTS.md"],
      RECURSIVE_ROOT_DELETE: ["x=/; rm -rf $x", "set -- /; rm -rf \"$1\""],
      DOCKER_VOLUME_DESTROY: ["docker compose down -v", "x=down; docker compose $x -v", "x=volume; docker $x rm y", "x=docker; $x volume prune"],
      DESTRUCTIVE_DB_QUERY: ["npx prisma migrate reset", "x=reset; npx prisma migrate $x", "x=table; psql -c \"drop $x y\""],
      allow: [
        "x=main; git log $x", "x=$(echo main); git log $x", "x=--soft; git reset $x", "x=a; x=b; ls $x", "set -- a b; ls \"$2\"", "read -r x <<< main; git log $x", "x=up; docker compose $x -d",
        "x=deploy; npx prisma migrate $x", "git push origin $(git branch --show-current)", "git add $(git diff --name-only)", "git reset $(git merge-base main HEAD)",
      ],
    };
    for (const [rule, commands] of Object.entries(expected)) for (const command of commands) assert.equal(answer(command), rule, command);
  });

  it("reads the options of git as git reads them", () => {
    const expected = {
      GIT_RESET_HARD: ["git --config-env a.b=HOME reset --hard", "git --attr-source HEAD reset --hard", "git reset --har"],
      GIT_CLEAN_FORCE: ["git clean --forc"],
      GIT_COMMIT_NO_VERIFY: ["git commit --no-verif -m x"],
      GIT_CHECKOUT_FORCE: ["git checkout --recurse-submodules -f", "git checkout --forc", "git switch --discard main"],
      GIT_HOOKS_PATH_OVERRIDE: [
        "git config core.hooksPath x --get", "git config --remove-section core", "git config --rename-section core x", "git --config-env=core.hooksPath=HOME commit -m x",
        "git --config-env core.hooksPath=HOME commit -m x",
      ],
      GIT_CONFIG_EXEC: ["git config -f x core.fsmonitor ./y"],
      GIT_PUSH_UNKNOWN_REMOTE: ["git push --rep=https://example.com/x.git"],
      REMOTE_DESTROY: ["git push --del origin b", 'git push origin "$BRANCH:refs/heads/a"'],
      allow: [
        "git config --get core.hooksPath", "git config core.hooksPath .githooks", "git config -f .gitmodules --get-regexp path", "git config --list", "git checkout --recurse-submodules main",
        "git log --all --oneline", "git diff --staged", "git diff --stat",
      ],
    };
    for (const [rule, commands] of Object.entries(expected)) for (const command of commands) assert.equal(answer(command), rule, command);
    // An empty value makes the last push a deletion, and the refusal says so.
    assert.match(classifyCommandRefusal('git push origin "$BRANCH:refs/heads/a"', { root: ROOT, ps: false }).reason, /is empty/);
  });

  it("reads PowerShell quotes too when the caller does not name the shell, and on Windows for hosts that may use it", () => {
    const either = `echo "\\"; ${RESET}; echo \\""`; // One string in bash, three commands in PowerShell.
    assert.equal(ruleOf(either), "GIT_RESET_HARD");
    assert.equal(ruleOf(either, { ps: false }), null);
    assert.equal(answer(either, "Bash", { shell: "antigravity" }, { platform: "win32" }), "GIT_RESET_HARD");
    assert.equal(answer(either, "Bash", { shell: "antigravity" }, { platform: "linux" }), "allow");
    assert.equal(answer(either, "Bash", {}, { platform: "win32" }), "allow");
    assert.equal(ruleOf(`echo "abc” ; if ($true) {${RESET}}; "`), "COMMAND_TOO_COMPLEX");
    // A comment for PowerShell, an open quote for bash.
    assert.equal(ruleOf(`echo $x.e#"\n${RESET}`), "COMMAND_TOO_COMPLEX");
  });
});
