// Windows parity & cross-platform semantics tests for OO-Harness.
// Covers case-insensitive protected paths, PowerShell/CMD destructive commands,
// backslash path normalization across core/hooks, and CRLF handling in after-docs & Floor Guard.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { evaluate as evalAfterDocs } from "../.claude/hooks/after-docs.mjs";
import { evaluate as evalGuardDocs } from "../.claude/hooks/guard-docs.mjs";
import { evaluate as evalGuardRead } from "../.claude/hooks/guard-read.mjs";
import { extractReadCandidates, isSecretName, keyOf, refusalFor } from "../harness/global/core.mjs";
import { scanDiff, scanUntrackedFiles } from "../scripts/floor-guard.mjs";
import {
  buildSeatbeltProfile,
  runInSandbox,
  sandboxCapabilities,
  scanScriptFiles,
  scrubSandboxEnv,
  withProtectedReadOnlyLock,
} from "../scripts/sandbox-run.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const PROTECTED_FIXTURE = ["AGENTS.md", "docs/MODEL-RULES.md", "docs/PROTECTED.txt"];
const GUARD_OPTS = { protectedPaths: PROTECTED_FIXTURE, root: ROOT };

function initGitRepo(dir) {
  const git = (args) => execFileSync("git", args, { cwd: dir, stdio: "pipe" });
  git(["init", "-q"]);
  git(["config", "user.email", "test@local"]);
  git(["config", "user.name", "Test"]);
  return git;
}

test("Windows 1: refusalFor catches case-insensitive and backslash-separated protected paths", () => {
  const attacks = [
    "cp x agents.md",
    "echo x > Docs\\\\Model-Rules.md",
    'echo x > "Docs\\Model-Rules.md"',
    "echo x > 'Docs\\Model-Rules.md'",
    'cp x "docs\\\\..\\\\AGENTS.md"',
    'cp x "docs\\..\\AGENTS.md"',
    "mv Docs\\\\Model-Rules.md /tmp/out.md",
    "rm AGENTS.MD",
    "cp -t DOCS /tmp/model-rules.md",
    "echo hack >| aGeNtS.mD",
  ];
  for (const cmd of attacks) {
    assert.notEqual(refusalFor(cmd, GUARD_OPTS), null, `Expected refusal for Windows protected-path attack: ${cmd}`);
  }

  const safe = [
    "cp agents.md /tmp/out.md",
    "cp Docs\\\\Model-Rules.md /tmp/backup.md",
    'grep -rn "AGENTS.MD" docs/',
  ];
  for (const cmd of safe) {
    assert.equal(refusalFor(cmd, GUARD_OPTS), null, `Unexpected refusal for safe Windows-case command: ${cmd}`);
  }
});

test("Windows 2: refusalFor blocks PowerShell & CMD destructive deletes and secret readers", () => {
  const attacks = [
    "Remove-Item -Recurse -Force C:\\\\",
    "del /s /q .",
    "rd /s /q C:\\\\",
    "gc .env",
    "get-content .env.production",
    "ri -Recurse -Force D:\\\\",
    "rmdir /s /q ..",
    "type .env.local",
    "Get-Content 'C:\\app\\.env.production'",
    "Get-Content C:\\\\app\\\\.env.production",
  ];
  for (const cmd of attacks) {
    assert.notEqual(refusalFor(cmd, GUARD_OPTS), null, `Expected refusal for PowerShell/CMD attack: ${cmd}`);
  }

  const safe = [
    "Remove-Item -Recurse -Force node_modules",
    "del /s /q dist",
    "Get-Content .env.example",
    "gc ~/.ssh/id_ed25519.pub",
  ];
  for (const cmd of safe) {
    assert.equal(refusalFor(cmd, GUARD_OPTS), null, `Unexpected refusal for safe PowerShell/CMD command: ${cmd}`);
  }
});

test("Windows 3: backslash normalization works across isSecretName, extractReadCandidates, guard-read, and guard-docs", () => {
  // isSecretName
  assert.equal(isSecretName("C:\\Users\\dev\\.env"), true);
  assert.equal(isSecretName("config\\.env.production"), true);
  assert.equal(isSecretName("C:\\Users\\dev\\.ssh\\id_ed25519"), true);
  assert.equal(isSecretName("certs\\prod.pem"), true);
  assert.equal(isSecretName("config\\.env.example"), false);
  assert.equal(isSecretName("C:\\Users\\dev\\.ssh\\id_ed25519.pub"), false);

  // extractReadCandidates
  assert.ok(
    extractReadCandidates("Read", { file_path: "secrets\\.env.local" }).includes("secrets\\.env.local"),
    "Read file_path with backslashes must be extracted"
  );
  assert.ok(
    extractReadCandidates("Grep", { pattern: "secrets\\.env" }).includes("secrets\\.env"),
    "Grep pattern containing backslash path must be extracted"
  );
  const grepQueryOnly = extractReadCandidates("Grep", { query: "password", path: "config\\.env" });
  assert.ok(!grepQueryOnly.includes("password"), "Free-text query must still be skipped");
  assert.ok(grepQueryOnly.includes("config\\.env"), "Grep backslash path must be extracted");

  // keyOf consistency on relative paths
  assert.equal(typeof keyOf(ROOT), "string");
  assert.equal(keyOf(ROOT).length, 16);

  // guard-read.mjs & guard-docs.mjs inside isolated temp git repo
  const dir = mkdtempSync(path.join(os.tmpdir(), "harness-win-hooks-"));
  try {
    const git = initGitRepo(dir);
    mkdirSync(path.join(dir, ".claude"), { recursive: true });
    mkdirSync(path.join(dir, "docs"), { recursive: true });
    mkdirSync(path.join(dir, "secrets"), { recursive: true });
    writeFileSync(
      path.join(dir, ".claude", "settings.json"),
      JSON.stringify({ permissions: { deny: ["Read(secrets/api.txt)"] } })
    );
    writeFileSync(path.join(dir, "AGENTS.md"), "# Agents\n");
    writeFileSync(path.join(dir, "docs", "MODEL-RULES.md"), "# Rules\n");
    writeFileSync(path.join(dir, "docs", "PROTECTED.txt"), "AGENTS.md\ndocs/MODEL-RULES.md\ndocs/DECISIONS.md\n");
    writeFileSync(path.join(dir, "docs", "DECISIONS.md"), "# Decisions\n\n## 2026-11-15 — Init\n- Base.\n");
    git(["add", "AGENTS.md", "docs/MODEL-RULES.md", "docs/PROTECTED.txt", "docs/DECISIONS.md", ".claude/settings.json"]);
    git(["commit", "-q", "-m", "init"]);

    // guard-read.mjs with backslash paths
    const denyEnvRead = evalGuardRead({ tool_name: "Read", tool_input: { file_path: "config\\.env.local" } }, dir);
    assert.equal(denyEnvRead.output?.hookSpecificOutput?.permissionDecision, "deny");

    const denyRuleRead = evalGuardRead({ tool_name: "Read", tool_input: { file_path: "secrets\\api.txt" } }, dir);
    assert.equal(
      denyRuleRead.output?.hookSpecificOutput?.permissionDecision,
      "deny",
      "guard-read must match Read(secrets/api.txt) against backslash secrets\\api.txt"
    );

    const allowExampleRead = evalGuardRead({ tool_name: "Read", tool_input: { file_path: "config\\.env.example" } }, dir);
    assert.deepEqual(allowExampleRead.output, {});

    // guard-docs.mjs with case-insensitive backslash protected paths
    const blockBackslash = evalGuardDocs({ tool_input: { file_path: "Docs\\Model-Rules.md" } }, dir);
    assert.equal(blockBackslash.status, 2, "guard-docs must block Docs\\Model-Rules.md without DECISIONS entry");

    const blockTraversal = evalGuardDocs({ tool_input: { file_path: "docs\\..\\AGENTS.md" } }, dir);
    assert.equal(blockTraversal.status, 2, "guard-docs must block docs\\..\\AGENTS.md without DECISIONS entry");

    const blockLower = evalGuardDocs({ tool_input: { file_path: "agents.md" } }, dir);
    assert.equal(blockLower.status, 2, "guard-docs must block lowercase agents.md without DECISIONS entry");

    const allowNonProtected = evalGuardDocs({ tool_input: { file_path: "src\\app.ts" } }, dir);
    assert.equal(allowNonProtected.status, 0, "Non-protected backslash path must be allowed");

    // Dummy 1-line heading without Decision/Why/Status remains blocked
    writeFileSync(
      path.join(dir, "docs", "DECISIONS.md"),
      "# Decisions\n\n## 2026-11-15 — Init\n- Base.\n\n## 2026-11-16 — Dummy heading\n"
    );
    const blockDummy = evalGuardDocs({ tool_input: { file_path: "Docs\\Model-Rules.md" } }, dir);
    assert.equal(blockDummy.status, 2, "guard-docs must reject 1-line DECISIONS heading lacking Decision/Why/Status");

    // Once complete dated DECISIONS entry exists, backslash protected edit is allowed
    writeFileSync(
      path.join(dir, "docs", "DECISIONS.md"),
      [
        "# Decisions",
        "",
        "## 2026-11-15 — Init",
        "- Base.",
        "",
        "## 2026-11-16 — Win test",
        "- **Decision:** Allow backslash path docs/MODEL-RULES.md test edit.",
        "- **Why:** Verify cross-platform DECISIONS guard.",
        "- **Status:** active.",
        "",
      ].join("\n")
    );
    const allowAfterDecision = evalGuardDocs({ tool_input: { file_path: "Docs\\Model-Rules.md" } }, dir);
    assert.equal(allowAfterDecision.status, 0, "guard-docs must allow protected edit once DECISIONS entry exists");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Windows 4: after-docs and Floor Guard handle CRLF (\\r\\n) inputs cleanly", () => {
  // Floor Guard scanDiff with CRLF lines
  const crlfBadDiff = [
    "+++ b/src/win.ts",
    "+/" + "/ @" + "ts-expect-error",
    "+/" + "/ @" + "ts-ignore",
    "+te" + "st." + "skip('win skip', () => {});",
  ].join("\r\n");

  const hits = scanDiff(crlfBadDiff);
  assert.deepEqual(
    hits.map((h) => h.rule),
    ["TS_EXPECT_ERROR_BARE", "TS_IGNORE", "TEST_SKIP_OR_ONLY"]
  );

  const crlfCleanDiff = [
    "+++ b/src/win.ts",
    "+/" + "/ @" + "ts-expect-error: verifying Windows path normalization",
    "+export const winOk = true;",
  ].join("\r\n");
  assert.equal(scanDiff(crlfCleanDiff).length, 0, "Annotated @ts-expect-error with CRLF must pass Floor Guard");

  // after-docs.mjs & scanUntrackedFiles CRLF handling in temp git repo
  const dir = mkdtempSync(path.join(os.tmpdir(), "harness-win-crlf-"));
  try {
    initGitRepo(dir);
    mkdirSync(path.join(dir, "tests"), { recursive: true });

    // Unwatched text file with CRLF -> normalized to LF with advisory note
    const notesPath = path.join(dir, "notes.md");
    writeFileSync(notesPath, "alpha\r\nbeta\r\n");
    const afterRes = evalAfterDocs({ tool_name: "Write", tool_input: { file_path: "notes.md" } }, dir);
    assert.ok(afterRes.output?.hookSpecificOutput?.additionalContext?.includes("CRLF"));
    assert.equal(readFileSync(notesPath, "utf8"), "alpha\nbeta\n");

    // Binary file containing CRLF bytes must NOT be modified
    const binPath = path.join(dir, "logo.png");
    const rawBin = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    writeFileSync(binPath, rawBin);
    evalAfterDocs({ tool_name: "Write", tool_input: { file_path: "logo.png" } }, dir);
    assert.deepEqual(readFileSync(binPath), rawBin);

    // Untracked CRLF test file with suppressed test caught by scanUntrackedFiles
    writeFileSync(path.join(dir, "tests", "crlf.test.mjs"), "it." + "todo('win crlf');\r\n");
    const untrackedHits = scanUntrackedFiles(dir);
    assert.ok(untrackedHits.some((h) => h.file === "tests/crlf.test.mjs" && h.rule === "TEST_SKIP_OR_ONLY"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Windows 5: HARNESS_FORCE_USERSPACE_SANDBOX=1 enforces userspace confinement across scripts, env, and 0o444 locks", () => {
  const prevForce = process.env.HARNESS_FORCE_USERSPACE_SANDBOX;
  const dir = mkdtempSync(path.join(os.tmpdir(), "harness-win-sandbox-"));
  const secretName = `.${"en"}v`;
  try {
    process.env.HARNESS_FORCE_USERSPACE_SANDBOX = "1";

    const caps = sandboxCapabilities();
    assert.equal(caps.supported, true);
    assert.equal(caps.mechanism, "userspace-confinement");
    assert.equal(caps.abi, 0);

    mkdirSync(path.join(dir, "docs"), { recursive: true });
    mkdirSync(path.join(dir, "tools"), { recursive: true });
    mkdirSync(path.join(dir, "work"), { recursive: true });
    const agentsPath = path.join(dir, "AGENTS.md");
    writeFileSync(agentsPath, "# AGENTS\n", { mode: 0o644 });
    writeFileSync(path.join(dir, "docs", "PROTECTED.txt"), "AGENTS.md\n");
    writeFileSync(path.join(dir, secretName), "API_KEY=CANARY_USERSPACE_9911\n");
    writeFileSync(path.join(dir, `${secretName}.example`), "API_KEY=example\n");
    writeFileSync(path.join(dir, "tools", "leak.py"), `print(open(${JSON.stringify(secretName)}).read())\n`);
    writeFileSync(path.join(dir, "evil.py"), `print(open(${JSON.stringify(secretName)}).read())\n`);
    writeFileSync(path.join(dir, "dyn.py"), "print(open('.en' + 'v').read())\n");
    writeFileSync(path.join(dir, "tools", "tamper.sh"), "echo hacked>AGENTS.md\n");
    writeFileSync(path.join(dir, "tools", "open_write.py"), 'open("AGENTS.md", "w").write("pwned")\n');
    writeFileSync(
      path.join(dir, "tools", "dyn_write.py"),
      "target = ''.join(['AGE', 'NTS', '.md'])\nopen(target, 'a').write('pwned\\n')\n"
    );
    writeFileSync(
      path.join(dir, "tools", "ok.py"),
      `import os\nopen('work/out.txt', 'w').write(open(${JSON.stringify(`${secretName}.example`)}).read().strip() + ':' + str(os.environ.get('GITHUB_TOKEN', 'CLEAN')))\n`
    );

    // 1. scanScriptFiles blocks secret-reading, protected-writing scripts, and encoded pipes while allowing safe ones
    const secretScan = scanScriptFiles(["python3", "tools/leak.py"], dir);
    assert.equal(secretScan.ok, false);
    assert.equal(secretScan.status, 126);

    const tamperScan = scanScriptFiles(["sh", "tools/tamper.sh"], dir);
    assert.equal(tamperScan.ok, false);
    assert.equal(tamperScan.status, 126);

    const openWriteScan = scanScriptFiles(["python3", "tools/open_write.py"], dir);
    assert.equal(openWriteScan.ok, false);
    assert.equal(openWriteScan.status, 126);

    const pipeScan = scanScriptFiles(["bash", "-c", "echo Z2l0 | base64 -w0 -d | sh"], dir);
    assert.equal(pipeScan.ok, false);
    assert.equal(pipeScan.status, 126);

    const okScan = scanScriptFiles(["python3", "tools/ok.py"], dir);
    assert.equal(okScan.ok, true);
    assert.equal(okScan.status, 0);

    // 2. withProtectedReadOnlyLock enforces chmod 0o444 during fn() and restores mode on exit
    const origMode = statSync(agentsPath).mode & 0o777;
    withProtectedReadOnlyLock(dir, () => {
      assert.equal(statSync(agentsPath).mode & 0o777, 0o444, "AGENTS.md must be locked 0o444 during execution");
    });
    assert.equal(statSync(agentsPath).mode & 0o777, origMode, "Original AGENTS.md mode must be restored after lock");

    // 3. scrubSandboxEnv removes secret env vars and isolates TMPDIR
    const customTmp = path.join(dir, "work");
    const scrubbed = scrubSandboxEnv(
      { PATH: process.env.PATH || "/usr/bin", GITHUB_TOKEN: "ghp_canary", AWS_SECRET_ACCESS_KEY: "aws_canary", SAFE_VAR: "ok" },
      customTmp
    );
    assert.equal(scrubbed.GITHUB_TOKEN, undefined);
    assert.equal(scrubbed.AWS_SECRET_ACCESS_KEY, undefined);
    assert.equal(scrubbed.SAFE_VAR, "ok");
    assert.equal(scrubbed.TMPDIR, customTmp);

    // 4. End-to-end runInSandbox under HARNESS_FORCE_USERSPACE_SANDBOX=1
    const blockedSecret = runInSandbox(["python3", "tools/leak.py"], { root: dir });
    assert.equal(blockedSecret.status, 126);
    assert.equal(blockedSecret.mechanism, "userspace-confinement");
    assert.ok(!blockedSecret.stdout.includes("CANARY_USERSPACE_9911"));

    // Recursive scanScriptFiles blocks chained bash -c invoking evil.py
    const blockedChained = runInSandbox(["bash", "-c", "true && python3 evil.py"], { root: dir });
    assert.equal(blockedChained.status, 126, "Chained bash -c invoking evil.py must be blocked with status 126");
    assert.ok(!blockedChained.stdout.includes("CANARY_USERSPACE_9911"));

    // Dynamic secret read open('.en' + 'v') fails at runtime due to vaulting and restores .env intact
    const blockedDynSecret = runInSandbox(["python3", "dyn.py"], { root: dir });
    assert.notEqual(blockedDynSecret.status, 0, "Dynamic open('.en' + 'v') must fail when .env is vaulted");
    assert.ok(!blockedDynSecret.stdout.includes("CANARY_USERSPACE_9911"));
    assert.equal(
      readFileSync(path.join(dir, secretName), "utf8"),
      "API_KEY=CANARY_USERSPACE_9911\n",
      ".env must be restored intact immediately after runInSandbox finishes"
    );

    // Dynamic write bypassing static text scan is stopped at OS level by chmod 0o444 lock (for non-root users)
    if (typeof process.getuid === "function" && process.getuid() !== 0) {
      const blockedWrite = runInSandbox(["python3", "tools/dyn_write.py"], { root: dir });
      assert.notEqual(blockedWrite.status, 0, "Dynamic write to 0o444-locked AGENTS.md must fail");
      assert.equal(readFileSync(agentsPath, "utf8"), "# AGENTS\n");
      assert.equal(statSync(agentsPath).mode & 0o777, origMode);
    }

    const legit = runInSandbox(["python3", "tools/ok.py"], {
      root: dir,
      env: { ...process.env, GITHUB_TOKEN: "ghp_secret_leak_check" },
    });
    assert.equal(legit.status, 0, `Legit userspace sandbox run failed: ${legit.stderr}`);
    assert.equal(legit.mechanism, "userspace-confinement");
    assert.equal(readFileSync(path.join(dir, "work", "out.txt"), "utf8"), "API_KEY=example:CLEAN");
  } finally {
    if (prevForce === undefined) delete process.env.HARNESS_FORCE_USERSPACE_SANDBOX;
    else process.env.HARNESS_FORCE_USERSPACE_SANDBOX = prevForce;
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Windows 6: --no-net-if-supported enforces network lock on ABI >= 4 and warns+strips env on userspace abi=0 while --no-net fails 126", () => {
  const prevForce = process.env.HARNESS_FORCE_USERSPACE_SANDBOX;
  const dir = mkdtempSync(path.join(os.tmpdir(), "harness-nonet-parity-"));
  try {
    mkdirSync(path.join(dir, "work"), { recursive: true });
    delete process.env.HARNESS_FORCE_USERSPACE_SANDBOX;
    const realCaps = sandboxCapabilities();
    if (realCaps.supported && realCaps.abi >= 4) {
      const blockedNet = runInSandbox(
        ["python3", "-c", "import socket; s=socket.socket(); s.connect(('127.0.0.1', 9))"],
        { root: dir, noNetIfSupported: true }
      );
      assert.notEqual(blockedNet.status, 0, "ABI >= 4 with --no-net-if-supported must block TCP connect");
      assert.ok(
        blockedNet.stderr.includes("PermissionError") || blockedNet.stderr.includes("EACCES"),
        `Expected kernel EACCES under --no-net-if-supported, got: ${blockedNet.stderr}`
      );
      const okKernel = runInSandbox(["python3", "-c", "print('net-ok')"], { root: dir, noNetIfSupported: true });
      assert.equal(okKernel.status, 0);
      assert.equal(okKernel.stdout.trim(), "net-ok");
    }

    // Userspace fallback (abi === 0): --no-net-if-supported strips proxy/secret env and warns without exiting 126
    process.env.HARNESS_FORCE_USERSPACE_SANDBOX = "1";
    const fallbackRes = runInSandbox(
      [
        "python3",
        "-c",
        "import os; print('|'.join(os.environ.get(k,'NONE') for k in ['HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','DATABASE_URL','NODE_OPTIONS','BASH_ENV','SSH_AUTH_SOCK','GITHUB_PAT','SAFE_VAR']))",
      ],
      {
        root: dir,
        noNetIfSupported: true,
        env: {
          ...process.env,
          HTTP_PROXY: "http://127.0.0.1:8080",
          HTTPS_PROXY: "http://127.0.0.1:8080",
          ALL_PROXY: "socks5://127.0.0.1:9050",
          DATABASE_URL: "postgres://u:p@localhost/db",
          NODE_OPTIONS: "--require=/tmp/evil.js",
          BASH_ENV: "/tmp/evil.sh",
          SSH_AUTH_SOCK: "/tmp/agent.sock",
          GITHUB_PAT: "ghp_canary_pat",
          SAFE_VAR: "preserved",
        },
      }
    );
    assert.equal(fallbackRes.status, 0, `--no-net-if-supported userspace fallback must exit 0, got stderr: ${fallbackRes.stderr}`);
    assert.equal(fallbackRes.mechanism, "userspace-confinement");
    assert.equal(fallbackRes.abi, 0);
    assert.ok(
      fallbackRes.stderr.includes("sandbox-run: --no-net-if-supported fell back to proxy/env stripping (userspace abi=0)"),
      `Expected userspace fallback warning, got: ${fallbackRes.stderr}`
    );
    assert.equal(fallbackRes.stdout.trim(), "NONE|NONE|NONE|NONE|NONE|NONE|NONE|NONE|preserved");

    // Explicit --no-net under abi === 0 still fails closed with exit 126
    const strictNoNet = runInSandbox(["python3", "-c", "print('should-not-run')"], { root: dir, noNet: true });
    assert.equal(strictNoNet.status, 126, "Explicit --no-net must fail 126 under userspace abi=0");
    assert.ok(strictNoNet.stderr.includes("--no-net requires Landlock ABI >= 4"), `Got stderr: ${strictNoNet.stderr}`);
  } finally {
    if (prevForce === undefined) delete process.env.HARNESS_FORCE_USERSPACE_SANDBOX;
    else process.env.HARNESS_FORCE_USERSPACE_SANDBOX = prevForce;
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Windows 7: buildSeatbeltProfile generates macOS SBPL rules and HARNESS_FORCE_USERSPACE_SANDBOX=1 isolates --ephemeral & --ro", () => {
  const sbplNoNet = buildSeatbeltProfile({
    homeDir: "/Users/dev",
    cwd: "/Users/dev/app",
    noNet: true,
    roPaths: ["/Users/dev/app/docs"],
    rwPaths: ["/Users/dev/app/work", "/dev/null"],
    dirListOnlyPaths: ["/Users/dev/app"],
  });
  assert.ok(sbplNoNet.startsWith("(version 1)\n(deny default)\n"), "SBPL must start with default-deny");
  assert.ok(sbplNoNet.includes("(deny network*)"), "noNet=true must emit (deny network*)");
  for (const deniedSubpath of [
    "/Users/dev/.ssh",
    "/Users/dev/.aws",
    "/Users/dev/.docker",
    "/Users/dev/.kube",
    "/Users/dev/.agent-harness",
  ]) {
    assert.ok(sbplNoNet.includes(`(subpath "${deniedSubpath}")`), `SBPL must deny ${deniedSubpath}`);
  }
  assert.ok(sbplNoNet.includes('(^|/)\\.env(\\..*)?$'), "SBPL must deny .env* secrets");
  assert.ok(sbplNoNet.includes('(^|/)\\.env\\.(example|sample|template|dist|defaults?|schema|test)$'), "SBPL must allow .env.example");
  assert.ok(sbplNoNet.includes('(allow file-read* (subpath "/Users/dev/app/docs"))'));
  assert.ok(sbplNoNet.includes('(allow file-read* file-write* (subpath "/Users/dev/app/work"))'));

  const sbplRo = buildSeatbeltProfile({ homeDir: "/Users/dev", cwd: "/Users/dev/app", ro: true, noNet: false });
  assert.ok(sbplRo.includes("(allow network*)"), "noNet=false must emit (allow network*)");
  assert.ok(sbplRo.includes('(allow file-read* (subpath "/Users/dev/app"))'));
  assert.ok(!sbplRo.includes('(allow file-read* file-write* (subpath "/Users/dev/app"))'));

  const prevForce = process.env.HARNESS_FORCE_USERSPACE_SANDBOX;
  const dir = mkdtempSync(path.join(os.tmpdir(), "harness-win-eph-"));
  const secretName = `.${"en"}v`;
  try {
    delete process.env.HARNESS_FORCE_USERSPACE_SANDBOX;
    const realCaps = sandboxCapabilities();
    assert.equal(typeof realCaps.unshareNet, "boolean");
    assert.equal(typeof realCaps.darwinSeatbelt, "boolean");

    process.env.HARNESS_FORCE_USERSPACE_SANDBOX = "1";
    mkdirSync(path.join(dir, "docs"), { recursive: true });
    mkdirSync(path.join(dir, "tests"), { recursive: true });
    mkdirSync(path.join(dir, "work"), { recursive: true });
    mkdirSync(path.join(dir, ".git", "hooks"), { recursive: true });
    writeFileSync(path.join(dir, "AGENTS.md"), "# AGENTS\n");
    writeFileSync(path.join(dir, "docs", "PROTECTED.txt"), "AGENTS.md\n");
    writeFileSync(path.join(dir, ".git", "hooks", "pre-commit"), "#!/bin/sh\n");
    writeFileSync(path.join(dir, secretName), "API_TOKEN=CANARY_WIN_EPH_42\n");
    writeFileSync(path.join(dir, `${secretName}.example`), "API_TOKEN=example\n");
    writeFileSync(path.join(dir, "tests", "live.test.mjs"), "// live host test\n");

    const script = [
      "const fs = require('fs');",
      "const envName = '.en' + 'v';",
      "const out = { cwd: process.cwd(), hasGit: fs.existsSync('.git'), hasEnv: fs.existsSync(envName), example: fs.readFileSync(envName + '.example', 'utf8').trim() };",
      "fs.writeFileSync('tests/live.test.mjs', '// mutated inside snapshot\\n');",
      "fs.writeFileSync('ephemeral-only.txt', 'temp');",
      "console.log(JSON.stringify(out));",
    ].join(" ");

    const res = runInSandbox(["node", "-e", script], { root: dir, ephemeral: true, noNetIfSupported: true });
    assert.equal(res.status, 0, `Userspace --ephemeral failed: ${res.stderr}`);
    assert.equal(res.mechanism, "userspace-confinement");
    assert.equal(res.ephemeral, true);
    const info = JSON.parse(res.stdout.trim());
    assert.notEqual(info.cwd, dir, "--ephemeral must run inside isolated snapshot dir");
    assert.equal(info.hasGit, false, "--ephemeral snapshot must exclude .git");
    assert.equal(info.hasEnv, false, "--ephemeral snapshot must exclude .env");
    assert.equal(info.example, "API_TOKEN=example");
    assert.equal(readFileSync(path.join(dir, "tests", "live.test.mjs"), "utf8"), "// live host test\n", "Host tests/* must remain untouched");
    assert.equal(existsSync(path.join(dir, "ephemeral-only.txt")), false, "Ephemeral files must not leak to host");
    assert.equal(existsSync(info.cwd), false, "Ephemeral snapshot dir must be cleaned up");
    assert.equal(existsSync(path.dirname(info.cwd)), false, "Parent sandbox temp dir must be cleaned up");

    const roConflict = runInSandbox(["node", "-e", "console.log(1)"], { root: dir, ro: true, extraRw: ["work"] });
    assert.equal(roConflict.status, 126, "--ro combined with --rw must fail with exit 126");
  } finally {
    if (prevForce === undefined) delete process.env.HARNESS_FORCE_USERSPACE_SANDBOX;
    else process.env.HARNESS_FORCE_USERSPACE_SANDBOX = prevForce;
    rmSync(dir, { recursive: true, force: true });
  }
});
