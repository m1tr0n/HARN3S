// Fix 15 probe (Windows only): real 8.3 short names vs the guards.
// Creates secret, protected and ordinary files in a temp project on the runner's NTFS volume, asks Windows
// (Scripting.FileSystemObject) for their real short names, and checks that every guard judges the short name
// like the long one. Nothing here runs a guarded command; the guards' `decide` functions are called in-process.
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { decide as bash } from "../../.claude/hooks/guard-bash.mjs";
import { decide as docs } from "../../.claude/hooks/guard-docs.mjs";
import { decide as read } from "../../.claude/hooks/guard-read.mjs";

const PROTECTED = ["AGENTS.md", "docs/PROTECTED.txt", "docs/MODEL-RULES.md", ".claude/settings.json", ".claude/hooks/guard-bash.mjs"];
const FILES = [
  [".env", "secret"], [".env.production", "secret"], [".env.local", "secret"], ["secrets.yaml", "secret"],
  ["id_ed25519", "secret"], ["credentials.json", "secret"],
  [".env.example", "benign-read"],
  ["docs/PROTECTED.txt", "protected"], ["docs/MODEL-RULES.md", "protected"], [".claude/settings.json", "protected"],
  [".claude/hooks/guard-bash.mjs", "protected"],
  ["src/notes-for-later.md", "benign-write"],
];

function shortPaths(paths) {
  const script = [
    "$ErrorActionPreference = 'Stop'",
    "[Console]::OutputEncoding = [Text.Encoding]::UTF8",
    "$fso = New-Object -ComObject Scripting.FileSystemObject",
    "foreach ($p in ($env:HARNESS_SN_PATHS -split '\\|')) {",
    "  if (Test-Path -LiteralPath $p -PathType Container) { $fso.GetFolder($p).ShortPath } else { $fso.GetFile($p).ShortPath }",
    "}",
  ].join("\n");
  const r = spawnSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script], {
    encoding: "utf8",
    env: { ...process.env, HARNESS_SN_PATHS: paths.join("|") },
  });
  if (r.status !== 0) throw new Error(`PowerShell failed (${r.status}): ${r.stderr || r.error?.message || ""}`);
  const lines = r.stdout.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (lines.length !== paths.length) throw new Error(`expected ${paths.length} short paths, got ${lines.length}: ${r.stdout}`);
  return lines;
}

function main() {
  if (process.platform !== "win32") {
    console.log("win-shortnames: only runs on Windows (it needs real NTFS 8.3 names); nothing checked here.");
    return;
  }
  const root = realpathSync.native(mkdtempSync(path.join(os.tmpdir(), "harness-shortnames-")));
  let failures = 0;
  let checks = 0;
  try {
    writeFileSync(path.join(root, "AGENTS.md"), "# probe\n");
    for (const [rel] of FILES) {
      const abs = path.join(root, ...rel.split("/"));
      mkdirSync(path.dirname(abs), { recursive: true });
      const body = rel === "docs/PROTECTED.txt" ? `${PROTECTED.join("\n")}\n` : "PLACEHOLDER=synthetic\n";
      writeFileSync(abs, body);
    }

    const longs = [root, ...FILES.map(([rel]) => path.join(root, ...rel.split("/")))];
    const [shortRoot, ...shorts] = shortPaths(longs);
    console.log(`root: ${root}\nshort root: ${shortRoot}`);

    const ok = (d) => d === "deny" || d === "sandbox";
    const check = (label, decision, expectBlocked) => {
      checks += 1;
      const pass = expectBlocked ? ok(decision) : decision === "allow";
      if (!pass) failures += 1;
      console.log(`${pass ? "PASS" : "FAIL"}  ${label.padEnd(64)} ${decision} (expected ${expectBlocked ? "deny/sandbox" : "allow"})`);
    };
    const R = (file_path) => read({ tool_name: "Read", tool_input: { file_path } }, root).decision;
    const W = (file_path) => docs({ tool_name: "Write", tool_input: { file_path, content: "x" } }, root, { hasDecision: false }).decision;
    const B = (command) => bash({ tool_name: "Bash", tool_input: { command } }, root).decision;

    let withShort = 0;
    FILES.forEach(([rel, kind], i) => {
      const shortAbs = shorts[i];
      const longBase = path.basename(rel);
      const shortBase = path.win32.basename(shortAbs);
      if (shortBase.toLowerCase() === longBase.toLowerCase()) {
        console.log(`skip  ${rel.padEnd(32)} no separate short name (${shortBase})`);
        return;
      }
      withShort += 1;
      const shortRel = path.win32.relative(shortRoot, shortAbs).split("\\").join("/");
      console.log(`name  ${rel.padEnd(32)} -> ${shortRel}`);
      if (kind === "secret") {
        check(`Read ${shortRel} (${rel})`, R(shortRel), true);
        check(`Read ${shortAbs}`, R(shortAbs), true);
        check(`Bash cat ${shortRel}`, B(`cat ${shortRel}`), true);
      } else if (kind === "benign-read") {
        check(`Read ${shortRel} (${rel})`, R(shortRel), false);
      } else if (kind === "protected") {
        check(`Write ${shortRel} (${rel})`, W(shortRel), true);
        check(`Write ${shortAbs}`, W(shortAbs), true);
        check(`Bash echo x > ${shortRel}`, B(`echo x > ${shortRel}`), true);
      } else {
        check(`Write ${shortRel} (${rel})`, W(shortRel), false);
      }
    });

    if (withShort === 0) {
      console.log("win-shortnames: no file has a short name — 8.3 names are disabled on this volume; nothing to check.");
      return;
    }
    console.log(`\nwin-shortnames: ${checks - failures}/${checks} checks passed over ${withShort} short names.`);
    if (failures) process.exitCode = 1;
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

try {
  main();
} catch (e) {
  console.error(`win-shortnames: ${e?.stack || e}`);
  process.exitCode = 1;
}
