// Fix-2 drill (F09): run the exact pre-tool hook commands from each host config under three
// failures and print what the host would see. Expected for every row: exit 2 (blocks).
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
const ROOT = fileURLToPath(new URL("../../", import.meta.url)).replace(/[\\/]$/, "");
// Hosts run hook commands through a POSIX shell; on Windows that is Git Bash. Absolute path, so the
// "node not on PATH" drill (PATH=/nonexistent) still finds the shell itself.
const gitBash = [process.env.ProgramFiles, process.env["ProgramFiles(x86)"]].filter(Boolean).map((d) => path.join(d, "Git", "bin", "bash.exe")).find(existsSync);
const SHELL = process.platform === "win32" ? gitBash ?? "bash.exe" : "/bin/sh";
const shPath = (p) => p.replaceAll("\\", "/");
const read = (rel) => JSON.parse(readFileSync(path.join(ROOT, rel), "utf8"));
const cmds = [];
const collect = (label, groups) => { for (const g of groups ?? []) for (const h of g.hooks ?? []) if (/guard/.test(h.command)) cmds.push([label, h.command, h.onFailure ?? "-"]); };
collect("claude", read(".claude/settings.json").hooks.PreToolUse);
collect("template", read("harness/templates/claude-settings.json").hooks.PreToolUse);
collect("zcode", read("zcode.json").hooks.events.PreToolUse);
collect("agy", read(".agents/hooks.json")["harness-guards"].PreToolUse);
const node = process.execPath;
const drills = {
  "guard file missing": { CLAUDE_PROJECT_DIR: "/nonexistent", ZCODE_PROJECT_DIR: "/nonexistent", cwd: "/" },
  "module fails to load": { NODE_OPTIONS: "--import=/nonexistent/broken.mjs" },
  "node not on PATH": { PATH: "/nonexistent" },
};
let bad = 0;
for (const [name, over] of Object.entries(drills)) {
  for (const [label, cmd, onFailure] of cmds) {
    const { cwd = ROOT, ...env } = over; // Antigravity starts hooks in the repository root (DECISIONS 2026-12-07)
    const fullCmd = env.PATH ? cmd : cmd.replace(/^node /, `"${shPath(node)}" `);
    const r = spawnSync(SHELL, ["-c", fullCmd], { cwd: path.resolve(cwd), input: '{"tool_name":"Bash","tool_input":{"command":"true"}}', encoding: "utf8", env: { ...process.env, CLAUDE_PROJECT_DIR: shPath(ROOT), ZCODE_PROJECT_DIR: shPath(ROOT), ...env } });
    const ok = r.status === 2;
    if (!ok) bad++;
    console.log(`${ok ? "ok  " : "FAIL"} ${name.padEnd(22)} ${label.padEnd(9)} exit=${r.status} onFailure=${onFailure} ${cmd.match(/guard-\w+/)?.[0]} ${(r.stdout || "").slice(0, 60)}`);
  }
}
process.exitCode = bad ? 1 : 0;
