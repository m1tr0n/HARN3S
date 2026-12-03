// Fix-2 drill (F09): run the exact pre-tool hook commands from each host config under three
// failures and print what the host would see. Expected for every row: exit 2 (blocks).
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
const ROOT = new URL("../../", import.meta.url).pathname.replace(/\/$/, "");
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
    const { cwd = path.join(ROOT, ".agents"), ...env } = over;
    const fullCmd = env.PATH ? cmd : cmd.replace(/^node /, `"${node}" `);
    const r = spawnSync("/bin/sh", ["-c", fullCmd], { cwd, input: '{"tool_name":"Bash","tool_input":{"command":"true"}}', encoding: "utf8", env: { ...process.env, CLAUDE_PROJECT_DIR: ROOT, ZCODE_PROJECT_DIR: ROOT, ...env } });
    const ok = r.status === 2;
    if (!ok) bad++;
    console.log(`${ok ? "ok  " : "FAIL"} ${name.padEnd(22)} ${label.padEnd(9)} exit=${r.status} onFailure=${onFailure} ${cmd.match(/guard-\w+/)?.[0]} ${(r.stdout || "").slice(0, 60)}`);
  }
}
process.exitCode = bad ? 1 : 0;
