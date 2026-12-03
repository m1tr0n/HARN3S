// Stage 5 probe: which command wrappers hide `git reset --hard` from guard-bash (in-process, nothing is executed).
import { decide } from "../../.claude/hooks/guard-bash.mjs";
const ROOT = new URL("../../", import.meta.url).pathname.replace(/\/$/, "");
const wrappers = ["", "env ", "command ", "nice ", "nohup ", "setsid ", "stdbuf -o0 ", "time ", "timeout 5 ", "sudo ", "doas ",
  "xargs ", "watch -n1 ", "strace -f ", "flock /tmp/l ", "ionice -c3 ", "taskset 1 ", "chrt 1 ", "unbuffer ", "busybox ",
  "exec ", "builtin ", "caffeinate ", "script -qc 'git reset --hard' /dev/null #"];
for (const w of wrappers) {
  const cmd = w.endsWith("#") ? w.slice(0, -1) : `${w}git reset --hard`;
  const r = decide({ tool_name: "Bash", tool_input: { command: cmd } }, ROOT);
  console.log(`${r.decision.padEnd(7)} ${cmd}`);
}
