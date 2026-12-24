// Imported first by every test file (DECISIONS 2026-12-11): the hooks a test runs write their audit
// and state into a throwaway harness home, so the live audit of this repository holds only real
// sessions. Child processes inherit the variable; a home set by the caller is kept.
import { mkdtempSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";

if (!process.env.AGENT_HARNESS_HOME) {
  const home = mkdtempSync(path.join(os.tmpdir(), "harness-test-home-"));
  process.env.AGENT_HARNESS_HOME = home;
  process.on("exit", () => {
    try { rmSync(home, { recursive: true, force: true }); } catch {}
  });
}
// bash reads the start-up files of the machine when its input is a socket, as Node makes it, and SHLVL
// names no shell around it, as in a hook. What they print is no output of the command under test.
if (!(Number(process.env.SHLVL) > 0)) process.env.SHLVL = "1";
