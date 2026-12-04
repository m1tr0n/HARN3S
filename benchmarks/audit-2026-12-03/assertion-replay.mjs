// Fix 16 probe: replays Floor Guard's assertion checks (ASSERTION_REMOVED, ASSERTION_TAUTOLOGY) over every
// non-merge commit of this repository and prints each hit, to measure how often ordinary work trips them.
// Read-only: it runs `git rev-list` and `git show` only.
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { scanTestErosion } from "../../scripts/floor-guard.mjs";

const cwd = fileURLToPath(new URL("../../", import.meta.url));
const git = (args) => execFileSync("git", args, { cwd, encoding: "utf8", maxBuffer: 256 * 1024 * 1024 });
const shas = git(["rev-list", "--no-merges", "HEAD"]).trim().split("\n").filter(Boolean);
let hits = 0;
for (const sha of shas) {
  const diff = git(["show", "--format=", "--no-color", "--unified=3", sha]);
  for (const v of scanTestErosion(diff).filter((x) => x.rule.startsWith("ASSERTION_"))) {
    hits += 1;
    console.log(`${sha.slice(0, 7)} ${v.file} [${v.rule}] ${v.message} | ${v.snippet}`);
  }
}
console.log(`assertion-replay: ${hits} hit(s) over ${shas.length} commits`);
