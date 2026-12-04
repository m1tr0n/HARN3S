// Harness version gate and backups for `adopt` and `harness-sync --apply-project` (audit F01, F18).
// Zero dependencies; imported by scripts that copy the harness into a project.
import { copyFileSync, mkdirSync, readFileSync } from "node:fs";
import path from "node:path";

export const VERSION_FILE = "harness/global/VERSION";

/** Harness version installed in `dir` (`harness/global/VERSION`), or null when absent or malformed. */
export function readHarnessVersion(dir) {
  try {
    const v = readFileSync(path.join(dir, VERSION_FILE), "utf8").trim();
    return /^\d+\.\d+\.\d+$/.test(v) ? v : null;
  } catch {
    return null;
  }
}

/** Numeric semver comparison of `MAJOR.MINOR.PATCH`: negative, zero or positive. */
export function compareVersions(a, b) {
  const pa = String(a).split(".").map(Number), pb = String(b).split(".").map(Number);
  for (let i = 0; i < 3; i++) if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) - (pb[i] || 0);
  return 0;
}

/**
 * Reason to refuse copying the harness from `srcRoot` over `targetRoot`, or null. A newer installed
 * harness is never replaced by an older or unversioned source unless `allowDowngrade` is set.
 */
export function downgradeRefusal(srcRoot, targetRoot, { allowDowngrade = false } = {}) {
  if (allowDowngrade) return null;
  const installed = readHarnessVersion(targetRoot);
  if (!installed) return null;
  const source = readHarnessVersion(srcRoot);
  if (source && compareVersions(installed, source) <= 0) return null;
  return `downgrade from harness ${installed} (installed) to ${source ?? "an unversioned source"} refused; pass --allow-downgrade to replace it anyway`;
}

/** Backup directory for one run: `<target>/.harness-backup/<UTC timestamp>`. */
export const backupDirFor = (targetRoot, now = new Date()) =>
  path.join(targetRoot, ".harness-backup", now.toISOString().replace(/[:.]/g, "-"));

/** Copies `<targetRoot>/<rel>` into `backupDir` when its bytes differ from `next`; returns true when it did. */
export function backupIfChanged(targetRoot, rel, next, backupDir) {
  let cur;
  try { cur = readFileSync(path.join(targetRoot, rel)); } catch { return false; }
  if (Buffer.compare(cur, Buffer.isBuffer(next) ? next : Buffer.from(String(next))) === 0) return false;
  const dst = path.join(backupDir, rel);
  mkdirSync(path.dirname(dst), { recursive: true });
  copyFileSync(path.join(targetRoot, rel), dst);
  return true;
}
