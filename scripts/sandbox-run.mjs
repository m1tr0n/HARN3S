#!/usr/bin/env node
// Kernel-level OS Sandbox Execution Wrapper (Linux Landlock ABI >= 1, unprivileged).
// Enforces secret exclusion (.env*, private keys, ~/.ssh) and read-only protection
// for docs/PROTECTED.txt at syscall time (EACCES) — closing dynamic indirection paths
// ($VAR expansion, base64 | sh, external Python/Node scripts) that static shell parsing
// cannot decide safely.
//
// Usage:
//   node scripts/sandbox-run.mjs [--root <dir>] [--no-net] [--ro <dir>] [--rw <dir>] -- <cmd> [args...]
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { isSecretName, loadProtectedPaths } from "../harness/global/core.mjs";

const SYSTEM_RO_PATHS = ["/bin", "/sbin", "/usr", "/lib", "/lib64", "/lib32", "/etc", "/opt", "/snap", "/proc", "/sys", "/dev"];

const LANDLOCK_LAUNCHER_PY = `
import ctypes, json, os, sys

policy_path = sys.argv[1]
with open(policy_path, "r", encoding="utf-8") as f:
    policy = json.load(f)
try:
    os.unlink(policy_path)
except OSError:
    pass

libc = ctypes.CDLL(None, use_errno=True)
SYS_CREATE = 444
SYS_ADD_RULE = 445
SYS_RESTRICT = 446
abi = libc.syscall(SYS_CREATE, None, 0, 1)
if abi < 1:
    sys.stderr.write(f"sandbox-run: Landlock unavailable (abi={abi})\\n")
    sys.exit(126)

FS_EXECUTE = 1 << 0
FS_WRITE_FILE = 1 << 1
FS_READ_FILE = 1 << 2
FS_READ_DIR = 1 << 3
FS_REMOVE_DIR = 1 << 4
FS_REMOVE_FILE = 1 << 5
FS_MAKE_DIR = 1 << 7
FS_MAKE_REG = 1 << 8
FS_MAKE_SOCK = 1 << 9
FS_MAKE_FIFO = 1 << 10
FS_MAKE_SYM = 1 << 12
FS_REFER = 1 << 13
FS_TRUNCATE = 1 << 14

handled_fs = 0x1FFF
if abi >= 2:
    handled_fs |= FS_REFER
if abi >= 3:
    handled_fs |= FS_TRUNCATE

want_no_net = bool(policy.get("noNet"))
if want_no_net and abi < 4:
    sys.stderr.write(f"sandbox-run: --no-net requires Landlock ABI >= 4 (got abi={abi})\\n")
    sys.exit(126)

no_net = want_no_net
handled_net = 3 if no_net else 0

if no_net:
    class RulesetAttr(ctypes.Structure):
        _fields_ = [("handled_access_fs", ctypes.c_uint64), ("handled_access_net", ctypes.c_uint64)]
    attr = RulesetAttr(handled_fs, handled_net)
else:
    class RulesetAttr(ctypes.Structure):
        _fields_ = [("handled_access_fs", ctypes.c_uint64)]
    attr = RulesetAttr(handled_fs)

class PathBeneathAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]

FILE_RO = FS_READ_FILE | FS_EXECUTE
DIR_RO = FILE_RO | FS_READ_DIR
FILE_RW = FILE_RO | FS_WRITE_FILE | (FS_TRUNCATE if abi >= 3 else 0)
DIR_RW = FILE_RW | FS_READ_DIR | FS_REMOVE_DIR | FS_REMOVE_FILE | FS_MAKE_DIR | FS_MAKE_REG | FS_MAKE_SOCK | FS_MAKE_FIFO | FS_MAKE_SYM | (FS_REFER if abi >= 2 else 0)
DIR_LIST = FS_READ_DIR

O_PATH = getattr(os, "O_PATH", 0o10000000)

ruleset_fd = libc.syscall(SYS_CREATE, ctypes.byref(attr), ctypes.sizeof(attr), 0)
if ruleset_fd < 0:
    sys.stderr.write(f"sandbox-run: landlock_create_ruleset failed errno={ctypes.get_errno()}\\n")
    sys.exit(126)

def add_rule(target, is_dir_access, is_file_access, follow_links=False):
    if not follow_links and os.path.islink(target):
        return
    if not os.path.exists(target):
        return
    try:
        resolved = os.path.realpath(target) if follow_links else target
        is_dir = os.path.isdir(resolved)
        access = is_dir_access if is_dir else is_file_access
        flags = O_PATH | os.O_CLOEXEC | (0 if follow_links else getattr(os, "O_NOFOLLOW", 0))
        fd = os.open(resolved, flags)
    except OSError:
        return
    try:
        pb = PathBeneathAttr(access, fd)
        rc = libc.syscall(SYS_ADD_RULE, ruleset_fd, 1, ctypes.byref(pb), 0)
        if rc != 0:
            err = ctypes.get_errno()
            os.close(ruleset_fd)
            sys.stderr.write(f"sandbox-run: landlock_add_rule failed for {target} errno={err}\\n")
            sys.exit(126)
    finally:
        os.close(fd)

for p in policy.get("dirListOnlyPaths", []):
    add_rule(p, DIR_LIST, FILE_RO, follow_links=False)
for p in policy.get("systemRoPaths", []):
    add_rule(p, DIR_RO, FILE_RO, follow_links=True)
for p in policy.get("roPaths", []):
    add_rule(p, DIR_RO, FILE_RO, follow_links=False)
for p in policy.get("rwPaths", []):
    add_rule(p, DIR_RW, FILE_RW, follow_links=False)

# PR_SET_NO_NEW_PRIVS = 38
if libc.prctl(38, 1, 0, 0, 0) != 0:
    os.close(ruleset_fd)
    sys.stderr.write("sandbox-run: prctl PR_SET_NO_NEW_PRIVS failed\\n")
    sys.exit(126)

if libc.syscall(SYS_RESTRICT, ruleset_fd, 0) != 0:
    err = ctypes.get_errno()
    os.close(ruleset_fd)
    sys.stderr.write(f"sandbox-run: landlock_restrict_self failed errno={err}\\n")
    sys.exit(126)

os.close(ruleset_fd)
os.chdir(policy["cwd"])
cmd = policy["cmd"]
os.execvp(cmd[0], cmd)
`;

export function sandboxCapabilities() {
  if (process.platform !== "linux") {
    return { supported: false, mechanism: null, abi: 0, reason: `Landlock is Linux-only (platform=${process.platform})` };
  }
  const probe = spawnSync("python3", [
    "-c",
    "import ctypes; libc=ctypes.CDLL(None,use_errno=True); print(libc.syscall(444,None,0,1))",
  ], { encoding: "utf8", timeout: 3000 });
  if (probe.status !== 0) {
    return { supported: false, mechanism: null, abi: 0, reason: "python3 unavailable for Landlock syscall ABI" };
  }
  const abi = Number(String(probe.stdout || "").trim());
  if (!Number.isInteger(abi) || abi < 1) {
    return { supported: false, mechanism: null, abi: 0, reason: "Kernel Landlock disabled or ABI < 1" };
  }
  return { supported: true, mechanism: "linux-landlock", abi };
}

function loadProtectedEntries(root) {
  const entries = new Set([".githooks", ".git/hooks", ".git/config", ".git/info"]);
  for (const rel of loadProtectedPaths(root)) {
    const cleaned = rel.replace(/\\/g, "/").replace(/\/+$/, "");
    if (cleaned) entries.add(cleaned);
  }
  return [...entries];
}

export function buildLandlockPolicy(root, options = {}) {
  const wsRoot = path.resolve(root);
  const protectedList = loadProtectedEntries(wsRoot);
  const protectedLower = new Set(protectedList.map((p) => p.toLowerCase()));
  const protectedAncestors = new Set([""]);
  for (const rel of protectedList) {
    const parts = rel.toLowerCase().split("/");
    for (let i = 1; i < parts.length; i++) {
      protectedAncestors.add(parts.slice(0, i).join("/"));
    }
  }

  const sysRoSet = new Set(SYSTEM_RO_PATHS);
  const execDir = path.dirname(process.execPath);
  sysRoSet.add(execDir);
  try { sysRoSet.add(path.dirname(realpathSync(process.execPath))); } catch {}
  const roSet = new Set();
  for (const r of options.extraRo || []) roSet.add(path.resolve(r));

  const rwSet = new Set(["/dev/null"]);
  if (options.tmpDir) rwSet.add(path.resolve(options.tmpDir));
  for (const r of options.extraRw || []) rwSet.add(path.resolve(r));

  const dirListOnlySet = new Set();
  let secretExcludedCount = 0;

  function classifyDir(absDir, relDir) {
    dirListOnlySet.add(absDir);
    let items = [];
    try {
      items = readdirSync(absDir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of items) {
      // Never follow or grant Landlock rules via workspace symlinks (prevents symlink escape to .env / AGENTS.md / ~/.ssh)
      if (entry.isSymbolicLink()) continue;
      const rel = relDir ? `${relDir}/${entry.name}` : entry.name;
      const abs = path.join(absDir, entry.name);
      const relLow = rel.toLowerCase();

      if (isSecretName(entry.name)) {
        secretExcludedCount++;
        continue;
      }

      const isProtected = protectedLower.has(relLow);
      const isDir = entry.isDirectory();
      if (entry.name === "node_modules" && isDir) {
        roSet.add(abs);
        continue;
      }

      if (isDir) {
        if (isProtected) {
          roSet.add(abs);
        } else if (protectedAncestors.has(relLow) || entry.name === ".git") {
          classifyDir(abs, rel);
        } else {
          // Descend if any nested entry matches secret names or contains symlinks
          let mustSplitDir = false;
          try {
            const stack = [abs];
            while (stack.length && !mustSplitDir) {
              const cur = stack.pop();
              for (const child of readdirSync(cur, { withFileTypes: true })) {
                if (child.isSymbolicLink() || isSecretName(child.name)) { mustSplitDir = true; break; }
                if (child.isDirectory() && child.name !== "node_modules" && child.name !== ".git") {
                  stack.push(path.join(cur, child.name));
                }
              }
            }
          } catch {}
          if (mustSplitDir) classifyDir(abs, rel);
          else rwSet.add(abs);
        }
      } else {
        if (isProtected) roSet.add(abs);
        else rwSet.add(abs);
      }
    }
  }

  classifyDir(wsRoot, "");
  return {
    cwd: wsRoot,
    systemRoPaths: [...sysRoSet].filter((p) => existsSync(p)),
    roPaths: [...roSet].filter((p) => existsSync(p)),
    rwPaths: [...rwSet].filter((p) => p === "/dev/null" || existsSync(p)),
    dirListOnlyPaths: [...dirListOnlySet],
    noNet: Boolean(options.noNet),
    protectedCount: protectedList.length,
    secretExcludedCount,
  };
}

export function runInSandbox(cmdArgs, options = {}) {
  if (!Array.isArray(cmdArgs) || cmdArgs.length === 0) {
    return { status: 2, stdout: "", stderr: "sandbox-run: command arguments required\n", sandboxed: false };
  }
  const root = path.resolve(options.root || process.cwd());
  const caps = sandboxCapabilities();
  if (!caps.supported) {
    if (!options.allowUnsandboxed) {
      return { status: 126, stdout: "", stderr: `sandbox-run: ${caps.reason}\n`, sandboxed: false };
    }
    const direct = spawnSync(cmdArgs[0], cmdArgs.slice(1), { cwd: root, encoding: "utf8", stdio: options.stdio ?? "pipe" });
    return { status: direct.status ?? 1, stdout: direct.stdout ?? "", stderr: direct.stderr ?? "", sandboxed: false };
  }
  if (options.noNet && caps.abi < 4) {
    return {
      status: 126,
      stdout: "",
      stderr: `sandbox-run: --no-net requires Landlock ABI >= 4 (got abi=${caps.abi})\n`,
      sandboxed: false,
    };
  }

  const sandboxTmp = mkdtempSync(path.join(os.tmpdir(), "harness-sandbox-"));
  const policyFile = path.join(sandboxTmp, ".policy.json");
  try {
    const policy = buildLandlockPolicy(root, {
      extraRo: options.extraRo,
      extraRw: options.extraRw,
      noNet: options.noNet,
      tmpDir: sandboxTmp,
    });
    writeFileSync(policyFile, JSON.stringify({ ...policy, cmd: cmdArgs }), "utf8");
    const res = spawnSync("python3", ["-c", LANDLOCK_LAUNCHER_PY, policyFile], {
      cwd: root,
      encoding: "utf8",
      stdio: options.stdio ?? "pipe",
      timeout: options.timeout ?? 60_000,
      env: {
        ...process.env,
        TMPDIR: sandboxTmp,
        TEMP: sandboxTmp,
        TMP: sandboxTmp,
      },
    });
    return {
      status: res.status ?? 1,
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
      sandboxed: true,
      abi: caps.abi,
    };
  } finally {
    rmSync(sandboxTmp, { recursive: true, force: true });
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const args = process.argv.slice(2);
  let root = process.cwd();
  let noNet = false;
  let allowUnsandboxed = false;
  let checkOnly = false;
  const extraRo = [];
  const extraRw = [];
  const cmd = [];

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") { cmd.push(...args.slice(i + 1)); break; }
    if (a === "--check") { checkOnly = true; continue; }
    if (a === "--no-net") { noNet = true; continue; }
    if (a === "--allow-unsandboxed") { allowUnsandboxed = true; continue; }
    if (a === "--root" || a === "--ro" || a === "--rw") {
      if (i + 1 >= args.length) {
        console.error(`sandbox-run: missing value for ${a}`);
        process.exit(2);
      }
      const val = args[++i];
      if (a === "--root") root = path.resolve(val);
      else if (a === "--ro") extraRo.push(val);
      else extraRw.push(val);
      continue;
    }
    cmd.push(...args.slice(i));
    break;
  }

  if (checkOnly) {
    console.log(JSON.stringify(sandboxCapabilities(), null, 2));
    process.exit(0);
  }
  if (cmd.length === 0) {
    console.error("Usage: node scripts/sandbox-run.mjs [--check] [--root <dir>] [--no-net] [--ro <dir>] [--rw <dir>] -- <cmd> [args...]");
    process.exit(2);
  }
  const r = runInSandbox(cmd, { root, noNet, extraRo, extraRw, allowUnsandboxed, stdio: "inherit" });
  process.exit(r.status);
}
