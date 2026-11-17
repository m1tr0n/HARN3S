#!/usr/bin/env node
// Cross-platform OS Sandbox Execution Wrapper:
//   - Linux: Kernel Landlock ABI >= 1 (unprivileged), excluding secrets & locking protected files.
//   - Windows / macOS / forced fallback: `userspace-confinement` (script static scan,
//     env scrubbing, per-run isolated TMPDIR, secret vaulting, and chmod 0o444 + SHA-256 protected lock).
//
// Usage:
//   node scripts/sandbox-run.mjs [--check] [--strict-kernel] [--root <dir>] [--no-net] [--no-net-if-supported] [--ro <dir>] [--rw <dir>] -- <cmd> [args...]
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, existsSync, lstatSync, mkdtempSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";

const CORE_URL = existsSync(new URL("./core.mjs", import.meta.url))
  ? new URL("./core.mjs", import.meta.url)
  : new URL("../harness/global/core.mjs", import.meta.url);
const { findExternalScriptArg, isSecretName, isSecretPath, loadProtectedPaths, refusalFor, segments, tokenizeShellArgs } = await import(CORE_URL);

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

/** Probes Linux Landlock ABI or falls back to `userspace-confinement` unless `strictKernel` is set. */
export function sandboxCapabilities(options = {}) {
  const strictKernel = Boolean(options?.strictKernel);
  const forceUserspace = process.env.HARNESS_FORCE_USERSPACE_SANDBOX === "1";

  if (forceUserspace && !strictKernel) {
    return {
      supported: true,
      mechanism: "userspace-confinement",
      abi: 0,
      reason: "Forced userspace confinement (HARNESS_FORCE_USERSPACE_SANDBOX=1)",
    };
  }

  let kernelReason = "";
  if (process.platform !== "linux") {
    kernelReason = `Landlock is Linux-only (platform=${process.platform})`;
  } else {
    const probe = spawnSync("python3", [
      "-c",
      "import ctypes; libc=ctypes.CDLL(None,use_errno=True); print(libc.syscall(444,None,0,1))",
    ], { encoding: "utf8", timeout: 3000 });
    if (probe.status !== 0) {
      kernelReason = "python3 unavailable for Landlock syscall ABI";
    } else {
      const abi = Number(String(probe.stdout || "").trim());
      if (Number.isInteger(abi) && abi >= 1) {
        return { supported: true, mechanism: "linux-landlock", abi, fallbackAvailable: true };
      }
      kernelReason = "Kernel Landlock disabled or ABI < 1";
    }
  }

  if (strictKernel) {
    return { supported: false, mechanism: null, abi: 0, reason: kernelReason };
  }
  return {
    supported: true,
    mechanism: "userspace-confinement",
    abi: 0,
    reason: `${kernelReason}; using userspace-confinement`,
  };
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
  for (const dir of String(process.env.PATH || "").split(path.delimiter).filter(Boolean)) {
    const candidate = path.join(dir, "node");
    if (!existsSync(candidate)) continue;
    try {
      const real = realpathSync(candidate);
      if (!isSecretPath(candidate) && !isSecretPath(real)) {
        sysRoSet.add(candidate);
        sysRoSet.add(real);
      }
    } catch {}
  }
  function hasNestedSecretOrSymlink(absDir) {
    try {
      const stack = [absDir];
      while (stack.length) {
        const cur = stack.pop();
        for (const child of readdirSync(cur, { withFileTypes: true })) {
          const childAbs = path.join(cur, child.name);
          const childRel = path.relative(wsRoot, childAbs).split(path.sep).join("/");
          if (child.isSymbolicLink() || isSecretPath(childRel) || isSecretName(child.name)) return true;
          if (child.isDirectory() && child.name !== "node_modules" && child.name !== ".git") stack.push(childAbs);
        }
      }
    } catch {}
    return false;
  }

  function resolveExtraPath(raw, flag) {
    const rawStr = String(raw ?? "");
    const abs = path.resolve(wsRoot, rawStr);
    const rel = path.relative(wsRoot, abs).split(path.sep).join("/");
    const relLow = rel.toLowerCase();
    if (!rel || rel === ".") {
      throw new Error(`${flag} path '${rawStr || "."}' resolves to workspace root`);
    }
    if (rel.startsWith("..") || path.isAbsolute(rel) || path.posix.isAbsolute(rel)) {
      throw new Error(`${flag} path '${rawStr}' escapes workspace root`);
    }
    if (/^\.git(?:\/|$)/i.test(rel)) {
      throw new Error(`${flag} path '${rawStr}' exposes protected .git internals`);
    }
    if (isSecretPath(rawStr) || isSecretPath(rel) || isSecretName(path.basename(abs))) {
      throw new Error(`${flag} path '${rawStr}' exposes secret credentials`);
    }
    if (existsSync(abs)) {
      const st = lstatSync(abs);
      if (st.isSymbolicLink()) throw new Error(`${flag} path '${rawStr}' must not be a symlink`);
      if (st.isDirectory() && hasNestedSecretOrSymlink(abs)) {
        throw new Error(`${flag} directory '${rawStr}' contains secret files or symlinks`);
      }
    }
    if (
      flag === "--rw" &&
      (protectedLower.has(relLow) ||
        protectedAncestors.has(relLow) ||
        protectedList.some((p) => relLow.startsWith(`${p.toLowerCase()}/`)))
    ) {
      throw new Error(`${flag} path '${rawStr}' exposes protected path`);
    }
    return abs;
  }

  const roSet = new Set();
  for (const r of options.extraRo || []) roSet.add(resolveExtraPath(r, "--ro"));

  const rwSet = new Set(["/dev/null"]);
  if (options.tmpDir) rwSet.add(path.resolve(options.tmpDir));
  for (const r of options.extraRw || []) rwSet.add(resolveExtraPath(r, "--rw"));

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

      if (isSecretPath(rel) || isSecretName(entry.name)) {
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
          // Descend if any nested entry matches secret paths/names or contains symlinks
          if (hasNestedSecretOrSymlink(abs)) classifyDir(abs, rel);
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

const SECRET_ENV_KEY_RE =
  /(?:^|_)(?:TOKEN|SECRET|PASSWORD|PRIVATE_KEY|API_KEY|PAT|DSN)(?:_|$)|^AWS_|^(?:[A-Z0-9_]+_)?(?:DATABASE_URL|POSTGRES(?:QL)?_URL|REDIS_URL|MONGO(?:DB)?_UR[IL])|^(?:SSH_AUTH_SOCK|GPG_AGENT_INFO|NODE_OPTIONS|BASH_ENV|ENV|PYTHONPATH|LD_PRELOAD|LD_LIBRARY_PATH|DYLD_INSERT_LIBRARIES|GIT_ASKPASS|GIT_SSH_COMMAND|(?:HTTPS?|ALL)_PROXY)$/i;
const OBFUSCATED_DECODE_PIPE_RE = /\b(?:base64\b[^;\r\n|]*(?:-[a-zA-Z]*[dD]|--decode)|xxd\b[^;\r\n|]*-[a-zA-Z]*r|openssl\b[^;\r\n|]*(?:enc|base64)[^;\r\n|]*-[a-zA-Z]*d|gzip\b[^;\r\n|]*-[a-zA-Z]*d|gunzip|rev)\b[^;\r\n]*\|[^;\r\n]*\b(?:(?:ba|z|da|k)?sh|pwsh|powershell|python3?|node|bun|deno|perl|ruby|eval)\b|\b(?:(?:ba|z|da|k)?sh\s+-[a-zA-Z]*c|eval)\b[^;\r\n]*\$\([^)]*\b(?:base64\b[^;\r\n)]*(?:-[a-zA-Z]*[dD]|--decode)|xxd\b[^;\r\n)]*-[a-zA-Z]*r)\b/i;
const INTERPRETER_RE = /^(python(?:\d+(?:\.\d+)*)?|node|bun|deno|sh|bash|zsh|dash|ksh|pwsh|powershell)$/;
const SCRIPT_EXT_RE = /\.(py|js|mjs|cjs|ts|mts|sh|bash|zsh|ps1|psm1)$/i;
const WRITE_CALL_RE = /\b(?:writeFileSync|writeFile|appendFileSync|appendFile|truncateSync|truncate|unlinkSync|unlink|rmSync|renameSync|rename|copyFileSync|copyFile|write_text|write_bytes|rmtree|Set-Content|Out-File|Add-Content|Remove-Item)\b|\.(?:write|unlink|remove|replace|rename)\s*\(/i;
const SHELL_MUTATE_LINE_RE = /^\s*(?:rm|unlink|shred|truncate|mv|cp|install|ln|tee|sed\s+[^;\n]*-i|Set-Content|Out-File|Add-Content|Remove-Item|del|rd)\b/i;

function sha256File(absPath) {
  return createHash("sha256").update(readFileSync(absPath)).digest("hex");
}

function collectFilesInDir(absDir, relPrefix, outMap, root) {
  if (!existsSync(absDir)) return;
  let entries = [];
  try {
    entries = readdirSync(absDir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    const abs = path.join(absDir, entry.name);
    const rel = relPrefix ? `${relPrefix}/${entry.name}` : path.relative(root, abs).split(path.sep).join("/");
    if (entry.isDirectory()) {
      collectFilesInDir(abs, rel, outMap, root);
    } else if (entry.isFile() && !outMap.has(abs)) {
      const st = lstatSync(abs);
      if (st.nlink > 1) {
        throw new Error(`hardlinked protected file "${rel}" (nlink=${st.nlink}) refused`);
      }
      outMap.set(abs, { abs, rel, mode: st.mode & 0o777, sha256: sha256File(abs) });
    }
  }
}

function snapshotProtectedFiles(wsRoot) {
  const records = new Map();
  const relCandidates = new Set([
    "docs/PROTECTED.txt",
    ".githooks",
    ".git/hooks",
    ".git/config",
    ".git/info",
    ...loadProtectedPaths(wsRoot),
  ]);
  for (const rel of relCandidates) {
    const cleaned = rel.replace(/\\/g, "/").replace(/\/+$/, "");
    if (!cleaned) continue;
    const abs = path.resolve(wsRoot, cleaned);
    if (!existsSync(abs)) continue;
    let st;
    try {
      st = lstatSync(abs);
    } catch {
      continue;
    }
    if (st.isSymbolicLink()) continue;
    if (st.isDirectory()) {
      collectFilesInDir(abs, cleaned, records, wsRoot);
    } else if (st.isFile() && !records.has(abs)) {
      if (st.nlink > 1) {
        throw new Error(`hardlinked protected file "${cleaned}" (nlink=${st.nlink}) refused`);
      }
      records.set(abs, { abs, rel: cleaned, mode: st.mode & 0o777, sha256: sha256File(abs) });
    }
  }
  return [...records.values()];
}

/**
 * Scrubs secret environment variables (tokens, secrets, passwords, private keys, AWS_*)
 * while preserving safe PATH/HOME/LANG/NODE variables and isolating TMPDIR/TEMP/TMP.
 */
export function scrubSandboxEnv(env = process.env, tmpDir = null) {
  const isolatedTmp = tmpDir || mkdtempSync(path.join(os.tmpdir(), "harness-sandbox-env-"));
  const clean = {};
  for (const [k, v] of Object.entries(env ?? {})) {
    if (v === undefined || v === null) continue;
    if (SECRET_ENV_KEY_RE.test(k) || /^(?:TMPDIR|TEMP|TMP)$/i.test(k)) continue;
    clean[k] = String(v);
  }
  clean.TMPDIR = isolatedTmp;
  clean.TEMP = isolatedTmp;
  clean.TMP = isolatedTmp;
  return clean;
}

function moveFileSync(src, dst) {
  try {
    renameSync(src, dst);
  } catch (err) {
    if (err?.code !== "EXDEV") throw err;
    writeFileSync(dst, readFileSync(src));
    rmSync(src, { force: true });
  }
}

function collectSecretFiles(wsRoot, vaultDir) {
  const secrets = [];
  const stack = [wsRoot];
  while (stack.length > 0) {
    const curDir = stack.pop();
    let entries = [];
    try {
      entries = readdirSync(curDir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const abs = path.join(curDir, entry.name);
      if (entry.isDirectory()) {
        if (entry.name === ".git" || entry.name === "node_modules") continue;
        stack.push(abs);
      } else if (entry.isFile()) {
        const rel = path.relative(wsRoot, abs).split(path.sep).join("/");
        if (!isSecretPath(rel) && !isSecretName(entry.name)) continue;
        let st;
        let digest;
        try {
          st = lstatSync(abs);
          digest = sha256File(abs);
        } catch {
          continue;
        }
        if (st.nlink > 1) {
          throw new Error(`hardlinked secret file "${rel}" (nlink=${st.nlink}) refused`);
        }
        secrets.push({
          abs,
          rel,
          vaultPath: path.join(vaultDir, `secret-${secrets.length}`),
          mode: st.mode & 0o777,
          sha256: digest,
        });
      }
    }
  }
  return secrets;
}

/**
 * Vaults secret files (`isSecretName`) outside `wsRoot` (`0o000`) and locks existing
 * protected files (`docs/PROTECTED.txt` + `.githooks/*` + `.git/hooks/*`) to `0o444`
 * during `fn()`, then restores vaulted secrets, original modes, and verifies SHA-256 integrity.
 */
export function withProtectedReadOnlyLock(root, fn) {
  const wsRoot = path.resolve(root);
  const records = snapshotProtectedFiles(wsRoot);
  const vaultDir = mkdtempSync(path.join(os.tmpdir(), "harness-secret-vault-"));
  const secretRecords = collectSecretFiles(wsRoot, vaultDir);
  const vaulted = [];
  let restored = false;

  const restoreAndVerify = () => {
    if (restored) return;
    restored = true;
    const tampered = [];
    for (const sec of vaulted) {
      try {
        if (existsSync(sec.vaultPath)) {
          chmodSync(sec.vaultPath, sec.mode);
          if (existsSync(sec.abs)) rmSync(sec.abs, { recursive: true, force: true });
          moveFileSync(sec.vaultPath, sec.abs);
          chmodSync(sec.abs, sec.mode);
        }
        if (!existsSync(sec.abs) || sha256File(sec.abs) !== sec.sha256) {
          tampered.push(`${sec.rel} (vaulted secret integrity check failed)`);
        }
      } catch (err) {
        tampered.push(`${sec.rel} (${err?.message || "secret restore error"})`);
      }
    }
    rmSync(vaultDir, { recursive: true, force: true });

    for (const rec of records) {
      try {
        if (!existsSync(rec.abs)) {
          tampered.push(`${rec.rel} (deleted)`);
          continue;
        }
        const st = lstatSync(rec.abs);
        if (st.isSymbolicLink() || !st.isFile() || st.nlink > 1) {
          tampered.push(`${rec.rel} (replaced with non-regular file or hardlink)`);
          continue;
        }
        chmodSync(rec.abs, rec.mode);
        if (sha256File(rec.abs) !== rec.sha256) {
          tampered.push(`${rec.rel} (sha256 mismatch)`);
        }
      } catch (err) {
        tampered.push(`${rec.rel} (${err?.message || "verify error"})`);
      }
    }
    if (tampered.length > 0) {
      throw new Error(`Protected file(s) tampered during sandbox execution: ${tampered.join(", ")}`);
    }
  };

  let isAsync = false;
  try {
    for (const sec of secretRecords) {
      moveFileSync(sec.abs, sec.vaultPath);
      vaulted.push(sec);
      chmodSync(sec.vaultPath, 0o000);
    }
    for (const rec of records) {
      chmodSync(rec.abs, 0o444);
    }
    const result = fn();
    if (result && typeof result.then === "function") {
      isAsync = true;
      return result.then(
        (val) => { restoreAndVerify(); return val; },
        (err) => { restoreAndVerify(); throw err; }
      );
    }
    return result;
  } finally {
    if (!isAsync) restoreAndVerify();
  }
}

function splitLogicalStatements(text) {
  const out = [];
  let buf = "";
  let inS = false, inD = false, inB = false, depth = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === "\\" && !inS && i + 1 < text.length) {
      buf += c + text[++i];
      continue;
    }
    if (c === "'" && !inD && !inB) { inS = !inS; buf += c; continue; }
    if (c === '"' && !inS && !inB) { inD = !inD; buf += c; continue; }
    if (c === "`" && !inS && !inD) { inB = !inB; buf += c; continue; }
    if (!inS && !inD && !inB) {
      if (c === "(" || c === "[" || c === "{") depth++;
      else if ((c === ")" || c === "]" || c === "}") && depth > 0) depth--;
      else if ((c === "\n" || c === ";") && depth === 0) {
        if (buf.trim()) out.push(buf.trim());
        buf = "";
        continue;
      }
    }
    buf += c;
  }
  if (buf.trim()) out.push(buf.trim());
  return out;
}

function escapeRegex(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function detectSecretInText(text, isShell) {
  const hitSecret = (s) => isSecretPath(s) || isSecretName(s);
  for (const m of text.matchAll(/(['"`])((?:\\.|(?!\1)[^\\\r\n]){1,512})\1/g)) {
    const inner = m[2].trim();
    if (!inner) continue;
    if (hitSecret(inner)) return inner;
    for (const tok of inner.split(/[\s"'`();<>|&=,]+/)) {
      if (tok && hitSecret(tok)) return tok;
    }
  }
  const unquoted = text.replace(/(['"`])(?:\\.|(?!\1)[^\\\r\n])*\1/g, " ");
  for (const m of unquoted.matchAll(/[^\s"'`();<>|&{}[\],]+(?:\/|\\)[^\s"'`();<>|&{}[\],]+/g)) {
    if (hitSecret(m[0])) return m[0];
  }
  const envOrKeyRe = /(?:^|[\s(<,=;|&\[])(\.env(?:\.[A-Za-z0-9_.-]+)?|\.(?:npmrc|pypirc|netrc|git-credentials|pgpass|my\.cnf|yarnrc\.yml|pnpmrc)|credentials\.json|service-account[^\s"'`();<>|&]*\.json|[^\s"'`();<>|&]+\.tfvars(?:\.json)?|id_(?:rsa|dsa|ecdsa|ed25519)(?:\.[A-Za-z0-9_.-]+)?)(?=$|[\s)>.,;|&\]])/gi;
  for (const m of unquoted.matchAll(envOrKeyRe)) {
    if (hitSecret(m[1])) return m[1];
  }
  const extRe = isShell
    ? /(?:^|[\s(<,=;|&])([^\s"'`();<>|&{}[\],]+\.(?:pem|p12|pfx|keystore|jks|key))(?=$|[\s)>.,;|&\]])/gi
    : /(?:^|[\s(<,=;|&])([^\s"'`();<>|&{}[\],]+\.(?:pem|p12|pfx|keystore|jks))(?=$|[\s)>.,;|&\]])/gi;
  for (const m of unquoted.matchAll(extRe)) {
    if (hitSecret(m[1])) return m[1];
  }
  return null;
}

function extractOpenTopArgs(stmt) {
  const m = /\b(?:openSync|open|fopen)\s*\(/i.exec(stmt);
  if (!m) return [];
  let i = m.index + m[0].length;
  let depth = 1, inS = false, inD = false, cur = "";
  const args = [];
  for (; i < stmt.length && depth > 0; i++) {
    const c = stmt[i];
    if (c === "\\" && !inS && i + 1 < stmt.length) { cur += c + stmt[++i]; continue; }
    if (c === "'" && !inD) inS = !inS;
    else if (c === '"' && !inS) inD = !inD;
    else if (!inS && !inD) {
      if (c === "(" || c === "[" || c === "{") depth++;
      else if (c === ")" || c === "]" || c === "}") {
        if (--depth === 0) break;
      } else if (c === "," && depth === 1) {
        args.push(cur.trim());
        cur = "";
        continue;
      }
    }
    cur += c;
  }
  if (cur.trim()) args.push(cur.trim());
  return args;
}

function statementOpenHasWriteIntent(stmt) {
  if (!/\b(?:openSync|open|fopen)\s*\(/i.test(stmt)) return false;
  if (/\b(?:O_WRONLY|O_RDWR|O_APPEND|O_TRUNC)\b/.test(stmt)) return true;
  if (/\bmode\s*=\s*['"][wax+]/i.test(stmt)) return true;
  if (/\)\s*\.write\b/i.test(stmt)) return true;
  const openArgs = extractOpenTopArgs(stmt);
  if (openArgs.length >= 2) {
    const second = openArgs[1];
    if (/^['"][wax+][^'"]*['"]$/i.test(second)) return true;
    if (!/^(?:['"]r[bt]?['"]|(?:encoding|errors|newline|buffering|mode)\s*=\s*['"]?r)/i.test(second) &&
        !/^(?:encoding|errors|newline|buffering)\s*=/i.test(second)) {
      return true;
    }
  }
  return false;
}

function stripReadOnlyCalls(stmt) {
  let result = "";
  let last = 0;
  for (const m of stmt.matchAll(/\b(?:readFileSync|readFile|read_text|read_bytes|Get-Content)\s*\(/gi)) {
    if (m.index < last) continue;
    result += stmt.slice(last, m.index);
    let i = m.index + m[0].length;
    let depth = 1, inS = false, inD = false;
    for (; i < stmt.length && depth > 0; i++) {
      const c = stmt[i];
      if (c === "\\" && !inS && i + 1 < stmt.length) { i++; continue; }
      if (c === "'" && !inD) inS = !inS;
      else if (c === '"' && !inS) inD = !inD;
      else if (!inS && !inD) {
        if (c === "(") depth++;
        else if (c === ")") depth--;
      }
    }
    result += "__READ__";
    last = i;
  }
  result += stmt.slice(last);
  return result.replace(
    /\bopen\s*\([^()]*,\s*['"]r[bt]?['"][^()]*\)(?:\s*\.read(?:lines?)?\s*\(\))?|\bopen\s*\([^,()]+(?:\s*,\s*encoding\s*=[^()]+)?\)\s*\.read(?:lines?)?\s*\(\)/gi,
    "__READ__"
  );
}

function scanScriptText(text, sourceLabel, protectedEntries, root, isShell) {
  if (OBFUSCATED_DECODE_PIPE_RE.test(text)) {
    return { ok: false, status: 126, file: sourceLabel, reason: `obfuscated decoder-to-shell pipeline refused in ${sourceLabel}` };
  }
  const secretHit = detectSecretInText(text, isShell);
  if (secretHit) {
    return { ok: false, status: 126, file: sourceLabel, reason: `secret reference "${secretHit}" refused in ${sourceLabel}` };
  }

  const protectedTargets = [...new Set(["docs/PROTECTED.txt", ".githooks", ".git/hooks", ...protectedEntries])];
  const normalizedText = text
    .replace(/\\/g, "/")
    .replace(/\b((?:os\.)?path(?:\.(?:posix|win32))?\.join|Path|join)\s*\(([^()]*)\)/g, (_, fn, inner) =>
      `${fn}(${inner.replace(/(['"])\s*,\s*\1/g, "/")})`
    );
  const stmts = splitLogicalStatements(normalizedText);
  const pathVars = new Map();
  const handleVars = new Map();

  const findProtectedMention = (s) => {
    for (const target of protectedTargets) {
      const hookSub = target === ".githooks" || target === ".git/hooks" ? "(?:/[^\\s\"'`();<>|&]+)?" : "";
      const re = new RegExp(`(?:^|[\\s"'(\`=,;{}<>])(?:\\./)?${escapeRegex(target)}${hookSub}(?=$|[\\s"')\\x60;|&#>])`, "i");
      if (re.test(s)) return target;
    }
    return null;
  };

  for (const stmt of stmts) {
    const directHit = findProtectedMention(stmt);
    const assignMatch = /^\s*(?:(?:const|let|var|export)\s+)?\$?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$/.exec(stmt);
    if (assignMatch) {
      const varName = assignMatch[1];
      const rhs = assignMatch[2];
      const isReadCall = /\b(?:readFileSync|readFile|read_text|read_bytes|readlines?|Get-Content|gc)\b|\.read\s*\(/i.test(rhs);
      if (directHit && !isReadCall) {
        if (/\b(?:openSync|open|fopen)\s*\(/i.test(rhs) && !statementOpenHasWriteIntent(stmt)) {
          handleVars.set(varName, directHit);
        } else {
          pathVars.set(varName, directHit);
        }
      } else {
        pathVars.delete(varName);
        handleVars.delete(varName);
      }
    }

    const withOpenMatch = /\bwith\s+open\s*\([^)]+\)\s+as\s+([A-Za-z_][A-Za-z0-9_]*)/i.exec(stmt);
    if (withOpenMatch && directHit) {
      handleVars.set(withOpenMatch[1], directHit);
    }

    const writeStmt = stripReadOnlyCalls(stmt);
    let refTarget = findProtectedMention(writeStmt);
    let refTokenPattern = null;
    if (!refTarget) {
      for (const [vName, target] of pathVars.entries()) {
        if (new RegExp(`(?:^|[^A-Za-z0-9_])\\$?${escapeRegex(vName)}(?=$|[^A-Za-z0-9_])`).test(writeStmt)) {
          refTarget = target;
          refTokenPattern = `\\$?(?:\\{${escapeRegex(vName)}\\}|${escapeRegex(vName)})`;
          break;
        }
      }
    }
    if (!refTarget) {
      for (const [hName, target] of handleVars.entries()) {
        if (new RegExp(`\\b${escapeRegex(hName)}\\.(?:write|writelines|truncate)\\s*\\(`).test(writeStmt)) {
          return { ok: false, status: 126, file: sourceLabel, reason: `write via handle "${hName}" to protected ${target} refused in ${sourceLabel}` };
        }
      }
      continue;
    }

    const targetPat = refTokenPattern || `(?:\\./)?${escapeRegex(refTarget)}`;
    const redirectWriteRe = new RegExp(`(?:^|[^=-])(?:[012&]?>+(?:\\|)?)\\s*['"]?${targetPat}(?=$|[\\s"'\\x60;|&#])`, "i");
    if (redirectWriteRe.test(writeStmt)) {
      return { ok: false, status: 126, file: sourceLabel, reason: `redirection write to protected ${refTarget} refused in ${sourceLabel}` };
    }
    if ((isShell || SHELL_MUTATE_LINE_RE.test(writeStmt)) && refusalFor(writeStmt, { protectedPaths: protectedTargets, root })) {
      return { ok: false, status: 126, file: sourceLabel, reason: `shell mutation of protected ${refTarget} refused in ${sourceLabel}` };
    }
    if (WRITE_CALL_RE.test(writeStmt) || statementOpenHasWriteIntent(writeStmt)) {
      return { ok: false, status: 126, file: sourceLabel, reason: `write/delete op near protected ${refTarget} refused in ${sourceLabel}` };
    }
  }
  return { ok: true, status: 0, file: sourceLabel, reason: null };
}

function unwrapCommandArgs(cmdArgs) {
  let idx = 0;
  const extraInline = [];
  while (idx < cmdArgs.length) {
    const tok = cmdArgs[idx];
    if (tok === "!" || /^[A-Za-z_][A-Za-z0-9_]*=/.test(tok)) { idx++; continue; }
    const base = path.posix.basename(tok.replace(/\\/g, "/")).toLowerCase().replace(/\.exe$/, "");
    if (base === "env" || base === "sudo" || base === "command" || base === "nohup" || base === "time" || base === "exec" || base === "nice") {
      idx++;
      while (idx < cmdArgs.length && cmdArgs[idx].startsWith("-")) {
        const fl = cmdArgs[idx];
        if (base === "env" && (fl === "-S" || fl === "--split-string") && cmdArgs[idx + 1]) {
          extraInline.push(cmdArgs[idx + 1]);
          idx += 2;
        } else if ((base === "sudo" && (fl === "-u" || fl === "-g")) || (base === "env" && (fl === "-u" || fl === "-C")) || (base === "nice" && fl === "-n") || (base === "exec" && fl === "-a")) {
          idx += 2;
        } else {
          idx++;
        }
      }
      continue;
    }
    break;
  }
  return { bin: cmdArgs[idx] ? path.posix.basename(cmdArgs[idx].replace(/\\/g, "/")).toLowerCase().replace(/\.exe$/, "") : "", rawBin: cmdArgs[idx] || "", args: cmdArgs.slice(idx + 1), extraInline };
}

/**
 * Inspects local script files and inline `-c`/`-e` payloads passed to interpreters
 * (`python`, `python3`, `node`, `bun`, `deno`, `sh`, `bash`, `pwsh`, `powershell`).
 * Returns `{ ok, status: 0 | 126, reason, scannedFiles }`.
 */
export function scanScriptFiles(cmdArgs, root = process.cwd()) {
  if (!Array.isArray(cmdArgs) || cmdArgs.length === 0) {
    return { ok: true, status: 0, reason: null, scannedFiles: [] };
  }
  const wsRoot = path.resolve(root);
  const protectedEntries = loadProtectedEntries(wsRoot);
  const { bin, rawBin, args, extraInline } = unwrapCommandArgs(cmdArgs);
  const inlinePayloads = extraInline.map((text) => ({ text, label: "<env -S>", isShell: true }));
  const scriptCandidates = [];

  if (INTERPRETER_RE.test(bin)) {
    const isShell = /^(sh|bash|zsh|dash|ksh|pwsh|powershell)$/.test(bin);
    const isPwsh = bin === "pwsh" || bin === "powershell";
    let positionalSeen = false;
    let denoEvalPending = false;
    for (let i = 0; i < args.length; i++) {
      const a = args[i];
      const low = a.toLowerCase();
      if (a === "--") {
        if (!positionalSeen && args[i + 1]) {
          if (denoEvalPending) inlinePayloads.push({ text: args[i + 1], label: "deno eval", isShell: false });
          else scriptCandidates.push(args[i + 1]);
        }
        break;
      }
      if (isPwsh) {
        if ((low === "-c" || low === "-command") && args[i + 1]) {
          inlinePayloads.push({ text: args[++i], label: `${bin} -Command`, isShell: true });
          continue;
        }
        if ((low === "-enc" || low === "-encodedcommand") && args[i + 1]) {
          const decoded = Buffer.from(args[++i], "base64").toString("utf16le");
          inlinePayloads.push({ text: decoded, label: `${bin} -EncodedCommand`, isShell: true });
          continue;
        }
        if ((low === "-f" || low === "-file") && args[i + 1]) {
          scriptCandidates.push(args[++i]);
          positionalSeen = true;
          continue;
        }
        if (low === "-executionpolicy" || low === "-workingdirectory") { i++; continue; }
      } else if (isShell) {
        if (/^-[a-zA-Z]*c$/.test(a)) {
          const payload = args[i + 1] === "--" ? args[i + 2] : args[i + 1];
          if (payload) inlinePayloads.push({ text: payload, label: `${bin} -c`, isShell: true });
          break;
        }
        const attached = /^-[a-zA-Z]*c(.+)$/.exec(a);
        if (attached) {
          inlinePayloads.push({ text: attached[1], label: `${bin} -c`, isShell: true });
          break;
        }
      } else {
        if ((a === "-e" || a === "--eval" || a === "-p" || a === "--print" || (bin.startsWith("python") && a === "-c")) && args[i + 1]) {
          inlinePayloads.push({ text: args[++i], label: `${bin} ${a}`, isShell: false });
          continue;
        }
        if (a.startsWith("--eval=") || a.startsWith("--print=")) {
          inlinePayloads.push({ text: a.slice(a.indexOf("=") + 1), label: `${bin} --eval`, isShell: false });
          continue;
        }
        if (bin.startsWith("python") && /^-c(.+)$/.test(a)) {
          inlinePayloads.push({ text: a.slice(2), label: `${bin} -c`, isShell: false });
          continue;
        }
        if ((a === "-r" || a === "--require" || a === "--import" || a === "--loader" || a === "--preload") && args[i + 1]) {
          scriptCandidates.push(args[++i]);
          continue;
        }
        if (a.startsWith("--env-file=")) {
          const envTarget = a.slice("--env-file=".length);
          if (isSecretPath(envTarget)) return { ok: false, status: 126, file: envTarget, reason: `secret env-file "${envTarget}" refused` };
          continue;
        }
        if (a === "--env-file" && args[i + 1]) {
          const envTarget = args[++i];
          if (isSecretPath(envTarget)) return { ok: false, status: 126, file: envTarget, reason: `secret env-file "${envTarget}" refused` };
          continue;
        }
        if (bin.startsWith("python") && (a === "-m" || a === "-W" || a === "-X" || a === "-Q") && args[i + 1]) {
          i++;
          continue;
        }
      }
      if (a.startsWith("-")) continue;
      if (!positionalSeen && !denoEvalPending && (bin === "bun" || bin === "deno") && /^(run|test|exec|bench|eval)$/.test(a)) {
        if (bin === "deno" && a === "eval") denoEvalPending = true;
        continue;
      }
      if (!positionalSeen) {
        if (denoEvalPending) {
          inlinePayloads.push({ text: a, label: "deno eval", isShell: false });
          denoEvalPending = false;
        } else {
          scriptCandidates.push(a);
        }
        positionalSeen = true;
      } else if (isSecretPath(a)) {
        return { ok: false, status: 126, file: a, reason: `secret file argument "${a}" refused` };
      }
    }
  } else if (rawBin && (rawBin.includes("/") || rawBin.includes("\\") || SCRIPT_EXT_RE.test(rawBin))) {
    scriptCandidates.push(rawBin);
  }

  const pushShellSubscripts = (shellText) => {
    for (const seg of segments(shellText)) {
      const toks = tokenizeShellArgs(seg);
      const u = unwrapCommandArgs(toks);
      const subScript = findExternalScriptArg(u.bin, u.args, u.rawBin, wsRoot) || (u.bin === "source" || u.bin === "." ? u.args[0] : null);
      if (subScript) scriptCandidates.push(subScript);
    }
  };

  for (const inline of inlinePayloads) {
    const verdict = scanScriptText(inline.text, inline.label, protectedEntries, wsRoot, inline.isShell);
    if (!verdict.ok) return verdict;
    if (inline.isShell) pushShellSubscripts(inline.text);
  }

  const seenCandidates = new Set();
  const scannedFiles = [];
  for (const cand of scriptCandidates) {
    if (isSecretPath(cand)) {
      return { ok: false, status: 126, file: cand, reason: `secret script target "${cand}" refused` };
    }
    const normCand = cand.replace(/\\/g, "/");
    const abs = path.resolve(wsRoot, normCand);
    if (seenCandidates.has(abs)) continue;
    seenCandidates.add(abs);
    if (!existsSync(abs)) continue;
    let st;
    try {
      st = lstatSync(abs);
      if (st.isSymbolicLink()) {
        const real = realpathSync(abs);
        if (isSecretPath(real)) {
          return { ok: false, status: 126, file: cand, reason: `symlink script targeting secret "${cand}" refused` };
        }
      }
      if (!existsSync(abs) || lstatSync(realpathSync(abs)).isDirectory()) continue;
    } catch {
      continue;
    }
    const text = readFileSync(abs, "utf8");
    const isShell = /\.(sh|bash|zsh|ksh|ps1|psm1)$/i.test(normCand) || /^#!\s*\/[^\n]*\b(?:ba|z|da|k)?sh\b/m.test(text);
    const verdict = scanScriptText(text, cand, protectedEntries, wsRoot, isShell);
    if (!verdict.ok) return verdict;
    if (isShell) pushShellSubscripts(text);
    scannedFiles.push(cand);
  }

  return { ok: true, status: 0, reason: null, scannedFiles };
}

function quoteShellArgs(cmdArgs) {
  return cmdArgs.map((a) => (/[^A-Za-z0-9_./:=+-]/.test(a) ? `'${a.replace(/'/g, "'\\''")}'` : a)).join(" ");
}

function findSymlinkSecretRefusal(cmdArgs, root) {
  const bin = path.posix.basename((cmdArgs[0] || "").replace(/\\/g, "/")).toLowerCase();
  if (bin === "echo" || bin === "printf") return null;
  for (const tok of cmdArgs.slice(1)) {
    if (!tok || tok.startsWith("-")) continue;
    const abs = path.resolve(root, tok.replace(/\\/g, "/"));
    if (!existsSync(abs)) continue;
    try {
      if (lstatSync(abs).isSymbolicLink()) {
        const real = realpathSync(abs);
        if (isSecretPath(real)) return `secret symlink target refused via ${tok}`;
      }
    } catch {}
  }
  return null;
}

export function runInSandbox(cmdArgs, options = {}) {
  if (!Array.isArray(cmdArgs) || cmdArgs.length === 0) {
    return { status: 2, stdout: "", stderr: "sandbox-run: command arguments required\n", sandboxed: false };
  }
  const root = path.resolve(options.root || process.cwd());
  const strictKernel = Boolean(options.strictKernel);
  const caps = sandboxCapabilities({ strictKernel });
  if (!caps.supported) {
    if (!options.allowUnsandboxed || strictKernel) {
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
  const effectiveNoNet = Boolean(options.noNet) || (Boolean(options.noNetIfSupported) && caps.abi >= 4);
  let fallbackWarning = "";
  if (options.noNetIfSupported && !options.noNet && caps.abi < 4) {
    const label = caps.mechanism === "userspace-confinement" ? "userspace" : (caps.mechanism || "landlock");
    fallbackWarning = `sandbox-run: --no-net-if-supported fell back to proxy/env stripping (${label} abi=${caps.abi})\n`;
    if (options.stdio === "inherit") process.stderr.write(fallbackWarning);
  }

  const sandboxTmp = mkdtempSync(path.join(os.tmpdir(), "harness-sandbox-"));
  const env = scrubSandboxEnv(options.env ?? process.env, sandboxTmp);
  try {
    if (caps.mechanism === "userspace-confinement") {
      const scan = scanScriptFiles(cmdArgs, root);
      if (!scan.ok) {
        return { status: 126, stdout: "", stderr: `${fallbackWarning}sandbox-run: ${scan.reason}\n`, sandboxed: true, mechanism: "userspace-confinement", abi: 0 };
      }
      const symHit = findSymlinkSecretRefusal(cmdArgs, root);
      if (symHit) {
        return { status: 126, stdout: "", stderr: `${fallbackWarning}sandbox-run: ${symHit}\n`, sandboxed: true, mechanism: "userspace-confinement", abi: 0 };
      }
      const protectedEntries = loadProtectedEntries(root);
      const cmdRefusal = refusalFor(quoteShellArgs(cmdArgs), { protectedPaths: protectedEntries, root });
      if (cmdRefusal) {
        return { status: 126, stdout: "", stderr: `${fallbackWarning}sandbox-run: ${cmdRefusal}\n`, sandboxed: true, mechanism: "userspace-confinement", abi: 0 };
      }
      try {
        const res = withProtectedReadOnlyLock(root, () =>
          spawnSync(cmdArgs[0], cmdArgs.slice(1), {
            cwd: root,
            encoding: "utf8",
            stdio: options.stdio ?? "pipe",
            timeout: options.timeout ?? 60_000,
            env,
          })
        );
        const childErr = res.stderr ?? (res.error ? `${res.error.message}\n` : "");
        return {
          status: res.status ?? 1,
          stdout: res.stdout ?? "",
          stderr: options.stdio === "inherit" ? childErr : `${fallbackWarning}${childErr}`,
          sandboxed: true,
          mechanism: "userspace-confinement",
          abi: 0,
        };
      } catch (err) {
        return {
          status: 126,
          stdout: "",
          stderr: `${fallbackWarning}sandbox-run: ${err?.message || "protected file tampering detected"}\n`,
          sandboxed: true,
          mechanism: "userspace-confinement",
          abi: 0,
        };
      }
    }

    const policyFile = path.join(sandboxTmp, ".policy.json");
    let policy;
    try {
      policy = buildLandlockPolicy(root, {
        extraRo: options.extraRo,
        extraRw: options.extraRw,
        noNet: effectiveNoNet,
        tmpDir: sandboxTmp,
      });
    } catch (err) {
      return {
        status: 126,
        stdout: "",
        stderr: `${fallbackWarning}sandbox-run: ${err?.message || "invalid sandbox policy"}\n`,
        sandboxed: true,
        mechanism: "linux-landlock",
        abi: caps.abi,
      };
    }
    writeFileSync(policyFile, JSON.stringify({ ...policy, cmd: cmdArgs }), "utf8");
    const res = spawnSync("python3", ["-c", LANDLOCK_LAUNCHER_PY, policyFile], {
      cwd: root,
      encoding: "utf8",
      stdio: options.stdio ?? "pipe",
      timeout: options.timeout ?? 60_000,
      env,
    });
    return {
      status: res.status ?? 1,
      stdout: res.stdout ?? "",
      stderr: options.stdio === "inherit" ? (res.stderr ?? "") : `${fallbackWarning}${res.stderr ?? ""}`,
      sandboxed: true,
      mechanism: "linux-landlock",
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
  let noNetIfSupported = false;
  let allowUnsandboxed = false;
  let strictKernel = false;
  let checkOnly = false;
  const extraRo = [];
  const extraRw = [];
  const cmd = [];

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") { cmd.push(...args.slice(i + 1)); break; }
    if (a === "--check") { checkOnly = true; continue; }
    if (a === "--no-net") { noNet = true; continue; }
    if (a === "--no-net-if-supported") { noNetIfSupported = true; continue; }
    if (a === "--strict-kernel") { strictKernel = true; continue; }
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
    const caps = sandboxCapabilities({ strictKernel });
    console.log(JSON.stringify(caps, null, 2));
    process.exit(caps.supported ? 0 : 126);
  }
  if (cmd.length === 0) {
    console.error("Usage: node scripts/sandbox-run.mjs [--check] [--strict-kernel] [--root <dir>] [--no-net] [--no-net-if-supported] [--ro <dir>] [--rw <dir>] -- <cmd> [args...]");
    process.exit(2);
  }
  const r = runInSandbox(cmd, { root, noNet, noNetIfSupported, extraRo, extraRw, allowUnsandboxed, strictKernel, stdio: "inherit" });
  if (r.status === 126 && r.stderr) process.stderr.write(r.stderr);
  process.exit(r.status);
}
