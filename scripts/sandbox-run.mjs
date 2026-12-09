#!/usr/bin/env node
// Cross-platform OS Sandbox Execution Wrapper:
//   - Linux: Kernel Landlock ABI >= 1 (unprivileged), excluding secrets & locking protected files.
//   - Windows / macOS / forced fallback: `userspace-confinement` (script static scan,
//     env scrubbing, per-run isolated TMPDIR, secret vaulting, and chmod 0o444 + SHA-256 protected lock).
//
// Usage:
//   node scripts/sandbox-run.mjs [--check] [--strict-kernel] [--root <dir>] [--no-net] [--no-net-if-supported] [--net-registry] [--unshare-net] [--ephemeral] [--ro] [--ro <dir>] [--rw <dir>] -- <cmd> [args...]
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import net from "node:net";
import { chmodSync, copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const CORE_URL = existsSync(new URL("./core.mjs", import.meta.url))
  ? new URL("./core.mjs", import.meta.url)
  : new URL("../harness/global/core.mjs", import.meta.url);
const { findExternalScriptArg, HOME, isSecretName, isSecretPath, keyOf, loadProtectedPaths, privateHarnessCacheDir, readJsonSafe, refusalFor, segments, tokenizeShellArgs, writeAtomicJson } = await import(CORE_URL);

const vaultStateDir = (wsRoot) => path.join(process.env.AGENT_HARNESS_HOME || HOME || path.join(os.homedir(), ".agent-harness"), "state", keyOf(path.resolve(wsRoot)));

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === "EPERM";
  }
}

/**
 * Recovers secret files and protected file modes left behind in a `userspace-confinement` vault
 * if a prior sandbox process was terminated abruptly (e.g. `SIGKILL`).
 */
export function recoverOrphanedVaults(root = process.cwd()) {
  const wsRoot = path.resolve(root);
  const stateDir = vaultStateDir(wsRoot);
  if (!existsSync(stateDir)) return { recovered: 0, manifestsCleaned: 0 };
  let files = [];
  try {
    files = readdirSync(stateDir).filter((f) => /^active-vault-\d+\.json$/.test(f));
  } catch {
    return { recovered: 0, manifestsCleaned: 0 };
  }
  let recovered = 0;
  let manifestsCleaned = 0;
  for (const f of files) {
    const manifestPath = path.join(stateDir, f);
    let data = null;
    try {
      data = JSON.parse(readFileSync(manifestPath, "utf8"));
    } catch {
      try { rmSync(manifestPath, { force: true }); manifestsCleaned++; } catch {}
      continue;
    }
    if (!data || isPidAlive(Number(data.pid))) continue;
    for (const sec of Array.isArray(data.secrets) ? data.secrets : []) {
      try {
        if (sec?.vaultPath && sec?.abs && existsSync(sec.vaultPath)) {
          chmodSync(sec.vaultPath, sec.mode ?? 0o600);
          if (existsSync(sec.abs)) rmSync(sec.abs, { recursive: true, force: true });
          moveFileSync(sec.vaultPath, sec.abs);
          chmodSync(sec.abs, sec.mode ?? 0o600);
          recovered++;
        }
      } catch {}
    }
    for (const rec of Array.isArray(data.protected) ? data.protected : []) {
      try {
        if (rec?.abs && existsSync(rec.abs) && typeof rec.mode === "number") {
          chmodSync(rec.abs, rec.mode);
        }
      } catch {}
    }
    if (data.wsRoot && typeof data.wsRootMode === "number" && existsSync(data.wsRoot)) {
      try { chmodSync(data.wsRoot, data.wsRootMode); } catch {}
    }
    if (data.vaultDir && existsSync(data.vaultDir)) {
      try { rmSync(data.vaultDir, { recursive: true, force: true }); } catch {}
    }
    try { rmSync(manifestPath, { force: true }); manifestsCleaned++; } catch {}
  }
  return { recovered, manifestsCleaned };
}

const SYSTEM_RO_PATHS = ["/bin", "/sbin", "/usr", "/lib", "/lib64", "/lib32", "/etc", "/opt", "/snap", "/proc", "/sys", "/dev"];

// Fix 18 (F29 follow-up): `--net-registry` lets a sandboxed install reach these hosts and nothing else.
export const REGISTRY_HOSTS = Object.freeze([
  "registry.npmjs.org", "registry.yarnpkg.com", "pypi.org", "files.pythonhosted.org",
  "index.crates.io", "static.crates.io", "crates.io", "proxy.golang.org", "sum.golang.org", "pub.dev",
]);

/** Fix 18: the registry proxy's verdict on one request head (`CONNECT host:443 HTTP/1.1` and headers). */
export function judgeRegistryConnect(head, hosts = REGISTRY_HOSTS) {
  const first = String(head ?? "").split(/\r?\n/, 1)[0];
  const m = /^CONNECT ([A-Za-z0-9.-]+):(\d{1,5}) HTTP\/1\.[01]$/.exec(first);
  if (!m) return { allow: false, target: first.slice(0, 80), reason: "only HTTPS CONNECT to a registry host is proxied" };
  const host = m[1].toLowerCase().replace(/\.$/, "");
  const port = Number(m[2]);
  const target = `${host}:${port}`;
  if (port !== 443) return { allow: false, target, reason: "only port 443" };
  if (!hosts.includes(host)) return { allow: false, target, reason: "not a package-registry host" };
  return { allow: true, host, port, target };
}

/** Opens the upstream tunnel: directly, or through the HTTP proxy in `upstreamProxy` (`http://[user:pass@]host:port`). */
function openUpstream(host, port, upstreamProxy, onReady, onFail) {
  let up;
  if (!upstreamProxy) {
    up = net.connect(port, host, () => onReady(up, Buffer.alloc(0)));
    up.on("error", onFail);
    return up;
  }
  let u;
  try { u = new URL(upstreamProxy); } catch { onFail(new Error("bad upstream proxy")); return null; }
  const auth = u.username ? `Proxy-Authorization: Basic ${Buffer.from(`${decodeURIComponent(u.username)}:${decodeURIComponent(u.password)}`).toString("base64")}\r\n` : "";
  up = net.connect(Number(u.port) || 80, u.hostname, () => up.write(`CONNECT ${host}:${port} HTTP/1.1\r\nHost: ${host}:${port}\r\n${auth}\r\n`));
  let buf = Buffer.alloc(0);
  const onData = (d) => {
    buf = Buffer.concat([buf, d]);
    const end = buf.indexOf("\r\n\r\n");
    if (end < 0) { if (buf.length > 16384) onFail(new Error("upstream proxy header too large")); return; }
    up.off("data", onData);
    if (!/^HTTP\/1\.[01] 2\d\d/.test(buf.subarray(0, end).toString("latin1"))) { onFail(new Error("upstream proxy refused")); return; }
    onReady(up, buf.subarray(end + 4));
  };
  up.on("data", onData);
  up.on("error", onFail);
  return up;
}

/**
 * Fix 18: the registry proxy (`sandbox-run --serve-registry-proxy <socket path | tcp> <ready file>`). Runs outside
 * the sandbox; writes `{"port": n}` (TCP) or `{}` (socket) to the ready file once it listens.
 */
export function serveRegistryProxy(target, readyFile, { hosts = REGISTRY_HOSTS, upstreamProxy = process.env.HTTPS_PROXY || process.env.https_proxy || "" } = {}) {
  const server = net.createServer((c) => {
    let buf = Buffer.alloc(0);
    let tunnelled = false;
    c.on("error", () => {});
    const onData = (d) => {
      buf = Buffer.concat([buf, d]);
      const end = buf.indexOf("\r\n\r\n");
      if (end < 0) {
        if (buf.length > 8192) c.end("HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\n\r\n");
        return;
      }
      c.off("data", onData);
      c.pause();
      const verdict = judgeRegistryConnect(buf.subarray(0, end).toString("latin1"), hosts);
      const rest = buf.subarray(end + 4);
      if (!verdict.allow) {
        process.stderr.write(`sandbox-run: registry proxy refused '${verdict.target}' (${verdict.reason})\n`);
        c.end("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
        return;
      }
      const up = openUpstream(verdict.host, verdict.port, upstreamProxy, (sock, early) => {
        tunnelled = true;
        c.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        if (early.length) c.write(early);
        if (rest.length) sock.write(rest);
        sock.pipe(c);
        c.pipe(sock);
        c.resume();
        c.on("close", () => sock.destroy());
        sock.on("close", () => c.destroy());
      }, () => {
        if (tunnelled) c.destroy();
        else if (!c.destroyed) c.end("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
      });
      up?.setTimeout(60_000, () => up.destroy(new Error("upstream timeout")));
    };
    c.on("data", onData);
  });
  const isTcp = target === "tcp";
  server.listen(isTcp ? { host: "127.0.0.1", port: 0 } : target, () => {
    const addr = server.address();
    writeFileSync(readyFile, JSON.stringify(isTcp ? { port: addr.port } : {}), { mode: 0o600 });
  });
  return server;
}

// Fix 18: CA bundles the package managers are told to trust (a TLS-inspecting corporate proxy). Public
// certificates only: a file is opened to the sandbox when it holds certificates and no private key.
const CA_ENV_KEYS = ["NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "PIP_CERT", "CURL_CA_BUNDLE", "CARGO_HTTP_CAINFO", "GIT_SSL_CAINFO"];
export function caBundlesFromEnv(env = process.env) {
  const out = new Set();
  for (const key of CA_ENV_KEYS) {
    const value = env?.[key];
    if (!value) continue;
    try {
      const real = realpathSync(String(value));
      const st = lstatSync(real);
      if (!st.isFile() || st.size > 5 * 1024 * 1024) continue;
      const text = readFileSync(real, "utf8");
      if (text.includes("-----BEGIN CERTIFICATE-----") && !/PRIVATE KEY/.test(text)) out.add(real);
    } catch {}
  }
  return [...out];
}

/** Fix 18: starts the registry proxy as a child process and waits (synchronously) until it listens. */
function startRegistryProxy(sandboxTmp, useSocket) {
  const sockPath = path.join(sandboxTmp, "registry.sock");
  const readyFile = path.join(sandboxTmp, "registry.ready");
  const self = fileURLToPath(import.meta.url);
  const child = spawn(process.execPath, [self, "--serve-registry-proxy", useSocket ? sockPath : "tcp", readyFile], {
    stdio: ["ignore", "ignore", "inherit"],
    env: process.env,
  });
  const sleeper = new Int32Array(new SharedArrayBuffer(4));
  for (let waited = 0; waited < 5000; waited += 20) {
    if (existsSync(readyFile)) {
      try {
        const info = JSON.parse(readFileSync(readyFile, "utf8") || "{}");
        return { child, sockPath: useSocket ? sockPath : null, port: info.port ?? null };
      } catch {}
    }
    Atomics.wait(sleeper, 0, 0, 20);
  }
  try { child.kill(); } catch {}
  return null;
}

const NS_HELPERS_PY = `
def mask_run_dir(libc, empty_run_dir):
    if not empty_run_dir or not os.path.isdir("/run"):
        return
    # MS_BIND | MS_REC = 0x1000 | 0x4000 = 0x5000
    rc = libc.mount(empty_run_dir.encode("utf-8"), b"/run", None, 0x5000, None)
    if rc != 0:
        sys.stderr.write(f"sandbox-run: bind-mount over /run failed errno={ctypes.get_errno()}\\n")
        sys.exit(126)

def drop_all_caps(libc):
    if not hasattr(libc, "capset"):
        sys.stderr.write("sandbox-run: libc.capset unavailable; refusing to retain userns capabilities\\n")
        sys.exit(126)
    class CapHeader(ctypes.Structure):
        _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]
    class CapData(ctypes.Structure):
        _fields_ = [("effective", ctypes.c_uint32), ("permitted", ctypes.c_uint32), ("inheritable", ctypes.c_uint32)]
    hdr = CapHeader(0x20080522, 0)  # _LINUX_CAPABILITY_VERSION_3
    data = (CapData * 2)()
    if libc.capset(ctypes.byref(hdr), ctypes.byref(data)) != 0:
        sys.stderr.write(f"sandbox-run: capset drop failed errno={ctypes.get_errno()}\\n")
        sys.exit(126)

# Fix 18: registry-only network. This process is uid 0 of its own user and network namespace
# (unshare -Unpf -r): bring loopback up, then a forked bridge passes one loopback port to the
# registry proxy's Unix socket outside. Nothing else in this namespace has a route anywhere.
def start_registry_bridge(sock_path, libc):
    import fcntl, socket, struct, threading
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    fcntl.ioctl(s, 0x8914, struct.pack("16sh14s", b"lo", 0x1 | 0x8 | 0x40, b"\\x00" * 14))  # SIOCSIFFLAGS: UP|LOOPBACK|RUNNING
    s.close()
    lst = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lst.bind(("127.0.0.1", 0))
    lst.listen(64)
    port = lst.getsockname()[1]
    if os.fork() == 0:
        drop_all_caps(libc)
        libc.prctl(38, 1, 0, 0, 0)
        def pump(a, b):
            try:
                while True:
                    data = a.recv(65536)
                    if not data:
                        break
                    b.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    b.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
        def serve(c):
            u = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                u.connect(sock_path)
            except OSError:
                c.close()
                return
            threading.Thread(target=pump, args=(u, c), daemon=True).start()
            pump(c, u)
        while True:
            try:
                c, _ = lst.accept()
            except OSError:
                os._exit(0)
            threading.Thread(target=serve, args=(c,), daemon=True).start()
    lst.close()
    proxy = f"http://127.0.0.1:{port}"
    # Every proxy setting points at the bridge and no host is exempt (tool-specific ones such as
    # npm_config_https_proxy and an npmrc noproxy list included): this namespace has no other route.
    import re
    for k in list(os.environ):
        if re.search(r"(?i)(?:^|_)no_?proxy$", k):
            os.environ[k] = ""
        elif re.search(r"(?i)(?:^|_)(?:https?_|all_)?proxy$", k) and "://" in os.environ[k]:
            os.environ[k] = proxy
    for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "npm_config_https_proxy", "npm_config_proxy"):
        os.environ[k] = proxy
    os.environ["npm_config_noproxy"] = ""
    return port
`;

const USERSPACE_NS_LAUNCHER_PY = `
import ctypes, json, os, sys
${NS_HELPERS_PY}
policy_path = sys.argv[1]
with open(policy_path, "r", encoding="utf-8") as f:
    policy = json.load(f)
try:
    os.unlink(policy_path)
except OSError:
    pass

libc = ctypes.CDLL(None, use_errno=True)
mask_run_dir(libc, policy.get("emptyRunDir"))

if policy.get("registrySocket"):
    try:
        start_registry_bridge(policy["registrySocket"], libc)
    except OSError as e:
        sys.stderr.write(f"sandbox-run: registry bridge failed: {e}\\n")
        sys.exit(126)

if policy.get("dropCaps"):
    drop_all_caps(libc)
if libc.prctl(38, 1, 0, 0, 0) != 0:
    sys.stderr.write("sandbox-run: prctl PR_SET_NO_NEW_PRIVS failed\\n")
    sys.exit(126)

os.chdir(policy["cwd"])
cmd = policy["cmd"]
os.execvp(cmd[0], cmd)
`;

const LANDLOCK_LAUNCHER_PY = `
import ctypes, json, os, sys
${NS_HELPERS_PY}
policy_path = sys.argv[1]
with open(policy_path, "r", encoding="utf-8") as f:
    policy = json.load(f)
try:
    os.unlink(policy_path)
except OSError:
    pass

libc = ctypes.CDLL(None, use_errno=True)
mask_run_dir(libc, policy.get("emptyRunDir"))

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

bridge_port = None
if policy.get("registrySocket"):
    try:
        bridge_port = start_registry_bridge(policy["registrySocket"], libc)
    except OSError as e:
        sys.stderr.write(f"sandbox-run: registry bridge failed: {e}\\n")
        sys.exit(126)

if policy.get("dropCaps"):
    drop_all_caps(libc)

use_net_rules = no_net or (bridge_port is not None and abi >= 4)
handled_net = 3 if use_net_rules else 0

if use_net_rules:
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

if bridge_port is not None and abi >= 4:
    class NetPortAttr(ctypes.Structure):
        _pack_ = 1
        _fields_ = [("allowed_access", ctypes.c_uint64), ("port", ctypes.c_uint64)]
    npa = NetPortAttr(2, bridge_port)  # LANDLOCK_ACCESS_NET_CONNECT_TCP to the bridge only
    if libc.syscall(SYS_ADD_RULE, ruleset_fd, 2, ctypes.byref(npa), 0) != 0:  # LANDLOCK_RULE_NET_PORT
        err = ctypes.get_errno()
        os.close(ruleset_fd)
        sys.stderr.write(f"sandbox-run: landlock net rule failed errno={err}\\n")
        sys.exit(126)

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

const SANDBOX_FLAG_RE = /^--(?:check|no-net(?:-if-supported)?|net-registry|unshare-net|ephemeral|read-only|strict-kernel|allow-unsandboxed|max-output|no-truncate|timeout|root|ro|rw)(?:=|$)/;

/** Default per-stream output cap (alphaXiv:2611.harness-cg App. A.1: 20,000-char context offloading). */
export const DEFAULT_MAX_OUTPUT_CHARS = 20_000;
const MIN_MAX_OUTPUT_CHARS = 256;
export const MIN_SANDBOX_TIMEOUT_MS = 1_000;
export const MAX_SANDBOX_TIMEOUT_MS = 3_600_000;
const OUTPUT_ERROR_LINE_RE =
  /\b(?:Error|Exception|FAIL|AssertionError|EACCES|ENOENT|SyntaxError|TypeError|ReferenceError|RangeError|Traceback)\b|✖|❌|Command exited with code [1-9]/i;

/**
 * Context Offloading helper (alphaXiv:2611.harness-cg §2 Fig. 2a, App. A.1):
 * bounds oversized tool/sandbox streams to `maxChars` by keeping head, extracted error lines,
 * and tail while atomically spilling the full raw output (`0o600`) to `spillDir` when provided.
 */
export function offloadOversizedOutput(
  text,
  { maxChars = DEFAULT_MAX_OUTPUT_CHARS, spillDir = null, label = "output" } = {}
) {
  if (typeof maxChars !== "number" || !Number.isInteger(maxChars) || maxChars < MIN_MAX_OUTPUT_CHARS) {
    throw new RangeError(`Invalid maxChars (${maxChars}); must be an integer >= ${MIN_MAX_OUTPUT_CHARS}.`);
  }
  const raw = Buffer.isBuffer(text) ? text.toString("utf8") : String(text ?? "");
  if (raw.length <= maxChars) {
    return {
      text: raw,
      truncated: false,
      originalChars: raw.length,
      keptChars: raw.length,
      omittedChars: 0,
      spillPath: null,
    };
  }

  let spillPath = null;
  if (spillDir) {
    let tmp = null;
    try {
      mkdirSync(spillDir, { recursive: true, mode: 0o700 });
      const safeLabel = String(label || "output").replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 24) || "output";
      const hash = createHash("sha256").update(raw, "utf8").digest("hex").slice(0, 12);
      const target = path.join(spillDir, `${Date.now()}-${hash}-${safeLabel}.log`);
      tmp = `${target}.${process.pid}.tmp`;
      writeFileSync(tmp, raw, { encoding: "utf8", mode: 0o600 });
      renameSync(tmp, target);
      tmp = null;
      spillPath = target;
    } catch {
      if (tmp) {
        try { rmSync(tmp, { force: true }); } catch {}
      }
      spillPath = null;
    }
  }

  const headBudget = Math.max(64, Math.floor(maxChars * 0.4));
  const tailBudget = Math.max(64, Math.floor(maxChars * 0.25));
  const errBudget = Math.max(0, Math.floor(maxChars * 0.2));
  const head = raw.slice(0, headBudget).trimEnd();
  const tail = raw.slice(raw.length - tailBudget).trimStart();
  const middle = raw.slice(headBudget, Math.max(headBudget, raw.length - tailBudget));

  let errorBlock = "";
  if (errBudget >= 40 && middle) {
    const seen = new Set();
    const picked = [];
    let used = 0;
    for (const line of middle.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || !OUTPUT_ERROR_LINE_RE.test(trimmed) || seen.has(trimmed)) continue;
      seen.add(trimmed);
      if (used + trimmed.length + 1 > errBudget) break;
      picked.push(trimmed);
      used += trimmed.length + 1;
    }
    if (picked.length > 0) errorBlock = `\n[EXTRACTED_ERROR_LINES]\n${picked.join("\n")}`;
  }

  const omittedEstimate = Math.max(0, raw.length - head.length - tail.length);
  const banner = `\n[OUTPUT_OFFLOADED: ${raw.length} chars > ${maxChars} cap; omitted ~${omittedEstimate} chars${spillPath ? `; full_log=${spillPath}` : ""}]${errorBlock}\n`;
  let combined = `${head}${banner}${tail}`;
  if (combined.length > maxChars) {
    const spare = Math.max(0, maxChars - banner.length);
    const hLen = Math.floor(spare * 0.6);
    const tLen = Math.max(0, spare - hLen);
    combined = `${raw.slice(0, hLen)}${banner}${tLen > 0 ? raw.slice(raw.length - tLen) : ""}`;
    if (combined.length > maxChars) combined = combined.slice(0, maxChars);
  }
  return {
    text: combined,
    truncated: true,
    originalChars: raw.length,
    keptChars: combined.length,
    omittedChars: Math.max(0, raw.length - combined.length),
    spillPath,
  };
}

function applySandboxOutputCap(resultObj, options, wsRoot) {
  if (options?.stdio === "inherit" || options?.noTruncate) {
    return { ...resultObj, outputTruncated: false, spillPaths: [] };
  }
  const maxChars = options?.maxOutputChars ?? DEFAULT_MAX_OUTPUT_CHARS;
  const spillDir = path.join(vaultStateDir(wsRoot), "outputs");
  const out = offloadOversizedOutput(resultObj.stdout ?? "", { maxChars, spillDir, label: "stdout" });
  const err = offloadOversizedOutput(resultObj.stderr ?? "", { maxChars, spillDir, label: "stderr" });
  const spillPaths = [out.spillPath, err.spillPath].filter(Boolean);
  return {
    ...resultObj,
    stdout: out.text,
    stderr: err.text,
    outputTruncated: out.truncated || err.truncated,
    spillPaths,
  };
}

const CAPS_CACHE_TTL_MS = 60 * 60 * 1000;

function readPrivateCache(fileName) {
  const dir = privateHarnessCacheDir("cache");
  if (!dir) return null;
  const file = path.join(dir, fileName);
  try {
    const uid = typeof process.getuid === "function" ? process.getuid() : null;
    const st = lstatSync(file);
    if (st.isSymbolicLink() || !st.isFile() || (uid !== null && st.uid !== uid)) return null;
    if (process.platform !== "win32" && (st.mode & 0o077) !== 0) return null;
    return readJsonSafe(file, null);
  } catch {
    return null;
  }
}

function writePrivateCache(fileName, payload) {
  const dir = privateHarnessCacheDir("cache");
  if (!dir) return;
  const file = path.join(dir, fileName);
  try {
    if (existsSync(file) && lstatSync(file).isSymbolicLink()) return;
    writeAtomicJson(file, payload);
    if (process.platform !== "win32") chmodSync(file, 0o600);
  } catch {}
}

function capsCacheKey() {
  let uidMap = "";
  if (process.platform === "linux") {
    try { uidMap = readFileSync("/proc/self/uid_map", "utf8").trim().replace(/\s+/g, " "); } catch {}
  }
  const uid = typeof process.getuid === "function" ? process.getuid() : null;
  return `${process.platform}:${process.arch}:${os.release()}:${uid ?? "nouid"}:${uidMap}`;
}

function isValidCachedCaps(c) {
  return Boolean(
    c &&
    typeof c === "object" &&
    c.supported === true &&
    ["linux-landlock", "darwin-seatbelt", "userspace-confinement"].includes(c.mechanism) &&
    Number.isInteger(c.abi) &&
    c.abi >= 0 &&
    typeof c.unshareNet === "boolean" &&
    typeof c.darwinSeatbelt === "boolean"
  );
}

/** Probes Linux Landlock ABI + `unshare -Unpf` + macOS Seatbelt or falls back to `userspace-confinement`. */
export function sandboxCapabilities(options = {}) {
  const strictKernel = Boolean(options?.strictKernel);
  const forceUserspace = process.env.HARNESS_FORCE_USERSPACE_SANDBOX === "1";

  if (forceUserspace && !strictKernel) {
    return {
      supported: true,
      mechanism: "userspace-confinement",
      abi: 0,
      unshareNet: false,
      darwinSeatbelt: false,
      reason: "Forced userspace confinement (HARNESS_FORCE_USERSPACE_SANDBOX=1)",
    };
  }

  const canCache = !strictKernel && !forceUserspace;
  const key = canCache ? capsCacheKey() : "";
  if (canCache && options?.noCache !== true) {
    const cached = readPrivateCache("sandbox-caps-v2.json");
    if (cached && cached.key === key && Number.isFinite(cached.at) && Date.now() - cached.at < CAPS_CACHE_TTL_MS && isValidCachedCaps(cached.caps)) {
      return { ...cached.caps };
    }
  }

  let kernelReason = "";
  let unshareNet = false;
  let mountProc = false;
  let hasPython3 = false;
  let darwinSeatbelt = false;

  if (process.platform === "linux") {
    unshareNet = spawnSync("unshare", ["-Unpf", "true"], { encoding: "utf8", timeout: 3000 }).status === 0;
    // A private /proc hides host processes and their command lines (DECISIONS 2026-12-07).
    mountProc = unshareNet && spawnSync("unshare", ["-Unpfm", "--mount-proc", "true"], { encoding: "utf8", timeout: 3000 }).status === 0;
    const probe = spawnSync("python3", [
      "-c",
      "import ctypes; libc=ctypes.CDLL(None,use_errno=True); print(1 if hasattr(libc,'capset') else 0); print(libc.syscall(444,None,0,1))",
    ], { encoding: "utf8", timeout: 3000 });
    if (probe.status !== 0) {
      kernelReason = "python3 unavailable for Landlock syscall ABI";
    } else {
      const lines = String(probe.stdout || "").trim().split(/\r?\n/);
      hasPython3 = lines[0] === "1";
      const abi = Number(lines[1] ?? lines[0]);
      if (Number.isInteger(abi) && abi >= 1) {
        const caps = { supported: true, mechanism: "linux-landlock", abi, unshareNet, mountProc, hasPython3, darwinSeatbelt, fallbackAvailable: true };
        if (canCache) writePrivateCache("sandbox-caps-v2.json", { key, at: Date.now(), caps });
        return caps;
      }
      kernelReason = "Kernel Landlock disabled or ABI < 1";
    }
  } else if (process.platform === "darwin") {
    darwinSeatbelt = spawnSync("sandbox-exec", ["-p", "(version 1)(allow default)", "true"], { encoding: "utf8", timeout: 3000 }).status === 0;
    if (darwinSeatbelt) {
      const caps = { supported: true, mechanism: "darwin-seatbelt", abi: 0, unshareNet: false, darwinSeatbelt: true, fallbackAvailable: true };
      if (canCache) writePrivateCache("sandbox-caps-v2.json", { key, at: Date.now(), caps });
      return caps;
    }
    kernelReason = "macOS sandbox-exec unavailable";
  } else {
    kernelReason = `Landlock is Linux-only (platform=${process.platform})`;
  }

  if (strictKernel) {
    return { supported: false, mechanism: null, abi: 0, unshareNet, darwinSeatbelt, reason: kernelReason };
  }
  const caps = {
    supported: true,
    mechanism: "userspace-confinement",
    abi: 0,
    unshareNet,
    mountProc,
    hasPython3,
    darwinSeatbelt,
    reason: `${kernelReason}; using userspace-confinement`,
  };
  if (canCache) writePrivateCache("sandbox-caps-v2.json", { key, at: Date.now(), caps });
  return caps;
}

/** `unshare` flags for a command's own user, network and PID namespaces, with its own /proc where it works. */
function unshareFlags(caps, { mapRoot = false } = {}) {
  if (caps?.mountProc) return mapRoot ? ["-Unpfm", "-r", "--mount-proc"] : ["-Unpfm", "--mount-proc"];
  return mapRoot ? ["-Unpf", "-r"] : ["-Unpf"];
}

/**
 * Prepares a clean directory to bind-mount over `/run` inside a private mount namespace so host
 * `AF_UNIX` daemon sockets (`/run/docker.sock`, `/run/dbus/*`, `/run/user/*`) are invisible.
 * Preserves only `/etc/resolv.conf`'s resolved regular-file target when it points into `/run/...`.
 */
function prepareEmptyRunDir(sandboxTmp) {
  const dir = path.join(sandboxTmp, "empty-run");
  mkdirSync(dir, { recursive: true, mode: 0o755 });
  try {
    if (existsSync("/etc/resolv.conf") && lstatSync("/etc/resolv.conf").isSymbolicLink()) {
      const real = realpathSync("/etc/resolv.conf");
      if ((real.startsWith("/run/") || real.startsWith("/var/run/")) && lstatSync(real).isFile()) {
        const rel = real.startsWith("/var/run/") ? real.slice("/var/run/".length) : real.slice("/run/".length);
        if (rel && !rel.startsWith("..")) {
          const dst = path.join(dir, rel);
          mkdirSync(path.dirname(dst), { recursive: true, mode: 0o755 });
          copyFileSync(real, dst);
          chmodSync(dst, 0o444);
        }
      }
    }
  } catch {}
  chmodSync(dir, 0o555);
  return dir;
}

/**
 * Builds a macOS Seatbelt (SBPL) profile enforcing default-deny, system/workspace RO/RW rules,
 * credential denials (~/.ssh, ~/.aws, ~/.docker, ~/.kube, ~/.agent-harness, .env*), and network denial.
 */
export function buildSeatbeltProfile(policy = {}) {
  // Fix 18b (F36): Seatbelt matches resolved paths (`/var` is `/private/var`), so each path is listed both ways.
  const both = (p) => {
    const out = [String(p ?? "")];
    try { const real = realpathSync(String(p)); if (real !== out[0]) out.push(real); } catch {}
    return out;
  };
  const sbplStr = (p) => JSON.stringify(String(p ?? ""));
  const home = (policy.homeDir || os.homedir()).replace(/\\/g, "/").replace(/\/+$/, "");
  // Fix 18b (F36): the macOS system paths (dyld shared cache, frameworks) are always readable.
  const MAC_SYSTEM_RO = ["/System", "/Library", "/usr", "/bin", "/sbin", "/private/etc", "/private/var/db/timezone", "/dev"];
  const systemRo = [...new Set([...(policy.systemRoPaths?.length ? policy.systemRoPaths : ["/lib", "/private/var"]), ...MAC_SYSTEM_RO].flatMap(both))];
  policy = {
    ...policy,
    dirListOnlyPaths: (policy.dirListOnlyPaths || []).flatMap(both),
    roPaths: (policy.roPaths || []).flatMap(both),
    rwPaths: (policy.rwPaths || []).flatMap(both),
  };
  const lines = [
    "(version 1)",
    "(deny default)",
    "(allow process*)",
    "(allow sysctl-read)",
    "(allow mach-lookup)",
    "(allow ipc-posix-shm)",
    "(allow file-read-metadata)",
    // Fix 18c (F36): process operations a runtime needs at start; none reaches a file or the network.
    "(allow signal (target self))",
    "(allow ipc-posix-sem)",
    "(allow pseudo-tty)",
    '(allow file-ioctl (subpath "/dev"))',
    '(allow sysctl-write (sysctl-name "kern.grade_cputype"))',
    '(allow iokit-open (iokit-registry-entry-class "RootDomainUserClient"))',
    // Fix 18d (F36): dyld reads the root directory entry itself at start (not its subtree); dtrace helper registration.
    '(allow file-read* (literal "/"))',
    '(allow file-write-data (literal "/dev/dtracehelper"))',
    // Fix 18: registry-only network = the local registry proxy's port and nothing else.
    policy.registryPort
      ? `(deny network*)\n(allow network-outbound (remote ip "localhost:${Number(policy.registryPort)}"))`
      : policy.noNet ? "(deny network*)" : "(allow network*)",
  ];
  for (const p of systemRo) lines.push(`(allow file-read* (subpath ${sbplStr(p)}))`);
  for (const p of policy.dirListOnlyPaths || []) lines.push(`(allow file-read* (literal ${sbplStr(p)}))`);
  for (const p of policy.roPaths || []) lines.push(`(allow file-read* (subpath ${sbplStr(p)}))`);
  if (!policy.roPaths?.length && !policy.rwPaths?.length && policy.cwd) {
    lines.push(
      policy.ro
        ? `(allow file-read* (subpath ${sbplStr(policy.cwd)}))`
        : `(allow file-read* file-write* (subpath ${sbplStr(policy.cwd)}))`
    );
  }
  for (const p of policy.rwPaths || []) {
    lines.push(p === "/dev/null" ? `(allow file-read* file-write* (literal "/dev/null"))` : `(allow file-read* file-write* (subpath ${sbplStr(p)}))`);
  }
  const secretDirs = [
    path.posix.join(home, ".ssh"),
    path.posix.join(home, ".aws"),
    path.posix.join(home, ".docker"),
    path.posix.join(home, ".kube"),
    path.posix.join(home, ".agent-harness"),
  ];
  const customHarnessHome = process.env.AGENT_HARNESS_HOME ? path.resolve(process.env.AGENT_HARNESS_HOME).replace(/\\/g, "/") : "";
  if (customHarnessHome && !secretDirs.includes(customHarnessHome)) secretDirs.push(customHarnessHome);
  lines.push("; Deny ~/.ssh, ~/.aws, ~/.docker, ~/.kube, ~/.agent-harness, and .env*");
  lines.push("(deny file-read* file-write*");
  for (const sd of secretDirs) lines.push(`  (subpath ${sbplStr(sd)})`);
  lines.push(`  (regex #"(^|/)\\.env(\\..*)?$")`);
  lines.push(`  (regex #"(^|/)id_(rsa|dsa|ecdsa|ed25519)(\\.[^.]+)?$")`);
  lines.push(`  (literal ${sbplStr(path.posix.join(home, ".git-credentials"))})`);
  lines.push(`  (literal ${sbplStr(path.posix.join(home, ".npmrc"))})`);
  lines.push(`  (literal ${sbplStr(path.posix.join(home, ".pypirc"))})`);
  lines.push(`  (literal ${sbplStr(path.posix.join(home, ".netrc"))}))`);
  lines.push(`(allow file-read* (regex #"(^|/)\\.env\\.(example|sample|template|dist|defaults?|schema|test)$"))`);
  return `${lines.join("\n")}\n`;
}

function loadProtectedEntries(root) {
  const entries = new Set([".githooks", ".git/hooks", ".git/config", ".git/info"]);
  for (const rel of loadProtectedPaths(root)) {
    const cleaned = rel.replace(/\\/g, "/").replace(/\/+$/, "");
    if (cleaned) entries.add(cleaned);
  }
  return [...entries];
}

function collectSecretInodes(wsRoot) {
  const inodes = new Set();
  const stack = [wsRoot];
  while (stack.length > 0) {
    const cur = stack.pop();
    let entries = [];
    try { entries = readdirSync(cur, { withFileTypes: true }); } catch { continue; }
    for (const entry of entries) {
      if (entry.isSymbolicLink() || entry.name === ".git" || entry.name === "node_modules") continue;
      const abs = path.join(cur, entry.name);
      const rel = path.relative(wsRoot, abs).split(path.sep).join("/");
      if (entry.isDirectory()) {
        if (isSecretPath(rel) || isSecretName(entry.name)) continue;
        stack.push(abs);
      } else if (entry.isFile() && (isSecretPath(rel) || isSecretName(entry.name))) {
        try {
          const st = lstatSync(abs);
          inodes.add(`${st.dev}:${st.ino}`);
        } catch {}
      }
    }
  }
  return inodes;
}

function copyWorkspaceSnapshot(wsRoot, snapDir) {
  mkdirSync(snapDir, { recursive: true, mode: 0o755 });
  chmodSync(snapDir, 0o755);
  const roHostPaths = [];
  const secretInodes = collectSecretInodes(wsRoot);

  function copyDir(srcDir, dstDir, relPrefix) {
    let entries = [];
    try { entries = readdirSync(srcDir, { withFileTypes: true }); } catch { return; }
    for (const entry of entries) {
      if (entry.name === ".git") continue;
      const absSrc = path.join(srcDir, entry.name);
      const rel = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
      const absDst = path.join(dstDir, entry.name);
      if (isSecretPath(rel) || isSecretName(entry.name)) continue;
      if (entry.isSymbolicLink()) continue;

      if (entry.name === "node_modules") {
        try {
          const realNm = realpathSync(absSrc);
          if (!isSecretPath(absSrc) && !isSecretPath(realNm) && lstatSync(realNm).isDirectory()) {
            symlinkSync(realNm, absDst);
            roHostPaths.push(realNm);
          }
        } catch {}
        continue;
      }
      if (entry.isDirectory()) {
        mkdirSync(absDst, { recursive: true, mode: 0o755 });
        chmodSync(absDst, 0o755);
        copyDir(absSrc, absDst, rel);
      } else if (entry.isFile()) {
        let st;
        try { st = lstatSync(absSrc); } catch { continue; }
        if (st.nlink > 1 && secretInodes.has(`${st.dev}:${st.ino}`)) continue;
        copyFileSync(absSrc, absDst);
        chmodSync(absDst, (st.mode & 0o111) ? 0o755 : 0o644);
      }
    }
  }

  copyDir(wsRoot, snapDir, "");
  return { snapDir, roHostPaths: [...new Set(roHostPaths)] };
}

// Fix 20: the dependency directory each installer writes; `create` = made first when missing.
const INSTALL_DEP_DIRS = {
  npm: { dir: "node_modules", create: true }, yarn: { dir: "node_modules", create: true },
  pnpm: { dir: "node_modules", create: true }, bun: { dir: "node_modules", create: true },
  cargo: { dir: "target", create: true }, dart: { dir: ".dart_tool", create: true }, flutter: { dir: ".dart_tool", create: true },
  pip: { dir: ".venv", create: false }, pip3: { dir: ".venv", create: false }, uv: { dir: ".venv", create: false }, poetry: { dir: ".venv", create: false },
};

/**
 * Fix 20: the dependency directories a `--net-registry` install may write, as absolute paths. A missing
 * `node_modules` / `target` / `.dart_tool` is created; `.venv` must exist already. Never a symlink, a
 * protected path or a secret-named entry.
 */
export function installDepDirs(cmdArgs, root) {
  const bin = path.basename(String(cmdArgs?.[0] ?? "")).toLowerCase().replace(/\.(?:cmd|exe|bat)$/, "");
  const pyPip = /^python(?:3(?:\.\d+)?)?$/.test(bin) && cmdArgs[1] === "-m" && cmdArgs[2] === "pip";
  const spec = pyPip ? INSTALL_DEP_DIRS.pip : Object.hasOwn(INSTALL_DEP_DIRS, bin) ? INSTALL_DEP_DIRS[bin] : null;
  if (!spec) return [];
  const wsRoot = path.resolve(root);
  const protectedLow = loadProtectedEntries(wsRoot).map((p) => p.toLowerCase());
  const low = spec.dir.toLowerCase();
  if (protectedLow.some((p) => p === low || low.startsWith(`${p}/`) || p.startsWith(`${low}/`)) || isSecretName(spec.dir)) return [];
  const abs = path.join(wsRoot, spec.dir);
  try {
    const st = lstatSync(abs);
    if (st.isSymbolicLink() || !st.isDirectory()) return [];
  } catch {
    if (!spec.create) return [];
    try { mkdirSync(abs); } catch { return []; }
  }
  return [abs];
}

export function buildLandlockPolicy(root, options = {}) {
  const wsRoot = path.resolve(root);
  if (options.ro && options.extraRw?.length) {
    throw new Error("--rw cannot be used with read-only --ro mode");
  }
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
  const pathBins = new Set(["node", "npm", "npx"]);
  if (options.cmdBin && !/[\\/]/.test(options.cmdBin)) pathBins.add(options.cmdBin);
  for (const dir of String(process.env.PATH || "").split(path.delimiter).filter(Boolean)) {
    for (const binName of pathBins) {
      const candidate = path.join(dir, binName);
      if (!existsSync(candidate)) continue;
      try {
        const real = realpathSync(candidate);
        if (!isSecretPath(candidate) && !isSecretPath(real)) {
          sysRoSet.add(candidate);
          sysRoSet.add(real);
        }
      } catch {}
    }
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
  for (const r of options.extraRw || []) {
    const absExtra = resolveExtraPath(r, "--rw");
    if (options.ephemeralSnapDir) {
      const relExtra = path.relative(wsRoot, absExtra).split(path.sep).join("/");
      rwSet.add(path.resolve(options.ephemeralSnapDir, relExtra));
    } else {
      rwSet.add(absExtra);
    }
  }

  const dirListOnlySet = new Set();
  if (options.sandboxTmpDir) dirListOnlySet.add(path.resolve(options.sandboxTmpDir));
  let secretExcludedCount = 0;
  const forceRo = Boolean(options.ro) || Boolean(options.ephemeralSnapDir);
  const skipGit = Boolean(options.ephemeralSnapDir);
  const installSet = new Set(forceRo ? [] : (options.installDirs || []).map((p) => path.resolve(p)));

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
      if (skipGit && entry.name === ".git") continue;
      const rel = relDir ? `${relDir}/${entry.name}` : entry.name;
      const abs = path.join(absDir, entry.name);
      const relLow = rel.toLowerCase();

      if (isSecretPath(rel) || isSecretName(entry.name)) {
        secretExcludedCount++;
        continue;
      }

      const isProtected =
        forceRo ||
        protectedLower.has(relLow) ||
        protectedList.some((p) => relLow.startsWith(`${p.toLowerCase()}/`));
      const isDir = entry.isDirectory();
      // Fix 20: the installer's own dependency directory is writable as a whole.
      if (isDir && installSet.has(abs)) {
        rwSet.add(abs);
        continue;
      }
      if (entry.name === "node_modules" && isDir) {
        roSet.add(abs);
        continue;
      }

      if (isDir) {
        if (isProtected && !hasNestedSecretOrSymlink(abs) && entry.name !== ".git") {
          roSet.add(abs);
        } else if (protectedAncestors.has(relLow) || entry.name === ".git" || hasNestedSecretOrSymlink(abs)) {
          classifyDir(abs, rel);
        } else {
          rwSet.add(abs);
        }
      } else {
        if (isProtected) roSet.add(abs);
        else rwSet.add(abs);
      }
    }
  }

  classifyDir(wsRoot, "");
  if (options.ephemeralSnapDir) {
    for (const p of options.ephemeralRoPaths || []) roSet.add(p);
    if (options.ro) roSet.add(options.ephemeralSnapDir);
    else rwSet.add(options.ephemeralSnapDir);
  }
  return {
    cwd: options.ephemeralSnapDir || wsRoot,
    systemRoPaths: [...sysRoSet].filter((p) => existsSync(p)),
    roPaths: [...roSet].filter((p) => existsSync(p)),
    rwPaths: [...rwSet].filter((p) => p === "/dev/null" || existsSync(p)),
    dirListOnlyPaths: [...dirListOnlySet],
    noNet: Boolean(options.noNet),
    ro: Boolean(options.ro),
    ephemeral: Boolean(options.ephemeralSnapDir),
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
  clean.GIT_CONFIG_GLOBAL = writeSandboxGitConfig(isolatedTmp, env);
  return clean;
}

// Git inside the sandbox cannot read ~/.gitconfig (home files are denied), so every git call warned
// and `git init` failed. It gets its own global config with only these keys (DECISIONS 2026-12-04
// fix 14): credentials, helpers and URL rewrites stay out.
const SANDBOX_GIT_KEYS = ["user.name", "user.email", "init.defaultBranch"];
function gitConfigCacheSig(env) {
  if (env?.GIT_CONFIG_COUNT || env?.GIT_CONFIG_PARAMETERS) return null;
  const home = String(env?.HOME || env?.USERPROFILE || os.homedir());
  const xdg = String(env?.XDG_CONFIG_HOME || path.join(home, ".config"));
  const candidates = env?.GIT_CONFIG_GLOBAL
    ? [String(env.GIT_CONFIG_GLOBAL)]
    : [path.join(home, ".gitconfig"), path.join(xdg, "git", "config")];
  const parts = [];
  for (const p of candidates) {
    try {
      const st = lstatSync(p);
      parts.push(`${p}:${st.size}:${Math.trunc(st.mtimeMs)}`);
    } catch {
      parts.push(`${p}:absent`);
    }
  }
  return parts.join("|");
}

function writeSandboxGitConfig(dir, env) {
  const sig = gitConfigCacheSig(env);
  if (sig) {
    const cached = readPrivateCache("gitconfig-sandbox-v1.json");
    if (cached && cached.sig === sig && typeof cached.text === "string") {
      const file = path.join(dir, ".gitconfig-sandbox");
      writeFileSync(file, cached.text, { mode: 0o600 });
      return file;
    }
  }
  const sections = {};
  for (const key of SANDBOX_GIT_KEYS) {
    const r = spawnSync("git", ["config", "--global", "--get", key], { encoding: "utf8", env, timeout: 5000 });
    const value = r.status === 0 ? String(r.stdout).trim() : "";
    if (!value || /[\r\n"\\]/.test(value)) continue;
    const [section, name] = key.split(".");
    (sections[section] ??= []).push(`\t${name} = "${value}"`);
  }
  const file = path.join(dir, ".gitconfig-sandbox");
  const text = Object.entries(sections).map(([s, lines]) => `[${s}]\n${lines.join("\n")}\n`).join("");
  if (sig) writePrivateCache("gitconfig-sandbox-v1.json", { sig, text });
  writeFileSync(file, text, { mode: 0o600 });
  return file;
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
export function withProtectedReadOnlyLock(root, fn, opts = {}) {
  const wsRoot = path.resolve(root);
  recoverOrphanedVaults(wsRoot);
  const records = snapshotProtectedFiles(wsRoot);
  const vaultDir = mkdtempSync(path.join(os.tmpdir(), "harness-secret-vault-"));
  const secretRecords = collectSecretFiles(wsRoot, vaultDir);
  const manifestPath = path.join(vaultStateDir(wsRoot), `active-vault-${process.pid}.json`);
  const vaulted = [];
  const lockRootDir = Boolean(opts?.lockRootDir) && process.platform !== "win32" && existsSync(wsRoot);
  const origRootMode = lockRootDir ? (lstatSync(wsRoot).mode & 0o777) : null;
  let rootLocked = false;
  let restored = false;

  const restoreAndVerify = () => {
    if (restored) return;
    restored = true;
    if (rootLocked && origRootMode !== null) {
      try { chmodSync(wsRoot, origRootMode); } catch {}
      rootLocked = false;
    }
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
    try { rmSync(manifestPath, { force: true }); } catch {}
    if (tampered.length > 0) {
      throw new Error(`Protected file(s) tampered during sandbox execution: ${tampered.join(", ")}`);
    }
  };

  let isAsync = false;
  try {
    if (secretRecords.length > 0 || records.length > 0 || origRootMode !== null) {
      try {
        writeAtomicJson(manifestPath, {
          pid: process.pid,
          wsRoot,
          ...(origRootMode !== null ? { wsRootMode: origRootMode } : {}),
          vaultDir,
          secrets: secretRecords,
          protected: records.map((r) => ({ abs: r.abs, mode: r.mode })),
          createdAt: new Date().toISOString(),
        });
      } catch {}
    }
    for (const sec of secretRecords) {
      moveFileSync(sec.abs, sec.vaultPath);
      vaulted.push(sec);
      chmodSync(sec.vaultPath, 0o000);
    }
    for (const rec of records) {
      chmodSync(rec.abs, 0o444);
    }
    if (lockRootDir) {
      chmodSync(wsRoot, 0o555);
      rootLocked = true;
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
  } else if (rawBin && !Object.hasOwn(INSTALL_DEP_DIRS, bin) && (rawBin.includes("/") || rawBin.includes("\\") || SCRIPT_EXT_RE.test(rawBin))) {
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

function resolveWin32Spawn(cmdArgs) {
  if (process.platform !== "win32" || !Array.isArray(cmdArgs) || cmdArgs.length === 0) return cmdArgs;
  const raw = String(cmdArgs[0] || "").trim();
  const base = path.posix.basename(raw.replace(/\\/g, "/")).toLowerCase().replace(/\.(?:cmd|exe)$/, "");
  if (base !== "npm" && base !== "npx") return cmdArgs;
  const cliName = base === "npm" ? "npm-cli.js" : "npx-cli.js";
  const nodeDir = path.dirname(process.execPath);
  const candidates = [
    path.join(nodeDir, "node_modules", "npm", "bin", cliName),
    path.join(nodeDir, "..", "lib", "node_modules", "npm", "bin", cliName),
  ];
  const cliPath = candidates.find((p) => existsSync(p));
  if (cliPath) return [process.execPath, cliPath, ...cmdArgs.slice(1)];
  if (!raw.includes("/") && !raw.includes("\\") && !/\.(?:cmd|bat|exe)$/i.test(raw)) {
    return [`${base}.cmd`, ...cmdArgs.slice(1)];
  }
  return cmdArgs;
}

export function runInSandbox(cmdArgs, options = {}) {
  if (!Array.isArray(cmdArgs) || cmdArgs.length === 0) {
    return { status: 2, stdout: "", stderr: "sandbox-run: command arguments required\n", sandboxed: false };
  }
  const root = path.resolve(options.root || process.cwd());
  const strictKernel = Boolean(options.strictKernel);
  const ro = Boolean(options.ro);
  const ephemeral = Boolean(options.ephemeral);
  const caps = sandboxCapabilities({ strictKernel });
  if (!caps.supported) {
    if (!options.allowUnsandboxed || strictKernel) {
      return { status: 126, stdout: "", stderr: `sandbox-run: ${caps.reason}\n`, sandboxed: false };
    }
    const spawnArgs = resolveWin32Spawn(cmdArgs);
    const direct = spawnSync(spawnArgs[0], spawnArgs.slice(1), { cwd: root, encoding: "utf8", stdio: options.stdio ?? "pipe" });
    return { status: direct.status ?? 1, stdout: direct.stdout ?? "", stderr: direct.stderr ?? "", sandboxed: false };
  }
  if (ro && options.extraRw?.length) {
    return {
      status: 126,
      stdout: "",
      stderr: "sandbox-run: --rw cannot be used with read-only --ro mode\n",
      sandboxed: false,
    };
  }
  let nestedUnshareFallback = false;
  let fallbackWarning = "";
  if (options.unshareNet && !caps.unshareNet) {
    if (caps.mechanism === "linux-landlock" && caps.abi >= 4 && !options.strictUnshare) {
      nestedUnshareFallback = true;
      fallbackWarning = `sandbox-run: nested unshare -Unpf unavailable (EPERM); falling back to Landlock ABI ${caps.abi} network restriction\n`;
      if (options.stdio === "inherit") process.stderr.write(fallbackWarning);
    } else {
      return {
        status: 126,
        stdout: "",
        stderr: "sandbox-run: --unshare-net requires Linux unshare -Unpf support\n",
        sandboxed: false,
        sandboxMode: "blocked",
      };
    }
  }
  // Fix 18: registry-only network where the platform can hold it; elsewhere the network is off.
  const netRegistryMode = options.netRegistry ? registryModeFor(caps) : null;
  if (netRegistryMode === "off") {
    options = { ...options, noNetIfSupported: true };
    fallbackWarning += `sandbox-run: --net-registry needs Linux user+network namespaces or macOS Seatbelt (${caps.mechanism}); the network is off\n`;
    if (options.stdio === "inherit") process.stderr.write(fallbackWarning);
  }
  // Landlock's network rule holds TCP only: own user, network and PID namespaces wherever they work
  // (DECISIONS 2026-12-07).
  const wantUnshareNet = Boolean(options.unshareNet || options.noNet || options.noNetIfSupported);
  const useUnshareNet = Boolean(caps.unshareNet && wantUnshareNet);
  const effectiveNoNet =
    Boolean(options.noNet) ||
    nestedUnshareFallback ||
    (Boolean(options.noNetIfSupported) && (caps.abi >= 4 || useUnshareNet || caps.mechanism === "darwin-seatbelt"));
  if (options.noNet && !useUnshareNet && caps.abi < 4 && caps.mechanism !== "darwin-seatbelt") {
    return {
      status: 126,
      stdout: "",
      stderr: `sandbox-run: --no-net requires Landlock ABI >= 4 (got abi=${caps.abi})\n`,
      sandboxed: false,
      sandboxMode: "blocked",
    };
  }
  if (!fallbackWarning && options.noNetIfSupported && !options.noNet && !effectiveNoNet) {
    const label = caps.mechanism === "userspace-confinement" ? "userspace" : (caps.mechanism || "landlock");
    fallbackWarning = `sandbox-run: --no-net-if-supported fell back to proxy/env stripping (${label} abi=${caps.abi})\n`;
    if (options.stdio === "inherit") process.stderr.write(fallbackWarning);
  }

  const sandboxTmp = realpathSync(mkdtempSync(path.join(os.tmpdir(), "harness-sandbox-")));
  chmodSync(sandboxTmp, 0o755);
  const workTmp = path.join(sandboxTmp, "tmp");
  mkdirSync(workTmp, { mode: 0o755 });
  chmodSync(workTmp, 0o755);
  const env = scrubSandboxEnv(options.env ?? process.env, workTmp);
  let registry = null;
  try {
    if (netRegistryMode === "linux-netns" || netRegistryMode === "darwin-seatbelt") {
      registry = startRegistryProxy(sandboxTmp, netRegistryMode === "linux-netns");
      if (!registry) {
        return { status: 126, stdout: "", stderr: `${fallbackWarning}sandbox-run: the registry proxy did not start\n`, sandboxed: false, sandboxMode: "blocked", netRegistry: netRegistryMode };
      }
      // Home directories are closed in the sandbox: package caches live in its private temp dir.
      for (const [k, sub] of [["npm_config_cache", "npm"], ["YARN_CACHE_FOLDER", "yarn"], ["PIP_CACHE_DIR", "pip"], ["UV_CACHE_DIR", "uv"],
        ["POETRY_CACHE_DIR", "poetry"], ["GOMODCACHE", "gomod"], ["GOCACHE", "gobuild"]]) {
        env[k] = path.join(workTmp, "cache", sub);
      }
      if (registry.port) {
        // Same rewrite as the Linux launcher: every proxy setting points at the proxy, no host is exempt.
        const proxyUrl = `http://127.0.0.1:${registry.port}`;
        for (const k of Object.keys(env)) {
          if (/(?:^|_)no_?proxy$/i.test(k)) env[k] = "";
          else if (/(?:^|_)(?:https?_|all_)?proxy$/i.test(k) && String(env[k]).includes("://")) env[k] = proxyUrl;
        }
        for (const k of ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "npm_config_https_proxy", "npm_config_proxy"]) env[k] = proxyUrl;
        env.npm_config_noproxy = "";
      }
    }
    const snap = ephemeral ? copyWorkspaceSnapshot(root, path.join(sandboxTmp, "ws")) : null;
    const effectiveRoot = snap ? snap.snapDir : root;
    const viaNetns = netRegistryMode === "linux-netns";
    const canMaskRun = Boolean(caps.mountProc && caps.hasPython3 && (useUnshareNet || viaNetns));
    const emptyRunDir = canMaskRun ? prepareEmptyRunDir(sandboxTmp) : null;

    if (caps.mechanism === "userspace-confinement") {
      const scan = scanScriptFiles(cmdArgs, effectiveRoot);
      if (!scan.ok) {
        return { status: 126, stdout: "", stderr: `${fallbackWarning}sandbox-run: ${scan.reason}\n`, sandboxed: true, mechanism: "userspace-confinement", abi: 0, unshareNet: false, netRegistry: netRegistryMode, ephemeral, ro };
      }
      const symHit = findSymlinkSecretRefusal(cmdArgs, effectiveRoot);
      if (symHit) {
        return { status: 126, stdout: "", stderr: `${fallbackWarning}sandbox-run: ${symHit}\n`, sandboxed: true, mechanism: "userspace-confinement", abi: 0, unshareNet: false, netRegistry: netRegistryMode, ephemeral, ro };
      }
      const protectedEntries = loadProtectedEntries(effectiveRoot);
      const cmdRefusal = refusalFor(quoteShellArgs(cmdArgs), { protectedPaths: protectedEntries, root: effectiveRoot });
      if (cmdRefusal) {
        return { status: 126, stdout: "", stderr: `${fallbackWarning}sandbox-run: ${cmdRefusal}\n`, sandboxed: true, mechanism: "userspace-confinement", abi: 0, unshareNet: false, netRegistry: netRegistryMode, ephemeral, ro };
      }
      try {
        // Fix 20: pre-create the installer's dependency directory before locking the project root 0o555.
        if (registry && !snap && !ro) installDepDirs(cmdArgs, effectiveRoot);
        const baseArgs = resolveWin32Spawn(cmdArgs);
        let spawnArgs = baseArgs;
        if (viaNetns || canMaskRun) {
          const nsPolicyFile = path.join(sandboxTmp, ".userspace-ns-policy.json");
          writeFileSync(nsPolicyFile, JSON.stringify({
            cwd: effectiveRoot,
            cmd: baseArgs,
            emptyRunDir,
            registrySocket: registry?.sockPath ?? null,
            dropCaps: true,
          }), { encoding: "utf8", mode: 0o644 });
          spawnArgs = ["unshare", ...unshareFlags(caps, { mapRoot: true }), "python3", "-c", USERSPACE_NS_LAUNCHER_PY, nsPolicyFile];
        } else if (useUnshareNet) {
          spawnArgs = ["unshare", ...unshareFlags(caps), "--", ...baseArgs];
        }
        const lockRootDir = Boolean(ro || (registry && !snap));
        const res = withProtectedReadOnlyLock(effectiveRoot, () =>
          spawnSync(spawnArgs[0], spawnArgs.slice(1), {
            cwd: effectiveRoot,
            encoding: "utf8",
            stdio: options.stdio ?? "pipe",
            timeout: options.timeout ?? 60_000,
            env,
          }),
          { lockRootDir }
        );
        const childErr = (res.stderr || "") || (res.error ? `${res.error.message}\n` : "");
        return applySandboxOutputCap({
          status: res.status ?? 1,
          stdout: res.stdout ?? "",
          stderr: options.stdio === "inherit" ? childErr : `${fallbackWarning}${childErr}`,
          sandboxed: true,
          mechanism: "userspace-confinement",
          abi: 0,
          unshareNet: Boolean(useUnshareNet || viaNetns),
          netRegistry: netRegistryMode,
          ephemeral,
          ro,
        }, options, root);
      } catch (err) {
        return {
          status: 126,
          stdout: "",
          stderr: `${fallbackWarning}sandbox-run: ${err?.message || "protected file tampering detected"}\n`,
          sandboxed: true,
          mechanism: "userspace-confinement",
          abi: 0,
          unshareNet: false,
          netRegistry: netRegistryMode,
          ephemeral,
          ro,
        };
      }
    }

    let policy;
    try {
      policy = buildLandlockPolicy(root, {
        extraRo: options.extraRo,
        extraRw: options.extraRw,
        ro,
        noNet: caps.mechanism === "darwin-seatbelt" ? effectiveNoNet : effectiveNoNet && !useUnshareNet,
        tmpDir: workTmp,
        sandboxTmpDir: sandboxTmp,
        cmdBin: cmdArgs[0],
        ephemeralSnapDir: snap?.snapDir ?? null,
        ephemeralRoPaths: snap?.roHostPaths ?? [],
        // Fix 20: a registry-network install writes its own dependency directory.
        installDirs: registry && !snap && !ro ? installDepDirs(cmdArgs, root) : [],
      });
      if (registry?.sockPath) policy.registrySocket = registry.sockPath;
      if (registry?.port) policy.registryPort = registry.port;
      if (registry) policy.roPaths = [...(policy.roPaths || []), ...caBundlesFromEnv(options.env ?? process.env)];
      if (emptyRunDir) policy.emptyRunDir = emptyRunDir;
    } catch (err) {
      return {
        status: 126,
        stdout: "",
        stderr: `${fallbackWarning}sandbox-run: ${err?.message || "invalid sandbox policy"}\n`,
        sandboxed: true,
        mechanism: caps.mechanism,
        abi: caps.abi,
        unshareNet: useUnshareNet,
        ephemeral,
        ro,
      };
    }

    if (caps.mechanism === "darwin-seatbelt") {
      const sbFile = path.join(sandboxTmp, ".seatbelt.sb");
      writeFileSync(sbFile, buildSeatbeltProfile(policy), { encoding: "utf8", mode: 0o644 });
      const res = spawnSync("sandbox-exec", ["-f", sbFile, ...cmdArgs], {
        cwd: policy.cwd,
        encoding: "utf8",
        stdio: options.stdio ?? "pipe",
        timeout: options.timeout ?? 60_000,
        env,
      });
      return applySandboxOutputCap({
        status: res.status ?? 1,
        stdout: res.stdout ?? "",
        stderr: options.stdio === "inherit" ? (res.stderr ?? "") : `${fallbackWarning}${res.stderr ?? ""}`,
        sandboxed: true,
        mechanism: "darwin-seatbelt",
        signal: res.signal ?? null,
        abi: 0,
        unshareNet: false,
        netRegistry: netRegistryMode,
        ephemeral,
        ro,
      }, options, root);
    }

    const mapRoot = Boolean(viaNetns || canMaskRun);
    const policyFile = path.join(sandboxTmp, ".policy.json");
    writeFileSync(policyFile, JSON.stringify({ ...policy, dropCaps: mapRoot, cmd: cmdArgs }), { encoding: "utf8", mode: 0o644 });
    const runnerBin = useUnshareNet || viaNetns ? "unshare" : "python3";
    const runnerArgs = useUnshareNet || viaNetns
      ? [...unshareFlags(caps, { mapRoot }), "python3", "-c", LANDLOCK_LAUNCHER_PY, policyFile]
      : ["-c", LANDLOCK_LAUNCHER_PY, policyFile];
    const res = spawnSync(runnerBin, runnerArgs, {
      cwd: policy.cwd,
      encoding: "utf8",
      stdio: options.stdio ?? "pipe",
      timeout: options.timeout ?? 60_000,
      env,
    });
    const sandboxMode = viaNetns
      ? "landlock+netns-registry"
      : useUnshareNet
      ? "landlock+unshare"
      : nestedUnshareFallback
        ? `landlock-abi${caps.abi}-nested-fallback`
        : `landlock-abi${caps.abi}`;
    return applySandboxOutputCap({
      status: res.status ?? 1,
      stdout: res.stdout ?? "",
      stderr: options.stdio === "inherit" ? (res.stderr ?? "") : `${fallbackWarning}${res.stderr ?? ""}`,
      sandboxed: true,
      mechanism: "linux-landlock",
      sandboxMode,
      nestedUnshareFallback,
      abi: caps.abi,
      unshareNet: useUnshareNet,
      netRegistry: netRegistryMode,
      ephemeral,
      ro,
    }, options, root);
  } finally {
    if (registry) { try { registry.child.kill(); } catch {} }
    rmSync(sandboxTmp, { recursive: true, force: true });
  }
}

/** Fix 18: how `--net-registry` can be held on this machine: `linux-netns`, `darwin-seatbelt` or `off`. */
export function registryModeFor(caps = sandboxCapabilities()) {
  if (caps.mechanism === "darwin-seatbelt") return "darwin-seatbelt";
  if ((caps.mechanism === "linux-landlock" || (caps.mechanism === "userspace-confinement" && caps.hasPython3)) && caps.unshareNet) {
    const probe = spawnSync("unshare", ["-Unpf", "-r", "true"], { encoding: "utf8", timeout: 3000 });
    if (probe.status === 0) return "linux-netns";
  }
  return "off";
}

const IS_MAIN = import.meta.main ?? (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href);
if (IS_MAIN && process.argv[2] === "--serve-registry-proxy") {
  // Fix 18: the registry proxy child that `--net-registry` starts (outside the sandbox).
  if (!process.argv[3] || !process.argv[4]) {
    console.error("sandbox-run: --serve-registry-proxy <socket path | tcp> <ready file>");
    process.exit(2);
  }
  serveRegistryProxy(process.argv[3], process.argv[4]);
} else if (IS_MAIN) {
  const args = process.argv.slice(2);
  let root = process.cwd();
  let noNet = false;
  let noNetIfSupported = false;
  let netRegistry = false;
  let unshareNet = false;
  let ephemeral = false;
  let ro = false;
  let allowUnsandboxed = false;
  let strictKernel = false;
  let checkOnly = false;
  let maxOutputChars = null;
  let timeoutMs = null;
  let noTruncate = false;
  const extraRo = [];
  const extraRw = [];
  const cmd = [];

  const parseTimeoutArg = (raw) => {
    const s = String(raw).trim();
    const n = s ? Number(s) : Number.NaN;
    if (!Number.isInteger(n) || n < MIN_SANDBOX_TIMEOUT_MS || n > MAX_SANDBOX_TIMEOUT_MS) {
      console.error(`sandbox-run: invalid --timeout value '${raw}' (must be integer ${MIN_SANDBOX_TIMEOUT_MS}..${MAX_SANDBOX_TIMEOUT_MS})`);
      process.exit(2);
    }
    return n;
  };

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") { cmd.push(...args.slice(i + 1)); break; }
    if (a === "--check") { checkOnly = true; continue; }
    if (a === "--no-net") { noNet = true; continue; }
    if (a === "--no-net-if-supported") { noNetIfSupported = true; continue; }
    if (a === "--unshare-net") { unshareNet = true; continue; }
    if (a === "--net-registry") { netRegistry = true; continue; }
    if (a === "--ephemeral") { ephemeral = true; continue; }
    if (a === "--read-only") { ro = true; continue; }
    if (a === "--strict-kernel") { strictKernel = true; continue; }
    if (a === "--allow-unsandboxed") { allowUnsandboxed = true; continue; }
    if (a === "--no-truncate") { noTruncate = true; continue; }
    const eq = /^--(root|ro|rw|max-output|timeout)=(.*)$/.exec(a);
    if (eq) {
      if (eq[1] === "root") root = path.resolve(eq[2]);
      else if (eq[1] === "ro") extraRo.push(eq[2]);
      else if (eq[1] === "rw") extraRw.push(eq[2]);
      else if (eq[1] === "timeout") timeoutMs = parseTimeoutArg(eq[2]);
      else {
        const s = String(eq[2]).trim();
        const n = s ? Number(s) : Number.NaN;
        if (!Number.isInteger(n) || n < MIN_MAX_OUTPUT_CHARS) {
          console.error(`sandbox-run: invalid --max-output value '${eq[2]}' (must be integer >= ${MIN_MAX_OUTPUT_CHARS})`);
          process.exit(2);
        }
        maxOutputChars = n;
      }
      continue;
    }
    if (a === "--ro") {
      const next = args[i + 1];
      if (next === undefined || next === "--" || SANDBOX_FLAG_RE.test(next)) {
        ro = true;
      } else {
        extraRo.push(args[++i]);
      }
      continue;
    }
    if (a === "--root" || a === "--rw" || a === "--max-output" || a === "--timeout") {
      if (i + 1 >= args.length) {
        console.error(`sandbox-run: missing value for ${a}`);
        process.exit(2);
      }
      const val = args[++i];
      if (a === "--root") root = path.resolve(val);
      else if (a === "--rw") extraRw.push(val);
      else if (a === "--timeout") timeoutMs = parseTimeoutArg(val);
      else {
        const s = String(val).trim();
        const n = s ? Number(s) : Number.NaN;
        if (!Number.isInteger(n) || n < MIN_MAX_OUTPUT_CHARS) {
          console.error(`sandbox-run: invalid --max-output value '${val}' (must be integer >= ${MIN_MAX_OUTPUT_CHARS})`);
          process.exit(2);
        }
        maxOutputChars = n;
      }
      continue;
    }
    cmd.push(...args.slice(i));
    break;
  }

  if (checkOnly) {
    const caps = sandboxCapabilities({ strictKernel, noCache: true });
    console.log(JSON.stringify(caps, null, 2));
    process.exit(caps.supported ? 0 : 126);
  }
  if (cmd.length === 0) {
    console.error("Usage: node scripts/sandbox-run.mjs [--check] [--strict-kernel] [--root <dir>] [--no-net] [--no-net-if-supported] [--net-registry] [--unshare-net] [--ephemeral] [--ro] [--ro <dir>] [--rw <dir>] [--timeout <ms>] [--max-output <chars>] [--no-truncate] -- <cmd> [args...]");
    process.exit(2);
  }
  const usePipe = !noTruncate && maxOutputChars !== null;
  const r = runInSandbox(cmd, {
    root,
    noNet,
    noNetIfSupported,
    netRegistry,
    unshareNet,
    ephemeral,
    ro,
    extraRo,
    extraRw,
    allowUnsandboxed,
    strictKernel,
    ...(timeoutMs !== null ? { timeout: timeoutMs } : {}),
    ...(usePipe ? { maxOutputChars, stdio: "pipe" } : { noTruncate, stdio: "inherit" }),
  });
  if (usePipe) {
    if (r.stdout) process.stdout.write(r.stdout);
    if (r.stderr) process.stderr.write(r.stderr);
  } else if (r.status === 126 && r.stderr) {
    process.stderr.write(r.stderr);
  }
  process.exit(r.status);
}
