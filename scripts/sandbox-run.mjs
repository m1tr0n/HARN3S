#!/usr/bin/env node
// Cross-platform OS Sandbox Execution Wrapper:
//   - Linux: Kernel Landlock ABI >= 1 (unprivileged), excluding secrets & locking protected files.
//   - Windows / macOS / forced fallback: `userspace-confinement` (script static scan,
//     env scrubbing, per-run isolated TMPDIR, secret vaulting, and chmod 0o444 + SHA-256 protected lock). Run it without arguments for usage.
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import net from "node:net";
import { chmodSync, copyFileSync, cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, renameSync, rmdirSync, rmSync, statSync, symlinkSync, unlinkSync, utimesSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const CORE_URL = existsSync(new URL("./core.mjs", import.meta.url))
  ? new URL("./core.mjs", import.meta.url)
  : new URL("../harness/global/core.mjs", import.meta.url);
const { classifyWriteRefusal, editsInPlace, findExternalScriptArg, HOME, isSecretName, isSecretPath, keyOf, loadProtectedPaths, realpathThroughAncestor, refusalFor, segments, tokenizeShellArgs, writeAtomicJson } = await import(CORE_URL);
const { cutText, extractNestedCommands, read, redirectionsOf, SHELL_BINS, unwrapCommandTokens, visitCommand } = await import(new URL("./shell-parser.mjs", CORE_URL));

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

/** A program the sandbox itself starts, looked up outside the workspace: what lies there would run before the sandbox closes. */
function hostTool(name, root = process.cwd()) {
  const outside = (p) => !`${realpathThroughAncestor(p)}/`.startsWith(`${realpathThroughAncestor(root)}/`);
  for (const dir of String(process.env.PATH || "").split(path.delimiter).filter((d) => path.isAbsolute(d))) {
    const file = path.join(dir, name), st = existsSync(file) ? statSync(file) : null;
    if (st?.isFile() && (st.mode & 0o111) !== 0 && outside(dir) && outside(file)) return file;
  }
  return `/usr/bin/${name}`;
}
// Python loads no module from the workspace or from PYTHONPATH either (-I) and starts faster without site packages (-S).
const PYTHON_FLAGS = ["-I", "-S", "-c"];

// DECISIONS 2026-12-23: with the rights `unshare --keep-caps` leaves it over its own new namespaces, `settle` raises
// loopback and binds folders into place, then gives up every right. The probe for these flags runs the same code.
const KEEP_CAPS_FLAGS = ["-Unpfm", "--mount-proc", "--keep-caps"];
const SETTLE_PY = `
import ctypes, os, stat, sys

libc = ctypes.CDLL(None, use_errno=True)
SYS_CREATE = 444
SYS_ADD_RULE = 445
SYS_RESTRICT = 446
abi = libc.syscall(SYS_CREATE, None, 0, 1)

def need(ok, what):
    if not ok:
        sys.stderr.write(f"sandbox-run: {what} (errno={ctypes.get_errno()})\\n")
        sys.exit(126)

def raise_loopback():
    s = libc.socket(2, 2, 0)  # AF_INET, SOCK_DGRAM; then SIOCSIFFLAGS: UP|LOOPBACK|RUNNING
    request = b"lo".ljust(16, b"\\0") + (0x1 | 0x8 | 0x40).to_bytes(2, sys.byteorder) + bytes(22)
    need(s >= 0 and libc.ioctl(s, 0x8914, request) == 0, "raising loopback failed")
    os.close(s)

# Opens target one name after another, from base on. A link that took the place of a folder since the check leads nowhere: then the result is None.
def hold(target, base="/"):
    fd = os.open(base, os.O_PATH | os.O_CLOEXEC)
    for name in target[len(base):].strip("/").split("/"):
        up, fd = fd, None
        try:
            fd = os.open(name or ".", os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=up)
        except OSError:
            return None
        finally:
            os.close(up)
    return None if stat.S_ISLNK(os.fstat(fd).st_mode) else fd

def bind(binds):
    for src, dst in binds:
        fd = hold(src)
        need(fd is not None, f"{src} is no longer what it was")
        # A socket that is gone by now needs no cover.
        need(libc.mount(b"/proc/self/fd/%d" % fd, os.fsencode(dst), None, ctypes.c_ulong(4096 | 16384), None) == 0 or not os.path.lexists(dst), f"mount on {dst} failed")  # MS_BIND|MS_REC
        os.close(fd)

def settle(binds):
    raise_loopback()
    bind(binds)
    libc.prctl(47, 4, 0, 0, 0)  # PR_CAP_AMBIENT_CLEAR_ALL
    for cap in range(64):
        libc.prctl(24, cap, 0, 0, 0)  # PR_CAPBSET_DROP
    libc.capset((ctypes.c_uint32 * 2)(0x20080522, 0), (ctypes.c_uint32 * 6)())
    with open("/proc/self/status") as f:
        need(not any(int(line.split()[1], 16) for line in f if line.startswith("Cap")), "giving up rights failed")
`;
const LANDLOCK_LAUNCHER_PY = `${SETTLE_PY}
import json
policy_path = sys.argv[1]
with open(policy_path, "r", encoding="utf-8") as f:
    policy = json.load(f)
try:
    os.unlink(policy_path)
except OSError:
    pass

libc.prctl(1, 9, 0, 0, 0)  # PR_SET_PDEATHSIG: killing the process that started this one ends the command
need(abi >= 1, "Landlock unavailable")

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

no_net = bool(policy.get("noNet"))
need(abi >= 4 or not no_net, f"--no-net requires Landlock ABI >= 4 (got abi={abi})")
if policy.get("binds") is not None:  # The bridge below still needs the rights that settle gives up.
    (bind if policy.get("registrySocket") else settle)(policy["binds"])

# Fix 18: registry-only network. This process is uid 0 of its own user and network namespace
# (unshare -Unpf -r): bring loopback up, then a forked bridge passes one loopback port to the
# registry proxy's Unix socket outside. Nothing else in this namespace has a route anywhere.
def start_registry_bridge(sock_path):
    import socket, threading
    raise_loopback()
    lst = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lst.bind(("127.0.0.1", 0))
    lst.listen(64)
    port = lst.getsockname()[1]
    if os.fork() == 0:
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

bridge_port = None
if policy.get("registrySocket"):
    try:
        bridge_port = start_registry_bridge(policy["registrySocket"])
    except OSError as e:
        need(False, f"registry bridge failed: {e}")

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

ruleset_fd = libc.syscall(SYS_CREATE, ctypes.byref(attr), ctypes.sizeof(attr), 0)
need(ruleset_fd >= 0, "landlock_create_ruleset failed")

def add_rule(target, dir_access, file_access):
    # The workspace itself may lie behind a link; every other path was resolved before.
    fd = hold(target, policy["cwd"] if f"{target}/".startswith(f"{policy['cwd']}/") else "/")
    if fd is None:
        return
    pb = PathBeneathAttr(dir_access if stat.S_ISDIR(os.fstat(fd).st_mode) else file_access, fd)
    need(libc.syscall(SYS_ADD_RULE, ruleset_fd, 1, ctypes.byref(pb), 0) == 0, f"landlock_add_rule failed for {target}")
    os.close(fd)

for p in policy.get("dirListOnlyPaths", []):
    add_rule(p, DIR_LIST, FILE_RO)
for p in policy.get("systemRoPaths", []):
    add_rule(os.path.realpath(p), DIR_RO, FILE_RO)
for p in policy.get("roPaths", []):
    add_rule(p, DIR_RO, FILE_RO)
for p in policy.get("rwPaths", []):
    add_rule(p, DIR_RW, FILE_RW)

if bridge_port is not None and abi >= 4:
    class NetPortAttr(ctypes.Structure):
        _pack_ = 1
        _fields_ = [("allowed_access", ctypes.c_uint64), ("port", ctypes.c_uint64)]
    npa = NetPortAttr(2, bridge_port)  # LANDLOCK_ACCESS_NET_CONNECT_TCP to the bridge only
    need(libc.syscall(SYS_ADD_RULE, ruleset_fd, 2, ctypes.byref(npa), 0) == 0, "landlock net rule failed")  # LANDLOCK_RULE_NET_PORT

need(libc.prctl(38, 1, 0, 0, 0) == 0, "prctl PR_SET_NO_NEW_PRIVS failed")
need(libc.syscall(SYS_RESTRICT, ruleset_fd, 0) == 0, "landlock_restrict_self failed")
os.close(ruleset_fd)
os.chdir(policy["cwd"])
cmd = policy["cmd"]
os.execvp(cmd[0], cmd)
`;

const SANDBOX_FLAG_RE = /^--(?:check|no-net(?:-if-supported)?|net-registry|unshare-net|ephemeral|read-only|strict-kernel|allow-unsandboxed|max-output|no-truncate|root|ro|rw)(?:=|$)/;

/** Default per-stream output cap (alphaXiv:2611.harness-cg App. A.1: 20,000-char context offloading). */
export const DEFAULT_MAX_OUTPUT_CHARS = 20_000;
const MIN_MAX_OUTPUT_CHARS = 256;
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

/** Probes Linux Landlock ABI + `unshare -Unpf` + macOS Seatbelt or falls back to `userspace-confinement`. */
export function sandboxCapabilities(options = {}) {
  const strictKernel = Boolean(options?.strictKernel);
  if (process.env.HARNESS_FORCE_USERSPACE_SANDBOX === "1" && !strictKernel) {
    return { supported: true, mechanism: "userspace-confinement", abi: 0, unshareNet: false, darwinSeatbelt: false, reason: "Forced userspace confinement (HARNESS_FORCE_USERSPACE_SANDBOX=1)" };
  }
  const run = (bin, ...args) => spawnSync(hostTool(bin, options?.root), args, { encoding: "utf8", timeout: 3000, killSignal: "SIGKILL" });
  let kernelReason = "", unshareNet = false, mountProc = false, keepCaps = false, darwinSeatbelt = false;

  if (process.platform === "linux") {
    let probe = run("unshare", ...KEEP_CAPS_FLAGS, hostTool("python3", options?.root), ...PYTHON_FLAGS, `${SETTLE_PY}settle([("/usr", "/tmp")])\nprint(abi)`);
    keepCaps = probe.status === 0;
    unshareNet = keepCaps || run("unshare", "-Unpf", "true").status === 0;
    // A private /proc hides host processes and their command lines (DECISIONS 2026-12-07); no `-r`.
    mountProc = keepCaps || (unshareNet && run("unshare", "-Unpfm", "--mount-proc", "true").status === 0);
    if (!keepCaps) probe = run("python3", ...PYTHON_FLAGS, `${SETTLE_PY}print(abi)`);
    if (probe.status !== 0) {
      kernelReason = "python3 unavailable for Landlock syscall ABI";
    } else {
      const abi = Number(String(probe.stdout || "").trim());
      if (Number.isInteger(abi) && abi >= 1) return { supported: true, mechanism: "linux-landlock", abi, unshareNet, mountProc, keepCaps, darwinSeatbelt, fallbackAvailable: true };
      kernelReason = "Kernel Landlock disabled or ABI < 1";
    }
  } else if (process.platform === "darwin") {
    darwinSeatbelt = run("sandbox-exec", "-p", "(version 1)(allow default)", "true").status === 0;
    if (darwinSeatbelt) return { supported: true, mechanism: "darwin-seatbelt", abi: 0, unshareNet: false, darwinSeatbelt: true, fallbackAvailable: true };
    kernelReason = "macOS sandbox-exec unavailable";
  } else kernelReason = `Landlock is Linux-only (platform=${process.platform})`;

  if (strictKernel) return { supported: false, mechanism: null, abi: 0, unshareNet, darwinSeatbelt, reason: kernelReason };
  return { supported: true, mechanism: "userspace-confinement", abi: 0, unshareNet, mountProc, darwinSeatbelt, reason: `${kernelReason}; using userspace-confinement` };
}

/** `unshare` flags for a command's own user, network and PID namespaces, with its own /proc where it works; `settled`: the launcher gives up the rights kept. */
function unshareFlags(caps, settled = false) {
  return settled ? KEEP_CAPS_FLAGS : caps?.mountProc ? ["-Unpfm", "--mount-proc"] : ["-Unpf"];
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
  // The other paths are resolved already, but for the way to the workspace. None is looked up again: a link may have taken the place of a folder since the check.
  const cwd = String(policy.cwd ?? ""), place = both(cwd).at(-1);
  const placed = (paths = []) => paths.flatMap((p) => (place !== cwd && `${p}/`.startsWith(`${cwd}/`) ? [p, place + p.slice(cwd.length)] : [p]));
  policy = { ...policy, dirListOnlyPaths: placed(policy.dirListOnlyPaths), roPaths: placed(policy.roPaths), rwPaths: placed(policy.rwPaths) };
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
  for (const p of policy.dirListOnlyPaths) lines.push(`(allow file-read* (literal ${sbplStr(p)}))`);
  for (const p of policy.roPaths) lines.push(`(allow file-read* (subpath ${sbplStr(p)}))`);
  if (!policy.roPaths.length && !policy.rwPaths.length && cwd) lines.push(`(allow file-read*${policy.ro ? "" : " file-write*"} (subpath ${sbplStr(cwd)}))`);
  for (const p of policy.rwPaths) lines.push(`(allow file-read* file-write* (${p === "/dev/null" ? "literal" : "subpath"} ${sbplStr(p)}))`);
  const atHome = (names) => names.map((name) => path.posix.join(home, name));
  const secretDirs = atHome([".ssh", ".aws", ".docker", ".kube", ".agent-harness"]);
  const customHarnessHome = process.env.AGENT_HARNESS_HOME ? path.resolve(process.env.AGENT_HARNESS_HOME).replace(/\\/g, "/") : "";
  if (customHarnessHome && !secretDirs.includes(customHarnessHome)) secretDirs.push(customHarnessHome);
  lines.push("; Deny ~/.ssh, ~/.aws, ~/.docker, ~/.kube, ~/.agent-harness, and .env*");
  lines.push("(deny file-read* file-write*");
  for (const sd of secretDirs) lines.push(`  (subpath ${sbplStr(sd)})`);
  lines.push(`  (regex #"(^|/)\\.env(\\..*)?$")`);
  lines.push(`  (regex #"(^|/)id_(rsa|dsa|ecdsa|ed25519)(\\.[^.]+)?$")`);
  lines.push(`${atHome([".git-credentials", ".npmrc", ".pypirc", ".netrc"]).map((file) => `  (literal ${sbplStr(file)})`).join("\n")})`);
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

/** Notes in `shared` the files at `abs` or below it that other names lead to as well (hard links), with their `kind`: "protected" or "secret". */
function noteShared(shared, abs, kind) {
  try {
    const st = lstatSync(abs), key = `${st.dev}:${st.ino}`;
    if (st.isDirectory()) for (const name of readdirSync(abs)) noteShared(shared, path.join(abs, name), kind);
    else if (st.nlink > 1 && shared.get(key) !== "secret") shared.set(key, kind);
  } catch {} // It is gone, or nobody can read it.
}
/** What the file at `abs` is by another of its names, as `noteShared` keeps it, or undefined. */
function kindShared(shared, abs) {
  if (!shared?.size) return undefined;
  try { const st = lstatSync(abs); return st.nlink > 1 ? shared.get(`${st.dev}:${st.ino}`) : undefined; } catch { return undefined; }
}

function copyWorkspaceSnapshot(wsRoot, snapDir) {
  mkdirSync(snapDir, { recursive: true, mode: 0o755 });
  chmodSync(snapDir, 0o755);
  const roHostPaths = [], shared = new Map(), later = [];

  function copyDir(srcDir, dstDir, relPrefix) {
    let entries = [];
    try { entries = readdirSync(srcDir, { withFileTypes: true }); } catch { return; }
    for (const entry of entries) {
      if (entry.name === ".git") continue;
      const absSrc = path.join(srcDir, entry.name);
      const rel = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
      const absDst = path.join(dstDir, entry.name);
      if (isSecretPath(rel) || isSecretName(entry.name)) { noteShared(shared, absSrc, "secret"); continue; }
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
        const copy = () => { copyFileSync(absSrc, absDst); chmodSync(absDst, (st.mode & 0o111) ? 0o755 : 0o644); };
        // A file with more names waits until all secret ones are known.
        if (st.nlink > 1) later.push([absSrc, copy]); else copy();
      }
    }
  }

  copyDir(wsRoot, snapDir, "");
  for (const [abs, copy] of later) if (!kindShared(shared, abs)) copy();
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

/**
 * The first entry under `absDir` that keeps a folder from being opened as a whole: a link, a secret name, another name of a
 * file in `shared`, what cannot be read or, under /tmp (`temp`), a repository, a file with a second name or the socket of a program outside.
 */
function closingEntry(absDir, base, temp = false, shared = null) {
  const stack = [absDir], relOf = (abs) => path.relative(base, abs).split(path.sep).join("/") || ".";
  let seen = 0;
  while (stack.length) {
    const cur = stack.pop();
    let children = [];
    try { children = readdirSync(cur, { withFileTypes: true }); } catch (err) { if (err?.code !== "ENOENT") return relOf(cur); }
    if (temp && (seen += children.length) > 20_000) return "too many entries to look at";
    for (const child of children) {
      const childAbs = path.join(cur, child.name), childRel = relOf(childAbs);
      const foreign = temp && (child.name === ".git" || (child.isFile() ? lstatSync(childAbs, { throwIfNoEntry: false })?.nlink > 1 : !child.isDirectory()));
      if (child.isSymbolicLink() || isSecretPath(temp ? childAbs : childRel) || isSecretName(child.name) || foreign || (shared && child.isFile() && kindShared(shared, childAbs))) return childRel;
      if (child.isDirectory() && child.name !== "node_modules" && child.name !== ".git") stack.push(childAbs);
    }
  }
  return false;
}

const MADE_AT = 1; // The time, in seconds, of an empty file made for a command: with any other time the command wrote it.

/** What `fn` gives inside the folder `dir`, which must lie at `place` (null: anywhere). A bare name stays in that folder, whatever takes the name of the folder by then. */
function inFolder(dir, place, fn) {
  const back = process.cwd();
  process.chdir(dir);
  try {
    if (place !== null && process.cwd() !== place) throw new Error(`${dir} is no longer what it was`);
    return fn();
  } finally { process.chdir(back); }
}

/** Makes what a command is about to create in the folder at `place`: a folder (`kind` true), or an empty file with the rights of the file `kind` names. */
const makeEntry = (abs, kind, made, place) => inFolder(path.dirname(abs), place, () => {
  const name = path.basename(abs);
  if (kind === true) { mkdirSync(name); return; }
  writeFileSync(name, "", { flag: "wx", mode: kind ? (statSync(kind).mode & 0o777) | 0o200 : 0o666 });
  utimesSync(name, MADE_AT, MADE_AT);
  made.push([abs, place]);
});

/** Removes an empty file that was made for a command and never written. */
const dropUnwritten = ([abs, place]) => inFolder(path.dirname(abs), place, () => {
  const name = path.basename(abs), st = lstatSync(name, { throwIfNoEntry: false });
  if (st?.isFile() && st.size === 0 && st.mtimeMs === MADE_AT * 1000) rmSync(name, { force: true });
});

export function buildLandlockPolicy(root, options = {}) {
  const wsRoot = path.resolve(root);
  if (options.ro && options.extraRw?.length) {
    throw new Error("--rw cannot be used with read-only --ro mode");
  }
  // A rule holds for one name of a file: files that are closed here and have other names are noted, and a second pass, which gets them as `options.shared`, closes those as well.
  const shared = new Map(), protectedList = loadProtectedEntries(wsRoot);
  const protectedLower = new Set(protectedList.map((p) => p.toLowerCase()));
  const isListed = (relLow) => protectedLower.has(relLow) || protectedList.some((p) => relLow.startsWith(`${p.toLowerCase()}/`));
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
    if (isSecretPath(rawStr) || isSecretPath(rel) || isSecretName(path.basename(abs)) || kindShared(options.shared, abs) === "secret") {
      throw new Error(`${flag} path '${rawStr}' exposes secret credentials`);
    }
    if (existsSync(abs)) {
      const st = lstatSync(abs);
      if (st.isSymbolicLink()) throw new Error(`${flag} path '${rawStr}' must not be a symlink`);
      if (st.isDirectory() && closingEntry(abs, wsRoot, false, options.shared)) {
        throw new Error(`${flag} directory '${rawStr}' contains secret files or symlinks`);
      }
    }
    if (flag === "--rw" && (isListed(relLow) || protectedAncestors.has(relLow) || kindShared(options.shared, abs))) {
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
  let secretExcludedCount = 0, scratchListOnly = null;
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
      const relLow = rel.toLowerCase(), isDir = entry.isDirectory(), other = isDir ? undefined : kindShared(options.shared, abs);

      if (isSecretPath(rel) || isSecretName(entry.name) || other === "secret") {
        secretExcludedCount++;
        if (!options.shared) noteShared(shared, abs, "secret");
        continue;
      }

      const isProtected = forceRo || isListed(relLow) || other === "protected";
      if (isProtected && !forceRo && !options.shared) noteShared(shared, abs, "protected");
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
        const nested = entry.name === ".git" || (!isProtected && protectedAncestors.has(relLow) ? false : closingEntry(abs, wsRoot, false, options.shared));
        if (rel === ".scratch" && nested) scratchListOnly = nested.split("/").slice(0, 2).join("/");
        if (isProtected && !nested) roSet.add(abs);
        else if (nested || protectedAncestors.has(relLow)) classifyDir(abs, rel);
        else rwSet.add(abs);
      } else {
        if (isProtected) roSet.add(abs);
        else rwSet.add(abs);
      }
    }
  }

  classifyDir(wsRoot, "");
  if (shared.size > 0) return buildLandlockPolicy(root, { ...options, shared });
  // DECISIONS 2026-12-23: a new entry the command names in a folder that takes none is made before the command starts; below a new folder it makes the rest.
  const made = [], writes = forceRo ? [] : [...options.writes ?? []], place = writes.length > 0 ? inFolder(wsRoot, null, () => process.cwd()) : "";
  for (const [abs, kind] of writes) {
    let top = abs;
    if (kind === true) while (!existsSync(path.dirname(top))) top = path.dirname(top);
    if (existsSync(top) || !dirListOnlySet.has(path.dirname(top)) || classifyWriteRefusal(abs, wsRoot)) continue;
    try {
      for (const p of [top, abs]) resolveExtraPath(p, "--rw");
      makeEntry(top, kind, made, place + path.dirname(top).slice(wsRoot.length));
      rwSet.add(top);
    } catch {}
  }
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
    scratchListOnly,
    made,
  };
}

const SECRET_ENV_KEY_RE =
  /(?:^|_)(?:TOKEN|SECRET|PASSWORD|PRIVATE_KEY|API_KEY|PAT|DSN)(?:_|$)|^AWS_|^(?:[A-Z0-9_]+_)?(?:DATABASE_URL|POSTGRES(?:QL)?_URL|REDIS_URL|MONGO(?:DB)?_UR[IL])|^(?:SSH_AUTH_SOCK|GPG_AGENT_INFO|NODE_OPTIONS|BASH_ENV|ENV|PYTHONPATH|LD_PRELOAD|LD_LIBRARY_PATH|DYLD_INSERT_LIBRARIES|GIT_ASKPASS|GIT_SSH_COMMAND|(?:HTTPS?|ALL)_PROXY)$/i;
const OBFUSCATED_DECODE_PIPE_RE = /\b(?:base64\b[^;\r\n|]*(?:-[a-zA-Z]*[dD]|--decode)|xxd\b[^;\r\n|]*-[a-zA-Z]*r|openssl\b[^;\r\n|]*(?:enc|base64)[^;\r\n|]*-[a-zA-Z]*d|gzip\b[^;\r\n|]*-[a-zA-Z]*d|gunzip|rev)\b[^;\r\n]*\|[^;\r\n]*\b(?:(?:ba|z|da|k)?sh|pwsh|powershell|python3?|node|bun|deno|perl|ruby|eval)\b|\b(?:(?:ba|z|da|k)?sh\s+-[a-zA-Z]*c|eval)\b[^;\r\n]*\$\([^)]*\b(?:base64\b[^;\r\n)]*(?:-[a-zA-Z]*[dD]|--decode)|xxd\b[^;\r\n)]*-[a-zA-Z]*r)\b/i;
const INTERPRETER_RE = /^(python(?:\d+(?:\.\d+)*)?|node|bun|deno|sh|bash|zsh|dash|ksh|pwsh|powershell)$/;
const SCRIPT_EXT_RE = /\.(py|js|mjs|cjs|ts|mts|sh|bash|zsh|ps1|psm1)$/i;
const WRITE_CALL_RE = /\b(?:writeFileSync|writeFile|appendFileSync|appendFile|truncateSync|truncate|unlinkSync|unlink|rmSync|renameSync|rename|copyFileSync|copyFile|write_text|write_bytes|rmtree|Set-Content|Out-File|Add-Content|Remove-Item)\b|\.(?:write|unlink|remove|replace|rename)\s*\(/i;
const SHELL_MUTATE_LINE_RE = /^\s*(?:rm|unlink|shred|truncate|mv|cp|install|ln|tee|sed\s+[^;\n]*-i|Set-Content|Out-File|Add-Content|Remove-Item|del|rd)\b/i;

// One line for a failed command when `.scratch/` was list-only (DECISIONS 2026-12-12).
export const scratchListOnlyHint = (policy, status) => (!policy?.scratchListOnly || status === 0 ? "" :
  `sandbox-run: .scratch/ takes no new files in the sandbox because ${policy.scratchListOnly} holds a link, a secret-named file or a harness home; move it out of .scratch/.\n`);

const sha256File = (absPath) => createHash("sha256").update(readFileSync(absPath)).digest("hex");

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
function writeSandboxGitConfig(dir, env) {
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
export function withProtectedReadOnlyLock(root, fn) {
  const wsRoot = path.resolve(root);
  recoverOrphanedVaults(wsRoot);
  const records = snapshotProtectedFiles(wsRoot);
  const vaultDir = mkdtempSync(path.join(os.tmpdir(), "harness-secret-vault-"));
  const secretRecords = collectSecretFiles(wsRoot, vaultDir);
  const manifestPath = path.join(vaultStateDir(wsRoot), `active-vault-${process.pid}.json`);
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
    try { rmSync(manifestPath, { force: true }); } catch {}
    if (tampered.length > 0) {
      throw new Error(`Protected file(s) tampered during sandbox execution: ${tampered.join(", ")}`);
    }
  };

  let isAsync = false;
  try {
    if (secretRecords.length > 0 || records.length > 0) {
      try {
        writeAtomicJson(manifestPath, {
          pid: process.pid,
          wsRoot,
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
  const src = isShell ? text : text.replace(/(^|[ \t])\/\/[^\r\n]*/gm, "$1");
  const hitSecret = (s) => isSecretPath(s) || isSecretName(s);
  for (const m of src.matchAll(/(['"`])((?:\\.|(?!\1)[^\\\r\n]){1,512})\1/g)) {
    const raw = !isShell && m[1] === "`" ? m[2].replace(/\$\{[A-Za-z_$][\w$.?]*\}/g, "_") : m[2];
    const inner = raw.trim();
    if (!inner) continue;
    if (hitSecret(inner)) return inner;
    for (const tok of inner.split(/[\s"'`();<>|&=,]+/)) {
      if (tok && !(!isShell && tok.startsWith("${") && !/[\\/]/.test(tok)) && hitSecret(tok)) return tok;
    }
  }
  const rawUnquoted = src.replace(/(['"`])(?:\\.|(?!\1)[^\\\r\n])*\1/g, " ");
  const unquoted = isShell ? rawUnquoted : rawUnquoted.replace(/(^|[\s(=,;!&|?:[{])(\/(?![/*])(?:\\.|\[(?:\\.|[^\]\r\n])*\]|[^/\\\r\n])+\/[dgimsuvy]*)/g, (all, pre, re) => (/[*?+^$\\[\]()]/.test(re) ? `${pre} ` : all));
  for (const m of unquoted.matchAll(/[^\s"'`();<>|&{}[\],]+(?:\/|\\)[^\s"'`();<>|&{}[\],]+/g)) {
    if (!(!isShell && /^\/.+\/[dgimsuvy]*$/.test(m[0]) && /[*?+^$\\[\]()]/.test(m[0])) && hitSecret(m[0])) return m[0];
  }
  const envOrKeyRe = /(?:^|[\s(<,=;|&\[])(\.env(?:\.[A-Za-z0-9_.-]+)?|\.(?:npmrc|pypirc|netrc|git-credentials|pgpass|my\.cnf|yarnrc\.yml|pnpmrc)|credentials\.json|service-account[^\s"'`();<>|&]*\.json|[^\s"'`();<>|&]+\.tfvars(?:\.json)?|id_(?:rsa|dsa|ecdsa|ed25519)(?:\.[A-Za-z0-9_.-]+)?)(?=$|[\s)>.,;|&\]])/gi;
  for (const m of unquoted.matchAll(envOrKeyRe)) if (hitSecret(m[1])) return m[1];
  const extRe = isShell
    ? /(?:^|[\s(<,=;|&])([^\s"'`();<>|&{}[\],]+\.(?:pem|p12|pfx|keystore|jks|key))(?=$|[\s)>.,;|&\]])/gi
    : /(?:^|[\s(<,=;|&])([^\s"'`();<>|&{}[\],]+\.(?:pem|p12|pfx|keystore|jks))(?=$|[\s)>.,;|&\]])/gi;
  for (const m of unquoted.matchAll(extRe)) if (hitSecret(m[1])) return m[1];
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
  const { bin, rawBin, args, envSplitCmd } = unwrapCommandTokens(cmdArgs);
  const inlinePayloads = envSplitCmd ? [{ text: envSplitCmd, label: "<env -S>", isShell: true }] : [];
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
      const u = unwrapCommandTokens(tokenizeShellArgs(seg));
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

const quoteShellArgs = (cmdArgs) => cmdArgs.map((a) => (/[^A-Za-z0-9_./:=+-]/.test(a) ? `'${a.replace(/'/g, "'\\''")}'` : a)).join(" ");
/** The text a command of the form `bash -c <text>` gives its shell, else null. */
const shellText = (cmdArgs) => (cmdArgs.length === 3 && SHELL_BINS.has(cmdArgs[0]) && cmdArgs[1] === "-c" ? cmdArgs[2] : null);

/**
 * bash 3.2, the bash of macOS, keeps every heredoc in the system's temp folder, which is closed to the sandbox (DECISIONS
 * 2026-12-23). Returns the command with its heredocs moved to files in `dir`, or unchanged when the text of one depends on the run.
 */
export function heredocFiles(cmdArgs, dir) {
  const text = shellText(cmdArgs) ?? "", [now, old] = ["sh", "old"].map((mode) => read(text, mode)), edits = [], escaped = /\\([\\$`]|\n)/g;
  const places = ({ cuts }) => String(cuts.map((cut) => cut.slice(0, 2)).sort());
  if (!text || now.unsure || now.deep || now.open >= 0 || places(now) !== places(old)) return cmdArgs;
  for (const [from, to, , hd] of now.cuts.filter((cut) => cut[3])) {
    const lines = text.slice(hd.from, hd.to), file = path.join(dir, `heredoc-${edits.length / 2 + 1}`);
    if (!hd.end || (!hd.quoted && /[$`]/.test(lines.replace(escaped, "")))) return cmdArgs;
    const body = hd.quoted ? lines : lines.replace(escaped, (_, c) => c.trim());
    writeFileSync(file, hd.strip ? body.replace(/^\t+/gm, "") : body);
    edits.push([from, to, `${text.slice(from, text.indexOf("<", from))}<${quoteShellArgs([file])}`], [hd.from, hd.end, text.slice(hd.from, hd.end).replace(/[^\n]+/g, "")]);
  }
  return [...cmdArgs.slice(0, 2), cutText(text, edits)];
}

const TMP_NAME_RE = /(?:(?<![\w.~/$}-])|(?<=:\/\/\/?))\/tmp\/[\w@%+=./-]+/g;

/**
 * The names a command gives the sandbox (DECISIONS 2026-12-23): `writes`, the new entries it makes (`false` for a file, `true`
 * for a folder, the source for a copy), `passing`, those it removes, moves or replaces itself, and `temp`, every path under /tmp
 * in its words, its inline code and its heredocs.
 */
export function namedPaths(cmdArgs, root) {
  const text = shellText(cmdArgs) ?? quoteShellArgs(cmdArgs);
  const writes = new Map(), temp = new Set(), passing = new Set();
  let cwd = path.resolve(root), seen = "", bodies = "";
  // A pattern, a brace list, a home folder or a value known only at run time names nothing.
  const resolve = (word) => (word && !/^~|[$`*?[{\ue000\ue001\0]/.test(word) && (cwd || path.isAbsolute(word)) ? path.resolve(cwd ?? "/", word) : null);
  const note = (abs) => { if (abs?.startsWith("/tmp/")) temp.add(abs); return abs; };
  const write = (word, kind = false) => {
    const abs = note(resolve(word));
    // A file the command looks at first must stay missing until the command writes it.
    if (abs && !new RegExp(`(?<![\\w.-])${escapeRegex(path.basename(abs))}(?![\\w-])`).test(seen)) writes.set(abs, kind);
  };
  visitCommand(text, {
    ps: false,
    onHeredoc: (hd) => { bodies += `\n${hd.body}`; return null; },
    onPart: ({ tokens, unwrapped }) => {
      const { bin, args } = unwrapped, options = args.filter((a) => a.startsWith("-")), operands = args.filter((a) => !a.startsWith("-"));
      for (const { op, target } of redirectionsOf(tokens)) if (op.includes(">") && !target.startsWith("&")) write(target); else note(resolve(target));
      if (bin === "tee" || (bin === "touch" && options.length === 0)) for (const file of operands) write(file);
      else if (bin === "cp" && args.length === 2 && options.length === 0) write(args[1], resolve(args[0]) ?? false);
      else if (bin === "mkdir" && options.length > 0 && options.every((o) => /^-(?:p|v|pv|vp)$|^--(?:parents|verbose)$/.test(o)) && options.some((o) => /p/.test(o))) for (const dir of operands) write(dir, true);
      const replaces = /^(?:rm|rmdir|unlink|mv)$/.test(bin) || editsInPlace(bin, args);
      for (const word of operands) { const abs = note(resolve(word)); if (replaces) passing.add(abs); }
      if (/^(?:cd|chdir|pushd|popd)$/.test(bin)) cwd = args.length === 1 && args[0] !== "-" ? resolve(args[0]) : null;
      if (bin === "find") seen += `\n${args.slice(0, args.findIndex((a) => /^-(?:exec|ok)/.test(a))).join(" ")}`;
      // Text that is only printed or stored looks at nothing; code handed to a shell is read as commands of its own.
      if (!/^(?:|echo|printf|export|declare|typeset|local|readonly)$/.test(bin) && extractNestedCommands(unwrapped).length === 0) seen += `\n${tokens.join(" ")}${bodies}`;
      bodies = "";
      return null;
    },
  });
  for (const [name] of text.matchAll(TMP_NAME_RE)) note(path.resolve(name.replace(/\.+$/, "")));
  return { writes, temp, passing };
}

/** A name under /tmp the sandbox neither opens nor makes: a secret, a repository or a folder of the harness itself. */
const closedTmpName = (name) => isSecretPath(name) || name.split("/").some((part) => part === ".git" || isSecretName(part)) || /^\/tmp\/harness-(?:sandbox|secret-vault)-/.test(name);

/** Why the sandbox keeps the entry of /tmp that a command names closed (`at`: its place on disk), or null. */
function tmpRefusal(name, at) {
  try {
    const st = lstatSync(at);
    if (realpathSync(at) !== at) return "it is a link or lies behind one";
    if (st.uid !== process.getuid()) return "it belongs to another user";
    if (closedTmpName(name)) return "it may hold secrets or run as code";
    if (!st.isDirectory()) return st.isFile() && st.nlink === 1 ? null : "it is no plain file with one name";
    const hit = closingEntry(at, at, true);
    return hit ? `it holds ${hit}` : null;
  } catch { return "it is gone"; }
}

/**
 * Opens the entries of /tmp that a command names, a file with the folder around it: in a /tmp of its own where the launcher can
 * bind one (`policy.binds`), else in place. Returns what to do after the run: it keeps the results the command names and returns
 * a message or "".
 */
function openTemp({ writes, temp, passing }, policy, sandboxTmp, workTmp) {
  const realTmp = realpathSync("/tmp"), onDisk = (name) => realTmp + name.slice(4), inOwn = (name) => own + name.slice(4);
  const inside = (a, b) => a === b || a.startsWith(`${b}/`);
  // Landlock looks through mounts: with the workspace or a program under /tmp, an own /tmp would open what their rules close.
  const ruled = [policy.cwd, ...policy.systemRoPaths, ...policy.roPaths].map((p) => realpathThroughAncestor(p));
  const own = policy.binds && realTmp === "/tmp" && !ruled.some((p) => inside(p, "/tmp")) ? path.join(sandboxTmp, "own") : null;
  const names = [...temp].filter((name) => !inside(onDisk(name), ruled[0])).sort((a, b) => a.length - b.length);
  const opened = [], closed = [], veiled = [], reasons = new Map();
  const isOpen = (name) => opened.some((o) => inside(name, o));
  const refusal = (name) => {
    if (!reasons.has(name)) reasons.set(name, ruled.some((p) => inside(p, onDisk(name))) ? "the sandbox has rules of its own there" : tmpRefusal(name, onDisk(name)));
    return reasons.get(name);
  };
  const around = (name) => { do name = path.dirname(name); while (!existsSync(onDisk(name))); return name; };
  const open = (name) => {
    opened.push(name);
    if (!own) { policy.rwPaths.push(onDisk(name)); return; }
    const isFolder = lstatSync(name).isDirectory();
    mkdirSync(isFolder ? inOwn(name) : path.dirname(inOwn(name)), { recursive: true });
    if (!isFolder) writeFileSync(inOwn(name), "");
    policy.binds.push([name, inOwn(name)]);
  };
  if (own) {
    mkdirSync(own, { mode: 0o700 });
    if (inside(workTmp, "/tmp")) open(workTmp);
  }
  for (const name of names) {
    if (isOpen(name)) continue;
    const st = lstatSync(onDisk(name), { throwIfNoEntry: false }), folder = st?.isDirectory() ? name : around(name);
    const why = folder === "/tmp" ? null : refusal(folder), bad = st && folder !== name ? refusal(name) : why, top = name.split("/", 3).join("/");
    try {
      // A script reads and writes what lies next to it.
      if (folder !== "/tmp" && !why) open(folder);
      else if (bad) closed.push(`${name} (${bad})`);
      else if (st) open(name);
      // A new entry is made at once: the user sees it while the command runs and keeps it when the host stops the command. An
      // entry of an own /tmp that is bound into place cannot be removed or replaced, so what the command does that to waits.
      else if (writes.has(name) && (writes.get(name) === true || name === top) && !closedTmpName(name) && !(own && passing.has(top))) { makeEntry(onDisk(top), writes.get(name), policy.made, realTmp); open(top); }
    } catch {} // It went away in the meantime, or cannot be made.
  }
  if (own) {
    // What the text does not name stays in sight, but closed: a program is told "Permission denied", not "No such file".
    const shown = new Set(["/tmp"]);
    for (const name of opened) for (let dir = path.dirname(name); !shown.has(dir); dir = path.dirname(dir)) shown.add(dir);
    for (const dir of [...shown].filter((d) => !isOpen(d))) {
      let entries = [];
      try { entries = inFolder(dir, dir, () => readdirSync(".", { withFileTypes: true }).slice(0, 1000)); } catch {}
      for (const entry of entries) {
        const name = path.join(dir, entry.name);
        if (existsSync(inOwn(name))) continue;
        if (entry.isDirectory()) mkdirSync(inOwn(name), { mode: 0 }); else writeFileSync(inOwn(name), "", { mode: 0 });
        veiled.push(name);
      }
    }
    policy.binds.push([own, "/tmp"]);
    policy.rwPaths.push("/tmp");
  }
  const say = (what, list) => (list.length > 0 ? `sandbox-run: ${what}: ${list.slice(0, 3).join(", ")}${list.length > 3 ? ` and ${list.length - 3} more` : ""}\n` : "");
  return () => {
    let message = say("closed to the sandbox", closed);
    if (own) try {
      const gone = veiled.filter((name) => {
        const st = lstatSync(inOwn(name), { throwIfNoEntry: false });
        if (st && (st.mode & 0o777) === 0) try { (st.isDirectory() ? rmdirSync : unlinkSync)(inOwn(name)); } catch {}
        return !st;
      });
      // What is kept gets into a closed folder beside its place first and takes its new name in one step: a link put in its way in between leads nowhere.
      const left = [], tops = new Set();
      let near = null;
      for (const name of names) {
        try {
          if (isOpen(name) || lstatSync(name, { throwIfNoEntry: false }) || around(name) !== "/tmp" || tmpRefusal(name, inOwn(name))) continue;
          const at = (near ??= mkdtempSync("/tmp/harness-sandbox-")) + name.slice(4);
          mkdirSync(path.dirname(at), { recursive: true });
          try { renameSync(inOwn(name), at); } catch { cpSync(inOwn(name), at, { recursive: true }); }
          opened.push(name);
          tops.add(name.split("/", 3).join("/"));
        } catch {}
      }
      for (const top of tops) try { renameSync(near + top.slice(4), top); } catch { left.push(top); }
      if (near) rmSync(near, { recursive: true, force: true });
      message += say("/tmp in the sandbox is its own, and entries the command does not name are not removed", gone);
      const look = (dir) => {
        for (const e of readdirSync(inOwn(dir), { withFileTypes: true })) {
          const name = path.join(dir, e.name);
          if (isOpen(name) || name.startsWith("/tmp/.")) continue;
          if (e.isDirectory() && opened.some((o) => inside(o, name))) look(name);
          else if (!e.isDirectory() || readdirSync(inOwn(name)).length > 0) left.push(name);
        }
      };
      look("/tmp");
      left.sort();
      message += say("/tmp in the sandbox is its own, and files the command does not name are not kept", left);
    } catch {} // The command left a folder that cannot be read.
    return message;
  };
}

/**
 * Covers the sockets of programs outside, which Landlock leaves open: the folders where running programs keep them with an empty one, unless
 * the policy or PATH names something there, and each other socket the kernel lists with /dev/null.
 */
function coverSockets(policy, sandboxTmp) {
  const under = (p, dir) => p === dir || p.startsWith(`${dir}/`), empty = path.join(sandboxTmp, "none"), binds = policy.binds ?? [];
  const isSocket = (at) => { try { return lstatSync(at).isSocket(); } catch { return false; } };
  const used = [policy.cwd, ...policy.systemRoPaths, ...policy.roPaths, ...policy.rwPaths, ...String(process.env.PATH || "").split(path.delimiter)].flatMap((p) => [p, realpathThroughAncestor(p)]);
  const folders = ["/run", "/var/run", "/mnt/wsl", "/mnt/wslg"].filter((dir) => existsSync(dir) && realpathSync(dir) === dir && !used.some((p) => under(p, dir)));
  const hidden = [sandboxTmp, ...folders, ...binds.map(([, at]) => at)];
  let listed = "";
  try { listed = readFileSync("/proc/net/unix", "utf8"); } catch {}
  const names = new Set([...listed.matchAll(/^(?:\S+ +){7}(\/.*)$/gm)].map(([, at]) => at)), sockets = new Set([...names].map((at) => realpathThroughAncestor(at)));
  mkdirSync(empty);
  // They come first: behind a /tmp of its own `empty` is out of reach.
  policy.binds = [...folders.map((dir) => [empty, dir]), ...[...sockets].filter((at) => !hidden.some((dir) => under(at, dir)) && isSocket(at)).map((at) => ["/dev/null", at]), ...binds];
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
  const strictKernel = Boolean(options.strictKernel), ro = Boolean(options.ro), ephemeral = Boolean(options.ephemeral);
  const caps = sandboxCapabilities({ strictKernel, root });
  let fallbackWarning = "";
  const warn = (text) => { if (options.stdio === "inherit") process.stderr.write(text); else fallbackWarning += text; };
  const blocked = (message, extra = {}) => ({ status: 126, stdout: "", stderr: `${fallbackWarning}sandbox-run: ${message}\n`, sandboxed: false, ...extra });
  if (!caps.supported) {
    if (!options.allowUnsandboxed || strictKernel) return blocked(caps.reason);
    const spawnArgs = resolveWin32Spawn(cmdArgs);
    const direct = spawnSync(spawnArgs[0], spawnArgs.slice(1), { cwd: root, encoding: "utf8", stdio: options.stdio ?? "pipe" });
    return { status: direct.status ?? 1, stdout: direct.stdout ?? "", stderr: direct.stderr ?? "", sandboxed: false };
  }
  if (ro && options.extraRw?.length) return blocked("--rw cannot be used with read-only --ro mode");
  const nestedUnshareFallback = Boolean(options.unshareNet && !caps.unshareNet);
  if (nestedUnshareFallback) {
    if (caps.mechanism !== "linux-landlock" || caps.abi < 4 || options.strictUnshare) return blocked("--unshare-net requires Linux unshare -Unpf support", { sandboxMode: "blocked" });
    warn(`sandbox-run: nested unshare -Unpf unavailable (EPERM); falling back to Landlock ABI ${caps.abi} network restriction\n`);
  }
  // Fix 18: registry-only network where the platform can hold it; elsewhere the network is off.
  const netRegistryMode = options.netRegistry ? registryModeFor(caps) : null;
  if (netRegistryMode === "off") {
    options = { ...options, noNetIfSupported: true };
    warn(`sandbox-run: --net-registry needs Linux user+network namespaces or macOS Seatbelt (${caps.mechanism}); the network is off\n`);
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
    return blocked(`--no-net requires Landlock ABI >= 4 (got abi=${caps.abi})`, { sandboxMode: "blocked" });
  }
  if (netRegistryMode !== "off" && options.noNetIfSupported && !options.noNet && !effectiveNoNet) {
    const label = caps.mechanism === "userspace-confinement" ? "userspace" : (caps.mechanism || "landlock");
    warn(`sandbox-run: --no-net-if-supported fell back to proxy/env stripping (${label} abi=${caps.abi})\n`);
  }
  // `unshare` does not pass a polite stop signal on, so its command would outlive the limit.
  const viaNetns = netRegistryMode === "linux-netns", limit = options.timeout ?? 60_000, killSignal = useUnshareNet || viaNetns ? "SIGKILL" : "SIGTERM";
  const outcome = { sandboxed: true, mechanism: caps.mechanism, abi: caps.abi, unshareNet: useUnshareNet, ephemeral, ro };
  const start = ([bin, ...args], cwd) => spawnSync(bin, args, { cwd, encoding: "utf8", stdio: options.stdio ?? "pipe", timeout: limit, killSignal, env });
  /** The result of a run; `notes` are the runner's own lines, which follow the output of the command. */
  const report = (res, notes = "", extra = {}) => {
    if (res.error) notes += res.error.code === "ETIMEDOUT" ? `The sandbox stopped the command at its time limit (${limit / 1000} s).\n` : `${res.error.message}\n`;
    if (options.stdio === "inherit") process.stderr.write(notes);
    const stderr = options.stdio === "inherit" ? res.stderr ?? "" : `${fallbackWarning}${res.stderr ?? ""}${notes}`;
    return applySandboxOutputCap({ status: res.status ?? 1, stdout: res.stdout ?? "", stderr, signal: res.signal ?? null, ...outcome, ...extra }, options, root);
  };

  const sandboxTmp = realpathSync(mkdtempSync(path.join(os.tmpdir(), "harness-sandbox-")));
  chmodSync(sandboxTmp, 0o755);
  const workTmp = path.join(sandboxTmp, "tmp");
  mkdirSync(workTmp, { mode: 0o755 });
  chmodSync(workTmp, 0o755);
  const env = scrubSandboxEnv(options.env ?? process.env, workTmp);
  let registry = null, policy = null;
  try {
    if (netRegistryMode === "linux-netns" || netRegistryMode === "darwin-seatbelt") {
      registry = startRegistryProxy(sandboxTmp, viaNetns);
      if (!registry) return blocked("the registry proxy did not start", { sandboxMode: "blocked", netRegistry: netRegistryMode });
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

    if (caps.mechanism === "userspace-confinement") {
      const scan = scanScriptFiles(cmdArgs, effectiveRoot);
      const refusal = scan.ok
        ? findSymlinkSecretRefusal(cmdArgs, effectiveRoot) || refusalFor(quoteShellArgs(cmdArgs), { protectedPaths: loadProtectedEntries(effectiveRoot), root: effectiveRoot, homeOpen: true })
        : scan.reason;
      if (refusal) return blocked(refusal, { ...outcome, unshareNet: false });
      try {
        const baseArgs = resolveWin32Spawn(cmdArgs);
        return report(withProtectedReadOnlyLock(effectiveRoot, () => start(useUnshareNet ? [hostTool("unshare", root), ...unshareFlags(caps), "--", ...baseArgs] : baseArgs, effectiveRoot)));
      } catch (err) {
        return blocked(err?.message || "protected file tampering detected", { ...outcome, unshareNet: false });
      }
    }

    const settled = Boolean(caps.keepCaps && useUnshareNet && !viaNetns), covers = settled || Boolean(caps.keepCaps && viaNetns);
    let keepTemp = () => "";
    try {
      const named = ro || snap ? null : namedPaths(cmdArgs, root);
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
        writes: named?.writes,
      });
      if (registry?.sockPath) policy.registrySocket = registry.sockPath;
      if (registry?.port) policy.registryPort = registry.port;
      if (registry) policy.roPaths = [...(policy.roPaths || []), ...caBundlesFromEnv(options.env ?? process.env)];
      if (settled) policy.binds = [];
      if (settled && existsSync("/dev/shm")) {
        // Shared memory of its own: Python's multiprocessing keeps its locks there.
        mkdirSync(path.join(sandboxTmp, "shm"));
        policy.binds.push([path.join(sandboxTmp, "shm"), "/dev/shm"]);
        policy.rwPaths.push("/dev/shm");
      }
      if (named && existsSync("/tmp")) keepTemp = openTemp(named, policy, sandboxTmp, workTmp);
      if (!policy.binds?.some(([, at]) => at === "/tmp")) cmdArgs = heredocFiles(cmdArgs, workTmp);
      if (covers) coverSockets(policy, sandboxTmp);
    } catch (err) {
      return blocked(err?.message || "invalid sandbox policy", outcome);
    }

    const policyFile = path.join(sandboxTmp, ".policy"), seatbelt = caps.mechanism === "darwin-seatbelt";
    writeFileSync(policyFile, seatbelt ? buildSeatbeltProfile(policy) : JSON.stringify({ ...policy, cmd: cmdArgs }), { encoding: "utf8", mode: 0o644 });
    const namespaces = viaNetns ? [covers ? "-Unpfm" : "-Unpf", "-r"] : useUnshareNet ? unshareFlags(caps, settled) : null;
    const launcher = [hostTool("python3", root), ...PYTHON_FLAGS, LANDLOCK_LAUNCHER_PY, policyFile];
    const res = start(seatbelt ? [hostTool("sandbox-exec", root), "-f", policyFile, ...cmdArgs] : namespaces ? [hostTool("unshare", root), ...namespaces, ...launcher] : launcher, policy.cwd);
    const sandboxMode = viaNetns ? "landlock+netns-registry" : useUnshareNet ? "landlock+unshare" : `landlock-abi${caps.abi}${nestedUnshareFallback ? "-nested-fallback" : ""}`;
    return report(res, keepTemp() + scratchListOnlyHint(policy, res.status), { netRegistry: netRegistryMode, ...(seatbelt ? {} : { sandboxMode, nestedUnshareFallback }) });
  } finally {
    if (registry) { try { registry.child.kill(); } catch {} }
    for (const entry of policy?.made ?? []) try { dropUnwritten(entry); } catch {}
    rmSync(sandboxTmp, { recursive: true, force: true });
  }
}

/** Fix 18: how `--net-registry` can be held on this machine: `linux-netns`, `darwin-seatbelt` or `off`. */
export function registryModeFor(caps = sandboxCapabilities()) {
  if (caps.mechanism === "darwin-seatbelt") return "darwin-seatbelt";
  if (caps.mechanism === "linux-landlock" && caps.unshareNet) {
    const probe = spawnSync(hostTool("unshare"), ["-Unpf", "-r", "true"], { encoding: "utf8", timeout: 3000 });
    if (probe.status === 0) return "linux-netns";
  }
  return "off";
}

const FLAGS = new Map(Object.entries({
  "--check": "checkOnly", "--no-net": "noNet", "--no-net-if-supported": "noNetIfSupported", "--unshare-net": "unshareNet", "--net-registry": "netRegistry", "--ephemeral": "ephemeral",
  "--read-only": "ro", "--strict-kernel": "strictKernel", "--allow-unsandboxed": "allowUnsandboxed", "--no-truncate": "noTruncate",
}));

/** The options of a runner call and its command (`cmd`), or `{ error }`. The host sets the time limit, so there is none here. */
export function parseCommandLine(argv) {
  const out = { root: process.cwd(), extraRo: [], extraRw: [], timeout: 0, cmd: [] };
  for (let i = 0; i < argv.length; i++) {
    const [, flag, inline] = /^(--(?:root|ro|rw|max-output))=(.*)$/s.exec(argv[i]) ?? [null, argv[i]];
    if (FLAGS.has(flag)) { out[FLAGS.get(flag)] = true; continue; }
    if (!/^--(?:root|ro|rw|max-output)$/.test(flag)) { out.cmd = argv.slice(flag === "--" ? i + 1 : i); break; }
    const value = inline ?? argv[i + 1];
    if (flag === "--ro" && inline === undefined && (value === undefined || value === "--" || SANDBOX_FLAG_RE.test(value))) { out.ro = true; continue; }
    if (value === undefined) return { error: `missing value for ${flag}` };
    if (inline === undefined) i++;
    if (flag === "--root") out.root = path.resolve(value);
    else if (flag === "--ro") out.extraRo.push(value);
    else if (flag === "--rw") out.extraRw.push(value);
    else {
      out.maxOutputChars = value.trim() ? Number(value) : Number.NaN;
      if (!Number.isInteger(out.maxOutputChars) || out.maxOutputChars < MIN_MAX_OUTPUT_CHARS) return { error: `invalid --max-output value '${value}' (must be integer >= ${MIN_MAX_OUTPUT_CHARS})` };
    }
  }
  return out;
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
  const { cmd, error, checkOnly, ...options } = parseCommandLine(process.argv.slice(2));
  if (error) {
    console.error(`sandbox-run: ${error}`);
    process.exit(2);
  }
  if (checkOnly) {
    const caps = sandboxCapabilities({ strictKernel: options.strictKernel });
    console.log(JSON.stringify(caps, null, 2));
    process.exit(caps.supported ? 0 : 126);
  }
  if (cmd.length === 0) {
    console.error("Usage: node scripts/sandbox-run.mjs [--check] [--strict-kernel] [--root <dir>] [--no-net] [--no-net-if-supported] [--net-registry] [--unshare-net] [--ephemeral] [--ro] [--ro <dir>] [--rw <dir>] [--max-output <chars>] [--no-truncate] -- <cmd> [args...]");
    process.exit(2);
  }
  const r = runInSandbox(cmd, { ...options, stdio: !options.noTruncate && options.maxOutputChars ? "pipe" : "inherit" });
  if (r.stdout) process.stdout.write(r.stdout);
  if (r.stderr) process.stderr.write(r.stderr);
  process.exit(r.status);
}
