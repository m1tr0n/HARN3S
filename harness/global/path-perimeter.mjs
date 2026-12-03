// Canonical File, Symlink, Secret & Brain-Artifact Perimeter Classifier (v5.5 Deep Module).
// Extracted from harness/global/core.mjs to enforce left-to-right VFS symlink/dangling-link resolution,
// cloud/token/procfs secret rules, read-only offloaded spill logs, and Antigravity/Jetski brain boundaries.
import { lstatSync, readlinkSync, realpathSync } from "node:fs";
import os from "node:os";
import path from "node:path";

export const HOME = process.env.AGENT_HARNESS_HOME || path.join(os.homedir(), ".agent-harness");
export const getHarnessHome = () => process.env.AGENT_HARNESS_HOME || HOME;
export const expandHomePath = (p) => String(p ?? "").replace(/^~(?=\/|$)/, os.homedir().replace(/\\/g, "/"));
export const deobfuscatePsToken = (tok) => String(tok ?? "").replace(/`([^`\s])/g, "$1");

const SAFE_ENV_SUFFIX = /\.(example|sample|template|dist|defaults?|schema|test)$/i;
const SECRET_PATH_RE = /(?:^|\/)(?:\.aws(?:\/.*)?|\.ssh(?:\/(?!.*\.pub$).*)?|\.gnupg(?:\/.*)?|\.kube(?:\/.*)?|\.docker\/config\.json|\.config\/(?:gh\/hosts\.yml|gcloud(?:\/.*)?)|\.azure(?:\/.*)?|opt\/antigravity\/tokens(?:\/.*)?|proc\/[^/]+(?:\/task\/[^/]+)?\/environ|\.claude\/\.credentials\.json|\.agent-harness(?:\/.*)?|\.(?:git-credentials|pgpass|my\.cnf|yarnrc\.yml|pnpmrc|terraformrc|credentials\.json)|credentials\.json|service-account[^/]*\.json|[^/]+\.tfvars(?:\.json)?)$/i;
const GLOB_META_RE = /[*?[\]]/;
const SECRET_GLOB_PROBES = [
  ...[".env", ".env.local", ".env.production", ".env.development", ".env.prod", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "server.pem", "server.key", "cert.p12", "cert.pfx", "app.keystore", "app.jks", ".npmrc", ".pypirc", ".netrc", ".git-credentials", ".pgpass", ".pnpmrc", ".terraformrc", "prod.tfvars"].map((p) => [p, "s"]),
  ...["credentials.json", "service-account.json", ".yarnrc.yml", ".my.cnf"].map((p) => [p, "g"]),
  ...[".aws/credentials", ".aws/config", ".ssh/config", ".ssh/authorized_keys", ".gnupg/secring.gpg", ".docker/config.json", ".kube/config", ".config/gh/hosts.yml", ".config/gcloud/credentials.db", ".azure/accessTokens.json", "opt/antigravity/tokens/gh", "proc/self/environ", ".claude/.credentials.json", ".agent-harness/state.json"].map((p) => [p, "d"]),
];

/** Strips Windows NTFS Alternate Data Stream suffixes (`::$DATA`, `:stream`) and trailing dots/spaces per segment. */
export function stripNtfsArtifacts(raw) {
  const s = String(raw ?? "").trim();
  if (!s) return "";
  const dm = /^([A-Za-z]:)(.*)$/.exec(s), drive = dm ? dm[1] : "", parts = (dm ? dm[2] : s).split(/([/\\]+)/);
  for (let i = 0; i < parts.length; i += 2) if (parts[i] && parts[i] !== "." && parts[i] !== "..") parts[i] = parts[i].replace(/:.*$/, "").replace(/[. ]+$/, "");
  return `${drive}${parts.join("")}`;
}

function canonExistingBase(baseRoot) {
  const abs = path.resolve(baseRoot || "."), tail = [];
  let cur = abs;
  while (true) {
    try { return path.join(realpathSync.native(cur), ...tail); } catch {
      const p = path.dirname(cur);
      if (p === cur) return path.join(cur, ...tail);
      tail.unshift(path.basename(cur)); cur = p;
    }
  }
}

/** Left-to-right VFS path resolver expanding live & dangling symlinks (`lstatSync`+`readlinkSync`) before `..` segments. */
export function resolveCanonicalPath(rawPath, baseRoot = process.cwd()) {
  const cleaned = expandHomePath(stripNtfsArtifacts(String(rawPath ?? "").trim().replace(/^["']|["']$/g, "")).replace(/\\/g, "/"));
  const isAbs = path.posix.isAbsolute(cleaned) || /^[A-Za-z]:/.test(cleaned);
  let cur = isAbs ? path.parse(path.resolve(cleaned)).root : canonExistingBase(baseRoot);
  const queue = (isAbs ? cleaned.replace(/^[A-Za-z]:[\\/]*|^\/+/, "") : (cleaned || ".")).split("/"), tail = [];
  let hops = 0;
  while (queue.length > 0) {
    const seg = queue.shift();
    if (!seg || seg === ".") continue;
    if (seg === "..") { if (tail.length > 0) tail.pop(); else cur = path.dirname(cur); continue; }
    if (tail.length > 0) { tail.push(seg); continue; }
    const next = path.join(cur, seg);
    try {
      const st = lstatSync(next);
      if (st.isSymbolicLink()) {
        if (++hops > 40) return path.resolve(baseRoot, cleaned || ".");
        const lt = expandHomePath(stripNtfsArtifacts(readlinkSync(next)).replace(/\\/g, "/"));
        if (path.posix.isAbsolute(lt) || /^[A-Za-z]:/.test(lt)) {
          cur = path.parse(path.resolve(lt)).root;
          queue.unshift(...lt.replace(/^[A-Za-z]:[\\/]*|^\/+/, "").split("/"));
        } else queue.unshift(...lt.split("/"));
      } else {
        try { cur = realpathSync.native(next); } catch { cur = next; }
      }
    } catch { tail.push(seg); }
  }
  return tail.length > 0 ? path.join(cur, ...tail) : cur;
}

/** True when a path, filename, or glob basename targets live credentials or private keys. */
export function isSecretName(name) {
  const cleaned = stripNtfsArtifacts(String(name ?? "").trim().replace(/^["']|["']$/g, ""));
  if (!cleaned || cleaned.startsWith("-")) return false;
  const base = path.posix.basename(cleaned.replace(/\\/g, "/"));
  if (!base) return false;
  if (/^\*?\.env\b/i.test(base) || /^\.env\*/i.test(base)) return !SAFE_ENV_SUFFIX.test(base);
  if (/^id_(?:\*|(?:rsa|dsa|ecdsa|ed25519)(?:\*|\..*)?)$/i.test(base) && !/\.pub$/i.test(base)) return true;
  return /^\.(npmrc|pypirc|netrc|terraformrc)$/i.test(base) || /\.(pem|p12|pfx|key|keystore|jks)$/i.test(base);
}

function globSegmentsToRegex(segs) {
  return segs.map((seg) => {
    if (seg === "**") return ".*";
    let s = "";
    for (let i = 0; i < seg.length; i++) {
      const c = seg[i];
      if (c === "*" || c === "?") s += c === "*" ? "[^/]*" : "[^/]";
      else if (c === "[" && seg.indexOf("]", i + 2) !== -1) { const end = seg.indexOf("]", i + 2), b = seg.slice(i + 1, end); s += `[${(b.startsWith("!") ? `^${b.slice(1)}` : b).replace(/\\/g, "\\\\")}]`; i = end; }
      else s += c.replace(/[.+^${}()|\\[\]]/g, "\\$&");
    }
    return s;
  }).join("/");
}

/** True when a glob argument (`.en*`, `.e?v`, `*.pe?`, `.aws/cred*`) could expand to a secret file. */
export function globMayMatchSecret(raw) {
  const norm = String(raw ?? "").trim().replace(/^["']|["']$/g, "").replace(/\\/g, "/").replace(/\/+$/, "");
  if (!norm || norm.startsWith("-") || !GLOB_META_RE.test(norm)) return false;
  const gsegs = norm.split("/").filter((s) => s && s !== ".");
  if (!gsegs.length) return false;
  const hasDir = gsegs.length > 1, base = gsegs[gsegs.length - 1], litStart = !/^[*?[]/.test(base), baseLit = Boolean(base.replace(/[*?[\]!]/g, ""));
  if (base.length > 256) return true;
  for (const [probe, kind] of SECRET_GLOB_PROBES) {
    if (kind === "d" ? !hasDir : (!baseLit || (kind === "g" && !litStart))) continue;
    const psegs = probe.split("/"), n = Math.min(psegs.length, gsegs.length), tailG = gsegs.slice(-n);
    if (tailG.some((s) => s.length > 256)) return true;
    if (kind === "d" && (n < psegs.length || !tailG.slice(0, -1).every((s) => s !== "**" && Boolean(s.replace(/[*?[\]!]/g, ""))))) continue;
    try { if (new RegExp(`^${globSegmentsToRegex(tailG)}$`, "i").test(psegs.slice(-n).join("/"))) return true; } catch {}
  }
  return false;
}

/** True only when BOTH lexical and canonical paths resolve inside `<harnessHome>/state/<16hex>/outputs/<safe>.log`. */
export function isHarnessSpillLogPath(rawPath, baseRoot = process.cwd()) {
  const s = stripNtfsArtifacts(String(rawPath ?? "").trim().replace(/^["']|["']$/g, ""));
  if (!s || s.startsWith("-") || GLOB_META_RE.test(s) || /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(s)) return false;
  const abs = path.resolve(baseRoot, expandHomePath(s.replace(/\\/g, "/")));
  if (isSecretName(abs)) return false;
  try { if (lstatSync(abs).isSymbolicLink()) return false; } catch (e) { if (e?.code !== "ENOENT") return false; }
  const homes = [path.resolve(getHarnessHome()).replace(/\\/g, "/"), resolveCanonicalPath(getHarnessHome()).replace(/\\/g, "/")];
  const cands = [abs.replace(/\\/g, "/"), resolveCanonicalPath(s, baseRoot).replace(/\\/g, "/")];
  return cands.every((c) => homes.some((h) => c.startsWith(`${h}/state/`) && /^state\/[0-9a-f]{16}\/outputs\/[A-Za-z0-9._-]+\.log$/i.test(c.slice(h.length + 1))));
}

const matchesSecretNorm = (norm) => { const b = path.posix.basename(norm); return (/\.json$/i.test(b) && SAFE_ENV_SUFFIX.test(b.slice(0, -5))) ? false : SECRET_PATH_RE.test(norm); };

/** True when a path, dot-segment path, live/dangling symlink target, or glob targets secrets or protected harness state. */
export function isSecretPath(raw, root = null) {
  const cleaned = stripNtfsArtifacts(String(raw ?? "").trim().replace(/^["']|["']$/g, ""));
  if (!cleaned || cleaned.startsWith("-")) return false;
  if (cleaned.length > 4096) return true;
  const baseRoot = root ? path.resolve(root) : process.cwd(), realRoot = resolveCanonicalPath(".", baseRoot);
  if (isHarnessSpillLogPath(cleaned, baseRoot)) return false;
  const normRaw = expandHomePath(cleaned.replace(/\\/g, "/")), normPosix = path.posix.normalize(normRaw).replace(/\/+$/, "");
  if (isSecretName(cleaned) || isSecretName(normPosix)) return true;
  const ch = process.env.AGENT_HARNESS_HOME || "", customHomes = ch.length > 4 ? [path.resolve(ch).replace(/\\/g, "/"), resolveCanonicalPath(ch).replace(/\\/g, "/")] : [];
  const checkCand = (candAbs, rAbs, isGlob) => {
    const cNorm = candAbs.replace(/\\/g, "/").replace(/\/+$/, ""), rNorm = rAbs.replace(/\\/g, "/").replace(/\/+$/, "");
    if (!isGlob && isHarnessSpillLogPath(cNorm, baseRoot)) return false;
    const relRaw = path.relative(rAbs, candAbs), rel = relRaw.split(path.sep).join("/").replace(/\/+$/, "");
    const inWs = Boolean(rel) && !rel.startsWith("..") && !path.isAbsolute(relRaw) && !path.posix.isAbsolute(rel);
    if (customHomes.some((h) => (cNorm === h || cNorm.startsWith(`${h}/`)) && (!inWs || h.startsWith(`${rNorm}/`)))) return true;
    const subj = inWs ? rel : cNorm;
    return isSecretName(subj) || (isGlob && globMayMatchSecret(subj)) || matchesSecretNorm(subj);
  };
  if (GLOB_META_RE.test(cleaned)) {
    if (globMayMatchSecret(cleaned) || globMayMatchSecret(normPosix) || matchesSecretNorm(normPosix)) return true;
    const segs = normRaw.split("/"), gi = segs.findIndex((s) => GLOB_META_RE.test(s)), pref = gi > 0 ? (segs.slice(0, gi).join("/") || "/") : ".", tail = segs.slice(gi).join("/");
    return checkCand(path.join(path.resolve(baseRoot, pref), tail), baseRoot, true) || checkCand(path.join(resolveCanonicalPath(pref, baseRoot), tail), realRoot, true);
  }
  if ((cleaned.startsWith("~") || path.posix.isAbsolute(normRaw)) && matchesSecretNorm(normPosix)) return true;
  return checkCand(path.resolve(baseRoot, normRaw), baseRoot, false) || checkCand(resolveCanonicalPath(cleaned, baseRoot), realRoot, false);
}

/** Allows Antigravity & Jetski brain artifacts while blocking `.system_generated` transcript tampering and secrets. */
export function isAllowedBrainArtifact(absTarget, realTarget = absTarget) {
  const brainRoots = ["antigravity", "jetski"].flatMap((d) => { const l = path.resolve(os.homedir(), ".gemini", d, "brain"); return [l, resolveCanonicalPath(l)]; });
  const ok = (c) => brainRoots.some((br) => { const rr = path.relative(br, c), r = rr.split(path.sep).join("/"); return Boolean(r) && !r.startsWith("..") && !path.isAbsolute(rr) && !path.posix.isAbsolute(r) && !/(?:^|\/)\.system_generated(?:\/|$)/i.test(r); });
  return ok(absTarget) && ok(realTarget) && !isSecretPath(absTarget) && !isSecretPath(realTarget);
}

/** Extracts file/path/glob candidates from Claude Code or Antigravity read-tool inputs (fail-closed above PATH_MAX). */
export function extractReadCandidates(toolName, input = {}) {
  const name = String(toolName ?? ""), out = [];
  for (const [k, v] of Object.entries(input ?? {})) {
    if (k === "Query" || k === "query" || (k.toLowerCase() === "pattern" && name !== "Glob" && name !== "find_by_name" && typeof v === "string" && !/[/*\\]/.test(v))) continue;
    for (const item of typeof v === "string" ? [v] : Array.isArray(v) ? v : []) {
      if (typeof item === "string" && item.length > 0) out.push(item.length > 4096 ? ".env" : item);
    }
  }
  return out;
}
