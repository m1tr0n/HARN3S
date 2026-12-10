#!/usr/bin/env node
// Zero-dependency CycloneDX 1.5 JSON SBOM generator for Universal OO-Harness.
// Inventories and hashes (LF-normalized SHA-256) every shipped runtime module in
// `harness/`, `.claude/hooks/`, and `scripts/` so release attestations and downstream
// adopters can cryptographically verify the harness tree.
//
// Usage:
//   node scripts/generate-sbom.mjs [--root <dir>] [--out <file>]
import { createHash } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const DEFAULT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SCAN_DIRS = ["harness", ".claude/hooks", "scripts"];

function sha256Normalized(buf, relPath) {
  const isText = /\.(?:mjs|js|ts|json|md|txt|ya?ml|mdc|sb)$/i.test(relPath) || path.posix.basename(relPath) === "VERSION";
  if (isText) {
    const normalized = buf.toString("utf8").replace(/\r\n/g, "\n");
    return createHash("sha256").update(normalized, "utf8").digest("hex");
  }
  return createHash("sha256").update(buf).digest("hex");
}

function collectFiles(root, relDir) {
  const base = path.join(root, relDir);
  if (!existsSync(base)) return [];
  const out = [];
  const walk = (absDir) => {
    for (const entry of readdirSync(absDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      if (entry.isSymbolicLink()) continue;
      const abs = path.join(absDir, entry.name);
      if (entry.isDirectory()) {
        walk(abs);
      } else if (entry.isFile() && lstatSync(abs).isFile()) {
        out.push(path.relative(root, abs).split(path.sep).join("/"));
      }
    }
  };
  walk(base);
  return out.sort();
}

export function generateSbom(root = DEFAULT_ROOT) {
  const wsRoot = path.resolve(root);
  let name = "universal-oo-harness";
  let version = "0.0.0";
  const verFile = path.join(wsRoot, "harness", "global", "VERSION");
  const pkgFile = path.join(wsRoot, "package.json");
  if (existsSync(verFile)) version = readFileSync(verFile, "utf8").trim() || version;
  if (existsSync(pkgFile)) {
    try {
      const pkg = JSON.parse(readFileSync(pkgFile, "utf8"));
      if (pkg?.name) name = String(pkg.name);
      if (pkg?.version && !existsSync(verFile)) version = String(pkg.version);
    } catch {}
  }

  const files = SCAN_DIRS.flatMap((d) => collectFiles(wsRoot, d)).sort();
  const components = files.map((rel) => {
    const digest = sha256Normalized(readFileSync(path.join(wsRoot, rel)), rel);
    return {
      type: "file",
      "bom-ref": `file:${rel}`,
      name: rel,
      version,
      hashes: [{ alg: "SHA-256", content: digest }],
    };
  });

  const treeSeed = createHash("sha256")
    .update(`${name}@${version}\n${components.map((c) => `${c.name}:${c.hashes[0].content}`).join("\n")}`, "utf8")
    .digest("hex");
  // Deterministic RFC 4122 v5-shaped UUID derived from the component tree digest so identical trees emit identical SBOMs.
  const serialUuid = [
    treeSeed.slice(0, 8),
    treeSeed.slice(8, 12),
    `5${treeSeed.slice(13, 16)}`,
    `${((parseInt(treeSeed[16], 16) & 0x3) | 0x8).toString(16)}${treeSeed.slice(17, 20)}`,
    treeSeed.slice(20, 32),
  ].join("-");

  const rootRef = `pkg:generic/${encodeURIComponent(name)}@${encodeURIComponent(version)}`;
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    serialNumber: `urn:uuid:${serialUuid}`,
    version: 1,
    metadata: {
      tools: [{ vendor: "H-RN3S", name: "generate-sbom.mjs", version }],
      component: {
        type: "application",
        "bom-ref": rootRef,
        name,
        version,
        purl: rootRef,
      },
    },
    components,
    dependencies: [
      {
        ref: rootRef,
        dependsOn: components.map((c) => c["bom-ref"]),
      },
    ],
  };
}

if (import.meta.main ?? (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href)) {
  const args = process.argv.slice(2);
  let cliRoot = DEFAULT_ROOT;
  let outFile = null;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--root" && args[i + 1]) cliRoot = path.resolve(args[++i]);
    else if (args[i] === "--out" && args[i + 1]) outFile = path.resolve(args[++i]);
  }
  const text = `${JSON.stringify(generateSbom(cliRoot), null, 2)}\n`;
  if (outFile) {
    mkdirSync(path.dirname(outFile), { recursive: true });
    writeFileSync(outFile, text, "utf8");
  } else {
    process.stdout.write(text);
  }
}
