#!/usr/bin/env node
// Zero-dependency Recursive Language Model (RLM) Slicer (Pattern 8).
// Inspects structure (--toc), searches with context (--search), slices line ranges (--slice),
// and partitions oversized logs, dumps, or specs into self-contained RLM chunks (--chunks)
// for parallel subagent analysis without polluting root context.
//
// Usage:
//   node scripts/rlm-slice.mjs <file> --toc [--json]
//   node scripts/rlm-slice.mjs <file> --search <regex> [--context 2] [--max-hits 30] [--json]
//   node scripts/rlm-slice.mjs <file> --slice <start>:<end> [--json]
//   node scripts/rlm-slice.mjs <file> --chunks [maxChars] [--chunk <index>] [--json]
import { existsSync, readFileSync, realpathSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ERROR_SUMMARY_RE = /\b(?:ERROR|FAIL|Traceback|Exception)\b|❌/;
// Inline fallback for sterile exports where harness/global/core.mjs is absent.
const FALLBACK_SECRET_BASENAME_RE = /^(?:\.env(?!\.(?:example|sample|template|dist|defaults?|schema|test)$)(?:\..*)?|id_(?:rsa|dsa|ecdsa|ed25519)(?!\.pub$).*|\.(?:npmrc|pypirc|netrc|git-credentials|pgpass)|credentials(?:\.json)?|service-account[^/]*\.json|.*\.(?:pem|p12|pfx|key|keystore|jks|tfvars))$/i;
let coreIsSecretPath = null;
try {
  const coreUrl = new URL("../harness/global/core.mjs", import.meta.url);
  if (existsSync(fileURLToPath(coreUrl))) coreIsSecretPath = (await import(coreUrl.href)).isSecretPath ?? null;
} catch { coreIsSecretPath = null; }

/** True when the path (or its basename) names a secret file; rlm-slice refuses to read it. */
export function isSecretTarget(p) {
  const s = String(p ?? "");
  const base = path.basename(s);
  if (FALLBACK_SECRET_BASENAME_RE.test(base)) return true;
  return coreIsSecretPath ? Boolean(coreIsSecretPath(s) || coreIsSecretPath(s.replace(/\\/g, "/"))) : false;
}

function readTargetLines(filePath) {
  const abs = path.resolve(String(filePath || ""));
  if (!filePath || !existsSync(abs)) {
    throw new Error(`File not found: ${filePath}`);
  }
  const real = realpathSync(abs);
  if (isSecretTarget(filePath) || isSecretTarget(abs) || isSecretTarget(real)) {
    throw new Error(`Refused: ${filePath} holds secrets (.env, private key, credentials); rlm-slice will not read it`);
  }
  const st = statSync(real);
  if (!st.isFile()) {
    throw new Error(`Not a regular file: ${filePath}`);
  }
  const raw = readFileSync(real, "utf8");
  const norm = raw.replace(/\r\n/g, "\n");
  const lines = norm.split("\n");
  return {
    file: filePath,
    absPath: abs,
    raw,
    bytes: Buffer.byteLength(raw, "utf8"),
    chars: raw.length,
    lines,
  };
}

function detectFormat(filePath, raw) {
  const ext = path.extname(filePath).toLowerCase();
  if (ext === ".md" || ext === ".mdx") return "markdown";
  if (ext === ".py") return "python";
  if ([".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"].includes(ext)) return "js";
  if (ext === ".json" || ext === ".jsonl") return "json";
  if (ext === ".log" || ext === ".txt") return "log";
  const trimmed = raw.trimStart();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) return "json";
  if (/^#{1,4}\s+\S/m.test(raw)) return "markdown";
  return "text";
}

function extractSections(lines, format, raw) {
  const sections = [];
  let inFence = false;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const lineNum = i + 1;

    if (format === "markdown") {
      if (/^\s*(?:```|~~~)/.test(line)) {
        inFence = !inFence;
        continue;
      }
      if (!inFence) {
        const md = /^(#{1,4})\s+(.+?)\s*$/.exec(line);
        if (md) {
          sections.push({
            line: lineNum,
            endLine: lineNum,
            level: md[1].length,
            kind: "heading",
            title: md[2],
          });
        }
      }
      continue;
    }

    if (format === "js" || format === "text") {
      const jsExport = /^\s*export\s+(?:default\s+)?(?:async\s+)?(function|class|const|let)\s+([A-Za-z_$][\w$]*)/.exec(line);
      const jsTop = !jsExport ? /^(?:async\s+)?(function|class)\s+([A-Za-z_$][\w$]*)/.exec(line) : null;
      const m = jsExport || jsTop;
      if (m) {
        sections.push({
          line: lineNum,
          endLine: lineNum,
          level: m[1] === "class" ? 1 : 2,
          kind: m[1],
          title: m[2],
        });
        continue;
      }
    }

    if (format === "python" || format === "text") {
      const py = /^(?:async\s+)?(def|class)\s+([A-Za-z_]\w*)/.exec(line);
      if (py) {
        sections.push({
          line: lineNum,
          endLine: lineNum,
          level: py[1] === "class" ? 1 : 2,
          kind: py[1],
          title: py[2],
        });
        continue;
      }
    }

    if (format === "json") {
      const jsonKey = /^\s{1,4}"([^"]+)"\s*:/.exec(line);
      if (jsonKey) {
        sections.push({
          line: lineNum,
          endLine: lineNum,
          level: 1,
          kind: "json-key",
          title: jsonKey[1],
        });
      }
    }
  }

  if (format === "json" && sections.length === 0) {
    try {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        for (const key of Object.keys(parsed)) {
          sections.push({ line: 1, endLine: lines.length, level: 1, kind: "json-key", title: key });
        }
      }
    } catch {}
  }

  for (let i = 0; i < sections.length; i++) {
    const nextLine = i + 1 < sections.length ? sections[i + 1].line - 1 : lines.length;
    sections[i].endLine = Math.max(sections[i].line, nextLine);
  }
  return sections;
}

/**
 * Inspects file size, estimated token count, structural table of contents
 * (Markdown headings, JS exports/functions/classes, Python defs/classes, JSON keys),
 * and summarizes lines containing `ERROR|FAIL|Traceback|Exception`.
 */
export function inspectRlmToc(filePath) {
  const { file, bytes, chars, lines, raw } = readTargetLines(filePath);
  const format = detectFormat(file, raw);
  const sections = extractSections(lines, format, raw);

  let errorCount = 0;
  const errorHits = [];
  for (let i = 0; i < lines.length; i++) {
    if (ERROR_SUMMARY_RE.test(lines[i])) {
      errorCount++;
      if (errorHits.length < 30) {
        errorHits.push({ line: i + 1, text: lines[i].trim().slice(0, 180) });
      }
    }
  }

  return {
    file,
    format,
    bytes,
    chars,
    lines: lines.length,
    estimatedTokens: Math.ceil(bytes / 4),
    sections,
    errorSummary: {
      count: errorCount,
      hits: errorHits,
    },
  };
}

/**
 * Searches a file for `pattern` (string regex or RegExp) and returns bounded context windows.
 */
export function searchRlmContext(filePath, pattern, { contextLines = 2, maxHits = 30 } = {}) {
  if (!pattern && !(pattern instanceof RegExp)) {
    throw new Error("Search pattern is required");
  }
  const { file, lines } = readTargetLines(filePath);
  const ctx = Math.max(0, Number.isFinite(Number(contextLines)) ? Math.floor(Number(contextLines)) : 2);
  const cap = Math.max(1, Number.isFinite(Number(maxHits)) ? Math.floor(Number(maxHits)) : 30);

  const re =
    pattern instanceof RegExp
      ? new RegExp(pattern.source, pattern.flags.replace(/g/g, ""))
      : new RegExp(String(pattern));

  const hits = [];
  let totalMatches = 0;
  for (let i = 0; i < lines.length; i++) {
    if (!re.test(lines[i])) continue;
    totalMatches++;
    if (hits.length >= cap) continue;
    const startIdx = Math.max(0, i - ctx);
    const endIdx = Math.min(lines.length - 1, i + ctx);
    const windowLines = [];
    for (let j = startIdx; j <= endIdx; j++) {
      windowLines.push({
        lineNumber: j + 1,
        isMatch: j === i,
        text: lines[j],
      });
    }
    hits.push({
      line: i + 1,
      startLine: startIdx + 1,
      endLine: endIdx + 1,
      text: lines[i],
      lines: windowLines,
      snippet: windowLines.map((l) => `${l.isMatch ? ">" : " "} ${l.lineNumber}: ${l.text}`).join("\n"),
    });
  }

  return {
    file,
    pattern: re.source,
    totalLines: lines.length,
    totalMatches,
    returnedHits: hits.length,
    truncated: totalMatches > hits.length,
    hits,
  };
}

/**
 * Extracts a 1-based inclusive line slice `[startLine, endLine]` from a file.
 */
export function sliceRlmLines(filePath, startLine, endLine) {
  const { file, lines } = readTargetLines(filePath);
  const totalLines = lines.length;
  const s = Math.max(1, Math.min(totalLines, Number.parseInt(startLine, 10) || 1));
  const e = Math.max(s, Math.min(totalLines, Number.parseInt(endLine ?? s, 10) || s));
  const sliced = lines.slice(s - 1, e);
  return {
    file,
    startLine: s,
    endLine: e,
    totalLines,
    chars: sliced.join("\n").length,
    content: sliced.join("\n"),
    numberedContent: sliced.map((l, idx) => `${s + idx}: ${l}`).join("\n"),
  };
}

/**
 * Partitions a file into self-contained RLM chunks (`<= maxChunkChars`) aligned along
 * structural boundaries (Markdown headings, JS functions/classes, Python defs/classes)
 * so parallel subagents (`flash-explorer` with `Model="flash_lite"`) can inspect slices safely.
 */
export function partitionRlmChunks(filePath, { maxChunkChars = 6000 } = {}) {
  const cap = Math.max(200, Number.isFinite(Number(maxChunkChars)) ? Math.floor(Number(maxChunkChars)) : 6000);
  const { file, chars, lines, raw } = readTargetLines(filePath);
  const format = detectFormat(file, raw);
  const sections = extractSections(lines, format, raw);

  // Build atomic line spans aligned to top/section starts
  const breakLines = new Set([1]);
  for (const s of sections) {
    if (s.line >= 1 && s.line <= lines.length) breakLines.add(s.line);
  }
  const sortedStarts = [...breakLines].sort((a, b) => a - b);
  const atomicSpans = [];
  for (let i = 0; i < sortedStarts.length; i++) {
    const startLine = sortedStarts[i];
    const endLine = i + 1 < sortedStarts.length ? sortedStarts[i + 1] - 1 : lines.length;
    const sec = sections.find((s) => s.line === startLine);
    const title = sec ? sec.title : startLine === 1 ? "preamble" : `section-${startLine}`;
    const spanLines = lines.slice(startLine - 1, endLine);
    const spanText = spanLines.join("\n");

    if (spanText.length <= cap || spanLines.length <= 1) {
      atomicSpans.push({ startLine, endLine, title, lines: spanLines });
    } else {
      // Sub-partition oversized section strictly along line boundaries
      let curStart = startLine;
      let buf = [];
      let bufLen = 0;
      for (let offset = 0; offset < spanLines.length; offset++) {
        const ln = spanLines[offset];
        const addLen = (buf.length > 0 ? 1 : 0) + ln.length;
        if (buf.length > 0 && bufLen + addLen > cap) {
          atomicSpans.push({
            startLine: curStart,
            endLine: curStart + buf.length - 1,
            title,
            lines: buf,
          });
          curStart = startLine + offset;
          buf = [ln];
          bufLen = ln.length;
        } else {
          buf.push(ln);
          bufLen += addLen;
        }
      }
      if (buf.length > 0) {
        atomicSpans.push({
          startLine: curStart,
          endLine: curStart + buf.length - 1,
          title,
          lines: buf,
        });
      }
    }
  }

  // Coalesce adjacent small spans up to `cap`
  const chunks = [];
  let cur = null;
  for (const span of atomicSpans) {
    const spanText = span.lines.join("\n");
    if (!cur) {
      cur = {
        startLine: span.startLine,
        endLine: span.endLine,
        titles: [span.title],
        lines: [...span.lines],
        chars: spanText.length,
      };
      continue;
    }
    const combinedChars = cur.chars + 1 + spanText.length;
    if (combinedChars <= cap) {
      cur.endLine = span.endLine;
      if (span.title && cur.titles[cur.titles.length - 1] !== span.title) cur.titles.push(span.title);
      cur.lines.push(...span.lines);
      cur.chars = combinedChars;
    } else {
      const content = cur.lines.join("\n");
      chunks.push({
        index: chunks.length,
        startLine: cur.startLine,
        endLine: cur.endLine,
        chars: content.length,
        estimatedTokens: Math.ceil(Buffer.byteLength(content, "utf8") / 4),
        title: cur.titles.join(" | "),
        content,
      });
      cur = {
        startLine: span.startLine,
        endLine: span.endLine,
        titles: [span.title],
        lines: [...span.lines],
        chars: spanText.length,
      };
    }
  }
  if (cur) {
    const content = cur.lines.join("\n");
    chunks.push({
      index: chunks.length,
      startLine: cur.startLine,
      endLine: cur.endLine,
      chars: content.length,
      estimatedTokens: Math.ceil(Buffer.byteLength(content, "utf8") / 4),
      title: cur.titles.join(" | "),
      content,
    });
  }

  return {
    file,
    totalLines: lines.length,
    totalChars: chars,
    maxChunkChars: cap,
    chunkCount: chunks.length,
    chunks,
  };
}

function runCli() {
  const argv = process.argv.slice(2);
  const has = (f) => argv.includes(f);
  const val = (f) => {
    const idx = argv.indexOf(f);
    return idx !== -1 && idx + 1 < argv.length && !argv[idx + 1].startsWith("--") ? argv[idx + 1] : null;
  };
  const jsonMode = has("--json");
  const fileArg = argv.find((a) => !a.startsWith("--") && argv[argv.indexOf(a) - 1] !== "--search" && argv[argv.indexOf(a) - 1] !== "--slice" && argv[argv.indexOf(a) - 1] !== "--context" && argv[argv.indexOf(a) - 1] !== "--max-hits" && argv[argv.indexOf(a) - 1] !== "--chunk" && argv[argv.indexOf(a) - 1] !== "--chunks");

  if (!fileArg) {
    console.error("Usage: node scripts/rlm-slice.mjs <file> (--toc | --search <regex> | --slice <start>:<end> | --chunks [maxChars]) [--json]");
    process.exit(2);
  }

  if (has("--search")) {
    const pattern = val("--search");
    if (!pattern) {
      console.error("Missing <regex> for --search");
      process.exit(2);
    }
    const contextLines = val("--context") !== null ? Number(val("--context")) : 2;
    const maxHits = val("--max-hits") !== null ? Number(val("--max-hits")) : 30;
    const res = searchRlmContext(fileArg, pattern, { contextLines, maxHits });
    if (jsonMode) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(`=== RLM Search: ${res.file} | matches: ${res.totalMatches} (showing ${res.returnedHits}) ===`);
      for (const h of res.hits) {
        console.log(`--- Match @ L${h.line} (L${h.startLine}-L${h.endLine}) ---`);
        console.log(h.snippet);
      }
    }
    return;
  }

  if (has("--slice")) {
    const rawRange = val("--slice") || "";
    const m = /^(\d+)\s*[:\-]\s*(\d+)$/.exec(rawRange.trim());
    if (!m) {
      console.error("Invalid --slice range; expected <start>:<end>");
      process.exit(2);
    }
    const res = sliceRlmLines(fileArg, Number(m[1]), Number(m[2]));
    if (jsonMode) console.log(JSON.stringify(res, null, 2));
    else console.log(res.numberedContent);
    return;
  }

  if (has("--chunks")) {
    const maxCharsRaw = val("--chunks");
    const maxChunkChars = maxCharsRaw && /^\d+$/.test(maxCharsRaw) ? Number(maxCharsRaw) : 6000;
    const res = partitionRlmChunks(fileArg, { maxChunkChars });
    const chunkIdxRaw = val("--chunk");
    if (chunkIdxRaw !== null) {
      const idx = Number(chunkIdxRaw);
      const selected = res.chunks.find((c) => c.index === idx);
      if (!selected) {
        console.error(`Chunk index ${chunkIdxRaw} out of range (0..${Math.max(0, res.chunks.length - 1)})`);
        process.exit(1);
      }
      if (jsonMode) console.log(JSON.stringify(selected, null, 2));
      else console.log(`=== Chunk ${selected.index}/${res.chunks.length - 1} (L${selected.startLine}-L${selected.endLine}, ~${selected.estimatedTokens} tok): ${selected.title} ===\n${selected.content}`);
      return;
    }
    if (jsonMode) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(`=== RLM Chunks: ${res.file} | ${res.chunkCount} chunk(s) (max ${res.maxChunkChars} chars) ===`);
      for (const c of res.chunks) {
        console.log(`  [${c.index}] L${c.startLine}-L${c.endLine} | ${c.chars} chars (~${c.estimatedTokens} tok) | ${c.title}`);
      }
    }
    return;
  }

  // Default: --toc
  const toc = inspectRlmToc(fileArg);
  if (jsonMode) {
    console.log(JSON.stringify(toc, null, 2));
  } else {
    console.log(`=== RLM TOC: ${toc.file} (${toc.format}) ===`);
    console.log(`  Size: ${toc.bytes} B | ${toc.lines} lines | ~${toc.estimatedTokens} tokens`);
    if (toc.sections.length > 0) {
      console.log(`  Structure (${toc.sections.length} section(s)):`);
      for (const s of toc.sections) {
        console.log(`    L${s.line}-L${s.endLine} [${s.kind}] ${s.title}`);
      }
    } else {
      console.log("  Structure: no headings/symbols detected (use --search or --chunks)");
    }
    console.log(`  Error summary: ${toc.errorSummary.count} matching line(s)`);
    for (const h of toc.errorSummary.hits.slice(0, 10)) {
      console.log(`    L${h.line}: ${h.text}`);
    }
  }
}

const isCliEntry = import.meta.main ?? Boolean(
  process.argv[1] &&
    (process.platform === "win32"
      ? path.resolve(fileURLToPath(import.meta.url)).toLowerCase() === path.resolve(process.argv[1]).toLowerCase()
      : path.resolve(fileURLToPath(import.meta.url)) === path.resolve(process.argv[1]))
);

if (isCliEntry) {
  try {
    runCli();
  } catch (err) {
    console.error(`❌ ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}
