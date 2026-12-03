#!/usr/bin/env node
// Zero-dependency Recursive Language Model (RLM) Slicer (Pattern 8).
// Inspects structure (--toc), searches with context (--search), slices line ranges (--slice),
// and partitions oversized logs, dumps, or specs into self-contained RLM chunks (--chunks)
// for parallel subagent analysis without polluting root context.
//
// Usage:
//   node scripts/rlm-slice.mjs <file> --toc [--json]
//   node scripts/rlm-slice.mjs <file> --ask "<query>" [--budget 1200] [--json]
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
let summarizeSpanFn = null;
try {
  const coreUrl = existsSync(new URL("./core.mjs", import.meta.url))
    ? new URL("./core.mjs", import.meta.url)
    : new URL("../harness/global/core.mjs", import.meta.url);
  if (existsSync(fileURLToPath(coreUrl))) coreIsSecretPath = (await import(coreUrl.href)).isSecretPath ?? null;
} catch { coreIsSecretPath = null; }
try {
  const compUrl = existsSync(new URL("./output-compressor.mjs", import.meta.url))
    ? new URL("./output-compressor.mjs", import.meta.url)
    : new URL("../harness/global/output-compressor.mjs", import.meta.url);
  if (existsSync(fileURLToPath(compUrl))) summarizeSpanFn = (await import(compUrl.href)).summarizeElidedSpan ?? null;
} catch { summarizeSpanFn = null; }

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
  if (ext === ".diff" || ext === ".patch") return "diff";
  const sample = raw.length > 16000 ? `${raw.slice(0, 8000)}\n${raw.slice(-8000)}` : raw;
  if (/^diff --git\s/m.test(sample) || (/^---\s+\S+/m.test(sample) && /^\+\+\+\s+\S+/m.test(sample) && /^@@\s+-\d+/m.test(sample))) return "diff";
  if (
    /^TAP version \d+/m.test(sample) ||
    /^\s*(?:not )?ok \d+\s+-/m.test(sample) ||
    /^\s*(?:=== RUN|--- (?:PASS|FAIL):)/m.test(sample) ||
    /={3,}\s*\d+\s+(?:passed|failed)/i.test(sample)
  ) {
    return "test-report";
  }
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

    if (format === "diff") {
      const dg = /^diff --git\s+a\/(.+?)\s+b\/(.+)$/.exec(line);
      if (dg) { sections.push({ line: lineNum, endLine: lineNum, level: 1, kind: "diff-file", title: dg[2] }); continue; }
      const hk = /^@@\s+([^\s]+\s+[^\s]+)\s+@@\s*(.*)$/.exec(line);
      if (hk) { sections.push({ line: lineNum, endLine: lineNum, level: 2, kind: "diff-hunk", title: `${hk[1]} ${hk[2]}`.trim() }); }
      continue;
    }

    if (format === "test-report") {
      const suite = /^\s*(?:#\s*Subtest:\s*(.+)|=== RUN\s+(\S+)|={3,}\s*(.+?)\s*={3,})\s*$/.exec(line);
      if (suite) { sections.push({ line: lineNum, endLine: lineNum, level: 1, kind: "test-suite", title: (suite[1] || suite[2] || suite[3]).trim() }); continue; }
      const fail = /^\s*(?:not ok\s+\d+\s*-\s*(.+)|--- FAIL:\s*(\S+)|FAILED\s+(\S+))/.exec(line);
      if (fail) { sections.push({ line: lineNum, endLine: lineNum, level: 2, kind: "test-fail", title: (fail[1] || fail[2] || fail[3]).trim() }); }
      continue;
    }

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

function tokenizeSubIdentifiers(text) {
  const raw = String(text ?? "").match(/[A-Za-z_][A-Za-z0-9_]*|\d+/g) || [];
  const out = [];
  for (const tok of raw) {
    const low = tok.toLowerCase();
    if (low.length >= 2) out.push(low);
    const parts = tok.replace(/([a-z0-9])([A-Z])/g, "$1 $2").replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2").split(/[_\s]+/);
    if (parts.length > 1) {
      for (const p of parts) { const pl = p.toLowerCase(); if (pl.length >= 2 && pl !== low) out.push(pl); }
    }
  }
  return out;
}

function scoreQueryLines(lines, query) {
  const n = lines.length, qTokens = [...new Set(tokenizeSubIdentifiers(query))], qSet = new Set(qTokens);
  const wantsErrors = /\b(?:err|error|fail|failed|exception|traceback|bug|crash|panic)\b/i.test(query);
  const lineTokens = new Array(n), df = new Map();
  let totalLen = 0;
  for (let i = 0; i < n; i++) {
    const toks = tokenizeSubIdentifiers(lines[i]);
    lineTokens[i] = toks;
    totalLen += toks.length;
    for (const t of new Set(toks)) df.set(t, (df.get(t) || 0) + 1);
  }
  const avgLen = Math.max(1, totalLen / Math.max(1, n));
  const idf = (t) => Math.log(1 + (n - (df.get(t) || 0) + 0.5) / ((df.get(t) || 0) + 0.5));
  const scores = new Float64Array(n);
  for (let i = 0; i < n; i++) {
    const toks = lineTokens[i];
    if (toks.length === 0) continue;
    const tf = new Map();
    for (const t of toks) tf.set(t, (tf.get(t) || 0) + 1);
    let s = 0;
    const norm = 1.2 * (0.25 + 0.75 * (toks.length / avgLen));
    for (const qt of qTokens) { const f = tf.get(qt) || 0; if (f > 0) s += idf(qt) * ((f * 2.2) / (f + norm)); }
    const line = lines[i];
    if (s > 0) {
      if (/^\s*(?:export\s+|function\s+|class\s+|def\s+|#{1,4}\s+|diff --git |@@ )/.test(line)) s += 0.35;
      if (wantsErrors && ERROR_SUMMARY_RE.test(line)) s += 0.5;
    } else if (wantsErrors && ERROR_SUMMARY_RE.test(line)) s += 0.6;
    if (/[0-9a-f]{40,}|[A-Za-z0-9+/=]{80,}/.test(line)) s -= 0.4;
    scores[i] = Math.max(0, s);
  }
  // Stage 2: 2-hop rare-symbol anchor from top Stage-1 lines
  const topStage1 = Array.from({ length: n }, (_, i) => i).filter((i) => scores[i] > 0).sort((a, b) => scores[b] - scores[a]).slice(0, 6);
  const rareLimit = Math.max(4, Math.floor(n * 0.08)), anchorWeights = new Map();
  for (const idx of topStage1) {
    for (const t of new Set(lineTokens[idx])) {
      if (t.length < 4 || qSet.has(t) || /^\d+$/.test(t) || (df.get(t) || 0) > rareLimit) continue;
      const w = 0.35 * idf(t);
      if (w > (anchorWeights.get(t) || 0)) anchorWeights.set(t, w);
    }
  }
  if (anchorWeights.size > 0) {
    for (let i = 0; i < n; i++) {
      let bonus = 0;
      for (const t of new Set(lineTokens[i])) { const w = anchorWeights.get(t); if (w) bonus += w; }
      if (bonus > 0) scores[i] += Math.min(bonus, 2.5);
    }
  }
  return { scores, anchorTerms: [...anchorWeights.keys()].slice(0, 12) };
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

/**
 * Query-aware line selector (`--ask`): Stage-1 sub-identifier BM25 + Stage-2 2-hop
 * rare-symbol anchoring (`scoreQueryLines`), cohesive gap bridging, and verified fold markers.
 */
export function queryRlmSlice(filePath, query, { maxTokens = 1200 } = {}) {
  const q = String(query ?? "").trim();
  if (!q) throw new Error("Query string is required for --ask");
  const budgetTokens = Math.max(120, Number.isFinite(Number(maxTokens)) ? Math.floor(Number(maxTokens)) : 1200);
  const budgetChars = budgetTokens * 4;
  const { file, lines, chars } = readTargetLines(filePath);
  const n = lines.length;
  const { scores, anchorTerms } = scoreQueryLines(lines, q);

  const ranked = Array.from({ length: n }, (_, i) => i).filter((i) => scores[i] > 0).sort((a, b) => scores[b] - scores[a] || a - b);
  const keep = new Uint8Array(n);
  let usedChars = 0;
  for (let r = 0; r < ranked.length; r++) {
    const idx = ranked[r], span = r < 12 ? [Math.max(0, idx - 1), Math.min(n - 1, idx + 1)] : [idx, idx];
    for (let j = span[0]; j <= span[1]; j++) {
      if (keep[j]) continue;
      const cost = lines[j].length + 8;
      if (usedChars + cost > budgetChars && usedChars > 0) break;
      keep[j] = 1;
      usedChars += cost;
    }
    if (usedChars >= budgetChars) break;
  }
  for (let i = 0; i < n;) {
    if (keep[i]) { i++; continue; }
    let j = i;
    while (j < n && !keep[j]) j++;
    if (i > 0 && j < n && j - i <= 2) for (let k = i; k < j; k++) keep[k] = 1;
    i = j;
  }

  const outLines = [];
  let keptLines = 0, foldedSpans = 0;
  for (let i = 0; i < n;) {
    if (keep[i]) { outLines.push(`${i + 1}: ${lines[i]}`); keptLines++; i++; continue; }
    let j = i;
    while (j < n && !keep[j]) j++;
    outLines.push(summarizeSpanFn ? summarizeSpanFn(lines.slice(i, j), i + 1, j, { maxSummaryChars: 120 }) : `[ELIDED L${i + 1}-L${j}: ${j - i} lines]`);
    foldedSpans++;
    i = j;
  }
  const content = outLines.join("\n");
  return {
    file, query: q, totalLines: n, keptLines, foldedSpans, originalChars: chars,
    keptChars: content.length, estimatedTokens: Math.ceil(Buffer.byteLength(content, "utf8") / 4),
    evidenceBasis: "inferred_bytes_div_4", anchorTerms, content,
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
  const valueFlags = new Set(["--search", "--slice", "--context", "--max-hits", "--chunk", "--chunks", "--ask", "--budget"]);
  const fileArg = argv.find((a, idx) => !a.startsWith("--") && !valueFlags.has(argv[idx - 1]));

  if (!fileArg) {
    console.error("Usage: node scripts/rlm-slice.mjs <file> (--toc | --ask <query> [--budget N] | --search <regex> | --slice <start>:<end> | --chunks [maxChars]) [--json]");
    process.exit(2);
  }

  if (has("--ask")) {
    const query = val("--ask");
    if (!query) {
      console.error("Missing <query> for --ask");
      process.exit(2);
    }
    const maxTokens = val("--budget") !== null ? Number(val("--budget")) : 1200;
    const res = queryRlmSlice(fileArg, query, { maxTokens });
    if (jsonMode) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(`=== RLM Ask: ${res.file} | kept ${res.keptLines}/${res.totalLines} lines (~${res.estimatedTokens} tok, basis: ${res.evidenceBasis}) ===`);
      console.log(res.content);
    }
    return;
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

const isCliEntry = Boolean(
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
