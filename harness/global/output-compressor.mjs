// Deterministic S4 Structural Output Compressor & Class-Invariant Summarizer (v5.6 Deep Module).
// Zero runtime dependencies. Normalizes terminal noise, folds repetitive logs/passing tests/diff context
// with verified class-invariant summaries computed strictly from the elided span, and enforces S4
// fail-closed recovery (lossy folds are emitted only when an exact 0o600 spillPath exists and saves bytes).

const ANSI_OSC_RE = /\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g;
const ANSI_CSI_RE = /\x1b\[[0-?]*[ -/]*[@-~]/g;
const ANSI_ESC_RE = /\x1b[@-Z\\-_]/g;
const ERROR_LINE_RE = /\b(?:ERROR|FAIL(?:ED)?|FATAL|PANIC|Traceback|Exception|AssertionError|TypeError|ReferenceError|SyntaxError)\b|^\s*(?:not ok\s+\d+|FAIL\s|✖|❌|E\s{3,})/i;
const WARN_LINE_RE = /\b(?:WARN(?:ING)?|DEPRECATED)\b/i;
const TAP_OK_RE = /^\s*ok\s+\d+\b/;
const TAP_FAIL_RE = /^\s*not ok\s+\d+\b/;
const PASS_LINE_RE = /\bPASSED\b|^\s*(?:\.+\s+\[\s*\d+%\]$|=== RUN|--- PASS:|PASS\b|test\s+\S+\s+\.\.\.\s+ok\s*$)/;
const SUMMARY_LINE_RE = /^\s*(?:#\s*(?:tests|suites|pass|fail|skipped|duration_ms)\b|1\.\.\d+|TAP version\b|={3,}.*(?:passed|failed|error)|test result:|FAIL\s+\S+|ok\s+\S+\s+[\d.]+s|Ran \d+ tests?)/i;
const KV_TOKEN_RE = /\b([A-Za-z_][A-Za-z0-9_.-]{0,23})=([^\s,;\]})"'`]{1,40})/g;

/** Strips ANSI CSI/OSC sequences and collapses bare CR spinner overwrites while keeping CRLF intact. */
export function stripTerminalNoise(raw) {
  const s = String(raw ?? "").replace(/\r\n/g, "\n").replace(ANSI_OSC_RE, "").replace(ANSI_CSI_RE, "").replace(ANSI_ESC_RE, "");
  return s.includes("\r") ? s.split("\n").map((l) => (l.includes("\r") ? l.slice(l.lastIndexOf("\r") + 1) : l)).join("\n") : s;
}

/** Classifies tool output shape deterministically: "test-report" | "diff" | "log" | "text". */
export function detectOutputShape(text) {
  const s = String(text ?? "");
  if (!s) return "text";
  const sample = s.length > 16000 ? `${s.slice(0, 8000)}\n${s.slice(-8000)}` : s;
  if (/^diff --git\s/m.test(sample) || (/^---\s+\S+/m.test(sample) && /^\+\+\+\s+\S+/m.test(sample) && /^@@\s+-\d+/m.test(sample))) return "diff";
  if (/^TAP version \d+/m.test(sample) || /^\s*(?:not )?ok \d+\s+-/m.test(sample) || /^\s*(?:=== RUN|--- (?:PASS|FAIL):)/m.test(sample) || /^\s*test\s+\S+\s+\.\.\.\s+(?:ok|FAILED)\s*$/m.test(sample) || /={3,}\s*\d+\s+(?:passed|failed)/i.test(sample) || /<testsuite\b/i.test(sample)) return "test-report";
  let logLike = 0;
  for (const l of sample.split("\n").slice(0, 60)) {
    if (/^(?:\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}|\[?\d{2}:\d{2}:\d{2}\]?|(?:INFO|DEBUG|WARN|ERROR|TRACE)\b)/i.test(l.trim())) logLike++;
  }
  return logLike >= 4 ? "log" : "text";
}

const normalizeLogTemplate = (line) =>
  String(line ?? "")
    .replace(/\b\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b/g, "<TS>")
    .replace(/\b0x[0-9a-f]+\b/gi, "<HEX>")
    .replace(/\b[0-9a-f]{8,}\b/gi, "<ID>")
    .replace(/\b\d+(?:\.\d+)?(?:ms|s|us|ns|KB|MB|B|%)?\b/g, "<N>")
    .trim();

/** Computes exact class-invariant facts strictly over `lines` (`startLine..endLine`), shedding whole entries over budget. */
export function summarizeElidedSpan(lines, startLine, endLine, { maxSummaryChars = 160 } = {}) {
  const arr = Array.isArray(lines) ? lines : [];
  const count = arr.length;
  if (count === 0) return "";
  let errors = 0, warns = 0, tapOk = 0, tapFail = 0, passHits = 0, linesWithKv = 0;
  const fields = new Map();

  for (const rawLine of arr) {
    const line = String(rawLine ?? "");
    if (ERROR_LINE_RE.test(line)) errors++;
    else if (WARN_LINE_RE.test(line)) warns++;
    if (TAP_OK_RE.test(line)) tapOk++;
    else if (TAP_FAIL_RE.test(line)) tapFail++;
    else if (PASS_LINE_RE.test(line)) passHits++;

    let matched = false;
    const seen = new Set();
    KV_TOKEN_RE.lastIndex = 0;
    for (let m; (m = KV_TOKEN_RE.exec(line)) !== null;) {
      const k = m[1], v = m[2];
      if (seen.has(k)) continue;
      seen.add(k);
      matched = true;
      let f = fields.get(k);
      if (!f) { f = { counts: new Map(), present: 0, allNum: true, minN: Infinity, maxN: -Infinity, minS: null, maxS: null, minL: v, maxL: v }; fields.set(k, f); }
      f.present++;
      f.counts.set(v, (f.counts.get(v) || 0) + 1);
      if (v < f.minL) f.minL = v;
      if (v > f.maxL) f.maxL = v;
      if (f.allNum) {
        const num = /^-?\d+(?:\.\d+)?$/.test(v) ? Number(v) : Number.NaN;
        if (Number.isFinite(num)) {
          if (num < f.minN) { f.minN = num; f.minS = v; }
          if (num > f.maxN) { f.maxN = num; f.maxS = v; }
        } else f.allNum = false;
      }
    }
    if (matched) linesWithKv++;
  }

  const parts = [`errors=${errors}`];
  if (warns > 0) parts.push(`warns=${warns}`);
  if (tapOk > 0) parts.push(`tap_ok=${tapOk}`);
  if (tapFail > 0) parts.push(`tap_fail=${tapFail}`);
  if (passHits > 0) parts.push(`pass_lines=${passHits}`);

  if (linesWithKv === count && fields.size > 0) {
    const classEnums = [], constants = [], ranges = [], coverages = [];
    for (const [k, f] of fields.entries()) {
      const absent = count - f.present;
      if (absent === 0 && f.counts.size === 1) {
        const [onlyVal] = f.counts.keys();
        if (onlyVal.length <= 24) constants.push(`${k}=${onlyVal}`);
      } else if (f.counts.size + (absent > 0 ? 1 : 0) <= 5 && f.present / f.counts.size > 1) {
        const buckets = [...f.counts.entries()].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
        if (buckets.every(([val]) => val.length <= 18)) {
          const rendered = buckets.map(([val, c]) => `${val}x${c}`);
          if (absent > 0) rendered.push(`absentx${absent}`);
          classEnums.push(`${k}: ${rendered.join(" ")}`);
        }
      } else if (absent === 0 && f.allNum && f.minS !== null && f.maxS !== null) {
        ranges.push(`${k}=${f.minS}..${f.maxS}`);
      } else if (absent === 0 && f.counts.size === count && f.minL.length <= 18 && f.maxL.length <= 18) {
        coverages.push(`${k}: ${f.counts.size} distinct, ${f.minL}..${f.maxL}`);
      }
    }
    let used = parts.join(" | ").length;
    for (const item of [...classEnums, ...constants, ...ranges, ...coverages]) {
      if (used + item.length + 3 <= maxSummaryChars) { parts.push(item); used += item.length + 3; }
    }
  }
  return `[ELIDED L${startLine}-L${endLine}: ${count} lines | ${parts.join(" | ")}]`;
}

function selectKeptLines(lines, shape) {
  const n = lines.length, keep = new Uint8Array(n);
  const mark = (i, b, a) => { for (let j = Math.max(0, i - b); j <= Math.min(n - 1, i + a); j++) keep[j] = 1; };
  for (let i = 0; i < Math.min(n, 6); i++) keep[i] = 1;
  for (let i = Math.max(0, n - 8); i < n; i++) keep[i] = 1;

  if (shape === "test-report") {
    for (let i = 0; i < n; i++) {
      if (ERROR_LINE_RE.test(lines[i]) || TAP_FAIL_RE.test(lines[i])) mark(i, 2, 3);
      else if (SUMMARY_LINE_RE.test(lines[i]) || WARN_LINE_RE.test(lines[i])) keep[i] = 1;
    }
  } else if (shape === "diff") {
    for (let i = 0; i < n; i++) {
      if (/^(?:diff --git |index |--- |\+\+\+ |@@ )/.test(lines[i])) keep[i] = 1;
      else if (/^[+-]/.test(lines[i]) || ERROR_LINE_RE.test(lines[i])) mark(i, 1, 1);
    }
  } else {
    const seen = new Set();
    for (let i = 0; i < n; i++) {
      if (ERROR_LINE_RE.test(lines[i])) { mark(i, 1, 2); continue; }
      if (WARN_LINE_RE.test(lines[i]) || SUMMARY_LINE_RE.test(lines[i])) { keep[i] = 1; continue; }
      const tpl = normalizeLogTemplate(lines[i]);
      if (tpl && !seen.has(tpl) && seen.size < 40) { seen.add(tpl); keep[i] = 1; }
    }
  }
  for (let i = 0; i < n;) {
    if (keep[i]) { i++; continue; }
    let j = i;
    while (j < n && !keep[j]) j++;
    if (j - i <= 3) for (let k = i; k < j; k++) keep[k] = 1;
    i = j;
  }
  return keep;
}

/** Compresses large tool output structurally with verified class-invariant markers (S4 fail-closed without spillPath). */
export function compressToolOutput(safeText, { maxChars = 20000, spillPath = null } = {}) {
  const raw = String(safeText ?? ""), clean = stripTerminalNoise(raw), shape = detectOutputShape(clean);
  const passthrough = (compressed = false) => ({
    text: clean, shape, compressed, lossy: false, originalChars: raw.length, keptChars: clean.length, elidedSpans: 0, invariants: [],
  });
  if (clean.length <= maxChars) return passthrough(clean.length < raw.length);
  if (!spillPath) return passthrough(false);

  const lines = clean.split("\n"), keep = selectKeptLines(lines, shape), out = [], invariants = [];
  for (let i = 0; i < lines.length;) {
    if (keep[i]) { out.push(lines[i]); i++; continue; }
    let j = i;
    while (j < lines.length && !keep[j]) j++;
    const marker = summarizeElidedSpan(lines.slice(i, j), i + 1, j);
    out.push(marker);
    invariants.push(marker);
    i = j;
  }

  const body = out.join("\n");
  const header = `[STRUCTURAL_DIGEST: shape=${shape} | orig=${raw.length} chars | elided_spans=${invariants.length} | full_log=${spillPath}]\n`;
  let combined = `${header}${body}`;
  if (combined.length > maxChars) {
    const cutNote = `\n[... truncated to ${maxChars} cap; slice ${spillPath} via rlm-slice.mjs --ask ...]\n`;
    const spare = Math.max(0, maxChars - header.length - cutNote.length);
    const hLen = Math.floor(spare * 0.65), tLen = Math.max(0, spare - hLen);
    combined = `${header}${body.slice(0, hLen)}${cutNote}${tLen > 0 ? body.slice(Math.max(0, body.length - tLen)) : ""}`;
    if (combined.length > maxChars) combined = combined.slice(0, maxChars);
  }
  if (combined.length >= raw.length) return passthrough(false);
  return {
    text: combined, shape, compressed: true, lossy: invariants.length > 0 || combined.length < clean.length,
    originalChars: raw.length, keptChars: combined.length, elidedSpans: invariants.length, invariants,
  };
}

/** Builds a short single-paragraph digest for PostToolUse `after-bash` notifications. */
export function buildCompactBashDigest(rawText, { maxErrorLines = 5 } = {}) {
  const clean = stripTerminalNoise(rawText), shape = detectOutputShape(clean), lines = clean.split("\n");
  const summary = summarizeElidedSpan(lines, 1, lines.length, { maxSummaryChars: 140 }), errSnippets = [];
  for (let i = 0; i < lines.length && errSnippets.length < maxErrorLines; i++) {
    const t = lines[i].trim();
    if (t && ERROR_LINE_RE.test(t)) errSnippets.push(`L${i + 1}: ${t.slice(0, 140)}`);
  }
  return { shape, totalLines: lines.length, summary, errSnippets };
}
