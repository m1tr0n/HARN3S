---
name: rlm-deep-read
disable-model-invocation: true
description: Recursive Language Model (RLM) slicer for oversized logs, dumps, and specs without polluting root context.
---

# RLM Deep Read (Pattern 8 — Recursive Language Model Slicer)

Inspects oversized logs, `.claude/hooks/.observations/*.txt` command spills, test dumps, and long specifications out-of-context via `scripts/rlm-slice.mjs`, preventing root context bloat.

## When to use
- A file, log, or spec exceeds comfortable direct reading size (for example, `> 300` lines or `> 12 KB`).
- `after-bash.mjs` spooled a large command output into `.claude/hooks/.observations/`.
- You need exact failure traces, structural maps, or parallel subagent analysis of long specs.

## Workflow
1. **Structural TOC & Error Summary (`$0` tokens):**
   ```bash
   node scripts/rlm-slice.mjs <file> --toc
   ```
2. **Query-Aware Line Selection (Sub-Identifier BM25 + 2-Hop Anchor + Verified Fold Markers):**
   ```bash
   node scripts/rlm-slice.mjs <file> --ask "your specific question" --budget 1200
   ```
3. **Targeted Regex Search with Context Windows:**
   ```bash
   node scripts/rlm-slice.mjs <file> --search "ERROR|FAIL|Traceback|Exception" --context 3 --max-hits 20
   ```
3. **Exact Line Slice Extraction:**
   ```bash
   node scripts/rlm-slice.mjs <file> --slice <start>:<end>
   ```
4. **Parallel RLM Subagent Partitioning:**
   - Partition the file along heading or function boundaries:
     ```bash
     npm run rlm:slice -- <file> --chunks 6000 --json
     ```
   - Inspect an individual chunk with `node scripts/rlm-slice.mjs <file> --chunks 6000 --chunk <index>` and dispatch chunks in parallel to `flash-explorer` (`Model: "flash_lite"`) or `run_workflow` so each worker summarizes only its slice and returns structured findings to the orchestrator.

> **Secret refusal:** `rlm-slice.mjs` resolves the target with `realpathSync` and refuses any secret file (`.env*`, `id_*`, `*.pem`, `*.key`, `credentials*`, cloud/CLI credentials), and the harness shell guard refuses globs that could expand to one (`.en*`, `.e?v`, `.[e]nv`, `*.pe?`, `.aws/cred*`). Ask the owner for the specific non-secret configuration instead.
