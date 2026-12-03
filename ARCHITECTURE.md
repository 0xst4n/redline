## Pipeline Overview

```mermaid
flowchart TD
    A["Target Repository"] --> S1["Stage 1: Index (0 LLM calls)\nFilter noise, detect stack, score security signals"]
    S1 -->|"--dry-run"| DRY["Print Scan Plan & Exit"]
    S1 --> S2["Stage 2: Map (1 LLM call)\nTrust boundaries, auth model, entrypoints, file groups"]
    S2 --> S3["Stage 3: Hunt\nCode Chunks (~30k tokens each) + Targeted Checks (Route/Auth, Sinks, Deps)"]
    S3 --> S4["Stage 4: Verify (1 LLM call)\nCheck cited code, drop false positives & duplicates"]
    S4 --> OUT["~/redline-output/<repo-name>/\nreport.md + report.json + checkpoints/"]
```

## Stage by Stage

### Stage 1 — Index (`0 LLM calls`)
Before making any API calls, `redline` walks the repository in pure Rust ([`src/indexer.rs`](src/indexer.rs)):

- **Filters out noise:** Respects `.gitignore` and skips dependencies (`node_modules`, `vendor`, `target`, `.venv`, etc.), lockfiles, minified bundles, binaries, and files over 256 KB. Test files are excluded by default (`scan.include_tests = false`).
- **Keeps high-value configs:** Includes `Dockerfile`, `docker-compose*`, `nginx*.conf`, `AndroidManifest.xml`, `Info.plist`, `.tf`, and similar infrastructure/mobile manifests.
- **Detects the stack:** Identifies languages and frameworks (Express, Next.js, Django, FastAPI, Spring, Gin, Rails, ASP.NET, React Native, Flutter, Android, iOS, etc.) from extensions and manifest files.
- **Scores security signals:** Scans files with regex patterns for routes, auth/sessions, raw SQL, command/code execution, deserialization, outbound HTTP (SSRF), file I/O, crypto/secrets, and mobile surfaces, then ranks files by risk score.
- **Estimates token budget:** Uses the detected `context_window` and `max_output_tokens` to size the Stage 3 code chunks.

On larger repos, a lightweight folder-scope check also filters out vendored or non-application directories before deep review.

### Stage 2 — Map (`1 LLM call`)
`redline` sends a compact summary of the repo (stack, frameworks, and top risk-ranked file paths — **not** full source code) and asks the model to produce a structured `ArchMap`:

- What the app does and its trust boundaries
- How authentication and authorization work
- Key entrypoints and high-risk areas
- Logical cross-file groups (e.g., routes + middleware + controllers + models)

### Stage 3 — Hunt (Code Chunks + Targeted Checks)
Every file sent to the model includes **1-based line numbers** so findings can cite exact `file:line` locations.

1. **Code Chunks (~30k tokens max each, tool-assisted):** Reviews Stage 2's related file groups first, then packs every remaining indexed file into risk-ranked code chunks (covering 100% of indexed files unless `scan.max_calls` is set). Each chunk has read-only `grep_repo` and `read_lines` tools (up to 4 rounds) so the model can follow cross-file flows (e.g., model → controller → route → frontend) even when a referenced file lives in another chunk.
2. **Targeted Checks (tool-assisted):** Uses `grep_repo` and `read_lines` ([`src/tools.rs`](src/tools.rs)) to audit the repo-wide **Route/Auth-Matrix** and per-category **Sink-Hunters** (command/CLI/deserialization, sanitizers/redirects/XSS, file I/O/path traversal).
3. **Dependency / SCA Check:** Audits detected package manifests for known vulnerable or risky dependencies.

Every completed chunk/check is saved to `~/redline-output/<repo-name>/checkpoints/` immediately so `--resume` can pick up where it left off.

### Stage 4 — Verify (`1 LLM call`)
All candidate findings from Stage 3 are gathered along with the exact source code windows they cite (plus auth/config context). A skeptical critic pass then:

1. Merges duplicate findings pointing to the same root cause.
2. Checks whether each finding is actually reachable and exploitable in the cited code.
3. Drops hallucinations, style nits, and false positives blocked by middleware or validation.
4. Splits what survives into:
   - **Verified Findings** (`High` / `Medium` confidence)
   - **Leads to Check Manually** (`Low` confidence)
5. Assigns IDs (`RED-001`, `RED-002`, ...) and sorts by severity and confidence.

If Stage 3 produces no candidates, Stage 4 is skipped automatically.

## LLM Transport & Reliability

Handled in [`src/llm.rs`](src/llm.rs):

- **Works with local and cloud servers:** Speaks standard `/v1/chat/completions` with streaming SSE, using only `system`/`user` roles. `api_key` is optional.
- **No premature timeouts:** Uses a per-chunk read timeout (`timeout_secs`, default `900s`) so long generations aren't killed while actively streaming.
- **Reasoning-model friendly:** Strips `<think>...</think>` blocks and extracts JSON whether it arrives raw, fenced in markdown, or wrapped in prose (with fallback salvage for truncated output).
- **Automatic retries:** Retries transient network errors, HTTP 429, and HTTP 5xx up to 3 times with exponential backoff.

## Output Layout

All outputs are written to a repo-scoped folder under `~/redline-output/<repo-name>/`:

```text
~/redline-output/<repo-name>/
├── report.md                     # Pentester-ready Markdown report
├── report.json                   # Full structured JSON report
└── checkpoints/
    ├── stage0_index.json         # Indexed files & signals
    ├── stage1_arch_map.json      # Architecture map
    ├── stage2_*.json             # Completed Stage 2 passes/batches
    └── stage3_critic.json        # Final verified & deduplicated output
```

## Codebase Map

| File | What it does |
| --- | --- |
| [`src/main.rs`](src/main.rs) | CLI parsing (`clap`) and top-level run flow |
| [`src/config.rs`](src/config.rs) | Config file lookup (`~/.redline/config.toml` / `--config`), first-run setup wizard, defaults |
| [`src/models.rs`](src/models.rs) | Data structures (`RepoIndex`, `ArchMap`, `Finding`, `FinalReport`) |
| [`src/indexer.rs`](src/indexer.rs) | Stage 0 file walking, filtering, framework detection, signal scoring |
| [`src/llm.rs`](src/llm.rs) | Streaming OpenAI-compatible client, retries, JSON extraction |
| [`src/prompts.rs`](src/prompts.rs) | Security checklists and prompt builders for each stage |
| [`src/tools.rs`](src/tools.rs) | Read-only repo tools (`grep_repo`, `read_lines`) for focused passes |
| [`src/pipeline.rs`](src/pipeline.rs) | Multi-stage orchestration, batching, concurrency, checkpoint/resume |
| [`src/ui.rs`](src/ui.rs) | Terminal banner, live spinners, severity formatting |
| [`src/report.rs`](src/report.rs) | `--dry-run` output, Markdown renderer, JSON writer |
