# redline

`redline` is a single-binary Rust CLI that runs an automated, multi-stage security code review against a local repository using any OpenAI-compatible LLM (local or cloud).

It is built for pentesters: instead of dumping generic style advice, it maps the codebase, traces cross-file attack paths, verifies candidates against actual source lines, and writes a clean report to `~/redline-output/`.

For a deeper look at how the pipeline works under the hood, see [ARCHITECTURE.md](ARCHITECTURE.md).

## Quick Start

### 1. Build
- **Windows:** `.\build.bat` (produces `redline.exe`)
- **Linux / macOS:** `./build.sh` (produces `./redline`)
- **Cargo directly:** `cargo build --release` (uses `rustls`, so no system OpenSSL headers are needed)

Pass `--debug` to either build script for a faster debug build.

### 2. Run (auto-creates `~/.redline/config.toml` on first run)
If `~/.redline/config.toml` does not exist yet, `redline` walks you through creating it interactively (API URL, model, optional API key, etc.).

```bash
# Preview what will be scanned and how many LLM calls it will take (0 LLM calls)
./redline /path/to/repo --dry-run

# Run a full security review
./redline /path/to/repo

# Use a different config file (e.g., a cloud model profile)
./redline /path/to/repo --config ./cloud.toml

# Resume an interrupted scan without re-running completed stages
./redline /path/to/repo --resume
```

## CLI Reference

| Argument / Flag | Description |
| --- | --- |
| `<TARGET_DIR>` | Path to the repository or source folder to review |
| `--config <PATH>` | Path to a specific TOML config file |
| `--dry-run` | Run local indexing only (0 LLM calls) and print the scan plan |
| `--resume` | Reuse saved checkpoints in `~/redline-output/<repo-name>/checkpoints/` |

## Output

Every run writes to a repo-scoped folder under `~/redline-output/<repo-name>/`:

- `report.md` — Human-readable report split into **Verified Findings** (High/Medium confidence) and **Leads to Check Manually** (Low confidence)
- `report.json` — Machine-readable JSON with all findings, architecture map, and token usage
- `checkpoints/` — Cached stage outputs used by `--resume`
