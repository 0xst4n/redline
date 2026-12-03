mod config;
mod indexer;
mod llm;
mod models;
mod pipeline;
mod prompts;
mod report;
mod tools;
mod ui;

use anyhow::Result;
use clap::Parser;
use config::{load_config, CliOverrides};
use indexer::index_repository;
use pipeline::{build_execution_plan, run_pipeline};
use report::{print_dry_run_plan, write_reports};
use std::path::PathBuf;
use std::time::Instant;

/// One-shot, model-agnostic source code review harness for vulnerability discovery.
#[derive(Parser, Debug)]
#[command(name = "redline", version, about)]
struct Cli {
    /// Path to the target repository or source directory to review.
    #[arg(value_name = "TARGET_DIR")]
    target: PathBuf,

    /// Path to a TOML config file (defaults to ~/.redline/config.toml).
    #[arg(long)]
    config: Option<PathBuf>,

    /// Run Stage 1 (Index) locally (0 LLM calls) and print stack, token estimate, and planned calls.
    #[arg(long)]
    dry_run: bool,

    /// Resume from saved stage checkpoints in ~/redline-output/<repo-name> without re-running completed LLM calls.
    #[arg(long)]
    resume: bool,
}

fn repo_output_slug(target: &std::path::Path) -> String {
    let resolved = std::fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    let raw = resolved
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("repo");
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches(|c| c == '-' || c == '.');
    if trimmed.is_empty() {
        "repo".to_string()
    } else {
        trimmed.to_string()
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    let mut cfg = load_config(CliOverrides {
        config_path: cli.config,
        dry_run: cli.dry_run,
        resume: cli.resume,
    })?;
    cfg.out_dir = cfg.out_dir.join(repo_output_slug(&cli.target));

    if cfg.context_window == 0 {
        cfg.context_window = match llm::detect_context_window(
            &cfg.base_url,
            &cfg.model,
            cfg.api_key.as_deref(),
        )
        .await
        {
            Some(detected) => detected,
            None => llm::default_context_window_fallback(),
        };
    }

    if cfg.max_output_tokens == 0 {
        cfg.max_output_tokens = (cfg.context_window / 4).clamp(2_048, 16_384);
    }

    let started = Instant::now();
    ui::print_banner(&cli.target, &cfg);

    ui::stage_header(1, 4, "Index — Local Scan & Signal Scoring");
    let sp0 = ui::spinner(format!("Scanning {}...", cli.target.display()));
    let index = index_repository(&cli.target, cfg.include_tests)?;

    if index.included_files.is_empty() {
        ui::finish_spinner_ok(&sp0, "No reviewable source files found.");
        return Ok(());
    }

    let plan = build_execution_plan(&index, &cfg);
    ui::finish_spinner_ok(
        &sp0,
        format!(
            "Indexed {} files ({} lines, ~{} tokens)",
            index.included_files.len(),
            index.total_lines,
            index.estimated_tokens
        ),
    );

    if cfg.dry_run {
        print_dry_run_plan(&index, &plan, &cfg);
        return Ok(());
    }

    ui::print_stage0_summary(&index, &plan);

    let canonical_root = std::fs::canonicalize(&cli.target)?;
    let final_report = run_pipeline(&canonical_root, &index, &cfg).await?;
    let (md_path, json_path) = write_reports(&final_report, &cfg.out_dir)?;
    ui::print_report_footer(&final_report, started.elapsed(), &md_path, &json_path);

    Ok(())
}
