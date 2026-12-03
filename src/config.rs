use anyhow::{bail, Context, Result};
use console::style;
use serde::{Deserialize, Serialize};
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FileConfig {
    #[serde(default)]
    pub llm: LlmFileConfig,
    #[serde(default)]
    pub scan: ScanFileConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LlmFileConfig {
    pub base_url: Option<String>,
    pub model: Option<String>,
    pub api_key: Option<String>,
    pub context_window: Option<usize>,
    pub max_output_tokens: Option<usize>,
    pub temperature: Option<f32>,
    pub timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ScanFileConfig {
    pub max_calls: Option<usize>,
    pub concurrency: Option<usize>,
    pub include_tests: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct EffectiveConfig {
    pub base_url: String,
    pub model: String,
    pub api_key: Option<String>,
    pub context_window: usize,
    pub max_output_tokens: usize,
    pub temperature: f32,
    pub timeout_secs: u64,
    pub max_calls: usize,
    pub concurrency: usize,
    pub include_tests: bool,
    pub out_dir: PathBuf,
    pub dry_run: bool,
    pub resume: bool,
    pub loaded_config_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Default)]
pub struct CliOverrides {
    pub config_path: Option<PathBuf>,
    pub dry_run: bool,
    pub resume: bool,
}

pub fn default_config_path() -> PathBuf {
    dirs::home_dir()
        .map(|h| h.join(".redline").join("config.toml"))
        .unwrap_or_else(|| PathBuf::from(".redline").join("config.toml"))
}

fn prompt_line(label: &str, default: Option<&str>) -> Result<String> {
    let mut stderr = io::stderr();
    match default {
        Some(def) if !def.is_empty() => {
            write!(stderr, "  {} [{}]: ", style(label).bold(), style(def).dim())?;
        }
        _ => {
            write!(stderr, "  {}: ", style(label).bold())?;
        }
    }
    stderr.flush()?;

    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    let trimmed = input.trim();
    if trimmed.is_empty() {
        Ok(default.unwrap_or("").to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

fn run_interactive_setup(target_path: &Path) -> Result<FileConfig> {
    eprintln!(
        "\n{} {}",
        style("REDLINE").bold().red(),
        style("first-time setup").dim()
    );
    eprintln!(
        "  No config found at {}. Let's create one (press Enter for defaults):\n",
        style(target_path.display()).cyan()
    );

    let base_url = prompt_line("API Base URL", Some("http://127.0.0.1:8080/v1"))?;
    let model = prompt_line("Model ID", Some("gpt-4o"))?;
    let api_key_raw = prompt_line("API Key (optional, leave blank for local servers)", None)?;
    let api_key = Some(api_key_raw);

    let cfg = FileConfig {
        llm: LlmFileConfig {
            base_url: Some(base_url),
            model: Some(model),
            api_key,
            context_window: Some(0),
            max_output_tokens: Some(0),
            temperature: Some(1.0),
            timeout_secs: Some(900),
        },
        scan: ScanFileConfig {
            max_calls: Some(0),
            concurrency: Some(1),
            include_tests: Some(false),
        },
    };

    if let Some(parent) = target_path.parent() {
        std::fs::create_dir_all(parent).with_context(|| {
            format!("Failed to create config directory: {}", parent.display())
        })?;
    }

    let body = toml::to_string_pretty(&cfg).context("Failed to serialize config to TOML")?;
    let full = format!("# redline configuration\n\n{}", body);
    std::fs::write(target_path, full)
        .with_context(|| format!("Failed to write config file: {}", target_path.display()))?;

    eprintln!(
        "\n  {} Saved config to {}\n",
        style("✓").green().bold(),
        style(target_path.display()).cyan()
    );

    Ok(cfg)
}

pub fn load_config(cli: CliOverrides) -> Result<EffectiveConfig> {
    let (config_path, file_cfg) = if let Some(explicit) = cli.config_path {
        let raw = std::fs::read_to_string(&explicit)
            .with_context(|| format!("Failed to read config file: {}", explicit.display()))?;
        let parsed = toml::from_str::<FileConfig>(&raw)
            .with_context(|| format!("Failed to parse TOML config: {}", explicit.display()))?;
        (Some(explicit), parsed)
    } else {
        let default_path = default_config_path();
        if default_path.is_file() {
            let raw = std::fs::read_to_string(&default_path)
                .with_context(|| format!("Failed to read config file: {}", default_path.display()))?;
            let parsed = toml::from_str::<FileConfig>(&raw)
                .with_context(|| format!("Failed to parse TOML config: {}", default_path.display()))?;
            (Some(default_path), parsed)
        } else if io::stdin().is_terminal() {
            let created = run_interactive_setup(&default_path)?;
            (Some(default_path), created)
        } else {
            bail!(
                "Config file not found at {}. Run redline interactively to create it, or pass --config <PATH>.",
                default_path.display()
            );
        }
    };

    let base_url = file_cfg
        .llm
        .base_url
        .unwrap_or_else(|| "http://127.0.0.1:8080/v1".to_string());

    let model = file_cfg
        .llm
        .model
        .unwrap_or_else(|| "gpt-4o".to_string());

    let api_key = file_cfg
        .llm
        .api_key
        .filter(|s| !s.trim().is_empty());

    let context_window = file_cfg.llm.context_window.unwrap_or(0);
    let max_output_tokens = file_cfg.llm.max_output_tokens.unwrap_or(0);
    let temperature = file_cfg.llm.temperature.unwrap_or(1.0);
    let timeout_secs = file_cfg.llm.timeout_secs.unwrap_or(900);

    let raw_max_calls = file_cfg.scan.max_calls.unwrap_or(0);
    // 0 means unlimited (cover all indexed files); otherwise clamp to at least 3.
    let max_calls = if raw_max_calls == 0 {
        0
    } else {
        raw_max_calls.max(3)
    };

    let concurrency = file_cfg.scan.concurrency.unwrap_or(1).max(1);
    let include_tests = file_cfg.scan.include_tests.unwrap_or(false);

    let out_dir = dirs::home_dir()
        .map(|h| h.join("redline-output"))
        .unwrap_or_else(|| PathBuf::from("redline-output"));

    Ok(EffectiveConfig {
        base_url: base_url.trim_end_matches('/').to_string(),
        model,
        api_key,
        context_window,
        max_output_tokens,
        temperature,
        timeout_secs,
        max_calls,
        concurrency,
        include_tests,
        out_dir,
        dry_run: cli.dry_run,
        resume: cli.resume,
        loaded_config_path: config_path,
    })
}
