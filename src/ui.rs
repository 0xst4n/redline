use crate::config::EffectiveConfig;
use crate::models::{ArchMap, FinalReport, RepoIndex};
use crate::pipeline::ExecutionPlan;
use console::{style, StyledObject};
use indicatif::{ProgressBar, ProgressStyle};
use std::path::Path;
use std::time::Duration;

pub fn print_banner(target: &Path, cfg: &EffectiveConfig) {
    eprintln!(
        "\n{} {}",
        style("REDLINE").bold().red(),
        style("source code vulnerability review harness").dim()
    );
    eprintln!("{}", style("────────────────────────────────────────────────────────────").dim());
    eprintln!("  {:<14} {}", style("Target:").dim(), style(target.display()).bold());
    eprintln!(
        "  {:<14} {} {}",
        style("Model:").dim(),
        style(&cfg.model).cyan().bold(),
        style(format!("@ {}", cfg.base_url)).dim()
    );
    let max_calls_str = if cfg.max_calls == 0 {
        "unlimited".to_string()
    } else {
        cfg.max_calls.to_string()
    };
    eprintln!(
        "  {:<14} {} tokens  |  max_calls: {}  |  concurrency: {}",
        style("Budget:").dim(),
        style(cfg.context_window).white(),
        style(max_calls_str).white(),
        style(cfg.concurrency).white()
    );
    if let Some(ref p) = cfg.loaded_config_path {
        eprintln!("  {:<14} {}", style("Config:").dim(), style(p.display()).dim());
    }
    eprintln!();
}

pub fn stage_header(stage_num: usize, total: usize, title: &str) {
    eprintln!(
        "{} {}",
        style(format!("[Stage {}/{}]", stage_num, total)).bold().cyan(),
        style(title).bold()
    );
}

pub fn spinner(msg: impl Into<String>) -> ProgressBar {
    let pb = ProgressBar::new_spinner();
    pb.set_style(
        ProgressStyle::with_template("  {spinner:.red.bold} [{elapsed_precise}] {msg}")
            .unwrap()
            .tick_strings(&[
                "[=    ]", "[==   ]", "[===  ]", "[ === ]", "[  ===]", "[   ==]", "[    =]",
                "[   ==]", "[  ===]", "[ === ]", "[===  ]", "[==   ]", "[  ✓  ]",
            ]),
    );
    pb.set_message(msg.into());
    pb.enable_steady_tick(Duration::from_millis(120));
    pb
}

pub fn finish_spinner_ok(pb: &ProgressBar, msg: impl Into<String>) {
    pb.set_style(ProgressStyle::with_template("  {prefix} [{elapsed_precise}] {msg}").unwrap());
    pb.set_prefix(style("[  ✓  ]").green().bold().to_string());
    pb.finish_with_message(msg.into());
}

pub fn finish_spinner_cached(pb: &ProgressBar, msg: impl Into<String>) {
    pb.set_style(ProgressStyle::with_template("  {prefix} {msg}").unwrap());
    pb.set_prefix(style("[  ↻  ]").blue().bold().to_string());
    pb.finish_with_message(msg.into());
}

pub fn info_line(msg: impl AsRef<str>) {
    eprintln!("  {} {}", style("•").dim(), msg.as_ref());
}

pub fn warn_line(msg: impl AsRef<str>) {
    eprintln!("  {} {}", style("!").yellow().bold(), style(msg.as_ref()).yellow());
}

pub fn format_tokens_compact(tokens: usize) -> String {
    if tokens >= 1_000_000 {
        format!("{:.1}M tok", tokens as f64 / 1_000_000.0)
    } else if tokens >= 1_000 {
        format!("{:.1}k tok", tokens as f64 / 1_000.0)
    } else {
        format!("{} tok", tokens)
    }
}

pub struct ScopePromptItem {
    pub path: String,
    pub kind_and_stats: String,
    pub reason: String,
}

/// Displays the LLM's auto-skipped paths numbered `[1]..[N]` and lets the user optionally
/// keep any of them (e.g. typing `1,3` or `all`; pressing Enter accepts all skips).
/// Returns the final list of paths that remain EXCLUDED.
pub fn review_scope_skipped(items: &[ScopePromptItem]) -> Vec<String> {
    use std::collections::BTreeSet;
    use std::io::{self, Write};
    if items.is_empty() {
        return Vec::new();
    }
    eprintln!(
        "\n  {} {}",
        style("Auto-skipped non-code/vendored:").bold().dim(),
        style(format!(
            "({} path{})",
            items.len(),
            if items.len() == 1 { "" } else { "s" }
        ))
        .dim()
    );
    for (idx, item) in items.iter().enumerate() {
        eprintln!(
            "    {} {} {}  {}",
            style("✗").red().dim(),
            style(format!("[{}]", idx + 1)).cyan().dim(),
            style(&item.path).white().dim(),
            style(format!("({})", item.kind_and_stats)).dim()
        );
        if !item.reason.is_empty() {
            eprintln!("          {}", style(&item.reason).dim());
        }
    }

    eprint!(
        "    {} ",
        style("Keep any skipped path? Enter numbers (e.g. 1,3), 'all', or Enter to accept ›")
            .yellow()
    );
    let _ = io::stderr().flush();

    let mut keep_indices: BTreeSet<usize> = BTreeSet::new();
    let mut line = String::new();
    if let Ok(n) = io::stdin().read_line(&mut line) {
        if n > 0 {
            let trimmed = line.trim().to_ascii_lowercase();
            if trimmed == "all" || trimmed == "a" {
                for i in 1..=items.len() {
                    keep_indices.insert(i);
                }
            } else if !trimmed.is_empty() {
                for part in trimmed.split(|c: char| c == ',' || c.is_whitespace()) {
                    if let Ok(num) = part.trim().parse::<usize>() {
                        if num >= 1 && num <= items.len() {
                            keep_indices.insert(num);
                        }
                    }
                }
            }
        }
    }

    let mut still_excluded = Vec::new();
    for (idx, item) in items.iter().enumerate() {
        if keep_indices.contains(&(idx + 1)) {
            eprintln!(
                "    {} {} {}",
                style("✓").green().bold(),
                style(&item.path).white(),
                style("(kept by user)").green()
            );
        } else {
            still_excluded.push(item.path.clone());
        }
    }
    still_excluded
}

/// Interactive, styled prompt for ambiguous folders/files.
/// Returns the paths the user chose to EXCLUDE.
pub fn prompt_unsure_scope(items: &[ScopePromptItem]) -> Vec<String> {
    use std::io::{self, Write};
    if items.is_empty() {
        return Vec::new();
    }

    eprintln!(
        "\n  {}",
        style("────────────────────────────────────────────────────────────").dim()
    );
    eprintln!(
        "  {} {}",
        style("?").yellow().bold(),
        style(format!(
            "Review {} ambiguous path{} before scanning:",
            items.len(),
            if items.len() == 1 { "" } else { "s" }
        ))
        .bold()
    );
    eprintln!(
        "    {}",
        style("[Enter/y] include  |  [n] skip  |  [a] include all  |  [s] skip all").dim()
    );

    let mut excluded = Vec::new();
    let total = items.len();
    let mut bulk_decision: Option<bool> = None; // Some(true) = include all, Some(false) = skip all

    for (idx, item) in items.iter().enumerate() {
        if let Some(include_all) = bulk_decision {
            if !include_all {
                excluded.push(item.path.clone());
                eprintln!(
                    "    {} {} {}",
                    style("✗").red().dim(),
                    style(&item.path).dim(),
                    style("(skipped)").dim()
                );
            } else {
                eprintln!(
                    "    {} {} {}",
                    style("✓").green(),
                    style(&item.path),
                    style("(included)").dim()
                );
            }
            continue;
        }

        eprintln!();
        eprintln!(
            "    {} {}  {}",
            style(format!("[{}/{}]", idx + 1, total)).cyan().bold(),
            style(&item.path).bold().white(),
            style(format!("({})", item.kind_and_stats)).dim()
        );
        if !item.reason.is_empty() {
            eprintln!("          {}", style(&item.reason).dim());
        }
        eprint!(
            "          {} ",
            style("Include in scan? [Y/n/a/s] ›").yellow().bold()
        );
        let _ = io::stderr().flush();

        let mut line = String::new();
        match io::stdin().read_line(&mut line) {
            Ok(0) => {
                eprintln!("{}", style("y (non-interactive default)").dim());
            }
            Ok(_) => {
                let ans = line.trim().to_ascii_lowercase();
                match ans.as_str() {
                    "n" | "no" => {
                        excluded.push(item.path.clone());
                        eprintln!("          {} {}", style("✗").red(), style("Skipped").dim());
                    }
                    "a" | "all" => {
                        bulk_decision = Some(true);
                        eprintln!(
                            "          {} {}",
                            style("✓").green().bold(),
                            style("Included (and all remaining)").green()
                        );
                    }
                    "s" | "skip" | "none" => {
                        bulk_decision = Some(false);
                        excluded.push(item.path.clone());
                        eprintln!(
                            "          {} {}",
                            style("✗").red().bold(),
                            style("Skipped (and all remaining)").red()
                        );
                    }
                    _ => {
                        eprintln!("          {} {}", style("✓").green(), style("Included").green());
                    }
                }
            }
            Err(_) => {}
        }
    }

    eprintln!(
        "  {}\n",
        style("────────────────────────────────────────────────────────────").dim()
    );
    excluded
}

pub fn print_stage0_summary(index: &RepoIndex, plan: &ExecutionPlan) {
    let langs = if index.languages.is_empty() {
        "none".to_string()
    } else {
        index
            .languages
            .iter()
            .map(|(k, v)| format!("{} ({})", k, v))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let fws = if index.frameworks.is_empty() {
        "none detected".to_string()
    } else {
        index.frameworks.join(", ")
    };
    info_line(format!(
        "Indexed {} files ({} skipped) | {} lines | ~{} tokens",
        style(index.included_files.len()).bold(),
        index.skipped_files_count,
        style(index.total_lines).bold(),
        style(index.estimated_tokens).bold()
    ));
    info_line(format!("Languages:  {}", langs));
    info_line(format!("Frameworks: {}", fws));
    info_line(format!(
        "Plan:       {} planned LLM calls",
        style(plan.total_planned_calls).bold()
    ));
    eprintln!();
}

pub fn print_arch_summary(arch: &ArchMap) {
    if !arch.app_type.is_empty() {
        info_line(format!("App type:   {}", style(&arch.app_type).bold()));
    }
    if !arch.auth_model.is_empty() {
        info_line(format!("Auth model: {}", truncate(&arch.auth_model, 110)));
    }
    if !arch.high_risk_areas.is_empty() {
        let preview = arch
            .high_risk_areas
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join("; ");
        info_line(format!("Hotspots:   {}", truncate(&preview, 110)));
    }
    eprintln!();
}

pub fn style_severity(sev: &str) -> StyledObject<String> {
    let upper = sev.trim().to_ascii_uppercase();
    match upper.as_str() {
        "CRITICAL" => style(format!("{:<8}", upper)).red().bold().on_black(),
        "HIGH" => style(format!("{:<8}", upper)).red().bold(),
        "MEDIUM" => style(format!("{:<8}", upper)).color256(208).bold(),
        "LOW" => style(format!("{:<8}", upper)).green(),
        _ => style(format!("{:<8}", upper)).dim(),
    }
}

pub fn style_confidence(conf: &str) -> StyledObject<String> {
    let upper = conf.trim().to_ascii_uppercase();
    let padded = format!("{:<6}", upper);
    match upper.as_str() {
        "HIGH" => style(padded).green().bold(),
        "MEDIUM" => style(padded).yellow(),
        _ => style(padded).dim(),
    }
}

pub fn print_report_footer(report: &FinalReport, elapsed: Duration, md_path: &Path, json_path: &Path) {
    eprintln!(
        "\n{}",
        style("════════════════════════════════════════════════════════════").dim()
    );
    println!(
        "{}  ({:.1}s | {} LLM calls | {} tokens)",
        style("REDLINE REVIEW COMPLETE").bold().green(),
        elapsed.as_secs_f64(),
        report.usage.calls,
        report.usage.total_tokens
    );
    println!(
        "  Verified Findings: {}   |   Manual Leads: {}   |   Dropped: {}",
        style(report.verified_findings.len()).bold().red(),
        style(report.manual_leads.len()).bold().yellow(),
        style(report.dropped_count).dim()
    );

    if !report.verified_findings.is_empty() {
        println!("\n{}", style("Verified Findings:").bold());
        for f in &report.verified_findings {
            let id = if f.id.is_empty() { "RED" } else { &f.id };
            let loc = f
                .locations
                .first()
                .map(|l| format!("{}:{}", l.file, l.start_line))
                .unwrap_or_else(|| "n/a".to_string());
            println!(
                "  {}  {} {} | {} {} — {} ({})  {}",
                style(id).bold(),
                style("Risk:").dim(),
                style_severity(&f.severity),
                style("Conf:").dim(),
                style_confidence(&f.confidence),
                style(&f.title).bold(),
                style(&f.cwe).dim(),
                style(format!("-> {}", loc)).cyan()
            );
        }
    }

    if !report.manual_leads.is_empty() {
        println!("\n{}", style("Leads to Check Manually:").bold());
        for f in &report.manual_leads {
            let id = if f.id.is_empty() { "LEAD" } else { &f.id };
            let loc = f
                .locations
                .first()
                .map(|l| format!("{}:{}", l.file, l.start_line))
                .unwrap_or_else(|| "n/a".to_string());
            println!(
                "  {}  {} {} | {} {} — {}  {}",
                style(id).dim(),
                style("Risk:").dim(),
                style_severity(&f.severity),
                style("Conf:").dim(),
                style_confidence(&f.confidence),
                f.title,
                style(format!("-> {}", loc)).cyan()
            );
        }
    }

    println!("\n{}", style("Output Files:").bold());
    println!("  Markdown: {}", style(md_path.display()).underlined());
    println!("  JSON:     {}", style(json_path.display()).underlined());
}

fn truncate(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars).collect();
        out.push_str("...");
        out
    }
}
