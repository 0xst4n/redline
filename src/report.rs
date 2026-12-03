use crate::config::EffectiveConfig;
use crate::models::{FinalReport, Finding, RepoIndex};
use crate::pipeline::ExecutionPlan;
use anyhow::Result;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub fn print_dry_run_plan(index: &RepoIndex, plan: &ExecutionPlan, cfg: &EffectiveConfig) {
    println!("=== REDLINE DRY-RUN PLAN (0 LLM calls) ===");
    println!("Target:          {}", index.root);
    if let Some(ref p) = cfg.loaded_config_path {
        println!("Config file:     {}", p.display());
    }
    println!("Model:           {} @ {}", cfg.model, cfg.base_url);
    println!(
        "Context window:  {} tokens (codebase prompt budget: {} tokens)",
        cfg.context_window, plan.codebase_budget_tokens
    );
    println!(
        "Files:           {} included, {} skipped ({} total lines)",
        index.included_files.len(),
        index.skipped_files_count,
        index.total_lines
    );
    println!("Estimated size:  ~{} tokens", index.estimated_tokens);
    println!(
        "Languages:       {}",
        if index.languages.is_empty() {
            "none".to_string()
        } else {
            index
                .languages
                .iter()
                .map(|(k, v)| format!("{} ({})", k, v))
                .collect::<Vec<_>>()
                .join(", ")
        }
    );
    println!(
        "Frameworks:      {}",
        if index.frameworks.is_empty() {
            "none detected".to_string()
        } else {
            index.frameworks.join(", ")
        }
    );
    let max_calls_label = if cfg.max_calls == 0 {
        "unlimited".to_string()
    } else {
        cfg.max_calls.to_string()
    };
    println!(
        "Planned calls:   {} base calls (Map: {}, Code Chunks: {}, Verify: {}, max_calls: {}) + targeted checks",
        plan.total_planned_calls,
        plan.stage1_calls,
        plan.stage2_calls,
        plan.stage3_calls,
        max_calls_label
    );
    println!(
        "Focus domains:   {}",
        plan.domains
            .iter()
            .map(|d| d.id)
            .collect::<Vec<_>>()
            .join(", ")
    );
    println!("\nTop 15 risk-scored files:");
    for f in index.included_files.iter().take(15) {
        let sigs: Vec<String> = f
            .signals
            .iter()
            .map(|s| format!("{}({})", s.category, s.count))
            .collect();
        println!(
            "  {:>4} | {:<45} | {:>5}L | ~{:>5}t | {}",
            f.risk_score,
            f.rel_path,
            f.lines,
            f.estimated_tokens,
            if sigs.is_empty() {
                "-".to_string()
            } else {
                sigs.join(", ")
            }
        );
    }
}

pub fn write_reports(report: &FinalReport, out_dir: &Path) -> Result<(PathBuf, PathBuf)> {
    std::fs::create_dir_all(out_dir)?;
    let md_path = out_dir.join("report.md");
    let json_path = out_dir.join("report.json");

    let md = render_markdown(report);
    std::fs::write(&md_path, md)?;
    std::fs::write(&json_path, serde_json::to_string_pretty(report)?)?;

    Ok((md_path, json_path))
}

#[allow(dead_code)]
pub fn print_terminal_summary(report: &FinalReport, md_path: &Path, json_path: &Path) {
    println!("\n=== REDLINE REVIEW SUMMARY ===");
    println!("Target:     {}", report.target_root);
    println!("Model:      {}", report.model);
    println!(
        "Reviewed:   {} files ({} lines)",
        report.files_reviewed, report.total_lines
    );
    println!(
        "LLM Usage:  {} calls | {} prompt + {} completion = {} total tokens",
        report.usage.calls,
        report.usage.prompt_tokens,
        report.usage.completion_tokens,
        report.usage.total_tokens
    );

    let mut sev_counts: BTreeMap<String, usize> = BTreeMap::new();
    for f in &report.verified_findings {
        *sev_counts.entry(f.severity.to_uppercase()).or_insert(0) += 1;
    }

    println!(
        "Findings:   {} verified | {} manual leads | {} dropped by critic",
        report.verified_findings.len(),
        report.manual_leads.len(),
        report.dropped_count
    );
    if !sev_counts.is_empty() {
        let breakdown = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
            .iter()
            .filter_map(|s| sev_counts.get(*s).map(|c| format!("{}: {}", s, c)))
            .collect::<Vec<_>>()
            .join(" | ");
        if !breakdown.is_empty() {
            println!("Severity:   {}", breakdown);
        }
    }

    if !report.verified_findings.is_empty() {
        println!("\nVerified Findings:");
        for f in &report.verified_findings {
            let loc = f
                .locations
                .first()
                .map(|l| format!("{}:{}", l.file, l.start_line))
                .unwrap_or_else(|| "n/a".to_string());
            println!(
                "  [{}] [{} / {}] {} ({}) -> {}",
                if f.id.is_empty() { "RED" } else { &f.id },
                f.severity,
                f.confidence,
                f.title,
                f.cwe,
                loc
            );
        }
    }

    if !report.manual_leads.is_empty() {
        println!("\nLeads to Check Manually:");
        for f in &report.manual_leads {
            let loc = f
                .locations
                .first()
                .map(|l| format!("{}:{}", l.file, l.start_line))
                .unwrap_or_else(|| "n/a".to_string());
            println!(
                "  [{}] [{} / {}] {} -> {}",
                if f.id.is_empty() { "LEAD" } else { &f.id },
                f.severity,
                f.confidence,
                f.title,
                loc
            );
        }
    }

    println!("\nReports written:");
    println!("  Markdown: {}", md_path.display());
    println!("  JSON:     {}", json_path.display());
}

pub fn render_markdown(report: &FinalReport) -> String {
    let mut md = String::new();
    md.push_str("# Redline Source Code Review Report\n\n");
    md.push_str(&format!("- **Target**: `{}`\n", report.target_root));
    md.push_str(&format!("- **Generated**: `{}`\n", report.generated_at));
    md.push_str(&format!("- **Model**: `{}`\n", report.model));
    md.push_str(&format!(
        "- **Scope**: {} files, {} lines\n",
        report.files_reviewed, report.total_lines
    ));
    if !report.frameworks.is_empty() {
        md.push_str(&format!("- **Frameworks**: {}\n", report.frameworks.join(", ")));
    }
    md.push_str(&format!(
        "- **LLM Usage**: {} calls ({} total tokens: {} prompt / {} completion)\n\n",
        report.usage.calls,
        report.usage.total_tokens,
        report.usage.prompt_tokens,
        report.usage.completion_tokens
    ));

    // Architecture Summary
    md.push_str("## Architecture & Attack-Surface Map\n\n");
    if !report.arch_map.app_summary.is_empty() {
        md.push_str(&format!("{}\n\n", report.arch_map.app_summary));
    }
    if !report.arch_map.app_type.is_empty() {
        md.push_str(&format!("- **Application Type**: {}\n", report.arch_map.app_type));
    }
    if !report.arch_map.auth_model.is_empty() {
        md.push_str(&format!("- **Auth Model**: {}\n", report.arch_map.auth_model));
    }
    if !report.arch_map.trust_boundaries.is_empty() {
        md.push_str("- **Trust Boundaries**:\n");
        for tb in &report.arch_map.trust_boundaries {
            md.push_str(&format!("  - {}\n", tb));
        }
    }
    if !report.arch_map.high_risk_areas.is_empty() {
        md.push_str("- **High-Risk Areas**:\n");
        for area in &report.arch_map.high_risk_areas {
            md.push_str(&format!("  - {}\n", area));
        }
    }
    md.push('\n');

    // Verified Findings
    md.push_str(&format!(
        "## Verified Findings ({})\n\n",
        report.verified_findings.len()
    ));
    if report.verified_findings.is_empty() {
        md.push_str("_No high/medium-confidence vulnerabilities verified._\n\n");
    } else {
        render_summary_table_md(&mut md, &report.verified_findings);
        for f in &report.verified_findings {
            render_finding_md(&mut md, f);
        }
    }

    // Manual Leads
    md.push_str(&format!(
        "## Leads to Check Manually ({})\n\n",
        report.manual_leads.len()
    ));
    if report.manual_leads.is_empty() {
        md.push_str("_No additional low-confidence leads._\n\n");
    } else {
        render_summary_table_md(&mut md, &report.manual_leads);
        for f in &report.manual_leads {
            render_finding_md(&mut md, f);
        }
    }

    // Critic Filtered Summary
    if report.dropped_count > 0 || !report.dropped_reasons.is_empty() {
        md.push_str(&format!(
            "## Filtered / Deduplicated by Critic ({})\n\n",
            report.dropped_count
        ));
        for reason in &report.dropped_reasons {
            md.push_str(&format!("- {}\n", reason));
        }
        md.push('\n');
    }

    md
}

fn render_summary_table_md(md: &mut String, findings: &[Finding]) {
    md.push_str("| ID | Risk / Impact | Confidence | Finding | Location |\n");
    md.push_str("| --- | --- | --- | --- | --- |\n");
    for f in findings {
        let id = if f.id.is_empty() { "RED" } else { &f.id };
        let loc = f
            .locations
            .first()
            .map(|l| format!("`{}:{}`", l.file, l.start_line))
            .unwrap_or_else(|| "—".to_string());
        let title = f.title.replace('|', "\\|");
        md.push_str(&format!(
            "| `{}` | **{}** | `{}` | {} | {} |\n",
            id, f.severity, f.confidence, title, loc
        ));
    }
    md.push('\n');
}

fn render_finding_md(md: &mut String, f: &Finding) {
    let id = if f.id.is_empty() { "RED" } else { &f.id };
    md.push_str(&format!("### [{}] {}\n\n", id, f.title));
    md.push_str(&format!(
        "- **Risk / Impact**: `{}` | **Confidence**: `{}` | **Class**: {} (`{}`)\n",
        f.severity, f.confidence, f.vuln_class, f.cwe
    ));
    if !f.entrypoint.is_empty() {
        md.push_str(&format!("- **Entrypoint**: `{}`\n", f.entrypoint));
    }
    if !f.preconditions.is_empty() {
        md.push_str(&format!("- **Preconditions**: {}\n", f.preconditions));
    }
    if !f.impact.is_empty() {
        md.push_str(&format!("- **Impact**: {}\n", f.impact));
    }
    if !f.dataflow_trace.is_empty() {
        md.push_str("\n**Dataflow / Logic Trace:**\n");
        for (idx, step) in f.dataflow_trace.iter().enumerate() {
            md.push_str(&format!("{}. {}\n", idx + 1, step));
        }
    }
    if !f.locations.is_empty() {
        md.push_str("\n**Code Locations:**\n");
        for loc in &f.locations {
            let range = if loc.end_line > loc.start_line {
                format!("{}:{}-{}", loc.file, loc.start_line, loc.end_line)
            } else {
                format!("{}:{}", loc.file, loc.start_line)
            };
            let role = if loc.role.is_empty() {
                String::new()
            } else {
                format!(" ({})", loc.role)
            };
            md.push_str(&format!("- `{}`{}\n", range, role));
            if !loc.snippet.trim().is_empty() {
                md.push_str("  ```\n");
                for line in loc.snippet.lines() {
                    md.push_str(&format!("  {}\n", line));
                }
                md.push_str("  ```\n");
            }
        }
    }
    if !f.critic_notes.is_empty() {
        md.push_str(&format!("\n> **Critic Note**: {}\n", f.critic_notes));
    }
    md.push_str("\n---\n\n");
}
