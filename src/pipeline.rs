use crate::config::EffectiveConfig;
use crate::indexer::{
    apply_excluded_folders, codebase_prompt_budget, collect_dependency_manifests,
    collect_route_auth_context, collect_sinks_for_categories, read_numbered_file,
    read_numbered_windows, summarize_folders,
};
use crate::llm::{parse_json_response, LlmClient};
use crate::models::{
    ArchMap, CriticOutput, FileEntry, FinalReport, Finding, LlmUsage, PassFindingsEnvelope,
    RepoIndex, SavedScopeCheckpoint, ScopeClassificationResponse, Stage2PassRecord,
};
use crate::prompts::{
    all_domains, build_category_sink_hunter_messages, build_route_auth_matrix_messages,
    build_sca_dependency_messages, build_scope_classification_messages,
    build_stage1_messages, build_stage2_cluster_messages,
    build_stage3_critic_messages, SecurityDomain,
};
use crate::report::write_reports;
use crate::ui;
use anyhow::{Context, Result};
use chrono::Utc;
use futures::stream::{self, StreamExt};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct ExecutionPlan {
    pub domains: Vec<SecurityDomain>,
    pub stage1_calls: usize,
    pub stage2_calls: usize,
    pub stage3_calls: usize,
    pub total_planned_calls: usize,
    pub codebase_budget_tokens: usize,
}

fn repo_has_mobile_surface(index: &RepoIndex) -> bool {
    const MOBILE_FRAMEWORKS: &[&str] = &[
        "Android",
        "AndroidX",
        "iOS/macOS",
        "React Native",
        "Expo",
        "Capacitor",
        "Flutter",
    ];
    if index
        .frameworks
        .iter()
        .any(|fw| MOBILE_FRAMEWORKS.iter().any(|m| fw.eq_ignore_ascii_case(m)))
    {
        return true;
    }
    if ["Kotlin", "Swift", "Objective-C", "Dart"]
        .iter()
        .any(|lang| index.languages.contains_key(*lang))
    {
        return true;
    }
    index
        .included_files
        .iter()
        .any(|f| f.signals.iter().any(|s| s.category == "mobile"))
}

pub fn select_domains(index: &RepoIndex) -> Vec<SecurityDomain> {
    let include_mobile = repo_has_mobile_surface(index);
    all_domains()
        .into_iter()
        .filter(|d| d.id != "mobile" || include_mobile)
        .collect()
}

pub fn build_execution_plan(index: &RepoIndex, cfg: &EffectiveConfig) -> ExecutionPlan {
    let domains = select_domains(index);
    let budget = codebase_prompt_budget(cfg.context_window, cfg.max_output_tokens).max(4_000);
    let stage1_calls = 1;
    let stage3_calls = 1;
    let max_stage2 = if cfg.max_calls == 0 {
        usize::MAX
    } else {
        cfg.max_calls.saturating_sub(stage1_calls + stage3_calls).max(1)
    };

    let batch_budget = budget.min(30_000).max(4_000);
    let estimated_clusters = ((index.estimated_tokens as f64) / (batch_budget as f64)).ceil() as usize;
    let stage2_calls = estimated_clusters.max(1).min(max_stage2);

    ExecutionPlan {
        domains,
        stage1_calls,
        stage2_calls,
        stage3_calls,
        total_planned_calls: stage1_calls + stage2_calls + stage3_calls,
        codebase_budget_tokens: budget,
    }
}

fn checkpoint_dir(out_dir: &Path) -> PathBuf {
    out_dir.join("checkpoints")
}

fn save_json<T: serde::Serialize>(path: &Path, val: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let data = serde_json::to_string_pretty(val)?;
    std::fs::write(path, data)?;
    Ok(())
}

fn load_json<T: serde::de::DeserializeOwned>(path: &Path) -> Option<T> {
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn raw_path_for(json_path: &Path) -> PathBuf {
    let stem = json_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("stage");
    json_path.with_file_name(format!("{}_raw.txt", stem))
}

/// On --resume, if the parsed JSON checkpoint doesn't exist yet, try parsing a previously saved
/// raw LLM response locally (0 LLM calls) and persist the JSON checkpoint.
fn load_or_recover_raw<T: serde::de::DeserializeOwned + serde::Serialize>(
    json_path: &Path,
) -> Option<T> {
    if let Some(cached) = load_json::<T>(json_path) {
        return Some(cached);
    }
    let raw_file = raw_path_for(json_path);
    let raw_text = std::fs::read_to_string(&raw_file).ok()?;
    let parsed = parse_json_response::<T>(&raw_text).ok()?;
    let _ = save_json(json_path, &parsed);
    Some(parsed)
}

/// Persists an incremental report.md / report.json after each completed pass so findings
/// are immediately readable on disk even while later passes are still running.
fn save_incremental_report(
    index: &RepoIndex,
    cfg: &EffectiveConfig,
    usage: &LlmUsage,
    arch_map: &ArchMap,
    raw_findings: &[Finding],
) {
    let partial = FinalReport {
        generated_at: Utc::now().to_rfc3339(),
        target_root: index.root.clone(),
        model: cfg.model.clone(),
        languages: index.languages.clone(),
        frameworks: index.frameworks.clone(),
        files_reviewed: index.included_files.len(),
        total_lines: index.total_lines,
        usage: usage.clone(),
        arch_map: arch_map.clone(),
        verified_findings: raw_findings.to_vec(),
        manual_leads: Vec::new(),
        dropped_count: 0,
        dropped_reasons: vec![
            "Incremental pre-critic snapshot (updated automatically as passes complete)".to_string(),
        ],
    };
    let _ = write_reports(&partial, &cfg.out_dir);
}

struct ClusterBatch {
    id: String,
    name: String,
    rationale: String,
    files: Vec<String>,
}

fn signal_category_label(cat: &str) -> &'static str {
    match cat {
        "auth" => "Auth & Access Control",
        "route" => "API Routes",
        "sqli" => "Database & SQL",
        "exec_rce" => "Command & Code Execution",
        "deser" => "Deserialization & XML",
        "ssrf_net" => "Outbound HTTP",
        "file_io" => "File I/O & Uploads",
        "sanitizer_redirect" => "Sanitizers & Redirects",
        "net_server" => "Network Listeners",
        "crypto_secret" => "Crypto & Secrets",
        "mobile" => "Mobile Surface",
        _ => "Security Surface",
    }
}

fn derive_chunk_name(
    files: &[String],
    by_path: &BTreeMap<&str, &FileEntry>,
    fallback_idx: usize,
) -> String {
    if files.is_empty() {
        return format!("Code Chunk {}", fallback_idx);
    }

    let mut cat_counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut lang_counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut cfg_files = 0usize;

    for rel in files {
        if let Some(entry) = by_path.get(rel.as_str()) {
            if entry.is_config_or_infra {
                cfg_files += 1;
            }
            if entry.language != "Other" {
                *lang_counts.entry(entry.language.as_str()).or_insert(0) += 1;
            }
            for sig in &entry.signals {
                *cat_counts.entry(sig.category.as_str()).or_insert(0) += sig.count;
            }
        }
    }

    if !cat_counts.is_empty() {
        let mut ranked: Vec<(&str, usize)> = cat_counts.into_iter().collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        return match ranked.len() {
            1 => signal_category_label(ranked[0].0).to_string(),
            _ => format!(
                "{} + {}",
                signal_category_label(ranked[0].0),
                signal_category_label(ranked[1].0)
            ),
        };
    }

    if cfg_files * 2 >= files.len() {
        return "Config & Infrastructure".to_string();
    }

    if let Some((top_lang, _)) = lang_counts
        .into_iter()
        .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(&a.0)))
    {
        return format!("{} Application Logic", top_lang);
    }

    format!("General Code ({})", fallback_idx)
}

fn build_cluster_batches(
    index: &RepoIndex,
    arch_map: &ArchMap,
    token_budget: usize,
    max_batches: usize,
) -> Vec<ClusterBatch> {
    let by_path: BTreeMap<&str, &FileEntry> = index
        .included_files
        .iter()
        .map(|f| (f.rel_path.as_str(), f))
        .collect();

    let mut assigned: BTreeSet<String> = BTreeSet::new();
    let mut batches: Vec<ClusterBatch> = Vec::new();

    // 1. Honor Stage 1's logical cross-file clusters first.
    for (idx, sc) in arch_map.clusters.iter().enumerate() {
        if batches.len() >= max_batches {
            break;
        }
        let mut files = Vec::new();
        let mut tokens = 0usize;
        for rel in &sc.files {
            let norm = rel.replace('\\', "/");
            if let Some(entry) = by_path.get(norm.as_str()) {
                if assigned.contains(&entry.rel_path) {
                    continue;
                }
                if tokens + entry.estimated_tokens > token_budget && !files.is_empty() {
                    break;
                }
                tokens += entry.estimated_tokens;
                assigned.insert(entry.rel_path.clone());
                files.push(entry.rel_path.clone());
            }
        }
        if !files.is_empty() {
            batches.push(ClusterBatch {
                id: format!("cluster_{:02}", idx + 1),
                name: if sc.name.is_empty() {
                    derive_chunk_name(&files, &by_path, idx + 1)
                } else {
                    sc.name.clone()
                },
                rationale: sc.rationale.clone(),
                files,
            });
        }
    }

    // 2. Pack remaining highest-risk unassigned files into remaining batch slots.
    let remaining: Vec<&FileEntry> = index
        .included_files
        .iter()
        .filter(|f| !assigned.contains(&f.rel_path))
        .collect();

    let mut cur_files = Vec::new();
    let mut cur_tokens = 0usize;
    let mut extra_idx = 1usize;

    for f in remaining {
        if batches.len() >= max_batches {
            break;
        }
        if cur_tokens + f.estimated_tokens > token_budget && !cur_files.is_empty() {
            let chunk_files = std::mem::take(&mut cur_files);
            let chunk_name = derive_chunk_name(&chunk_files, &by_path, extra_idx);
            batches.push(ClusterBatch {
                id: format!("chunk_{:02}", extra_idx),
                name: chunk_name,
                rationale: "Remaining files not covered by initial architecture groups"
                    .to_string(),
                files: chunk_files,
            });
            extra_idx += 1;
            cur_tokens = 0;
            if batches.len() >= max_batches {
                break;
            }
        }
        cur_tokens += f.estimated_tokens;
        cur_files.push(f.rel_path.clone());
    }

    if !cur_files.is_empty() && batches.len() < max_batches {
        let chunk_name = derive_chunk_name(&cur_files, &by_path, extra_idx);
        batches.push(ClusterBatch {
            id: format!("chunk_{:02}", extra_idx),
            name: chunk_name,
            rationale: "Remaining files not covered by initial architecture groups".to_string(),
            files: cur_files,
        });
    }

    batches
}

fn assemble_numbered_files(root: &Path, rel_paths: &[String]) -> String {
    let mut buf = String::new();
    for rel in rel_paths {
        if let Ok(numbered) = read_numbered_file(root, rel) {
            buf.push_str(&numbered);
        }
    }
    buf
}

fn build_verification_context(
    root: &Path,
    index: &RepoIndex,
    findings: &[Finding],
    token_budget: usize,
) -> String {
    // 1. Collect all cited (start_line, end_line) windows per file so EVERY candidate finding's
    //    actual code is included cleanly without huge files starving later candidates.
    let mut cited_ranges: BTreeMap<String, Vec<(usize, usize)>> = BTreeMap::new();
    let mut cited_order: Vec<String> = Vec::new();
    for f in findings {
        for loc in &f.locations {
            let norm = loc.file.replace('\\', "/");
            if norm.is_empty() {
                continue;
            }
            if !cited_ranges.contains_key(&norm) {
                cited_order.push(norm.clone());
            }
            let s = loc.start_line.max(1);
            let e = loc.end_line.max(s);
            cited_ranges.entry(norm).or_default().push((s, e));
        }
    }

    let mut out = String::new();
    let mut tokens = 0usize;
    let mut included_files: BTreeSet<String> = BTreeSet::new();

    for rel in cited_order {
        if let Some(ranges) = cited_ranges.get(&rel) {
            if let Ok(windowed) = read_numbered_windows(root, &rel, ranges, 60) {
                let est = (windowed.len() / 3).max(1);
                if tokens + est > token_budget && !out.is_empty() {
                    // Fall back to a tighter ±20-line window so we still include the sink.
                    if let Ok(tight) = read_numbered_windows(root, &rel, ranges, 20) {
                        let tight_est = (tight.len() / 3).max(1);
                        if tokens + tight_est <= token_budget {
                            tokens += tight_est;
                            out.push_str(&tight);
                            included_files.insert(rel);
                        }
                    }
                    continue;
                }
                tokens += est;
                out.push_str(&windowed);
                included_files.insert(rel);
            }
        }
    }

    // 2. Fill remaining budget with high-risk auth/config files for middleware/config verification.
    for entry in &index.included_files {
        if included_files.contains(&entry.rel_path) {
            continue;
        }
        if !(entry.is_config_or_infra || entry.signals.iter().any(|s| s.category == "auth")) {
            continue;
        }
        let est = entry.estimated_tokens;
        if tokens + est > token_budget {
            continue;
        }
        if let Ok(numbered) = read_numbered_file(root, &entry.rel_path) {
            tokens += est;
            out.push_str(&numbered);
            included_files.insert(entry.rel_path.clone());
        }
    }

    out
}

pub async fn run_pipeline(
    root: &Path,
    index: &RepoIndex,
    cfg: &EffectiveConfig,
) -> Result<FinalReport> {
    let client = LlmClient::new(cfg)?;
    let ckpt_dir = checkpoint_dir(&cfg.out_dir);
    std::fs::create_dir_all(&ckpt_dir)
        .with_context(|| format!("Failed to create checkpoint dir {}", ckpt_dir.display()))?;

    let mut usage = LlmUsage::default();
    let mut working_index = index.clone();

    // ---------------- STAGE 0.5: LLM Folder Scope Classification (+ User Confirmation) ----------------
    let scope_path = ckpt_dir.join("stage0_scope.json");
    run_scope_filter(&client, &mut working_index, cfg, &mut usage, &scope_path).await?;

    let index = &working_index;
    let plan = build_execution_plan(index, cfg);
    save_json(&ckpt_dir.join("stage0_index.json"), index)?;

    // ---------------- STAGE 2: Map (Architecture & Attack Surface) ----------------
    ui::stage_header(2, 4, "Map — Architecture & Attack Surface");
    let stage1_path = ckpt_dir.join("stage1_arch_map.json");
    let arch_map: ArchMap = if cfg.resume {
        if let Some(cached) = load_or_recover_raw::<ArchMap>(&stage1_path) {
            let sp = ui::spinner("Loading cached Architecture Map...");
            ui::finish_spinner_cached(&sp, "Loaded cached Architecture Map (--resume)");
            cached
        } else {
            run_stage1(&client, index, &mut usage, &stage1_path).await?
        }
    } else {
        run_stage1(&client, index, &mut usage, &stage1_path).await?
    };
    ui::print_arch_summary(&arch_map);
    save_incremental_report(index, cfg, &usage, &arch_map, &[]);

    // ---------------- STAGE 2: Risk-Ranked Cluster Batches ----------------
    let mut all_raw_findings: Vec<Finding> = Vec::new();
    let max_stage2 = if cfg.max_calls == 0 {
        usize::MAX
    } else {
        cfg.max_calls.saturating_sub(2).max(1)
    };

    {
        // Keep Stage 2 batches focused (~30k tokens max) so local models maintain sharp recall
        // instead of losing subtle authorization/logic bugs in the middle of huge prompts.
        let stage2_batch_budget = plan.codebase_budget_tokens.min(30_000).max(4_000);
        let batches = build_cluster_batches(
            index,
            &arch_map,
            stage2_batch_budget,
            max_stage2,
        );
        let total_batches = batches.len();
        ui::stage_header(
            3,
            4,
            &format!(
                "Hunt — {} Code Chunks + Targeted Checks (concurrency={})",
                total_batches, cfg.concurrency
            ),
        );

            let domains = plan.domains.clone();
            let mut batch_stream = stream::iter(batches.into_iter().enumerate())
                .map(|(i, batch)| {
                    let client = client.clone();
                    let arch_map = arch_map.clone();
                    let domains = domains.clone();
                    let root = root.to_path_buf();
                    let ckpt_path = ckpt_dir.join(format!("stage2_{}.json", batch.id));
                    let raw_path = raw_path_for(&ckpt_path);
                    let resume = cfg.resume;
                    async move {
                        let sp = ui::spinner(format!(
                            "Chunk {}/{}: {} ({} files)...",
                            i + 1,
                            total_batches,
                            batch.name,
                            batch.files.len()
                        ));
                        if resume {
                            if let Some(cached) = load_json::<Stage2PassRecord>(&ckpt_path) {
                                ui::finish_spinner_cached(
                                    &sp,
                                    format!(
                                        "Chunk {}/{}: {} ({} cached findings)",
                                        i + 1,
                                        total_batches,
                                        batch.name,
                                        cached.findings.len()
                                    ),
                                );
                                return Ok::<(Stage2PassRecord, Option<(u64, u64, u64)>), anyhow::Error>((
                                    cached, None,
                                ));
                            }
                            if let Ok(raw_text) = std::fs::read_to_string(&raw_path) {
                                if let Ok(mut env) = parse_json_response::<PassFindingsEnvelope>(&raw_text) {
                                    for f in &mut env.findings {
                                        f.source_pass = batch.id.clone();
                                    }
                                    let record = Stage2PassRecord {
                                        pass_id: batch.id,
                                        title: batch.name,
                                        files_included: batch.files,
                                        findings: env.findings,
                                    };
                                    save_json(&ckpt_path, &record)?;
                                    ui::finish_spinner_cached(
                                        &sp,
                                        format!(
                                            "Chunk {}/{}: {} ({} recovered from raw output)",
                                            i + 1,
                                            total_batches,
                                            record.title,
                                            record.findings.len()
                                        ),
                                    );
                                    return Ok((record, None));
                                }
                            }
                        }
                        let batch_label =
                            format!("Chunk {}/{}: {}", i + 1, total_batches, batch.name);
                        let code = assemble_numbered_files(&root, &batch.files);
                        let msgs = build_stage2_cluster_messages(
                            &arch_map,
                            &batch.name,
                            &batch.rationale,
                            &domains,
                            &code,
                        );
                        let (mut env, call_res) = client
                            .chat_json_with_tools::<PassFindingsEnvelope>(
                                &root,
                                index,
                                msgs,
                                &batch_label,
                                4,
                                Some(&sp),
                                Some(&raw_path),
                            )
                            .await?;
                        for f in &mut env.findings {
                            f.source_pass = batch.id.clone();
                        }
                        let record = Stage2PassRecord {
                            pass_id: batch.id,
                            title: batch.name,
                            files_included: batch.files,
                            findings: env.findings,
                        };
                        save_json(&ckpt_path, &record)?;
                        ui::finish_spinner_ok(
                            &sp,
                            format!(
                                "Chunk {}/{}: {} -> {} candidates ({} tok)",
                                i + 1,
                                total_batches,
                                record.title,
                                record.findings.len(),
                                call_res.total_tokens
                            ),
                        );
                        Ok((
                            record,
                            Some((
                                call_res.prompt_tokens,
                                call_res.completion_tokens,
                                call_res.total_tokens,
                            )),
                        ))
                    }
                })
                .buffer_unordered(cfg.concurrency);

            while let Some(res) = batch_stream.next().await {
                let (rec, tok) = res?;
                if let Some((p, c, t)) = tok {
                    usage.add(p, c, t);
                }
                all_raw_findings.extend(rec.findings);
                save_incremental_report(index, cfg, &usage, &arch_map, &all_raw_findings);
            }
            eprintln!();
    }

    // ---------------- STAGE 2.5: Route/Auth-Matrix & Per-Category Sink-Hunter ----------------
    {
        // 2.5a: Dedicated Route-Table & Auth-Matrix pass
        let route_ctx = collect_route_auth_context(root, index, 28_000);
        if !route_ctx.is_empty() {
            let route_path = ckpt_dir.join("stage2_route_auth.json");
            let route_rec = run_focused_tool_pass(
                &client,
                root,
                index,
                cfg.resume,
                "route_auth_matrix",
                "Route/Auth-Matrix",
                build_route_auth_matrix_messages(&arch_map, &route_ctx),
                &mut usage,
                &route_path,
            )
            .await?;
            all_raw_findings.extend(route_rec.findings);
            save_incremental_report(index, cfg, &usage, &arch_map, &all_raw_findings);
        }

        // 2.5b: Per-category focused Sink-Hunter passes (so no sink class crowds out another)
        let sink_passes: &[(&str, &str, &[&str], &str)] = &[
            (
                "sinks_exec",
                "Command / CLI / Deserialization Sinks",
                &["exec_rce", "deser"],
                "Inspect every subprocess/CLI/git/exec/deserialization sink above:\n\
                 1. IMPORTANT: If `exec.Command` / `subprocess` / `child_process` lives inside an internal helper wrapper (e.g. `ExecDir`, `ExecTimeout`, `RunCommand`, `runCmd`), use `grep_repo` to find its callers across the repository and inspect those callers with `read_lines`!\n\
                 2. Check every caller and direct sink for CLI argument injection where user-controlled values (branch, tag, ref, filename, URL) are passed to `git`, `tar`, `curl`, or any CLI tool WITHOUT a `--` option separator (e.g., `--exec=...`, `--upload-pack=...`).\n\
                 3. Check for OS command injection, code execution (`eval`), SSTI, or unsafe deserialization.",
            ),
            (
                "sinks_sanitizer",
                "Sanitizer / Redirect / XSS Sinks",
                &["sanitizer_redirect"],
                "Inspect every HTML/markdown/notebook sanitizer, `template.HTML`, and redirect validator above:\n\
                 1. Check for sanitizer bypasses (`data:`, `javascript:`, `vbscript:` URIs, missing safe-image restrictions, unescaped raw HTML).\n\
                 2. Check for open-redirect validation bypasses (`//evil.com`, `\\evil.com`, control characters, scheme tricks).",
            ),
            (
                "sinks_fileio",
                "Path-Guard / File-Write / Listener Sinks",
                &["file_io", "net_server"],
                "Inspect file-write, archive extraction, path-guard, and network-listener sinks above:\n\
                 1. Check for path traversal, Zip Slip, symlink/TOCTOU, and cross-platform path-equivalence bypasses (case-insensitivity, Windows 8.3 short names like `git~1`, NTFS ADS like `::$INDEX_ALLOCATION` bypassing `.git` checks).\n\
                 2. Check for unauthenticated network listener handshake/read stalls lacking `SetDeadline` / `ReadHeaderTimeout`.",
            ),
        ];

        for &(pass_id, title, cats, focus) in sink_passes {
            let sink_report = collect_sinks_for_categories(root, index, cats, 22_000);
            if sink_report.is_empty() {
                continue;
            }
            let ckpt_path = ckpt_dir.join(format!("stage2_{}.json", pass_id));
            let rec = run_focused_tool_pass(
                &client,
                root,
                index,
                cfg.resume,
                pass_id,
                title,
                build_category_sink_hunter_messages(&arch_map, title, focus, &sink_report),
                &mut usage,
                &ckpt_path,
            )
            .await?;
            all_raw_findings.extend(rec.findings);
            save_incremental_report(index, cfg, &usage, &arch_map, &all_raw_findings);
        }
    }

    // ---------------- STAGE 2.6: Generic SCA / Dependency Manifest Audit ----------------
    let manifests_code = collect_dependency_manifests(root, index, 20_000);
    if !manifests_code.is_empty() {
        let sca_path = ckpt_dir.join("stage2_sca_deps.json");
        let sca_rec = run_focused_tool_pass(
            &client,
            root,
            index,
            cfg.resume,
            "sca_deps",
            "SCA / Dependency Audit",
            build_sca_dependency_messages(&arch_map, &manifests_code),
            &mut usage,
            &sca_path,
        )
        .await?;
        all_raw_findings.extend(sca_rec.findings);
        save_incremental_report(index, cfg, &usage, &arch_map, &all_raw_findings);
    }

    // ---------------- STAGE 4: Verify (Critic & Deduplication) ----------------
    ui::stage_header(4, 4, "Verify — Critic & Deduplication");
    let (deduped_findings, pre_merged_count) = pre_deduplicate_findings(all_raw_findings);
    if pre_merged_count > 0 {
        ui::info_line(format!(
            "Pre-deduplicated {} overlapping candidate(s) before Verify ({} unique remaining).",
            pre_merged_count,
            deduped_findings.len()
        ));
    }
    let stage3_path = ckpt_dir.join("stage3_critic.json");
    let critic_out: CriticOutput = if deduped_findings.is_empty() {
        ui::info_line("No candidate findings from Hunt; skipping critic LLM call.");
        CriticOutput::default()
    } else if cfg.resume {
        if let Some(cached) = load_or_recover_raw::<CriticOutput>(&stage3_path) {
            let sp = ui::spinner("Loading cached Critic output...");
            ui::finish_spinner_cached(&sp, "Loaded cached Critic output (--resume)");
            cached
        } else {
            run_stage3(
                &client,
                root,
                index,
                &arch_map,
                &deduped_findings,
                plan.codebase_budget_tokens,
                &mut usage,
                &stage3_path,
            )
            .await?
        }
    } else {
        run_stage3(
            &client,
            root,
            index,
            &arch_map,
            &deduped_findings,
            plan.codebase_budget_tokens,
            &mut usage,
            &stage3_path,
        )
        .await?
    };

    Ok(FinalReport {
        generated_at: Utc::now().to_rfc3339(),
        target_root: index.root.clone(),
        model: cfg.model.clone(),
        languages: index.languages.clone(),
        frameworks: index.frameworks.clone(),
        files_reviewed: index.included_files.len(),
        total_lines: index.total_lines,
        usage,
        arch_map,
        verified_findings: critic_out.verified_findings,
        manual_leads: critic_out.manual_leads,
        dropped_count: critic_out.dropped_count,
        dropped_reasons: critic_out.dropped_reasons,
    })
}

async fn run_scope_filter(
    client: &LlmClient,
    index: &mut RepoIndex,
    cfg: &EffectiveConfig,
    usage: &mut LlmUsage,
    ckpt_path: &Path,
) -> Result<()> {
    let folders = summarize_folders(index);
    if index.included_files.len() < 5 {
        return Ok(());
    }

    if cfg.resume {
        if let Some(saved) = load_json::<SavedScopeCheckpoint>(ckpt_path) {
            let removed = apply_excluded_folders(index, &saved.excluded_folders);
            if removed > 0 {
                ui::info_line(format!(
                    "Scope filter (--resume): excluded {} folder(s) ({} files skipped, {} remaining).",
                    saved.excluded_folders.len(),
                    removed,
                    index.included_files.len()
                ));
            }
            return Ok(());
        }
    }

    let sp = ui::spinner(format!(
        "Classifying {} repository folders (code vs. non-code/vendored)...",
        folders.len()
    ));
    let msgs = build_scope_classification_messages(index, &folders);
    let raw_path = raw_path_for(ckpt_path);
    let scope_client = client.with_max_output_tokens(4096);
    let resp = match scope_client
        .chat_json_with_progress::<ScopeClassificationResponse>(
            msgs,
            "Folder Scope",
            Some(&sp),
            Some(&raw_path),
        )
        .await
    {
        Ok((parsed, res)) => {
            usage.add(res.prompt_tokens, res.completion_tokens, res.total_tokens);
            ui::finish_spinner_ok(
                &sp,
                format!(
                    "Classified {} folder(s) ({} tok)",
                    parsed.folders.len(),
                    res.total_tokens
                ),
            );
            parsed
        }
        Err(e) => {
            sp.finish_and_clear();
            ui::warn_line(format!(
                "Folder scope classification failed ({}); continuing with all indexed folders.",
                e
            ));
            return Ok(());
        }
    };

    let by_folder: BTreeMap<&str, &crate::models::FolderSummary> =
        folders.iter().map(|f| (f.path.as_str(), f)).collect();
    let by_file: BTreeMap<&str, &FileEntry> = index
        .included_files
        .iter()
        .map(|f| (f.rel_path.as_str(), f))
        .collect();
    let describe = |p: &str| -> String {
        if let Some(f) = by_folder.get(p) {
            format!(
                "folder · {} files · ~{}",
                f.file_count,
                ui::format_tokens_compact(f.estimated_tokens)
            )
        } else if let Some(f) = by_file.get(p) {
            format!(
                "file · {} lines · ~{}",
                f.lines,
                ui::format_tokens_compact(f.estimated_tokens)
            )
        } else {
            "path".to_string()
        }
    };

    let mut skipped_items: Vec<ui::ScopePromptItem> = Vec::new();
    let mut unsure_items: Vec<ui::ScopePromptItem> = Vec::new();

    for d in &resp.folders {
        let p = d.path.trim().trim_matches('/');
        if p.is_empty() || p == "(root)" {
            continue;
        }
        match d.action.to_ascii_lowercase().as_str() {
            "skip" => {
                skipped_items.push(ui::ScopePromptItem {
                    path: p.to_string(),
                    kind_and_stats: describe(p),
                    reason: d.reason.clone(),
                });
            }
            "unsure" => {
                unsure_items.push(ui::ScopePromptItem {
                    path: p.to_string(),
                    kind_and_stats: describe(p),
                    reason: d.reason.clone(),
                });
            }
            _ => {}
        }
    }

    let mut excluded = ui::review_scope_skipped(&skipped_items);
    let user_excluded = ui::prompt_unsure_scope(&unsure_items);
    excluded.extend(user_excluded);

    let removed = apply_excluded_folders(index, &excluded);
    save_json(
        ckpt_path,
        &SavedScopeCheckpoint {
            excluded_folders: excluded.clone(),
            decisions: resp.folders,
        },
    )?;

    if removed > 0 {
        ui::info_line(format!(
            "Scope filter removed {} files ({} remaining, ~{} tok).",
            removed,
            index.included_files.len(),
            index.estimated_tokens
        ));
    }

    Ok(())
}

async fn run_stage1(
    client: &LlmClient,
    index: &RepoIndex,
    usage: &mut LlmUsage,
    ckpt_path: &Path,
) -> Result<ArchMap> {
    let sp = ui::spinner("Mapping architecture, trust boundaries, and clusters...");
    let msgs = build_stage1_messages(index);
    let raw_path = raw_path_for(ckpt_path);
    let stage1_client = client.with_max_output_tokens(8192);
    let (arch_map, res) = stage1_client
        .chat_json_with_progress::<ArchMap>(msgs, "Stage 1 ArchMap", Some(&sp), Some(&raw_path))
        .await?;
    usage.add(res.prompt_tokens, res.completion_tokens, res.total_tokens);
    save_json(ckpt_path, &arch_map)?;
    ui::finish_spinner_ok(
        &sp,
        format!(
            "Mapped '{}' ({} clusters, {} tok)",
            arch_map.app_type,
            arch_map.clusters.len(),
            res.total_tokens
        ),
    );
    Ok(arch_map)
}

fn severity_rank(s: &str) -> u8 {
    match s.trim().to_ascii_lowercase().as_str() {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        _ => 1,
    }
}

fn confidence_rank(c: &str) -> u8 {
    match c.trim().to_ascii_lowercase().as_str() {
        "high" => 3,
        "medium" => 2,
        _ => 1,
    }
}

fn locations_overlap(a: &Finding, b: &Finding) -> bool {
    for la in &a.locations {
        let fa = la.file.trim().replace('\\', "/").to_ascii_lowercase();
        if fa.is_empty() {
            continue;
        }
        let sa = la.start_line.max(1);
        let ea = la.end_line.max(sa);
        for lb in &b.locations {
            let fb = lb.file.trim().replace('\\', "/").to_ascii_lowercase();
            if fa != fb {
                continue;
            }
            let sb = lb.start_line.max(1);
            let eb = lb.end_line.max(sb);
            if sa <= eb + 15 && sb <= ea + 15 {
                return true;
            }
        }
    }
    false
}

/// Deterministically merges duplicate/overlapping Stage 2 candidates (same file + within ±15 lines
/// and same CWE or overlapping location) before Stage 3 Critic runs, keeping the strongest entry
/// and combining unique code locations.
fn pre_deduplicate_findings(raw: Vec<Finding>) -> (Vec<Finding>, usize) {
    let mut kept: Vec<Finding> = Vec::new();
    let mut merged_count = 0usize;

    for cand in raw {
        let cwe_c = cand.cwe.trim().to_ascii_uppercase();
        let match_idx = kept.iter().position(|existing| {
            if !locations_overlap(existing, &cand) {
                return false;
            }
            let cwe_e = existing.cwe.trim().to_ascii_uppercase();
            if !cwe_e.is_empty() && !cwe_c.is_empty() && cwe_e == cwe_c {
                return true;
            }
            // Also merge when both share the same file:line overlap and similar vuln_class words.
            let vc_e = existing.vuln_class.to_ascii_lowercase();
            let vc_c = cand.vuln_class.to_ascii_lowercase();
            vc_e == vc_c || vc_e.contains(&vc_c) || vc_c.contains(&vc_e)
        });

        if let Some(idx) = match_idx {
            merged_count += 1;
            let existing = &mut kept[idx];
            let cand_stronger = (
                severity_rank(&cand.severity),
                confidence_rank(&cand.confidence),
            ) > (
                severity_rank(&existing.severity),
                confidence_rank(&existing.confidence),
            );
            if cand_stronger {
                existing.severity = cand.severity;
                existing.confidence = cand.confidence;
                if !cand.title.is_empty() {
                    existing.title = cand.title;
                }
            }
            for loc in cand.locations {
                let dup_loc = existing.locations.iter().any(|l| {
                    l.file.eq_ignore_ascii_case(&loc.file)
                        && l.start_line == loc.start_line
                        && l.end_line == loc.end_line
                });
                if !dup_loc {
                    existing.locations.push(loc);
                }
            }
        } else {
            kept.push(cand);
        }
    }

    (kept, merged_count)
}

#[allow(clippy::too_many_arguments)]
async fn run_focused_tool_pass(
    client: &LlmClient,
    root: &Path,
    index: &RepoIndex,
    resume: bool,
    pass_id: &str,
    title: &str,
    msgs: Vec<crate::llm::ChatMessage>,
    usage: &mut LlmUsage,
    ckpt_path: &Path,
) -> Result<Stage2PassRecord> {
    if resume {
        if let Some(cached) = load_or_recover_raw::<Stage2PassRecord>(ckpt_path) {
            let sp = ui::spinner(format!("Loading cached {}...", title));
            ui::finish_spinner_cached(
                &sp,
                format!("{} ({} cached candidates)", title, cached.findings.len()),
            );
            return Ok(cached);
        }
    }
    let sp = ui::spinner(format!("{}: investigating with repo tools...", title));
    let raw_path = raw_path_for(ckpt_path);
    let (env, res) = client
        .chat_json_with_tools::<PassFindingsEnvelope>(
            root,
            index,
            msgs,
            title,
            6,
            Some(&sp),
            Some(&raw_path),
        )
        .await?;
    usage.add(res.prompt_tokens, res.completion_tokens, res.total_tokens);
    let rec = Stage2PassRecord {
        pass_id: pass_id.to_string(),
        title: title.to_string(),
        files_included: Vec::new(),
        findings: env.findings,
    };
    save_json(ckpt_path, &rec)?;
    ui::finish_spinner_ok(
        &sp,
        format!(
            "{}: {} candidate finding(s) ({} tok)",
            title,
            rec.findings.len(),
            res.total_tokens
        ),
    );
    Ok(rec)
}

#[allow(clippy::too_many_arguments)]
async fn run_stage3(
    client: &LlmClient,
    root: &Path,
    index: &RepoIndex,
    arch_map: &ArchMap,
    raw_findings: &[Finding],
    token_budget: usize,
    usage: &mut LlmUsage,
    ckpt_path: &Path,
) -> Result<CriticOutput> {
    let sp = ui::spinner(format!(
        "Verifying & deduplicating {} candidate findings against source code (with tools)...",
        raw_findings.len()
    ));
    // Subtract ArchMap + candidate findings JSON + prompt overhead using a conservative ~3 chars/token
    // estimate, and keep a safety margin so numbered code never overflows the model's context window.
    let arch_bytes = serde_json::to_string_pretty(arch_map)
        .map(|s| s.len())
        .unwrap_or(0);
    let findings_bytes = serde_json::to_string_pretty(raw_findings)
        .map(|s| s.len())
        .unwrap_or(0);
    let overhead_tokens = (arch_bytes + findings_bytes) / 3 + 2_000;
    let code_budget = token_budget.saturating_sub(overhead_tokens) * 4 / 5;
    let verification_code = build_verification_context(root, index, raw_findings, code_budget);
    let msgs = build_stage3_critic_messages(arch_map, raw_findings, &verification_code);
    let raw_path = raw_path_for(ckpt_path);
    let (critic_out, res) = client
        .chat_json_with_tools::<CriticOutput>(
            root,
            index,
            msgs,
            "Stage 3 Critic",
            6,
            Some(&sp),
            Some(&raw_path),
        )
        .await?;
    usage.add(res.prompt_tokens, res.completion_tokens, res.total_tokens);
    save_json(ckpt_path, &critic_out)?;
    ui::finish_spinner_ok(
        &sp,
        format!(
            "{} verified, {} manual leads, {} dropped ({} tok)",
            critic_out.verified_findings.len(),
            critic_out.manual_leads.len(),
            critic_out.dropped_count,
            res.total_tokens
        ),
    );
    Ok(critic_out)
}
