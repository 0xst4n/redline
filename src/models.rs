use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;

/// Accepts an integer, stringified integer ("42" or "42-50"), or null as `usize`.
fn de_flexible_usize<'de, D>(deserializer: D) -> Result<usize, D::Error>
where
    D: Deserializer<'de>,
{
    let val = serde_json::Value::deserialize(deserializer)?;
    match val {
        serde_json::Value::Number(n) => Ok(n.as_u64().unwrap_or(0) as usize),
        serde_json::Value::String(s) => {
            let digits: String = s
                .trim()
                .chars()
                .skip_while(|c| !c.is_ascii_digit())
                .take_while(|c| c.is_ascii_digit())
                .collect();
            Ok(digits.parse::<usize>().unwrap_or(0))
        }
        _ => Ok(0),
    }
}

/// Accepts a JSON array of strings, a single string, or null as `Vec<String>`.
fn de_flexible_string_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = serde_json::Value::deserialize(deserializer)?;
    match val {
        serde_json::Value::Array(arr) => Ok(arr
            .into_iter()
            .filter_map(|v| match v {
                serde_json::Value::String(s) => Some(s),
                serde_json::Value::Null => None,
                other => Some(other.to_string()),
            })
            .collect()),
        serde_json::Value::String(s) if !s.trim().is_empty() => Ok(vec![s]),
        _ => Ok(Vec::new()),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoIndex {
    pub root: String,
    pub total_files_scanned: usize,
    pub included_files: Vec<FileEntry>,
    pub skipped_files_count: usize,
    pub languages: BTreeMap<String, usize>,
    pub frameworks: Vec<String>,
    pub manifests: Vec<String>,
    pub total_lines: usize,
    pub estimated_tokens: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    /// Relative path using forward slashes.
    pub rel_path: String,
    pub language: String,
    pub lines: usize,
    pub bytes: usize,
    pub estimated_tokens: usize,
    pub is_config_or_infra: bool,
    pub is_test: bool,
    pub risk_score: u32,
    pub signals: Vec<SignalHit>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignalHit {
    pub category: String,
    pub label: String,
    pub count: usize,
    pub sample_lines: Vec<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FolderSummary {
    pub path: String,
    pub file_count: usize,
    pub total_lines: usize,
    pub estimated_tokens: usize,
    pub sample_files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FolderDecision {
    pub path: String,
    /// "keep" | "skip" | "unsure"
    pub action: String,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ScopeClassificationResponse {
    #[serde(default)]
    pub folders: Vec<FolderDecision>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SavedScopeCheckpoint {
    pub excluded_folders: Vec<String>,
    pub decisions: Vec<FolderDecision>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ArchMap {
    #[serde(default)]
    pub app_summary: String,
    #[serde(default)]
    pub app_type: String,
    #[serde(default)]
    pub trust_boundaries: Vec<String>,
    #[serde(default)]
    pub auth_model: String,
    #[serde(default)]
    pub entrypoints: Vec<String>,
    #[serde(default)]
    pub high_risk_areas: Vec<String>,
    #[serde(default)]
    pub clusters: Vec<SuggestedCluster>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SuggestedCluster {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub rationale: String,
    #[serde(default)]
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CodeLocation {
    #[serde(default)]
    pub file: String,
    #[serde(default, deserialize_with = "de_flexible_usize")]
    pub start_line: usize,
    #[serde(default, deserialize_with = "de_flexible_usize")]
    pub end_line: usize,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Finding {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub vuln_class: String,
    #[serde(default)]
    pub cwe: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub confidence: String,
    #[serde(default)]
    pub entrypoint: String,
    #[serde(default)]
    pub preconditions: String,
    #[serde(default, deserialize_with = "de_flexible_string_vec")]
    pub dataflow_trace: Vec<String>,
    #[serde(default)]
    pub locations: Vec<CodeLocation>,
    #[serde(default)]
    pub impact: String,
    #[serde(default)]
    pub source_pass: String,
    #[serde(default)]
    pub critic_notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PassFindingsEnvelope {
    #[serde(default)]
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CriticOutput {
    #[serde(default)]
    pub verified_findings: Vec<Finding>,
    #[serde(default)]
    pub manual_leads: Vec<Finding>,
    #[serde(default, deserialize_with = "de_flexible_usize")]
    pub dropped_count: usize,
    #[serde(default, deserialize_with = "de_flexible_string_vec")]
    pub dropped_reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LlmUsage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    pub calls: usize,
}

impl LlmUsage {
    pub fn add(&mut self, prompt: u64, completion: u64, total: u64) {
        self.prompt_tokens += prompt;
        self.completion_tokens += completion;
        self.total_tokens += total;
        self.calls += 1;
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FinalReport {
    pub generated_at: String,
    pub target_root: String,
    pub model: String,
    pub languages: BTreeMap<String, usize>,
    pub frameworks: Vec<String>,
    pub files_reviewed: usize,
    pub total_lines: usize,
    pub usage: LlmUsage,
    pub arch_map: ArchMap,
    pub verified_findings: Vec<Finding>,
    pub manual_leads: Vec<Finding>,
    pub dropped_count: usize,
    pub dropped_reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stage2PassRecord {
    pub pass_id: String,
    pub title: String,
    pub files_included: Vec<String>,
    pub findings: Vec<Finding>,
}
