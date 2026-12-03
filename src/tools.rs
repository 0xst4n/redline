use crate::models::RepoIndex;
use regex::RegexBuilder;
use serde_json::{json, Value};
use std::path::{Component, Path, PathBuf};

const MAX_READ_LINES: usize = 250;
const MAX_GREP_MATCHES: usize = 40;
const MAX_LIST_FILES: usize = 60;
const MAX_TOOL_OUTPUT_CHARS: usize = 16_000;

/// OpenAI-compatible tool definitions for read-only repository investigation.
pub fn repo_tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "type": "function",
            "function": {
                "name": "read_lines",
                "description": "Read a numbered slice of lines (1-based, inclusive, up to 250 lines) from a file in the repository.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "file": {
                            "type": "string",
                            "description": "Relative file path in the repository (forward slashes, e.g. 'internal/route/api/v1/api.go')"
                        },
                        "start_line": {
                            "type": "integer",
                            "description": "1-based starting line number (inclusive)"
                        },
                        "end_line": {
                            "type": "integer",
                            "description": "1-based ending line number (inclusive; capped at start_line + 249)"
                        }
                    },
                    "required": ["file", "start_line", "end_line"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "grep_repo",
                "description": "Search indexed repository files using a regex pattern (case-insensitive by default) to find callers, route registrations, middleware, sanitizers, or sinks. Returns up to 40 matches.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "pattern": {
                            "type": "string",
                            "description": "Regular expression pattern to search for"
                        },
                        "path_contains": {
                            "type": "string",
                            "description": "Optional substring filter on relative file paths (e.g. 'internal/route' or '.go')"
                        }
                    },
                    "required": ["pattern"]
                }
            }
        }),
        json!({
            "type": "function",
            "function": {
                "name": "list_files",
                "description": "List indexed repository files (sorted by risk score, up to 60 results), optionally filtered by a path substring.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path_contains": {
                            "type": "string",
                            "description": "Optional substring filter on relative file paths (e.g. 'webhook', 'template', 'route/api')"
                        }
                    }
                }
            }
        }),
    ]
}

/// Safely resolves a repo-relative path inside `root`, rejecting traversal or absolute paths.
fn resolve_repo_path(root: &Path, rel: &str) -> Option<PathBuf> {
    let cleaned = rel.trim().replace('\\', "/");
    let rel_path = Path::new(&cleaned);
    if rel_path.is_absolute() {
        return None;
    }
    for comp in rel_path.components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
            _ => {}
        }
    }
    Some(root.join(rel_path))
}

/// Executes a read-only tool call against the repository and returns a bounded string result.
pub fn execute_tool(root: &Path, index: &RepoIndex, name: &str, args_json: &str) -> String {
    let args: Value = serde_json::from_str(args_json).unwrap_or_else(|_| json!({}));
    let raw = match name {
        "read_lines" => exec_read_lines(root, &args),
        "grep_repo" => exec_grep_repo(root, index, &args),
        "list_files" => exec_list_files(index, &args),
        other => format!("Error: unknown tool '{}'", other),
    };
    truncate_output(raw, MAX_TOOL_OUTPUT_CHARS)
}

fn exec_read_lines(root: &Path, args: &Value) -> String {
    let Some(file) = args.get("file").and_then(|v| v.as_str()) else {
        return "Error: missing required parameter 'file'".to_string();
    };
    let start = args
        .get("start_line")
        .and_then(|v| v.as_u64())
        .unwrap_or(1)
        .max(1) as usize;
    let end_req = args
        .get("end_line")
        .and_then(|v| v.as_u64())
        .unwrap_or((start + 80) as u64) as usize;
    let end = end_req.max(start).min(start + MAX_READ_LINES - 1);

    let Some(full_path) = resolve_repo_path(root, file) else {
        return format!("Error: invalid or out-of-repo path '{}'", file);
    };
    let Ok(text) = std::fs::read_to_string(&full_path) else {
        return format!("Error: could not read file '{}'", file);
    };

    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() {
        return format!("File '{}' is empty.", file);
    }
    let total = lines.len();
    let s = start.min(total);
    let e = end.min(total);

    let mut out = format!("=== {} (lines {}-{} of {}) ===\n", file, s, e, total);
    for (idx, line) in lines[(s - 1)..e].iter().enumerate() {
        out.push_str(&format!("{:>5} | {}\n", s + idx, line));
    }
    out
}

fn exec_grep_repo(root: &Path, index: &RepoIndex, args: &Value) -> String {
    let Some(pattern) = args.get("pattern").and_then(|v| v.as_str()) else {
        return "Error: missing required parameter 'pattern'".to_string();
    };
    if pattern.trim().is_empty() {
        return "Error: empty pattern".to_string();
    }
    let path_filter = args
        .get("path_contains")
        .and_then(|v| v.as_str())
        .map(|s| s.to_ascii_lowercase());

    let re = match RegexBuilder::new(pattern)
        .case_insensitive(true)
        .size_limit(2 * 1024 * 1024)
        .build()
    {
        Ok(r) => r,
        Err(e) => return format!("Error: invalid regex '{}': {}", pattern, e),
    };

    let mut matches = Vec::new();
    for entry in &index.included_files {
        if let Some(ref pf) = path_filter {
            if !entry.rel_path.to_ascii_lowercase().contains(pf) {
                continue;
            }
        }
        let Some(full_path) = resolve_repo_path(root, &entry.rel_path) else {
            continue;
        };
        let Ok(text) = std::fs::read_to_string(&full_path) else {
            continue;
        };
        for (idx, line) in text.lines().enumerate() {
            if re.is_match(line) {
                let snippet: String = line.trim().chars().take(200).collect();
                matches.push(format!("{}:{}: {}", entry.rel_path, idx + 1, snippet));
                if matches.len() >= MAX_GREP_MATCHES {
                    break;
                }
            }
        }
        if matches.len() >= MAX_GREP_MATCHES {
            break;
        }
    }

    if matches.is_empty() {
        format!("No matches for pattern '{}'.", pattern)
    } else {
        let truncated = if matches.len() >= MAX_GREP_MATCHES {
            format!("\n... (capped at {} matches)", MAX_GREP_MATCHES)
        } else {
            String::new()
        };
        format!("{}{}", matches.join("\n"), truncated)
    }
}

fn exec_list_files(index: &RepoIndex, args: &Value) -> String {
    let path_filter = args
        .get("path_contains")
        .and_then(|v| v.as_str())
        .map(|s| s.to_ascii_lowercase());

    let mut rows = Vec::new();
    for entry in &index.included_files {
        if let Some(ref pf) = path_filter {
            if !entry.rel_path.to_ascii_lowercase().contains(pf) {
                continue;
            }
        }
        rows.push(format!(
            "{} ({} lines, risk={})",
            entry.rel_path, entry.lines, entry.risk_score
        ));
        if rows.len() >= MAX_LIST_FILES {
            break;
        }
    }

    if rows.is_empty() {
        "No matching files found.".to_string()
    } else {
        rows.join("\n")
    }
}

fn truncate_output(s: String, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s
    } else {
        let cut: String = s.chars().take(max_chars).collect();
        format!("{}\n... [truncated]", cut)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::FileEntry;
    use std::collections::BTreeMap;

    #[test]
    fn read_lines_blocks_path_traversal() {
        let tmp = tempfile::tempdir().unwrap();
        let idx = RepoIndex {
            root: tmp.path().to_string_lossy().to_string(),
            total_files_scanned: 0,
            included_files: vec![],
            skipped_files_count: 0,
            languages: BTreeMap::new(),
            frameworks: vec![],
            manifests: vec![],
            total_lines: 0,
            estimated_tokens: 0,
        };
        let res = execute_tool(
            tmp.path(),
            &idx,
            "read_lines",
            r#"{"file":"../secret.txt","start_line":1,"end_line":10}"#,
        );
        assert!(res.starts_with("Error: invalid"));
    }

    #[test]
    fn grep_and_read_lines_work() {
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("app.go");
        std::fs::write(&f, "package main\nfunc main() {\n  exec.Command(\"git\", \"rebase\")\n}\n")
            .unwrap();
        let idx = RepoIndex {
            root: tmp.path().to_string_lossy().to_string(),
            total_files_scanned: 1,
            included_files: vec![FileEntry {
                rel_path: "app.go".to_string(),
                language: "go".to_string(),
                lines: 4,
                bytes: 60,
                estimated_tokens: 15,
                is_config_or_infra: false,
                is_test: false,
                risk_score: 20,
                signals: vec![],
            }],
            skipped_files_count: 0,
            languages: BTreeMap::new(),
            frameworks: vec![],
            manifests: vec![],
            total_lines: 4,
            estimated_tokens: 15,
        };
        let grep = execute_tool(tmp.path(), &idx, "grep_repo", r#"{"pattern":"exec\\.Command"}"#);
        assert!(grep.contains("app.go:3:"));
        let read = execute_tool(
            tmp.path(),
            &idx,
            "read_lines",
            r#"{"file":"app.go","start_line":2,"end_line":3}"#,
        );
        assert!(read.contains("    3 |   exec.Command"));
    }
}
