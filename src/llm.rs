use crate::config::EffectiveConfig;
use anyhow::{anyhow, Context, Result};
use futures::StreamExt;
use indicatif::ProgressBar;
use reqwest::Client;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct LlmClient {
    http: Client,
    endpoint: String,
    model: String,
    api_key: Option<String>,
    max_output_tokens: usize,
    temperature: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: String,
    #[serde(rename = "type", default = "default_tool_type")]
    pub kind: String,
    pub function: ToolFunctionCall,
}

fn default_tool_type() -> String {
    "function".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolFunctionCall {
    pub name: String,
    pub arguments: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChatMessage {
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_calls: Option<Vec<ToolCall>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
}

impl ChatMessage {
    pub fn system(content: impl Into<String>) -> Self {
        Self {
            role: "system".to_string(),
            content: Some(content.into()),
            tool_calls: None,
            tool_call_id: None,
        }
    }

    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: "user".to_string(),
            content: Some(content.into()),
            tool_calls: None,
            tool_call_id: None,
        }
    }

    pub fn assistant_tool_calls(content: Option<String>, tool_calls: Vec<ToolCall>) -> Self {
        Self {
            role: "assistant".to_string(),
            content: content.filter(|s| !s.is_empty()),
            tool_calls: Some(tool_calls),
            tool_call_id: None,
        }
    }

    pub fn tool_result(tool_call_id: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            role: "tool".to_string(),
            content: Some(content.into()),
            tool_calls: None,
            tool_call_id: Some(tool_call_id.into()),
        }
    }
}

#[derive(Debug, Serialize)]
struct ChatRequest {
    model: String,
    messages: Vec<ChatMessage>,
    temperature: f32,
    #[serde(skip_serializing_if = "Option::is_none")]
    presence_penalty: Option<f32>,
    max_tokens: usize,
    stream: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    stream_options: Option<StreamOptions>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tools: Option<Vec<serde_json::Value>>,
}

#[derive(Debug, Serialize)]
struct StreamOptions {
    include_usage: bool,
}

#[derive(Debug, Deserialize)]
struct ChatResponse {
    choices: Vec<ChatChoice>,
    #[serde(default)]
    usage: Option<UsagePayload>,
}

#[derive(Debug, Deserialize)]
struct ChatChoice {
    message: ChatMessageResp,
}

#[derive(Debug, Deserialize)]
struct ChatMessageResp {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    tool_calls: Option<Vec<ToolCall>>,
}

#[derive(Debug, Deserialize)]
struct StreamChunk {
    #[serde(default)]
    choices: Vec<StreamChoice>,
    #[serde(default)]
    usage: Option<UsagePayload>,
}

#[derive(Debug, Deserialize)]
struct StreamChoice {
    #[serde(default)]
    delta: StreamDelta,
}

#[derive(Debug, Deserialize, Default)]
struct StreamDelta {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    reasoning_content: Option<String>,
    #[serde(default)]
    tool_calls: Option<Vec<StreamToolCallDelta>>,
}

#[derive(Debug, Deserialize, Default)]
struct StreamToolCallDelta {
    #[serde(default)]
    index: usize,
    #[serde(default)]
    id: Option<String>,
    #[serde(rename = "type", default)]
    kind: Option<String>,
    #[serde(default)]
    function: Option<StreamToolFunctionDelta>,
}

#[derive(Debug, Deserialize, Default)]
struct StreamToolFunctionDelta {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    arguments: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct UsagePayload {
    #[serde(default)]
    prompt_tokens: u64,
    #[serde(default)]
    completion_tokens: u64,
    #[serde(default)]
    total_tokens: u64,
}

#[derive(Debug, Clone)]
pub struct LlmCallResult {
    pub content: String,
    pub tool_calls: Vec<ToolCall>,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
}

const DEFAULT_CONTEXT_WINDOW_FALLBACK: usize = 131_072;

fn is_plausible_ctx(n: u64) -> Option<usize> {
    if (1024..=10_000_000).contains(&n) {
        Some(n as usize)
    } else {
        None
    }
}

fn extract_ctx_from_props(val: &serde_json::Value) -> Option<usize> {
    val.pointer("/default_generation_settings/n_ctx")
        .and_then(|v| v.as_u64())
        .and_then(is_plausible_ctx)
        .or_else(|| val.get("n_ctx").and_then(|v| v.as_u64()).and_then(is_plausible_ctx))
}

fn extract_ctx_from_model_obj(obj: &serde_json::Value) -> Option<usize> {
    let direct_keys = [
        "loaded_context_length",
        "max_model_len",
        "context_length",
        "context_window",
        "max_context_length",
        "max_context_tokens",
        "n_ctx",
        "input_token_limit",
    ];
    for key in direct_keys {
        if let Some(n) = obj.get(key).and_then(|v| v.as_u64()).and_then(is_plausible_ctx) {
            return Some(n);
        }
    }
    obj.pointer("/meta/n_ctx_train")
        .and_then(|v| v.as_u64())
        .and_then(is_plausible_ctx)
}

fn extract_ctx_from_models_list(val: &serde_json::Value, target_model: &str) -> Option<usize> {
    let list = val
        .get("data")
        .and_then(|v| v.as_array())
        .or_else(|| val.get("models").and_then(|v| v.as_array()))?;

    let target = target_model.trim();
    // 1. Exact id match
    if let Some(m) = list
        .iter()
        .find(|m| m.get("id").and_then(|v| v.as_str()) == Some(target))
    {
        if let Some(ctx) = extract_ctx_from_model_obj(m) {
            return Some(ctx);
        }
    }
    // 2. Case-insensitive id match
    if let Some(m) = list.iter().find(|m| {
        m.get("id")
            .and_then(|v| v.as_str())
            .map(|id| id.eq_ignore_ascii_case(target))
            .unwrap_or(false)
    }) {
        if let Some(ctx) = extract_ctx_from_model_obj(m) {
            return Some(ctx);
        }
    }
    // 3. Single-model local servers (llama.cpp, LM Studio, etc.)
    if list.len() == 1 {
        return extract_ctx_from_model_obj(&list[0]);
    }
    None
}

fn extract_ctx_from_ollama_show(val: &serde_json::Value) -> Option<usize> {
    let info = val.get("model_info")?.as_object()?;
    for (k, v) in info {
        if k.ends_with(".context_length") {
            if let Some(ctx) = v.as_u64().and_then(is_plausible_ctx) {
                return Some(ctx);
            }
        }
    }
    None
}

/// Probe an OpenAI-compatible API (plus llama.cpp `/props` and Ollama `/api/show`)
/// to auto-detect the active model's context window in tokens.
pub async fn detect_context_window(
    base_url: &str,
    model: &str,
    api_key: Option<&str>,
) -> Option<usize> {
    let http = Client::builder()
        .connect_timeout(Duration::from_millis(1500))
        .timeout(Duration::from_millis(2500))
        .build()
        .ok()?;

    let base = base_url
        .trim_end_matches('/')
        .trim_end_matches("/chat/completions")
        .trim_end_matches('/');
    let server_root = base.strip_suffix("/v1").unwrap_or(base);

    let add_auth = |req: reqwest::RequestBuilder| -> reqwest::RequestBuilder {
        if let Some(key) = api_key {
            if !key.trim().is_empty() {
                return req.bearer_auth(key);
            }
        }
        req
    };

    // Run llama.cpp `/props` and OpenAI `/models` in parallel so startup stays fast.
    let props_fut = add_auth(http.get(format!("{}/props", server_root))).send();
    let models_fut = add_auth(http.get(format!("{}/models", base))).send();
    let (props_res, models_res) = tokio::join!(props_fut, models_fut);

    let host_reachable = props_res.is_ok() || models_res.is_ok();

    // 1. Prefer llama.cpp `/props` (reports actual runtime `-c` context size, not just training max)
    if let Ok(resp) = props_res {
        if resp.status().is_success() {
            if let Ok(val) = resp.json::<serde_json::Value>().await {
                if let Some(ctx) = extract_ctx_from_props(&val) {
                    return Some(ctx);
                }
            }
        }
    }

    // 2. Standard OpenAI-compatible `GET {base}/models` (vLLM, OpenRouter, LM Studio, llama.cpp, etc.)
    if let Ok(resp) = models_res {
        if resp.status().is_success() {
            if let Ok(val) = resp.json::<serde_json::Value>().await {
                if let Some(ctx) = extract_ctx_from_models_list(&val, model) {
                    return Some(ctx);
                }
            }
        }
    }

    // If the host wasn't reachable at all, bail immediately instead of waiting on Ollama fallback.
    if !host_reachable {
        return None;
    }

    // 3. Ollama `POST {server_root}/api/show`
    if let Ok(resp) = add_auth(http.post(format!("{}/api/show", server_root)))
        .json(&serde_json::json!({ "name": model }))
        .send()
        .await
    {
        if resp.status().is_success() {
            if let Ok(val) = resp.json::<serde_json::Value>().await {
                if let Some(ctx) = extract_ctx_from_ollama_show(&val) {
                    return Some(ctx);
                }
            }
        }
    }

    None
}

pub fn default_context_window_fallback() -> usize {
    DEFAULT_CONTEXT_WINDOW_FALLBACK
}

impl LlmClient {
    pub fn new(cfg: &EffectiveConfig) -> Result<Self> {
        // Use read_timeout (per-chunk stall timeout) instead of a hard total-request timeout,
        // so long local prefills and active token streams are never killed prematurely.
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(30))
            .read_timeout(Duration::from_secs(cfg.timeout_secs))
            .build()
            .context("Failed to initialize HTTP client")?;

        let base = cfg.base_url.trim_end_matches('/');
        let endpoint = if base.ends_with("/chat/completions") {
            base.to_string()
        } else {
            format!("{}/chat/completions", base)
        };

        Ok(Self {
            http,
            endpoint,
            model: cfg.model.clone(),
            api_key: cfg.api_key.clone(),
            max_output_tokens: cfg.max_output_tokens,
            temperature: cfg.temperature,
        })
    }

    pub fn with_max_output_tokens(&self, cap: usize) -> Self {
        let mut cloned = self.clone();
        cloned.max_output_tokens = cloned.max_output_tokens.min(cap);
        cloned
    }

    pub async fn chat_with_progress(
        &self,
        messages: Vec<ChatMessage>,
        label: &str,
        pb: Option<&ProgressBar>,
    ) -> Result<LlmCallResult> {
        self.chat_inner(messages, None, label, pb).await
    }

    async fn chat_inner(
        &self,
        messages: Vec<ChatMessage>,
        tools: Option<Vec<serde_json::Value>>,
        label: &str,
        pb: Option<&ProgressBar>,
    ) -> Result<LlmCallResult> {
        let mut last_err = None;
        let mut include_stream_options = true;
        let mut active_tools = tools;

        for attempt in 1..=3 {
            let req_body = ChatRequest {
                model: self.model.clone(),
                messages: messages.clone(),
                temperature: self.temperature,
                presence_penalty: Some(0.2),
                max_tokens: self.max_output_tokens,
                stream: true,
                stream_options: if include_stream_options {
                    Some(StreamOptions {
                        include_usage: true,
                    })
                } else {
                    None
                },
                tools: active_tools.clone(),
            };

            if let Some(p) = pb {
                p.set_message(format!("{} — prefilling prompt...", label));
            }

            let mut req = self.http.post(&self.endpoint).json(&req_body);
            if let Some(ref key) = self.api_key {
                req = req.bearer_auth(key);
            }

            match req.send().await {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_success() {
                        let content_type = resp
                            .headers()
                            .get(reqwest::header::CONTENT_TYPE)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_ascii_lowercase();

                        if content_type.contains("application/json")
                            && !content_type.contains("event-stream")
                        {
                            // Server ignored stream=true and returned a regular JSON response.
                            let body_text = resp.text().await.unwrap_or_default();
                            let parsed: ChatResponse =
                                serde_json::from_str(&body_text).with_context(|| {
                                    format!(
                                        "Failed to decode chat completion response: {}",
                                        truncate_str(&body_text, 600)
                                    )
                                })?;
                            let choice_msg = parsed
                                .choices
                                .into_iter()
                                .next()
                                .map(|c| c.message)
                                .ok_or_else(|| {
                                    anyhow!("LLM response contained no choices")
                                })?;
                            let content = choice_msg.content.unwrap_or_default();
                            let tool_calls = choice_msg.tool_calls.unwrap_or_default();
                            if content.trim().is_empty() && tool_calls.is_empty() {
                                return Err(anyhow!(
                                    "LLM response contained no message content or tool calls"
                                ));
                            }
                            let usage = parsed.usage.unwrap_or_default();
                            return Ok(LlmCallResult {
                                content,
                                tool_calls,
                                prompt_tokens: usage.prompt_tokens,
                                completion_tokens: usage.completion_tokens,
                                total_tokens: usage.total_tokens,
                            });
                        }

                        // Parse SSE stream incrementally and update spinner live.
                        match consume_sse_stream(resp, label, pb).await {
                            Ok(res) => return Ok(res),
                            Err(e) => {
                                if attempt == 3 {
                                    return Err(e);
                                }
                                last_err = Some(e);
                            }
                        }
                    } else {
                        let body_text = resp.text().await.unwrap_or_default();
                        let lower_body = body_text.to_ascii_lowercase();
                        // Some local servers reject `stream_options` with HTTP 400; retry once without it.
                        if status.as_u16() == 400
                            && include_stream_options
                            && lower_body.contains("stream_options")
                        {
                            include_stream_options = false;
                            continue;
                        }
                        // If a server rejects `tools`, gracefully fall back to a non-tool call.
                        if status.as_u16() == 400
                            && active_tools.is_some()
                            && lower_body.contains("tool")
                        {
                            active_tools = None;
                            continue;
                        }

                        let retryable = status.as_u16() == 429 || status.is_server_error();
                        let err = anyhow!(
                            "HTTP {} from {}: {}",
                            status,
                            self.endpoint,
                            truncate_str(&body_text, 400)
                        );
                        if !retryable || attempt == 3 {
                            return Err(err);
                        }
                        last_err = Some(err);
                    }
                }
                Err(e) => {
                    let err = anyhow!("request to {} failed: {}", self.endpoint, e);
                    if attempt == 3 {
                        return Err(err);
                    }
                    last_err = Some(err);
                }
            }

            let backoff = Duration::from_secs(2u64.pow(attempt as u32));
            let reason = last_err
                .as_ref()
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown error".to_string());
            let warn_msg = format!(
                "  ! Attempt {} failed ({}); retrying in {}s...",
                attempt,
                truncate_str(&reason, 160),
                backoff.as_secs()
            );
            if let Some(p) = pb {
                p.println(console::style(warn_msg).yellow().to_string());
            } else {
                crate::ui::warn_line(warn_msg);
            }
            tokio::time::sleep(backoff).await;
        }

        Err(last_err.unwrap_or_else(|| anyhow!("LLM call failed after retries")))
    }

    pub async fn chat_json_with_progress<T: DeserializeOwned>(
        &self,
        messages: Vec<ChatMessage>,
        label: &str,
        pb: Option<&ProgressBar>,
        raw_save_path: Option<&std::path::Path>,
    ) -> Result<(T, LlmCallResult)> {
        let res = self.chat_with_progress(messages, label, pb).await?;
        if let Some(p) = raw_save_path {
            if let Some(parent) = p.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(p, &res.content);
        }
        let parsed = parse_json_response::<T>(&res.content).with_context(|| {
            let saved_note = raw_save_path
                .map(|p| format!(" (raw output saved to {})", p.display()))
                .unwrap_or_default();
            format!(
                "Failed to parse structured JSON from LLM output{}. Preview:\n{}",
                saved_note,
                truncate_str(&res.content, 800)
            )
        })?;
        Ok((parsed, res))
    }

    /// Runs a bounded tool-calling loop with read-only repo tools (`read_lines`, `grep_repo`, `list_files`),
    /// then parses the final assistant response as structured JSON `<T>`.
    #[allow(clippy::too_many_arguments)]
    pub async fn chat_json_with_tools<T: DeserializeOwned>(
        &self,
        root: &std::path::Path,
        index: &crate::models::RepoIndex,
        mut messages: Vec<ChatMessage>,
        label: &str,
        max_tool_turns: usize,
        pb: Option<&ProgressBar>,
        raw_save_path: Option<&std::path::Path>,
    ) -> Result<(T, LlmCallResult)> {
        let tool_defs = crate::tools::repo_tool_definitions();
        let mut total_prompt = 0u64;
        let mut total_completion = 0u64;
        let mut total_tokens = 0u64;

        for turn in 0..=max_tool_turns {
            let allow_tools = turn < max_tool_turns;
            let turn_label = if turn == 0 {
                label.to_string()
            } else {
                format!("{} [turn {}/{}]", label, turn + 1, max_tool_turns + 1)
            };

            let res = self
                .chat_inner(
                    messages.clone(),
                    if allow_tools {
                        Some(tool_defs.clone())
                    } else {
                        None
                    },
                    &turn_label,
                    pb,
                )
                .await?;

            total_prompt += res.prompt_tokens;
            total_completion += res.completion_tokens;
            total_tokens += res.total_tokens;

            if allow_tools && !res.tool_calls.is_empty() {
                messages.push(ChatMessage::assistant_tool_calls(
                    Some(res.content.clone()),
                    res.tool_calls.clone(),
                ));
                for tc in &res.tool_calls {
                    if let Some(p) = pb {
                        p.set_message(format!(
                            "{} — tool {}({})",
                            label,
                            tc.function.name,
                            truncate_str(&tc.function.arguments, 60)
                        ));
                    }
                    let output = crate::tools::execute_tool(
                        root,
                        index,
                        &tc.function.name,
                        &tc.function.arguments,
                    );
                    messages.push(ChatMessage::tool_result(tc.id.clone(), output));
                }
                if turn + 1 == max_tool_turns {
                    messages.push(ChatMessage::user(
                        "You have reached the tool-call limit. Do NOT invoke any more tools or emit tool tags. Return ONLY the final strict JSON response matching the requested schema.",
                    ));
                }
                continue;
            }

            // Guard against models emitting raw tool-call text on the final turn (which would
            // deserialize as empty defaults for structs with #[serde(default)]).
            if res.content.contains("<|content_invoke_tool_json|>") && turn < max_tool_turns {
                messages.push(ChatMessage::user(
                    "Do NOT emit tool-call tags. Return ONLY the final strict JSON response matching the requested schema.",
                ));
                continue;
            }

            if let Some(p) = raw_save_path {
                if let Some(parent) = p.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let _ = std::fs::write(p, &res.content);
            }
            let parsed = parse_json_response::<T>(&res.content).with_context(|| {
                let saved_note = raw_save_path
                    .map(|p| format!(" (raw output saved to {})", p.display()))
                    .unwrap_or_default();
                format!(
                    "Failed to parse structured JSON from LLM output{}. Preview:\n{}",
                    saved_note,
                    truncate_str(&res.content, 800)
                )
            })?;
            return Ok((
                parsed,
                LlmCallResult {
                    content: res.content,
                    tool_calls: Vec::new(),
                    prompt_tokens: total_prompt,
                    completion_tokens: total_completion,
                    total_tokens,
                },
            ));
        }

        Err(anyhow!("Tool-calling loop exited without producing JSON"))
    }
}

async fn consume_sse_stream(
    resp: reqwest::Response,
    label: &str,
    pb: Option<&ProgressBar>,
) -> Result<LlmCallResult> {
    let mut stream = resp.bytes_stream();
    let mut line_buf = String::new();
    let mut content = String::new();
    let mut reasoning_chars = 0usize;
    let mut in_think_tag = false;
    let mut usage = UsagePayload::default();
    let mut tool_calls_map: std::collections::BTreeMap<usize, ToolCall> =
        std::collections::BTreeMap::new();

    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res.context("Error reading streaming chunk from LLM")?;
        let text = String::from_utf8_lossy(&chunk);
        line_buf.push_str(&text);

        while let Some(nl_pos) = line_buf.find('\n') {
            let line = line_buf[..nl_pos].trim().to_string();
            line_buf.drain(..=nl_pos);

            if line.is_empty() || line.starts_with(':') {
                continue;
            }
            let Some(data) = line.strip_prefix("data:") else {
                continue;
            };
            let data = data.trim();
            if data == "[DONE]" {
                break;
            }
            if let Ok(parsed) = serde_json::from_str::<StreamChunk>(data) {
                if let Some(u) = parsed.usage {
                    if u.total_tokens > 0 || u.prompt_tokens > 0 || u.completion_tokens > 0 {
                        usage = u;
                    }
                }
                if let Some(choice) = parsed.choices.into_iter().next() {
                    if let Some(r) = choice.delta.reasoning_content {
                        reasoning_chars += r.len();
                        if let Some(p) = pb {
                            p.set_message(format!(
                                "{} — thinking ({} chars)...",
                                label, reasoning_chars
                            ));
                        }
                    }
                    if let Some(tcs) = choice.delta.tool_calls {
                        for tc in tcs {
                            let entry =
                                tool_calls_map.entry(tc.index).or_insert_with(|| ToolCall {
                                    id: format!("call_{}", tc.index),
                                    kind: "function".to_string(),
                                    function: ToolFunctionCall {
                                        name: String::new(),
                                        arguments: String::new(),
                                    },
                                });
                            if let Some(id) = tc.id {
                                if !id.is_empty() {
                                    entry.id = id;
                                }
                            }
                            if let Some(kind) = tc.kind {
                                if !kind.is_empty() {
                                    entry.kind = kind;
                                }
                            }
                            if let Some(func) = tc.function {
                                if let Some(name) = func.name {
                                    entry.function.name.push_str(&name);
                                }
                                if let Some(args) = func.arguments {
                                    entry.function.arguments.push_str(&args);
                                }
                            }
                        }
                        if let Some(p) = pb {
                            p.set_message(format!(
                                "{} — preparing {} tool call(s)...",
                                label,
                                tool_calls_map.len()
                            ));
                        }
                    }
                    if let Some(c) = choice.delta.content {
                        content.push_str(&c);
                        if content.contains("<think>") && !content.contains("</think>") {
                            in_think_tag = true;
                        } else if content.contains("</think>") {
                            in_think_tag = false;
                        }
                        if let Some(p) = pb {
                            if in_think_tag {
                                p.set_message(format!(
                                    "{} — thinking ({} chars)...",
                                    label,
                                    content.len()
                                ));
                            } else {
                                p.set_message(format!(
                                    "{} — streaming ({} chars)...",
                                    label,
                                    content.len()
                                ));
                            }
                        }
                    }
                }
            }
        }
    }

    let tool_calls: Vec<ToolCall> = tool_calls_map
        .into_values()
        .filter(|tc| !tc.function.name.is_empty())
        .collect();

    if content.trim().is_empty() && tool_calls.is_empty() {
        return Err(anyhow!("LLM stream completed with empty content"));
    }

    Ok(LlmCallResult {
        content,
        tool_calls,
        prompt_tokens: usage.prompt_tokens,
        completion_tokens: usage.completion_tokens,
        total_tokens: usage.total_tokens,
    })
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars).collect();
        out.push_str("...");
        out
    }
}

/// Strips `<think>...</think>` blocks emitted by local reasoning models.
pub fn strip_think_blocks(raw: &str) -> String {
    let mut s = raw.to_string();
    while let Some(start) = s.find("<think>") {
        if let Some(end_rel) = s[start..].find("</think>") {
            let end = start + end_rel + "</think>".len();
            s.replace_range(start..end, "");
        } else {
            s.truncate(start);
            break;
        }
    }
    s.trim().to_string()
}

/// Remove trailing commas before `}` or `]` outside of string literals.
fn strip_trailing_commas(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut in_string = false;
    let mut escape = false;
    let mut i = 0;

    while i < chars.len() {
        let c = chars[i];
        if in_string {
            out.push(c);
            if escape {
                escape = false;
            } else if c == '\\' {
                escape = true;
            } else if c == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if c == '"' {
            in_string = true;
            out.push(c);
            i += 1;
            continue;
        }
        if c == ',' {
            let mut j = i + 1;
            while j < chars.len() && chars[j].is_whitespace() {
                j += 1;
            }
            if j < chars.len() && (chars[j] == '}' || chars[j] == ']') {
                // Skip trailing comma
                i += 1;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    out
}

/// If a JSON response like `{"findings": [ {...}, {...}, { truncated...` was cut off
/// mid-generation, salvage all complete elements up to the last closed element at depth 2.
fn salvage_truncated_json(input: &str) -> Option<String> {
    let start = input.find('{')?;
    let slice = &input[start..];
    let bytes = slice.as_bytes();

    let mut stack: Vec<u8> = Vec::new();
    let mut in_string = false;
    let mut escape = false;
    let mut last_complete_item_end: Option<(usize, Vec<u8>)> = None;

    for (i, &b) in bytes.iter().enumerate() {
        if in_string {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => stack.push(b),
            b'}' | b']' => {
                let expected = if b == b'}' { b'{' } else { b'[' };
                if stack.last() == Some(&expected) {
                    stack.pop();
                    // If we just closed an object inside a top-level array (stack == ['{', '[']),
                    // record this as a clean salvage point.
                    if stack.len() == 2 && stack[0] == b'{' && stack[1] == b'[' {
                        last_complete_item_end = Some((i, stack.clone()));
                    }
                }
            }
            _ => {}
        }
    }

    if stack.is_empty() {
        return None; // Already balanced.
    }

    let (cut_idx, remaining_stack) = last_complete_item_end?;
    let mut salvaged = slice[..=cut_idx].to_string();
    for &open in remaining_stack.iter().rev() {
        salvaged.push(if open == b'{' { '}' } else { ']' });
    }
    Some(salvaged)
}

/// Repairs invalid backslash escapes (e.g. `\'`, `\s`, `\d`, Windows paths) and raw
/// unescaped control characters inside JSON string literals.
fn repair_json_strings(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len() + 64);
    let mut in_string = false;
    let mut i = 0;

    while i < chars.len() {
        let c = chars[i];
        if !in_string {
            if c == '"' {
                in_string = true;
            }
            out.push(c);
            i += 1;
            continue;
        }

        match c {
            '"' => {
                in_string = false;
                out.push(c);
                i += 1;
            }
            '\\' => {
                if i + 1 < chars.len() {
                    let next = chars[i + 1];
                    let valid_simple = matches!(next, '"' | '\\' | '/' | 'b' | 'f' | 'n' | 'r' | 't');
                    let valid_unicode = next == 'u'
                        && i + 5 < chars.len()
                        && chars[i + 2..i + 6].iter().all(|h| h.is_ascii_hexdigit());
                    if valid_simple || valid_unicode {
                        out.push('\\');
                        out.push(next);
                        i += 2;
                    } else {
                        // Escape the stray backslash so serde_json accepts it.
                        out.push('\\');
                        out.push('\\');
                        out.push(next);
                        i += 2;
                    }
                } else {
                    out.push('\\');
                    out.push('\\');
                    i += 1;
                }
            }
            '\n' => {
                out.push_str("\\n");
                i += 1;
            }
            '\r' => {
                out.push_str("\\r");
                i += 1;
            }
            '\t' => {
                out.push_str("\\t");
                i += 1;
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

fn try_parse_candidate<T: DeserializeOwned>(candidate: &str) -> Result<T, serde_json::Error> {
    match serde_json::from_str::<T>(candidate) {
        Ok(v) => Ok(v),
        Err(first_err) => {
            let repaired = repair_json_strings(&strip_trailing_commas(candidate));
            serde_json::from_str::<T>(&repaired).map_err(|_| first_err)
        }
    }
}

/// Extract a JSON object from raw LLM output (supports raw JSON, fenced blocks, prose-wrapped JSON,
/// trailing commas, and truncated-array recovery).
pub fn parse_json_response<T: DeserializeOwned>(raw: &str) -> Result<T> {
    let cleaned = strip_think_blocks(raw);

    // 1. Direct parse
    let mut last_err = match try_parse_candidate::<T>(&cleaned) {
        Ok(val) => return Ok(val),
        Err(e) => Some(e),
    };

    // 2. Fenced ```json ... ``` or ``` ... ``` blocks (last to first)
    let mut fenced_blocks = Vec::new();
    let mut cursor = cleaned.as_str();
    while let Some(start) = cursor.find("```") {
        let after_ticks = &cursor[start + 3..];
        let body_start = match after_ticks.find('\n') {
            Some(nl) => nl + 1,
            None => break,
        };
        let body_and_rest = &after_ticks[body_start..];
        if let Some(end) = body_and_rest.find("```") {
            fenced_blocks.push(body_and_rest[..end].trim());
            cursor = &body_and_rest[end + 3..];
        } else {
            // Unclosed fenced block (e.g. truncated output)
            fenced_blocks.push(body_and_rest.trim());
            break;
        }
    }
    for block in fenced_blocks.into_iter().rev() {
        match try_parse_candidate::<T>(block) {
            Ok(val) => return Ok(val),
            Err(e) => last_err = Some(e),
        }
        if let Some(salvaged) = salvage_truncated_json(block) {
            if let Ok(val) = try_parse_candidate::<T>(&salvaged) {
                return Ok(val);
            }
        }
    }

    // 3. Balanced top-level `{ ... }` scan
    if let Some(obj_slice) = extract_balanced_json_object(&cleaned) {
        match try_parse_candidate::<T>(obj_slice) {
            Ok(val) => return Ok(val),
            Err(e) => last_err = Some(e),
        }
    }

    // 4. Truncated JSON recovery on the full cleaned output
    if let Some(salvaged) = salvage_truncated_json(&cleaned) {
        if let Ok(val) = try_parse_candidate::<T>(&salvaged) {
            return Ok(val);
        }
    }

    match last_err {
        Some(e) => Err(anyhow!("JSON parse error: {}", e)),
        None => Err(anyhow!("No valid JSON object found in LLM response")),
    }
}

fn extract_balanced_json_object(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    let mut start_idx = None;
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escape = false;

    for (i, &b) in bytes.iter().enumerate() {
        if in_string {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' => {
                if depth == 0 {
                    start_idx = Some(i);
                }
                depth += 1;
            }
            b'}' => {
                if depth > 0 {
                    depth -= 1;
                    if depth == 0 {
                        if let Some(st) = start_idx {
                            return Some(&s[st..=i]);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::PassFindingsEnvelope;

    #[test]
    fn parses_think_wrapped_fenced_json() {
        let sample = r#"<think>Let me analyze the code...</think>
Here are the results:
```json
{
  "findings": [
    {
      "title": "SQL Injection in user lookup",
      "vuln_class": "SQL Injection",
      "cwe": "CWE-89",
      "severity": "High",
      "confidence": "High",
      "entrypoint": "GET /user?id=",
      "preconditions": "None",
      "dataflow_trace": ["req.query.id -> db.raw()"],
      "locations": [{"file": "src/server.js", "start_line": 2, "end_line": 2, "role": "sink", "snippet": "db.raw(...)"}],
      "impact": "Arbitrary database query execution"
    }
  ]
}
```
"#;
        let parsed: PassFindingsEnvelope = parse_json_response(sample).unwrap();
        assert_eq!(parsed.findings.len(), 1);
        assert_eq!(parsed.findings[0].cwe, "CWE-89");
    }

    #[test]
    fn parses_prose_wrapped_json_object() {
        let sample = r#"Sure, here is the JSON: {"findings": []} Hope this helps!"#;
        let parsed: PassFindingsEnvelope = parse_json_response(sample).unwrap();
        assert!(parsed.findings.is_empty());
    }

    #[test]
    fn salvages_truncated_findings_json_and_string_lines() {
        let sample = r#"{
  "findings": [
    {
      "title": "Hardcoded JWT secret",
      "cwe": "CWE-327",
      "severity": "Critical",
      "confidence": "High",
      "locations": [{"file": "config.py", "start_line": "12", "end_line": "14", "snippet": "SECRET_KEY = 'random'"}],
    },
    {
      "title": "Truncated second finding",
      "cwe": "CWE-89",
      "dataflow_trace": ["Step 1: cut off mid-str"#;
        let parsed: PassFindingsEnvelope = parse_json_response(sample).unwrap();
        assert_eq!(parsed.findings.len(), 1);
        assert_eq!(parsed.findings[0].locations[0].start_line, 12);
        assert_eq!(parsed.findings[0].locations[0].end_line, 14);
    }

    #[test]
    fn repairs_invalid_escapes_in_code_snippets() {
        let sample = r#"{
  "findings": [
    {
      "title": "SQLi with escaped quote",
      "cwe": "CWE-89",
      "severity": "High",
      "confidence": "High",
      "locations": [{"file": "app.py", "start_line": 5, "end_line": 6, "snippet": "re.match('\d+\s*', q) and \'admin\'"}]
    }
  ]
}"#;
        let parsed: PassFindingsEnvelope = parse_json_response(sample).unwrap();
        assert_eq!(parsed.findings.len(), 1);
        assert!(parsed.findings[0].locations[0].snippet.contains(r"\d+"));
    }

    #[test]
    fn extracts_context_window_from_common_api_formats() {
        let props = serde_json::json!({
            "default_generation_settings": { "n_ctx": 65536 }
        });
        assert_eq!(extract_ctx_from_props(&props), Some(65536));

        let vllm = serde_json::json!({
            "data": [{ "id": "qwen2.5-coder", "max_model_len": 32768 }]
        });
        assert_eq!(extract_ctx_from_models_list(&vllm, "qwen2.5-coder"), Some(32768));

        let openrouter = serde_json::json!({
            "data": [
                { "id": "other/model", "context_length": 8192 },
                { "id": "anthropic/claude-sonnet-4", "context_length": 200000 }
            ]
        });
        assert_eq!(
            extract_ctx_from_models_list(&openrouter, "anthropic/claude-sonnet-4"),
            Some(200000)
        );

        let llamacpp_models = serde_json::json!({
            "data": [{ "id": "local-model", "meta": { "n_ctx_train": 131072 } }]
        });
        assert_eq!(
            extract_ctx_from_models_list(&llamacpp_models, "different-alias"),
            Some(131072)
        );

        let ollama = serde_json::json!({
            "model_info": { "qwen2.context_length": 40960 }
        });
        assert_eq!(extract_ctx_from_ollama_show(&ollama), Some(40960));
    }
}
