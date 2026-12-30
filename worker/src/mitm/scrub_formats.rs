use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use flate2::read::GzDecoder;
use iw_core::{PiiShield, Redaction, SovereignError, TokenMap};
use serde_json::Value;
use std::io::Read;

/// Hosts eligible for selective TLS interception when routed through IronWarden's local PAC proxy.
/// Any other host connected through the proxy is transparently TCP-tunneled with zero TLS MITM.
/// Non-AI sites (banking, gov, video, OS updates, large model CDNs) remain DIRECT.
pub const INSPECTED_AI_HOSTS: &[&str] = &[
    // OpenAI / ChatGPT
    "chatgpt.com",
    "chat.openai.com",
    "api.openai.com",
    // Anthropic / Claude
    "claude.ai",
    "api.anthropic.com",
    // Google Gemini / AI Studio / NotebookLM
    "gemini.google.com",
    "enterprise.gemini.google.com",
    "geminiweb-pa.clients6.google.com",
    "generativelanguage.googleapis.com",
    "aistudio.google.com",
    "alkalimakersuite-pa.clients6.google.com",
    "notebooklm.google.com",
    // xAI / Grok
    "grok.com",
    "api.x.ai",
    // Perplexity
    "perplexity.ai",
    "www.perplexity.ai",
    "api.perplexity.ai",
    // DeepSeek
    "chat.deepseek.com",
    "api.deepseek.com",
    // Mistral (Le Chat + API)
    "chat.mistral.ai",
    "api.mistral.ai",
    // Microsoft Copilot
    "copilot.microsoft.com",
    // Poe
    "poe.com",
    "api.poe.com",
    // Developer, Enterprise & Aggregator LLM APIs
    "openrouter.ai",
    "api.groq.com",
    "api.together.xyz",
    "api.fireworks.ai",
    "api.cohere.com",
    "api.cohere.ai",
    "router.huggingface.co",
    "api-inference.huggingface.co",
    "api.cerebras.ai",
    "api.sambanova.ai",
    "api.novita.ai",
    "api.replicate.com",
    "api.moonshot.ai",
    "chat.qwen.ai",
    "dashscope.aliyuncs.com",
    "dashscope-intl.aliyuncs.com",
];

/// Enterprise cloud AI wildcard suffixes matched in both `/proxy.pac` and CONNECT inspection.
pub const INSPECTED_AI_SUFFIXES: &[&str] = &[
    ".openai.azure.com",
    ".services.ai.azure.com",
    "-aiplatform.googleapis.com",
];

/// Normalizes and validates a user-supplied custom AI domain entry (`ai.company.com` or `*.llm.internal`).
/// Rejects invalid characters so custom domains can never break PAC JavaScript syntax.
pub fn normalize_custom_host(raw: &str) -> Option<String> {
    let mut s = raw.trim().to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix("https://") {
        s = rest.to_string();
    } else if let Some(rest) = s.strip_prefix("http://") {
        s = rest.to_string();
    }
    if let Some((before_slash, _)) = s.split_once('/') {
        s = before_slash.to_string();
    }
    if let Some((before_port, _)) = s.split_once(':') {
        s = before_port.to_string();
    }
    let s = s.trim_end_matches('.').trim();
    if s.is_empty() || s.len() > 253 {
        return None;
    }
    let (wildcard, domain) = if let Some(rest) = s.strip_prefix("*.") {
        (true, rest)
    } else if let Some(rest) = s.strip_prefix('.') {
        (true, rest)
    } else {
        (false, s)
    };
    if domain.is_empty() || !domain.contains('.') {
        return None;
    }
    if !domain
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return None;
    }
    if domain.starts_with('.')
        || domain.starts_with('-')
        || domain.ends_with('-')
        || domain.contains("..")
    {
        return None;
    }
    if wildcard {
        Some(format!("*.{}", domain))
    } else {
        Some(domain.to_string())
    }
}

pub fn is_inspected_ai_host(host: &str) -> bool {
    is_inspected_ai_host_with_custom(host, &[])
}

pub fn is_inspected_ai_host_with_custom(host: &str, custom_hosts: &[String]) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    if INSPECTED_AI_HOSTS.contains(&h.as_str()) {
        return true;
    }
    if INSPECTED_AI_SUFFIXES
        .iter()
        .any(|suf| h.len() > suf.len() && h.ends_with(suf))
    {
        return true;
    }
    // AWS Bedrock Runtime regional endpoints: bedrock-runtime.<region>.amazonaws.com
    if h.starts_with("bedrock-runtime.") && h.ends_with(".amazonaws.com") {
        return true;
    }
    for raw in custom_hosts {
        let Some(norm) = normalize_custom_host(raw) else {
            continue;
        };
        if let Some(base) = norm.strip_prefix("*.") {
            let dot_base = format!(".{}", base);
            if h == base || (h.len() > dot_base.len() && h.ends_with(&dot_base)) {
                return true;
            }
        } else if h == norm {
            return true;
        }
    }
    false
}

/// Returns true when `host` matches any managed `blocked_hosts` entry
/// (exact domain, wildcard `*.domain.com`, or subdomain of a plain domain like `deepseek.com`).
pub fn is_blocked_ai_host(host: &str, blocked_hosts: &[String]) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() {
        return false;
    }
    for raw in blocked_hosts {
        let Some(norm) = normalize_custom_host(raw) else {
            continue;
        };
        let base = norm.strip_prefix("*.").unwrap_or(norm.as_str());
        let dot_base = format!(".{}", base);
        if h == base || (h.len() > dot_base.len() && h.ends_with(&dot_base)) {
            return true;
        }
    }
    false
}

/// Returns true for AI prompt submission POST endpoints while skipping static/auth/telemetry noise.
pub fn is_prompt_endpoint(host: &str, method: &str, path: &str) -> bool {
    if !method.eq_ignore_ascii_case("POST") {
        return false;
    }
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let p = path.to_ascii_lowercase();

    // Global telemetry / auth / logging exclusions across all AI providers
    if p.contains("cspreport")
        || p.contains("/telemetry")
        || p.contains("/analytics")
        || p.contains("/sentry")
        || p.contains("/metrics")
        || p.contains("/heartbeat")
        || p.contains("/oauth")
        || p.contains("/login")
        || p.contains("/logout")
        || p.contains("/signup")
        || p.contains("/billing")
    {
        return false;
    }

    match h.as_str() {
        "chatgpt.com" | "chat.openai.com" => {
            if p.contains("/sentinel/")
                || p.contains("/lat/")
                || p.contains("/ces/")
                || p.contains("/accounts/")
                || p.contains("/auth/")
            {
                return false;
            }
            p.contains("/backend-api/conversation")
                || p.contains("/backend-api/f/conversation")
                || p.contains("/backend-api/codex/")
                || p.contains("/conversation")
        }
        "api.openai.com" => {
            p.contains("/v1/chat/completions")
                || p.contains("/v1/completions")
                || p.contains("/v1/responses")
        }
        "claude.ai" => {
            p.contains("/completion")
                || p.contains("/chat_conversations/")
                || p.contains("/append_message")
        }
        "api.anthropic.com" => p.contains("/v1/messages") || p.contains("/v1/complete"),
        "gemini.google.com" | "enterprise.gemini.google.com" | "notebooklm.google.com" => {
            if p.contains("/log") {
                return false;
            }
            p.contains("streamgenerate")
                || p.contains("bardfrontendservice")
                || p.contains("batchexecute")
                || p.contains("processsession")
                || p.contains("/_/bardchatui/data/")
                || p.contains("/_/labs")
                || p.contains("generatecontent")
        }
        "geminiweb-pa.clients6.google.com" => {
            if p.contains("/log") {
                return false;
            }
            p.contains("processsession")
                || p.contains("streamgenerate")
                || p.contains("generatecontent")
                || p.contains("batchexecute")
                || p.starts_with("/v1/")
                || p.starts_with("/$rpc/")
        }
        "generativelanguage.googleapis.com"
        | "aistudio.google.com"
        | "alkalimakersuite-pa.clients6.google.com" => {
            p.contains("generatecontent") || p.contains("batchexecute")
        }
        "grok.com" => {
            p.contains("/rest/app-chat/")
                || p.contains("/conversations")
                || p.contains("/responses")
                || p.contains("/chat")
        }
        "perplexity.ai" | "www.perplexity.ai" => {
            p.contains("/rest/sse/perplexity_ask")
                || p.contains("/perplexity_ask")
                || p.contains("/ask")
                || p.contains("/chat")
        }
        "chat.deepseek.com" => {
            p.contains("/chat/completion") || p.contains("/completion") || p.contains("/chat")
        }
        "chat.mistral.ai" => {
            p.contains("/api/chat")
                || p.contains("/chat")
                || p.contains("/completions")
                || p.contains("/messages")
        }
        "copilot.microsoft.com" => {
            p.contains("/c/api/")
                || p.contains("/conversations")
                || p.contains("/chat")
                || p.contains("/messages")
        }
        "poe.com" => {
            p.contains("/api/gql_post") || p.contains("/chat") || p.contains("/completions")
        }
        "chat.qwen.ai" => {
            p.contains("/api/chat") || p.contains("/completions") || p.contains("/chat")
        }
        "api.cohere.com" | "api.cohere.ai" => {
            p.contains("/chat") || p.contains("/generate") || p.contains("/rerank")
        }
        "api.replicate.com" => p.contains("/predictions"),
        "api.x.ai"
        | "api.perplexity.ai"
        | "api.deepseek.com"
        | "api.mistral.ai"
        | "api.poe.com"
        | "openrouter.ai"
        | "api.groq.com"
        | "api.together.xyz"
        | "api.fireworks.ai"
        | "router.huggingface.co"
        | "api-inference.huggingface.co"
        | "api.cerebras.ai"
        | "api.sambanova.ai"
        | "api.novita.ai"
        | "api.moonshot.ai"
        | "dashscope.aliyuncs.com"
        | "dashscope-intl.aliyuncs.com" => {
            p.contains("/chat/completions")
                || p.contains("/completions")
                || p.contains("/responses")
                || p.contains("/messages")
                || p.contains("/models/")
                || p.contains("/generation")
                || p.contains("/v1/")
        }
        _ => {
            // Enterprise wildcards (Azure OpenAI, Azure AI Foundry, Vertex AI, AWS Bedrock)
            // and user-defined custom AI domains.
            if h.ends_with(".openai.azure.com") || h.ends_with(".services.ai.azure.com") {
                return p.contains("/chat/completions")
                    || p.contains("/completions")
                    || p.contains("/responses")
                    || p.contains("/models/");
            }
            if h.ends_with("-aiplatform.googleapis.com") {
                return p.contains("generatecontent")
                    || p.contains("rawpredict")
                    || p.contains("predict");
            }
            if h.starts_with("bedrock-runtime.") && h.ends_with(".amazonaws.com") {
                return p.contains("/invoke") || p.contains("/converse");
            }
            // User-configured custom AI domains: inspect POST payloads except obvious log/auth paths.
            !p.contains("/log") && !p.contains("/auth/")
        }
    }
}

pub struct InterceptScrubResult {
    pub body: Vec<u8>,
    pub content_encoding_removed: bool,
    pub modified: bool,
    pub is_blocked: bool,
    pub redactions: Vec<Redaction>,
    pub token_map: TokenMap,
}

/// Scrubs prompt strings inside an intercepted AI provider HTTP POST body.
pub async fn scrub_provider_request(
    shield: &dyn PiiShield,
    host: &str,
    path: &str,
    content_type: &str,
    content_encoding: Option<&str>,
    raw_body: &[u8],
) -> Result<InterceptScrubResult, SovereignError> {
    let (decoded_bytes, decompressed) = match content_encoding
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("gzip") => {
            let mut decoder = GzDecoder::new(raw_body);
            let mut out = Vec::new();
            if decoder.read_to_end(&mut out).is_ok() {
                (out, true)
            } else {
                (raw_body.to_vec(), false)
            }
        }
        _ => (raw_body.to_vec(), false),
    };

    // Strip optional UTF-8 BOM so JSON parsing stays resilient.
    let clean_bytes = decoded_bytes
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(&decoded_bytes);

    let h = host.trim().to_ascii_lowercase();
    let ct = content_type.to_ascii_lowercase();
    let mut token_map = TokenMap::new();
    let mut redactions = Vec::new();
    let mut is_blocked = false;
    let mut modified = false;

    let is_google_web_host = h == "gemini.google.com"
        || h == "enterprise.gemini.google.com"
        || h == "geminiweb-pa.clients6.google.com"
        || h == "notebooklm.google.com"
        || h == "aistudio.google.com";

    let looks_like_form = ct.contains("application/x-www-form-urlencoded")
        || clean_bytes.starts_with(b"f.req=")
        || clean_bytes.windows(6).any(|w| w == b"&f.req")
        || clean_bytes.windows(9).any(|w| w == b"___data__")
        || (ct.contains("text/plain") && clean_bytes.windows(5).any(|w| w == b"&req0"));

    if is_google_web_host && looks_like_form {
        let body_str = String::from_utf8_lossy(clean_bytes);
        let pairs: Vec<(String, String)> = url::form_urlencoded::parse(body_str.as_bytes())
            .into_owned()
            .collect();
        let mut new_pairs = Vec::with_capacity(pairs.len());
        for (k, v) in pairs {
            if k == "f.req" {
                let (new_v, chg, blk) =
                    scrub_gemini_freq(shield, &v, &mut token_map, &mut redactions).await?;
                modified |= chg;
                is_blocked |= blk;
                new_pairs.push((k, new_v));
            } else if k.ends_with("___data__") || (k.starts_with("req") && k.contains('_')) {
                let (new_v, chg, blk) =
                    scrub_webchannel_data_value(shield, &v, &mut token_map, &mut redactions)
                        .await?;
                modified |= chg;
                is_blocked |= blk;
                new_pairs.push((k, new_v));
            } else {
                new_pairs.push((k, v));
            }
        }
        if modified {
            let mut serializer = url::form_urlencoded::Serializer::new(String::new());
            for (k, v) in new_pairs {
                serializer.append_pair(&k, &v);
            }
            return Ok(InterceptScrubResult {
                body: serializer.finish().into_bytes(),
                content_encoding_removed: decompressed,
                modified: true,
                is_blocked,
                redactions,
                token_map,
            });
        }
        return Ok(InterceptScrubResult {
            body: raw_body.to_vec(),
            content_encoding_removed: false,
            modified: false,
            is_blocked,
            redactions,
            token_map,
        });
    }

    // Raw Protobuf / gRPC-Web payloads on Google WebChannel / clients6 endpoints
    if is_google_web_host
        && (ct.contains("protobuf") || ct.contains("octet-stream") || ct.contains("grpc-web"))
    {
        if ct.contains("grpc-web-text") {
            let raw_str = String::from_utf8_lossy(clean_bytes);
            if let Some((new_b64, true)) = scrub_grpc_web_text(
                shield,
                raw_str.trim(),
                &mut token_map,
                &mut redactions,
                &mut is_blocked,
            )
            .await?
            {
                return Ok(InterceptScrubResult {
                    body: new_b64.into_bytes(),
                    content_encoding_removed: decompressed,
                    modified: true,
                    is_blocked,
                    redactions,
                    token_map,
                });
            }
        } else if let Some((new_proto, true)) = scrub_protobuf_bytes(
            shield,
            clean_bytes,
            0,
            &mut token_map,
            &mut redactions,
            &mut is_blocked,
        )
        .await?
        {
            return Ok(InterceptScrubResult {
                body: new_proto,
                content_encoding_removed: decompressed,
                modified: true,
                is_blocked,
                redactions,
                token_map,
            });
        }
    }

    // JSON prompt bodies (ChatGPT Web, OpenAI API, Claude Web, Anthropic API, Gemini API)
    if let Ok(mut json) = serde_json::from_slice::<Value>(clean_bytes) {
        let chg = scrub_provider_json(
            shield,
            &h,
            path,
            &mut json,
            &mut token_map,
            &mut redactions,
            &mut is_blocked,
        )
        .await?;
        modified |= chg;
        if modified {
            let serialized = serde_json::to_vec(&json).map_err(|e| {
                SovereignError::InternalError(format!("Failed to serialize scrubbed JSON: {}", e))
            })?;
            return Ok(InterceptScrubResult {
                body: serialized,
                content_encoding_removed: decompressed,
                modified: true,
                is_blocked,
                redactions,
                token_map,
            });
        }
    }

    Ok(InterceptScrubResult {
        body: raw_body.to_vec(),
        content_encoding_removed: false,
        modified: false,
        is_blocked,
        redactions,
        token_map,
    })
}

async fn scrub_single_string(
    shield: &dyn PiiShield,
    input: &str,
    token_map: &mut TokenMap,
    redactions: &mut Vec<Redaction>,
    is_blocked: &mut bool,
) -> Result<(String, bool), SovereignError> {
    if input.trim().is_empty() {
        return Ok((input.to_string(), false));
    }
    let report = shield.sanitize_prompt_opts(input, None, false).await?;
    if report.is_blocked {
        *is_blocked = true;
    }
    if report.redactions.is_empty() && report.sanitized_text == input {
        return Ok((input.to_string(), false));
    }
    for (k, v) in report.token_map {
        token_map.insert(k, v);
    }
    redactions.extend(report.redactions);
    Ok((report.sanitized_text, true))
}

async fn scrub_provider_json(
    shield: &dyn PiiShield,
    host: &str,
    _path: &str,
    root: &mut Value,
    token_map: &mut TokenMap,
    redactions: &mut Vec<Redaction>,
    is_blocked: &mut bool,
) -> Result<bool, SovereignError> {
    let mut changed = false;

    // 1. Top-level string prompt fields:
    //    Claude Web (`prompt`), Grok / Cohere / Copilot (`message`), Perplexity (`query`, `query_str`),
    //    Mistral / generic chat (`text`, `content`, `user_input`).
    for key in [
        "prompt",
        "message",
        "query",
        "query_str",
        "text",
        "content",
        "user_input",
    ] {
        if let Some(field_val) = root.get_mut(key) {
            if let Some(s) = field_val.as_str() {
                let (clean, chg) =
                    scrub_single_string(shield, s, token_map, redactions, is_blocked).await?;
                if chg {
                    *field_val = Value::String(clean);
                    changed = true;
                }
            } else if key == "message" && field_val.is_object() {
                changed |=
                    scrub_message_content(shield, field_val, token_map, redactions, is_blocked)
                        .await?;
            }
        }
    }

    // 1b. GraphQL AI apps (e.g. Poe `/api/gql_POST`): { "variables": { "query": "...", ... } }
    if let Some(vars) = root.get_mut("variables").and_then(Value::as_object_mut) {
        for key in [
            "query",
            "message",
            "prompt",
            "text",
            "input",
            "queryText",
            "humanMessage",
        ] {
            if let Some(v) = vars.get_mut(key) {
                if let Some(s) = v.as_str() {
                    let (clean, chg) =
                        scrub_single_string(shield, s, token_map, redactions, is_blocked).await?;
                    if chg {
                        *v = Value::String(clean);
                        changed = true;
                    }
                }
            }
        }
    }

    // 2. OpenAI Responses API / Replicate / HuggingFace: { "input": "..." | { "prompt": "..." } | [ ... ] }
    if let Some(input_val) = root.get_mut("input") {
        if let Some(s) = input_val.as_str() {
            let (clean, chg) =
                scrub_single_string(shield, s, token_map, redactions, is_blocked).await?;
            if chg {
                *input_val = Value::String(clean);
                changed = true;
            }
        } else if let Some(arr) = input_val.as_array_mut() {
            for item in arr.iter_mut() {
                changed |=
                    scrub_message_content(shield, item, token_map, redactions, is_blocked).await?;
            }
        } else if let Some(obj) = input_val.as_object_mut() {
            for key in ["prompt", "text", "query", "message", "system_prompt"] {
                if let Some(v) = obj.get_mut(key) {
                    if let Some(s) = v.as_str() {
                        let (clean, chg) =
                            scrub_single_string(shield, s, token_map, redactions, is_blocked)
                                .await?;
                        if chg {
                            *v = Value::String(clean);
                            changed = true;
                        }
                    }
                }
            }
            if let Some(msgs) = obj.get_mut("messages").and_then(Value::as_array_mut) {
                for msg in msgs.iter_mut() {
                    changed |=
                        scrub_message_content(shield, msg, token_map, redactions, is_blocked)
                            .await?;
                }
            }
        }
    }

    // 3. ChatGPT / OpenAI / Anthropic / DeepSeek / Mistral / Groq / OpenRouter / Azure / Cohere:
    //    `messages`, `chat_history`, `history` arrays
    for arr_key in ["messages", "chat_history", "history"] {
        if let Some(messages) = root.get_mut(arr_key).and_then(Value::as_array_mut) {
            for msg in messages.iter_mut() {
                changed |=
                    scrub_message_content(shield, msg, token_map, redactions, is_blocked).await?;
            }
        }
    }

    // 4. Gemini API / Vertex AI: { "contents": [ { "parts": [ { "text": "..." } ] } ] }
    if host == "generativelanguage.googleapis.com"
        || host == "alkalimakersuite-pa.clients6.google.com"
        || host.ends_with("-aiplatform.googleapis.com")
        || root.get("contents").is_some()
    {
        if let Some(contents) = root.get_mut("contents").and_then(Value::as_array_mut) {
            for item in contents.iter_mut() {
                if let Some(parts) = item.get_mut("parts").and_then(Value::as_array_mut) {
                    for part in parts.iter_mut() {
                        if let Some(text_val) = part.get_mut("text") {
                            if let Some(s) = text_val.as_str() {
                                let (clean, chg) = scrub_single_string(
                                    shield, s, token_map, redactions, is_blocked,
                                )
                                .await?;
                                if chg {
                                    *text_val = Value::String(clean);
                                    changed = true;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 5. Google MakerSuite / AI Studio / Gemini WebChannel nested JSON payloads
    if (host == "alkalimakersuite-pa.clients6.google.com"
        || host == "geminiweb-pa.clients6.google.com"
        || host == "enterprise.gemini.google.com")
        && !changed
        && (root.is_array() || root.is_object())
    {
        changed |=
            scrub_nested_json_value(shield, root, 0, token_map, redactions, is_blocked).await?;
    }

    Ok(changed)
}

async fn scrub_message_content(
    shield: &dyn PiiShield,
    msg: &mut Value,
    token_map: &mut TokenMap,
    redactions: &mut Vec<Redaction>,
    is_blocked: &mut bool,
) -> Result<bool, SovereignError> {
    let mut changed = false;

    // Cohere / custom chat_history objects often use `message` or `text` instead of `content`.
    for alt_key in ["message", "text"] {
        if let Some(val) = msg.get_mut(alt_key) {
            if let Some(s) = val.as_str() {
                let (clean, chg) =
                    scrub_single_string(shield, s, token_map, redactions, is_blocked).await?;
                if chg {
                    *val = Value::String(clean);
                    changed = true;
                }
            }
        }
    }

    let Some(content) = msg.get_mut("content") else {
        return Ok(changed);
    };

    if let Some(s) = content.as_str() {
        let (clean, chg) =
            scrub_single_string(shield, s, token_map, redactions, is_blocked).await?;
        if chg {
            *content = Value::String(clean);
            changed = true;
        }
        return Ok(changed);
    }

    // ChatGPT Web shape: content: { content_type: "text", parts: ["..."] }
    if let Some(parts) = content.get_mut("parts").and_then(Value::as_array_mut) {
        for part in parts.iter_mut() {
            if let Some(s) = part.as_str() {
                let (clean, chg) =
                    scrub_single_string(shield, s, token_map, redactions, is_blocked).await?;
                if chg {
                    *part = Value::String(clean);
                    changed = true;
                }
            } else if let Some(text_val) = part.get_mut("text") {
                if let Some(s) = text_val.as_str() {
                    let (clean, chg) =
                        scrub_single_string(shield, s, token_map, redactions, is_blocked).await?;
                    if chg {
                        *text_val = Value::String(clean);
                        changed = true;
                    }
                }
            }
        }
    }

    // OpenAI / Anthropic multimodal array shape: content: [{ type: "text", text: "..." }]
    if let Some(arr) = content.as_array_mut() {
        for part in arr.iter_mut() {
            if let Some(text_val) = part.get_mut("text") {
                if let Some(s) = text_val.as_str() {
                    let (clean, chg) =
                        scrub_single_string(shield, s, token_map, redactions, is_blocked).await?;
                    if chg {
                        *text_val = Value::String(clean);
                        changed = true;
                    }
                }
            }
        }
    }

    Ok(changed)
}

/// Returns true when a string inside a Google `f.req` RPC array looks like user text rather than
/// an internal RPC ID, URL, language code, or opaque session token.
fn looks_like_gemini_user_text(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.len() < 4 {
        return false;
    }
    if trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("c_")
        || trimmed.starts_with("r_")
        || trimmed.starts_with("rc_")
        || trimmed.starts_with("boq_")
        || trimmed.starts_with('/')
    {
        return false;
    }
    // User prompts or PII contain spaces, `@`, digits (SSN/AFM/IBAN/card/phone), or non-ASCII text.
    trimmed.contains(' ')
        || trimmed.contains('@')
        || !trimmed.is_ascii()
        || trimmed.chars().filter(|c| c.is_ascii_digit()).count() >= 6
}

fn scrub_nested_json_value<'a>(
    shield: &'a dyn PiiShield,
    val: &'a mut Value,
    depth: usize,
    token_map: &'a mut TokenMap,
    redactions: &'a mut Vec<Redaction>,
    is_blocked: &'a mut bool,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool, SovereignError>> + Send + 'a>>
{
    Box::pin(async move {
        if depth > 6 {
            return Ok(false);
        }
        match val {
            Value::Array(arr) => {
                let mut changed = false;
                for item in arr.iter_mut() {
                    changed |= scrub_nested_json_value(
                        shield,
                        item,
                        depth + 1,
                        token_map,
                        redactions,
                        is_blocked,
                    )
                    .await?;
                }
                Ok(changed)
            }
            Value::Object(map) => {
                let mut changed = false;
                for item in map.values_mut() {
                    changed |= scrub_nested_json_value(
                        shield,
                        item,
                        depth + 1,
                        token_map,
                        redactions,
                        is_blocked,
                    )
                    .await?;
                }
                Ok(changed)
            }
            Value::String(s) => {
                let trimmed = s.trim();
                // Google Wiz / batchexecute embeds stringified JSON arrays inside string slots.
                if (trimmed.starts_with('[') && trimmed.ends_with(']'))
                    || (trimmed.starts_with('{') && trimmed.ends_with('}'))
                {
                    if let Ok(mut nested) = serde_json::from_str::<Value>(trimmed) {
                        let chg = scrub_nested_json_value(
                            shield,
                            &mut nested,
                            depth + 1,
                            token_map,
                            redactions,
                            is_blocked,
                        )
                        .await?;
                        if chg {
                            if let Ok(reserialized) = serde_json::to_string(&nested) {
                                *s = reserialized;
                                return Ok(true);
                            }
                        }
                        return Ok(false);
                    }
                }
                // Google WebChannel JSON wrappers may contain base64-encoded binary Protobuf strings.
                if looks_like_base64_blob(trimmed) {
                    if let Some((new_b64, true)) =
                        scrub_base64_payload(shield, trimmed, token_map, redactions, is_blocked)
                            .await?
                    {
                        *s = new_b64;
                        return Ok(true);
                    }
                }
                if looks_like_gemini_user_text(s) {
                    let (clean, chg) =
                        scrub_single_string(shield, s, token_map, redactions, is_blocked).await?;
                    if chg {
                        *s = clean;
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            _ => Ok(false),
        }
    })
}

/// Scrubs both Gemini Web `StreamGenerate` (`[null, "[[\"prompt\", ...]]"]`) AND
/// `batchexecute` (`[[["RPC_ID", "[[\"prompt\", ...]]", null, "generic"]]]`) `f.req` payloads.
async fn scrub_gemini_freq(
    shield: &dyn PiiShield,
    freq_raw: &str,
    token_map: &mut TokenMap,
    redactions: &mut Vec<Redaction>,
) -> Result<(String, bool, bool), SovereignError> {
    let Ok(mut outer) = serde_json::from_str::<Value>(freq_raw) else {
        return Ok((freq_raw.to_string(), false, false));
    };
    let mut is_blocked = false;
    let modified = scrub_nested_json_value(
        shield,
        &mut outer,
        0,
        token_map,
        redactions,
        &mut is_blocked,
    )
    .await?;

    if modified {
        let re_outer = serde_json::to_string(&outer).map_err(|e| {
            SovereignError::InternalError(format!("Failed to serialize Gemini f.req: {}", e))
        })?;
        Ok((re_outer, true, is_blocked))
    } else {
        Ok((freq_raw.to_string(), false, is_blocked))
    }
}

/// Scrubs a Google WebChannel `reqN___data__` form parameter value (used by
/// `geminiweb-pa.clients6.google.com/v1/processSession`). Supports raw base64/base64url
/// Protobuf, JSON wrappers containing base64 Protobuf or text, and plain UTF-8 prompts.
async fn scrub_webchannel_data_value(
    shield: &dyn PiiShield,
    raw_val: &str,
    token_map: &mut TokenMap,
    redactions: &mut Vec<Redaction>,
) -> Result<(String, bool, bool), SovereignError> {
    let trimmed = raw_val.trim();
    if trimmed.is_empty() {
        return Ok((raw_val.to_string(), false, false));
    }

    let mut is_blocked = false;

    // 1. JSON wrapper (e.g., `["<base64-proto>"]` or `{"...": "..."}`)
    if (trimmed.starts_with('[') && trimmed.ends_with(']'))
        || (trimmed.starts_with('{') && trimmed.ends_with('}'))
    {
        if let Ok(mut parsed) = serde_json::from_str::<Value>(trimmed) {
            let changed = scrub_nested_json_value(
                shield,
                &mut parsed,
                0,
                token_map,
                redactions,
                &mut is_blocked,
            )
            .await?;
            if changed {
                let re_encoded = serde_json::to_string(&parsed).map_err(|e| {
                    SovereignError::InternalError(format!(
                        "Failed to serialize WebChannel JSON: {}",
                        e
                    ))
                })?;
                return Ok((re_encoded, true, is_blocked));
            }
            return Ok((raw_val.to_string(), false, is_blocked));
        }
    }

    // 2. Direct Base64 / URL-safe Base64 Protobuf (or Base64-encoded JSON)
    if looks_like_base64_blob(trimmed) {
        if let Some((new_b64, true)) =
            scrub_base64_payload(shield, trimmed, token_map, redactions, &mut is_blocked).await?
        {
            return Ok((new_b64, true, is_blocked));
        }
    }

    // 3. Direct UTF-8 text fallback
    if looks_like_gemini_user_text(trimmed) {
        let (clean, chg) =
            scrub_single_string(shield, raw_val, token_map, redactions, &mut is_blocked).await?;
        if chg {
            return Ok((clean, true, is_blocked));
        }
    }

    Ok((raw_val.to_string(), false, is_blocked))
}

#[derive(Clone, Copy)]
enum B64Variant {
    Standard,
    StandardNoPad,
    UrlSafe,
    UrlSafeNoPad,
}

fn looks_like_base64_blob(s: &str) -> bool {
    if s.len() < 12 || s.contains(' ') || s.contains('\n') || s.contains('\r') {
        return false;
    }
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_' | b'='))
}

fn decode_base64_preserving_variant(input: &str) -> Option<(Vec<u8>, B64Variant)> {
    let has_url_chars = input.contains('-') || input.contains('_');
    let has_std_chars = input.contains('+') || input.contains('/');
    let has_pad = input.ends_with('=');

    let candidates: &[B64Variant] = if has_url_chars {
        if has_pad {
            &[B64Variant::UrlSafe, B64Variant::UrlSafeNoPad]
        } else {
            &[B64Variant::UrlSafeNoPad, B64Variant::UrlSafe]
        }
    } else if has_std_chars {
        if has_pad {
            &[B64Variant::Standard, B64Variant::StandardNoPad]
        } else {
            &[B64Variant::StandardNoPad, B64Variant::Standard]
        }
    } else if has_pad {
        &[B64Variant::Standard, B64Variant::UrlSafe]
    } else {
        &[
            B64Variant::UrlSafeNoPad,
            B64Variant::StandardNoPad,
            B64Variant::UrlSafe,
            B64Variant::Standard,
        ]
    };

    for &variant in candidates {
        let res = match variant {
            B64Variant::Standard => STANDARD.decode(input),
            B64Variant::StandardNoPad => STANDARD_NO_PAD.decode(input),
            B64Variant::UrlSafe => URL_SAFE.decode(input),
            B64Variant::UrlSafeNoPad => URL_SAFE_NO_PAD.decode(input),
        };
        if let Ok(bytes) = res {
            if !bytes.is_empty() {
                return Some((bytes, variant));
            }
        }
    }
    None
}

fn encode_base64_variant(bytes: &[u8], variant: B64Variant) -> String {
    match variant {
        B64Variant::Standard => STANDARD.encode(bytes),
        B64Variant::StandardNoPad => STANDARD_NO_PAD.encode(bytes),
        B64Variant::UrlSafe => URL_SAFE.encode(bytes),
        B64Variant::UrlSafeNoPad => URL_SAFE_NO_PAD.encode(bytes),
    }
}

async fn scrub_base64_payload(
    shield: &dyn PiiShield,
    b64_str: &str,
    token_map: &mut TokenMap,
    redactions: &mut Vec<Redaction>,
    is_blocked: &mut bool,
) -> Result<Option<(String, bool)>, SovereignError> {
    let Some((decoded, variant)) = decode_base64_preserving_variant(b64_str) else {
        return Ok(None);
    };

    // Case A: Base64-encoded JSON
    if let Ok(text) = std::str::from_utf8(&decoded) {
        let trimmed = text.trim();
        if (trimmed.starts_with('[') && trimmed.ends_with(']'))
            || (trimmed.starts_with('{') && trimmed.ends_with('}'))
        {
            if let Ok(mut parsed) = serde_json::from_str::<Value>(trimmed) {
                let chg = scrub_nested_json_value(
                    shield,
                    &mut parsed,
                    0,
                    token_map,
                    redactions,
                    is_blocked,
                )
                .await?;
                if chg {
                    if let Ok(re_json) = serde_json::to_vec(&parsed) {
                        return Ok(Some((encode_base64_variant(&re_json, variant), true)));
                    }
                }
                return Ok(Some((b64_str.to_string(), false)));
            }
        }
    }

    // Case B: Base64-encoded binary Protobuf message
    if let Some((new_bytes, true)) =
        scrub_protobuf_bytes(shield, &decoded, 0, token_map, redactions, is_blocked).await?
    {
        return Ok(Some((encode_base64_variant(&new_bytes, variant), true)));
    }

    Ok(None)
}

/// Scrubs a `application/grpc-web-text` body (base64 of 5-byte framed Protobuf messages).
async fn scrub_grpc_web_text(
    shield: &dyn PiiShield,
    b64_body: &str,
    token_map: &mut TokenMap,
    redactions: &mut Vec<Redaction>,
    is_blocked: &mut bool,
) -> Result<Option<(String, bool)>, SovereignError> {
    let Some((decoded, variant)) = decode_base64_preserving_variant(b64_body) else {
        return Ok(None);
    };
    let mut pos = 0usize;
    let mut out = Vec::with_capacity(decoded.len());
    let mut modified = false;

    while pos + 5 <= decoded.len() {
        let flags = decoded[pos];
        let msg_len = u32::from_be_bytes([
            decoded[pos + 1],
            decoded[pos + 2],
            decoded[pos + 3],
            decoded[pos + 4],
        ]) as usize;
        pos += 5;
        if pos + msg_len > decoded.len() {
            return Ok(None);
        }
        let frame = &decoded[pos..pos + msg_len];
        pos += msg_len;

        // Data frame (flags == 0x00, uncompressed)
        if flags == 0 {
            if let Some((new_frame, true)) =
                scrub_protobuf_bytes(shield, frame, 0, token_map, redactions, is_blocked).await?
            {
                out.push(flags);
                out.extend_from_slice(&(new_frame.len() as u32).to_be_bytes());
                out.extend_from_slice(&new_frame);
                modified = true;
                continue;
            }
        }
        out.push(flags);
        out.extend_from_slice(&(frame.len() as u32).to_be_bytes());
        out.extend_from_slice(frame);
    }

    if pos != decoded.len() || !modified {
        return Ok(None);
    }
    Ok(Some((encode_base64_variant(&out, variant), true)))
}

fn decode_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while *pos < buf.len() {
        let byte = buf[*pos];
        *pos += 1;
        if shift >= 64 {
            return None;
        }
        result |= ((byte & 0x7F) as u64) << shift;
        if (byte & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
    }
    None
}

fn encode_varint(mut val: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

/// Strict structural validator for Protobuf wire format so opaque binary blobs and
/// raw ASCII prose are never mistakenly treated as nested sub-messages.
fn validate_protobuf_structure(buf: &[u8]) -> Option<(usize, usize)> {
    if buf.len() < 2 {
        return None;
    }
    let mut pos = 0usize;
    let mut field_count = 0usize;
    let mut len_field_count = 0usize;

    while pos < buf.len() {
        let tag = decode_varint(buf, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        if field_num == 0 || field_num > 536_870_911 {
            return None;
        }
        match wire_type {
            0 => {
                decode_varint(buf, &mut pos)?;
            }
            1 => {
                if pos + 8 > buf.len() {
                    return None;
                }
                pos += 8;
            }
            2 => {
                let len = decode_varint(buf, &mut pos)? as usize;
                if pos.checked_add(len)? > buf.len() {
                    return None;
                }
                pos += len;
                len_field_count += 1;
            }
            5 => {
                if pos + 4 > buf.len() {
                    return None;
                }
                pos += 4;
            }
            _ => return None,
        }
        field_count += 1;
    }

    if field_count == 0 {
        return None;
    }
    Some((field_count, len_field_count))
}

fn is_printable_utf8_text(bytes: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(bytes).ok()?;
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
    {
        return None;
    }
    Some(text)
}

type ProtobufScrubFuture<'a> = std::pin::Pin<
    Box<
        dyn std::future::Future<Output = Result<Option<(Vec<u8>, bool)>, SovereignError>>
            + Send
            + 'a,
    >,
>;

/// Recursively walks a Protobuf wire-format message, scrubbing qualifying UTF-8 prompt
/// strings inside length-delimited fields while recomputing all parent varint lengths
/// bottom-up. Returns `Ok(None)` if `bytes` is not valid Protobuf wire format.
fn scrub_protobuf_bytes<'a>(
    shield: &'a dyn PiiShield,
    bytes: &'a [u8],
    depth: usize,
    token_map: &'a mut TokenMap,
    redactions: &'a mut Vec<Redaction>,
    is_blocked: &'a mut bool,
) -> ProtobufScrubFuture<'a> {
    Box::pin(async move {
        if depth > 10 {
            return Ok(None);
        }
        let Some((_, _)) = validate_protobuf_structure(bytes) else {
            return Ok(None);
        };

        let mut pos = 0usize;
        let mut out = Vec::with_capacity(bytes.len() + 32);
        let mut modified = false;

        while pos < bytes.len() {
            let field_start = pos;
            let Some(tag) = decode_varint(bytes, &mut pos) else {
                return Ok(None);
            };
            let wire_type = (tag & 0x07) as u8;

            match wire_type {
                0 => {
                    let Some(_) = decode_varint(bytes, &mut pos) else {
                        return Ok(None);
                    };
                    out.extend_from_slice(&bytes[field_start..pos]);
                }
                1 => {
                    if pos + 8 > bytes.len() {
                        return Ok(None);
                    }
                    pos += 8;
                    out.extend_from_slice(&bytes[field_start..pos]);
                }
                5 => {
                    if pos + 4 > bytes.len() {
                        return Ok(None);
                    }
                    pos += 4;
                    out.extend_from_slice(&bytes[field_start..pos]);
                }
                2 => {
                    let tag_end = pos;
                    let Some(len_u64) = decode_varint(bytes, &mut pos) else {
                        return Ok(None);
                    };
                    let len = len_u64 as usize;
                    if pos + len > bytes.len() {
                        return Ok(None);
                    }
                    let payload = &bytes[pos..pos + len];
                    pos += len;

                    // 1. Try recursive nested Protobuf sub-message first whenever structure is valid
                    //    and payload is not purely flat prose without sub-length fields.
                    let try_nested_proto = match validate_protobuf_structure(payload) {
                        Some((_, len_fields)) => {
                            is_printable_utf8_text(payload).is_none() || len_fields > 0
                        }
                        None => false,
                    };

                    if try_nested_proto {
                        if let Some((sub_bytes, sub_mod)) = scrub_protobuf_bytes(
                            shield,
                            payload,
                            depth + 1,
                            token_map,
                            redactions,
                            is_blocked,
                        )
                        .await?
                        {
                            if sub_mod {
                                out.extend_from_slice(&bytes[field_start..tag_end]);
                                encode_varint(sub_bytes.len() as u64, &mut out);
                                out.extend_from_slice(&sub_bytes);
                                modified = true;
                                continue;
                            }
                            // Valid nested proto with no PII — preserve untouched (do not treat binary as text).
                            if is_printable_utf8_text(payload).is_none() {
                                out.extend_from_slice(&bytes[field_start..pos]);
                                continue;
                            }
                        }
                    }

                    // 2. Printable UTF-8 string field: scrub JSON or human prompt text.
                    if let Some(text) = is_printable_utf8_text(payload) {
                        let trimmed = text.trim();
                        if (trimmed.starts_with('[') && trimmed.ends_with(']'))
                            || (trimmed.starts_with('{') && trimmed.ends_with('}'))
                        {
                            if let Ok(mut parsed) = serde_json::from_str::<Value>(trimmed) {
                                let chg = scrub_nested_json_value(
                                    shield,
                                    &mut parsed,
                                    0,
                                    token_map,
                                    redactions,
                                    is_blocked,
                                )
                                .await?;
                                if chg {
                                    if let Ok(re_json) = serde_json::to_string(&parsed) {
                                        out.extend_from_slice(&bytes[field_start..tag_end]);
                                        encode_varint(re_json.len() as u64, &mut out);
                                        out.extend_from_slice(re_json.as_bytes());
                                        modified = true;
                                        continue;
                                    }
                                }
                            }
                        } else if looks_like_gemini_user_text(text) {
                            let (clean, chg) = scrub_single_string(
                                shield, text, token_map, redactions, is_blocked,
                            )
                            .await?;
                            if chg {
                                out.extend_from_slice(&bytes[field_start..tag_end]);
                                encode_varint(clean.len() as u64, &mut out);
                                out.extend_from_slice(clean.as_bytes());
                                modified = true;
                                continue;
                            }
                        }
                    }

                    // Unmodified field — copy exact original bytes.
                    out.extend_from_slice(&bytes[field_start..pos]);
                }
                _ => return Ok(None),
            }
        }

        Ok(Some((out, modified)))
    })
}

/// Streaming token restorer that safely handles placeholders split across chunk boundaries.
pub struct StreamRestorer {
    token_map: TokenMap,
    carry: String,
    max_token_len: usize,
}

impl StreamRestorer {
    pub fn new(token_map: TokenMap) -> Self {
        let max_token_len = token_map.keys().map(String::len).max().unwrap_or(0).max(24);
        Self {
            token_map,
            carry: String::new(),
            max_token_len,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.token_map.is_empty()
    }

    pub fn push_chunk(&mut self, chunk: &str) -> String {
        if self.token_map.is_empty() {
            return chunk.to_string();
        }
        self.carry.push_str(chunk);
        for (placeholder, original) in &self.token_map {
            if self.carry.contains(placeholder.as_str()) {
                self.carry = self.carry.replace(placeholder.as_str(), original);
            }
        }

        // Hold back a trailing partial `[...` token if it might complete in the next chunk.
        if let Some(open_idx) = self.carry.rfind('[') {
            let tail = &self.carry[open_idx..];
            if !tail.contains(']') && tail.len() < self.max_token_len {
                let emit = self.carry[..open_idx].to_string();
                self.carry = tail.to_string();
                return emit;
            }
        }

        std::mem::take(&mut self.carry)
    }

    pub fn finish(&mut self) -> String {
        if self.token_map.is_empty() {
            return std::mem::take(&mut self.carry);
        }
        for (placeholder, original) in &self.token_map {
            if self.carry.contains(placeholder.as_str()) {
                self.carry = self.carry.replace(placeholder.as_str(), original);
            }
        }
        std::mem::take(&mut self.carry)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use iw_core::{EnforcementAction, PiiCategory, ScrubbingReport, SessionContext};

    struct MockShield;

    #[async_trait]
    impl PiiShield for MockShield {
        async fn sanitize_prompt_opts(
            &self,
            input: &str,
            _session: Option<&SessionContext>,
            _check_injection: bool,
        ) -> Result<ScrubbingReport, SovereignError> {
            let mut out = input.to_string();
            let mut redactions = Vec::new();
            let mut token_map = TokenMap::new();
            if out.contains("Donald J Trump") {
                out = out.replace("Donald J Trump", "[NAME_1]");
                token_map.insert("[NAME_1]".into(), "Donald J Trump".into());
                redactions.push(Redaction {
                    rule_id: "test_name".into(),
                    action: EnforcementAction::Redact,
                    offset: 0,
                    length: 14,
                    placeholder: "[NAME_1]".into(),
                    category: PiiCategory::IndividualName,
                });
            }
            if out.contains("110380405") {
                out = out.replace("110380405", "[AFM_1]");
                token_map.insert("[AFM_1]".into(), "110380405".into());
                redactions.push(Redaction {
                    rule_id: "test_afm".into(),
                    action: EnforcementAction::Redact,
                    offset: 0,
                    length: 9,
                    placeholder: "[AFM_1]".into(),
                    category: PiiCategory::IdentificationNumber,
                });
            }
            Ok(ScrubbingReport {
                sanitized_text: out,
                is_blocked: false,
                redactions,
                token_map,
                potential_misses: Vec::new(),
                execution_time_ms: 0,
            })
        }

        fn restore_prompt(
            &self,
            response: &str,
            _map: &TokenMap,
        ) -> Result<String, SovereignError> {
            Ok(response.to_string())
        }
    }

    fn pb_len_field(field_num: u64, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_varint((field_num << 3) | 2, &mut out);
        encode_varint(payload.len() as u64, &mut out);
        out.extend_from_slice(payload);
        out
    }

    fn pb_varint_field(field_num: u64, val: u64) -> Vec<u8> {
        let mut out = Vec::new();
        encode_varint(field_num << 3, &mut out);
        encode_varint(val, &mut out);
        out
    }

    #[tokio::test]
    async fn test_gemini_webchannel_urlsafe_protobuf_scrub() {
        let shield = MockShield;

        // Build realistic 3-level nested Protobuf with varint, opaque binary token, and 2 user prompts.
        let mut inner = Vec::new();
        inner.extend(pb_varint_field(1, 42));
        inner.extend(pb_len_field(2, b"my name is Donald J Trump"));
        inner.extend(pb_len_field(3, &[0xFF, 0x00, 0xAB, 0xCD, 0x12, 0x99]));
        inner.extend(pb_len_field(4, b"my afm is 110380405 , what is it + 1"));

        let mid = pb_len_field(5, &inner);
        let mut outer = pb_varint_field(1, 7);
        outer.extend(pb_len_field(2, &mid));

        let b64 = URL_SAFE_NO_PAD.encode(&outer);
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        ser.append_pair("count", "1");
        ser.append_pair("ofs", "0");
        ser.append_pair("req0___data__", &b64);
        let body = ser.finish();

        assert!(is_inspected_ai_host("geminiweb-pa.clients6.google.com"));
        assert!(is_prompt_endpoint(
            "geminiweb-pa.clients6.google.com",
            "POST",
            "/v1/processSession?VER=8&SID=abc"
        ));

        let res = scrub_provider_request(
            &shield,
            "geminiweb-pa.clients6.google.com",
            "/v1/processSession?VER=8&SID=abc",
            "application/x-www-form-urlencoded",
            None,
            body.as_bytes(),
        )
        .await
        .expect("scrub ok");

        assert!(
            res.modified,
            "WebChannel protobuf payload should be modified"
        );
        assert_eq!(res.redactions.len(), 2);

        let pairs: Vec<(String, String)> = url::form_urlencoded::parse(&res.body)
            .into_owned()
            .collect();
        let req0 = pairs
            .iter()
            .find(|(k, _)| k == "req0___data__")
            .map(|(_, v)| v.as_str())
            .expect("req0___data__ preserved");
        let decoded = URL_SAFE_NO_PAD
            .decode(req0)
            .expect("re-encoded urlsafe base64 valid");
        assert!(
            validate_protobuf_structure(&decoded).is_some(),
            "re-encoded protobuf must have exact valid length prefixes"
        );
        let lossy = String::from_utf8_lossy(&decoded);
        assert!(lossy.contains("my name is [NAME_1]"), "got: {lossy}");
        assert!(lossy.contains("my afm is [AFM_1]"), "got: {lossy}");
        assert!(!lossy.contains("Donald J Trump"));
        assert!(!lossy.contains("110380405"));
        assert!(
            decoded
                .windows(6)
                .any(|w| w == [0xFF, 0x00, 0xAB, 0xCD, 0x12, 0x99]),
            "opaque binary field must remain untouched"
        );
    }

    #[tokio::test]
    async fn test_gemini_webchannel_json_wrapped_protobuf_scrub() {
        let shield = MockShield;
        let proto = pb_len_field(1, b"my name is Donald J Trump");
        let wrapped = serde_json::to_string(&serde_json::json!([STANDARD.encode(&proto)])).unwrap();

        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        ser.append_pair("count", "1");
        ser.append_pair("req0___data__", &wrapped);
        let body = ser.finish();

        let res = scrub_provider_request(
            &shield,
            "geminiweb-pa.clients6.google.com",
            "/v1/processSession?VER=8",
            "application/x-www-form-urlencoded",
            None,
            body.as_bytes(),
        )
        .await
        .expect("scrub ok");

        assert!(res.modified);
        let pairs: Vec<(String, String)> = url::form_urlencoded::parse(&res.body)
            .into_owned()
            .collect();
        let req0 = pairs
            .iter()
            .find(|(k, _)| k == "req0___data__")
            .map(|(_, v)| v.as_str())
            .unwrap();
        let arr: Vec<String> = serde_json::from_str(req0).expect("valid JSON wrapper");
        let decoded = STANDARD.decode(&arr[0]).expect("valid std base64");
        assert!(validate_protobuf_structure(&decoded).is_some());
        assert!(String::from_utf8_lossy(&decoded).contains("my name is [NAME_1]"));
    }

    #[tokio::test]
    async fn test_opaque_binary_protobuf_without_pii_stays_untouched() {
        let shield = MockShield;
        let mut proto = pb_varint_field(1, 999);
        proto.extend(pb_len_field(2, &[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02]));
        proto.extend(pb_len_field(3, b"hello world no secrets"));

        let b64 = URL_SAFE_NO_PAD.encode(&proto);
        let body = format!("count=1&ofs=0&req0___data__={}", b64);

        let res = scrub_provider_request(
            &shield,
            "geminiweb-pa.clients6.google.com",
            "/v1/processSession?VER=8",
            "application/x-www-form-urlencoded",
            None,
            body.as_bytes(),
        )
        .await
        .expect("scrub ok");

        assert!(!res.modified);
        assert_eq!(res.body, body.as_bytes());
    }

    #[test]
    fn test_extended_ai_host_allowlist_wildcards_and_custom_domains() {
        // Built-in consumer & developer AI providers
        for host in [
            "chatgpt.com",
            "claude.ai",
            "gemini.google.com",
            "geminiweb-pa.clients6.google.com",
            "grok.com",
            "api.x.ai",
            "perplexity.ai",
            "www.perplexity.ai",
            "chat.deepseek.com",
            "api.deepseek.com",
            "chat.mistral.ai",
            "copilot.microsoft.com",
            "poe.com",
            "openrouter.ai",
            "api.groq.com",
            "api.together.xyz",
            "api.fireworks.ai",
            "api.cohere.com",
            "router.huggingface.co",
            // Enterprise cloud wildcards
            "mycorp.openai.azure.com",
            "eu-prod.services.ai.azure.com",
            "europe-west4-aiplatform.googleapis.com",
            "bedrock-runtime.eu-central-1.amazonaws.com",
        ] {
            assert!(is_inspected_ai_host(host), "expected AI host: {host}");
        }

        // Non-AI sites (banking, gov, downloads, general browsing) MUST stay DIRECT!
        for non_ai in [
            "nbg.gr",
            "gov.gr",
            "aade.gr",
            "google.com",
            "youtube.com",
            "github.com",
            "huggingface.co",
            "openai.azure.com",
        ] {
            assert!(
                !is_inspected_ai_host(non_ai),
                "non-AI host must stay DIRECT: {non_ai}"
            );
        }

        // Custom user domains (exact + wildcard + malicious input rejection)
        let custom = vec![
            "https://ai.mycompany.gr/chat".to_string(),
            "*.llm.internal".to_string(),
            "bad\"; alert(1);//".to_string(),
        ];
        assert!(is_inspected_ai_host_with_custom("ai.mycompany.gr", &custom));
        assert!(is_inspected_ai_host_with_custom(
            "prod.llm.internal",
            &custom
        ));
        assert!(is_inspected_ai_host_with_custom("llm.internal", &custom));
        assert!(!is_inspected_ai_host_with_custom(
            "other.mycompany.gr",
            &custom
        ));
        assert!(normalize_custom_host("bad\"; alert(1);//").is_none());
    }

    #[tokio::test]
    async fn test_extended_provider_json_formats() {
        let shield = MockShield;

        // 1. Grok Web (`message`)
        let grok = br#"{"message":"my name is Donald J Trump","temporary":false}"#;
        let r1 = scrub_provider_request(
            &shield,
            "grok.com",
            "/rest/app-chat/conversations/new",
            "application/json",
            None,
            grok,
        )
        .await
        .unwrap();
        assert!(r1.modified);
        assert!(String::from_utf8_lossy(&r1.body).contains("[NAME_1]"));

        // 2. Perplexity Web (`query_str`)
        let pplx = br#"{"query_str":"my afm is 110380405","params":{"mode":"concise"}}"#;
        let r2 = scrub_provider_request(
            &shield,
            "www.perplexity.ai",
            "/rest/sse/perplexity_ask",
            "application/json",
            None,
            pplx,
        )
        .await
        .unwrap();
        assert!(r2.modified);
        assert!(String::from_utf8_lossy(&r2.body).contains("[AFM_1]"));

        // 3. Poe GraphQL (`variables.query`)
        let poe = br#"{"queryName":"chatHelpersSendMessageMutation","variables":{"query":"my name is Donald J Trump"}}"#;
        let r3 = scrub_provider_request(
            &shield,
            "poe.com",
            "/api/gql_POST",
            "application/json",
            None,
            poe,
        )
        .await
        .unwrap();
        assert!(r3.modified);
        assert!(String::from_utf8_lossy(&r3.body).contains("[NAME_1]"));

        // 4. Azure OpenAI / DeepSeek / Mistral / OpenRouter (`messages[]`)
        let oai = br#"{"model":"deepseek-chat","messages":[{"role":"user","content":"my afm is 110380405"}]}"#;
        let r4 = scrub_provider_request(
            &shield,
            "mycorp.openai.azure.com",
            "/openai/deployments/gpt4/chat/completions",
            "application/json",
            None,
            oai,
        )
        .await
        .unwrap();
        assert!(r4.modified);
        assert!(String::from_utf8_lossy(&r4.body).contains("[AFM_1]"));
    }
}
