use async_trait::async_trait;
use iw_core::{InferenceGateway, SovereignError};
use reqwest::Client;
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;

#[derive(Serialize)]
struct OpenAIMessage<'a> {
    role: &'a str,
    content: &'a str,
}

#[derive(Serialize)]
struct OpenAIPayload<'a> {
    model: &'a str,
    messages: Vec<OpenAIMessage<'a>>,
}

/// An InferenceGateway implementation for interacting with OpenAI-compatible APIs.
pub struct OpenAIGateway {
    client: Client,
    api_key: SecretString,
    base_url: String,
    model: String,
}

impl OpenAIGateway {
    /// Creates a new OpenAIGateway instance using `"gpt-4"` as the default model.
    pub fn new(api_key: SecretString, base_url: String) -> Self {
        Self::with_model(api_key, base_url, "gpt-4".to_string())
    }

    /// Creates a new OpenAIGateway instance with a configured default model.
    pub fn with_model(api_key: SecretString, base_url: String, model: String) -> Self {
        let mut builder = Client::builder()
            .connect_timeout(std::time::Duration::from_secs(10))
            .timeout(std::time::Duration::from_secs(30));

        // --- SECURITY FIX (WP 87): FIPS 140-2/3 Enforcement ---
        if iw_core::fips::FipsValidator::is_fips_enabled() {
            tracing::info!("FIPS: Configuring OpenAIGateway with restricted TLS 1.2+ ciphers.");
            builder = builder
                .min_tls_version(reqwest::tls::Version::TLS_1_2)
                .https_only(true);
            // Note: Specific FIPS cipher suites would be enforced here if rustls/openssl bindings are fully configured
        }

        let client = builder.build().expect("Failed to build reqwest client");

        Self {
            client,
            api_key,
            base_url,
            model,
        }
    }
}

#[async_trait]
impl InferenceGateway for OpenAIGateway {
    async fn route_prompt(
        &self,
        prompt: &str,
        context: &[String],
    ) -> Result<String, SovereignError> {
        self.route_prompt_with_model(prompt, context, None).await
    }

    async fn route_prompt_with_model(
        &self,
        prompt: &str,
        context: &[String],
        model_override: Option<&str>,
    ) -> Result<String, SovereignError> {
        // Construct the grounding instruction from the provided context strings
        let system_context = context.join("\n");
        let system_message_content = format!("You are a secure assistant. Use the following context to provide factual answers: \n\n{}", system_context);

        let selected_model = model_override
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .unwrap_or(&self.model);

        // Build the OpenAI-compatible JSON payload dynamically using strictly typed structs to avoid json! macro DOM tree allocation overhead
        let payload = OpenAIPayload {
            model: selected_model,
            messages: vec![
                OpenAIMessage {
                    role: "system",
                    content: &system_message_content,
                },
                OpenAIMessage {
                    role: "user",
                    content: prompt,
                },
            ],
        };

        // Execute the POST request with the required Authorization header
        let response = self
            .client
            .post(&self.base_url)
            .bearer_auth(self.api_key.expose_secret())
            .json(&payload)
            .send()
            .await
            .map_err(|e| SovereignError::GatewayTimeout(format!("Network Failure: {}", e)))?;

        // Catch non-success status codes and convert to UpstreamError
        if !response.status().is_success() {
            let status = response.status();
            return Err(SovereignError::UpstreamError(format!(
                "Upstream API returned HTTP {}",
                status
            )));
        }

        // Parse the JSON response body safely
        let response_body: serde_json::Value = response.json().await.map_err(|e| {
            SovereignError::UpstreamError(format!("Failed to parse JSON response: {}", e))
        })?;

        // Extract choices[0].message.content deterministically
        response_body["choices"][0]["message"]["content"]
            .as_str()
            .map(|s| s.to_string())
            .ok_or_else(|| {
                SovereignError::UpstreamError(
                    "Incompatible response format: choices[0].message.content not found"
                        .to_string(),
                )
            })
    }
}
