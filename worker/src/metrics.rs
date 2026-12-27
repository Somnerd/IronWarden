use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;
use tokio::sync::broadcast;

const MAX_RECENT_EVENTS: usize = 100;

/// Privacy-safe summary of a single scan/redaction event.
/// Never stores raw PII or replacement tokens.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactionEvent {
    pub id: u64,
    pub timestamp: String,
    pub source: String,
    pub is_blocked: bool,
    pub redaction_count: usize,
    pub categories: Vec<String>,
    pub rule_ids: Vec<String>,
}

/// Zero-overhead atomic metrics collector for IronWarden Universal Gateway.
#[derive(Debug)]
pub struct GatewayMetrics {
    start_time: Instant,
    pub requests_chat_completions: AtomicU64,
    pub requests_completions: AtomicU64,
    pub requests_messages: AtomicU64,
    pub requests_enqueue: AtomicU64,
    pub requests_get_result: AtomicU64,
    pub requests_health: AtomicU64,
    pub requests_models: AtomicU64,
    pub prompts_scanned: AtomicU64,
    pub injections_blocked: AtomicU64,
    pub pii_entities_redacted: AtomicU64,
    event_seq: AtomicU64,
    recent_events: Mutex<VecDeque<RedactionEvent>>,
    event_tx: broadcast::Sender<RedactionEvent>,
}

impl Default for GatewayMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl GatewayMetrics {
    pub fn new() -> Self {
        let (event_tx, _) = broadcast::channel(128);
        Self {
            start_time: Instant::now(),
            requests_chat_completions: AtomicU64::new(0),
            requests_completions: AtomicU64::new(0),
            requests_messages: AtomicU64::new(0),
            requests_enqueue: AtomicU64::new(0),
            requests_get_result: AtomicU64::new(0),
            requests_health: AtomicU64::new(0),
            requests_models: AtomicU64::new(0),
            prompts_scanned: AtomicU64::new(0),
            injections_blocked: AtomicU64::new(0),
            pii_entities_redacted: AtomicU64::new(0),
            event_seq: AtomicU64::new(0),
            recent_events: Mutex::new(VecDeque::with_capacity(MAX_RECENT_EVENTS)),
            event_tx,
        }
    }

    pub fn uptime_seconds(&self) -> u64 {
        self.start_time.elapsed().as_secs()
    }

    /// Records a privacy-safe scan/redaction event into the ring buffer and live SSE broadcast.
    pub fn record_redaction_event(
        &self,
        source: &str,
        report: &iw_core::ScrubbingReport,
    ) -> RedactionEvent {
        self.prompts_scanned.fetch_add(1, Ordering::Relaxed);
        let id = self.event_seq.fetch_add(1, Ordering::Relaxed) + 1;

        let mut categories = Vec::new();
        let mut rule_ids = Vec::new();
        for r in &report.redactions {
            let cat = format!("{:?}", r.category);
            if !categories.contains(&cat) {
                categories.push(cat);
            }
            if !rule_ids.contains(&r.rule_id) {
                rule_ids.push(r.rule_id.clone());
            }
        }

        let ev = RedactionEvent {
            id,
            timestamp: chrono::Utc::now().to_rfc3339(),
            source: source.to_string(),
            is_blocked: report.is_blocked,
            redaction_count: report.redactions.len(),
            categories,
            rule_ids,
        };

        if let Ok(mut buf) = self.recent_events.lock() {
            buf.push_front(ev.clone());
            buf.truncate(MAX_RECENT_EVENTS);
        }
        let _ = self.event_tx.send(ev.clone());
        ev
    }

    /// Returns recent privacy-safe events ordered newest-first.
    pub fn recent_events(&self) -> Vec<RedactionEvent> {
        self.recent_events
            .lock()
            .map(|buf| buf.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Subscribes to live privacy-safe redaction events.
    pub fn subscribe_events(&self) -> broadcast::Receiver<RedactionEvent> {
        self.event_tx.subscribe()
    }

    /// Renders all metrics in standard Prometheus exposition format (`text/plain; version=0.0.4`).
    pub fn render_prometheus(&self, concurrency_available: usize) -> String {
        format!(
            "# HELP ironwarden_uptime_seconds Total process uptime in seconds\n\
             # TYPE ironwarden_uptime_seconds gauge\n\
             ironwarden_uptime_seconds {}\n\n\
             # HELP ironwarden_concurrency_available Number of available ingress permits\n\
             # TYPE ironwarden_concurrency_available gauge\n\
             ironwarden_concurrency_available {}\n\n\
             # HELP ironwarden_requests_total Total number of HTTP requests processed by endpoint\n\
             # TYPE ironwarden_requests_total counter\n\
             ironwarden_requests_total{{endpoint=\"/v1/chat/completions\"}} {}\n\
             ironwarden_requests_total{{endpoint=\"/v1/completions\"}} {}\n\
             ironwarden_requests_total{{endpoint=\"/v1/messages\"}} {}\n\
             ironwarden_requests_total{{endpoint=\"/v1/models\"}} {}\n\
             ironwarden_requests_total{{endpoint=\"/enqueue\"}} {}\n\
             ironwarden_requests_total{{endpoint=\"/results\"}} {}\n\
             ironwarden_requests_total{{endpoint=\"/health\"}} {}\n\n\
             # HELP ironwarden_injections_blocked_total Total prompt injection and jailbreak attempts blocked\n\
             # TYPE ironwarden_injections_blocked_total counter\n\
             ironwarden_injections_blocked_total {}\n\n\
             # HELP ironwarden_pii_entities_redacted_total Total PII tokens and entities detected and redacted\n\
             # TYPE ironwarden_pii_entities_redacted_total counter\n\
             ironwarden_pii_entities_redacted_total {}\n",
            self.uptime_seconds(),
            concurrency_available,
            self.requests_chat_completions.load(Ordering::Relaxed),
            self.requests_completions.load(Ordering::Relaxed),
            self.requests_messages.load(Ordering::Relaxed),
            self.requests_models.load(Ordering::Relaxed),
            self.requests_enqueue.load(Ordering::Relaxed),
            self.requests_get_result.load(Ordering::Relaxed),
            self.requests_health.load(Ordering::Relaxed),
            self.injections_blocked.load(Ordering::Relaxed),
            self.pii_entities_redacted.load(Ordering::Relaxed),
        )
    }
}
