pub mod guardrails;
mod sanitizer;
pub use guardrails::*;

use crate::normalize::Normalizer;
use crate::shadow_ner::ShadowNer;
use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use iw_core::{EnforcementAction, PiiCategory, SovereignError};
use regex::{Regex, RegexSet};
use secrecy::{ExposeSecret, SecretVec};

pub struct WardenEngine {
    pub(crate) dictionary_automaton: AhoCorasick,
    pub(crate) regex_set: RegexSet,
    pub(crate) individual_regexes: Vec<Regex>,
    pub(crate) rule_ids: Vec<String>,
    pub(crate) rule_actions: Vec<EnforcementAction>,
    pub(crate) rule_categories: Vec<PiiCategory>,
    pub(crate) shadow_ner: ShadowNer,
    pub(crate) dict_pattern_count: usize,
    pub(crate) ai: Option<crate::ai::HybridNerPool>,
    pub(crate) confidence_threshold: f64,
    pub(crate) pepper: SecretVec<u8>,
}

impl WardenEngine {
    pub fn new(
        dictionary_rules: Vec<(String, String, EnforcementAction, PiiCategory)>,
        patterns_rules: Vec<(String, String, EnforcementAction, PiiCategory)>,
        heuristics: Vec<crate::config::HeuristicConfig>,
        ai: Option<crate::ai::HybridNerPool>,
        confidence_threshold: f64,
        pepper: &SecretVec<u8>,
    ) -> Result<Self, SovereignError> {
        let pepper_clone = SecretVec::new(pepper.expose_secret().to_vec());

        let mut dict_patterns = Vec::new();
        let mut dict_ids = Vec::new();
        let mut dict_actions = Vec::new();
        let mut dict_categories = Vec::new();
        for (id, pat, action, category) in dictionary_rules {
            dict_ids.push(id);
            // --- SECURITY FIX (V-13): Normalize dictionary patterns ---
            let norm_ascii =
                Normalizer::with_normalized(&pat, |norm| norm.normalized_ascii.clone());
            dict_patterns.push(norm_ascii);
            dict_actions.push(action);
            dict_categories.push(category);
        }

        let mut individual_regexes = Vec::new();
        let mut regex_patterns = Vec::new();
        let mut regex_ids = Vec::new();
        let mut regex_actions = Vec::new();
        let mut regex_categories = Vec::new();

        let mut all_patterns = patterns_rules;
        // --- CORE GREEK PII PATTERNS NATIVELY EMBEDDED (P0) ---
        all_patterns.push((
            "NATIVE_GR_AMKA".to_string(),
            r"\b(?:0[1-9]|[12]\d|3[01])(?:0[1-9]|1[0-2])\d{2}\d{5}\b".to_string(),
            EnforcementAction::Redact,
            PiiCategory::IdentificationNumber,
        ));
        all_patterns.push((
            "NATIVE_GR_ID".to_string(),
            r"\b[Α-ΩA-Z]{2}[- ]?\d{6}\b".to_string(),
            EnforcementAction::Redact,
            PiiCategory::IdentificationNumber,
        ));
        all_patterns.push((
            "NATIVE_GR_PHONE".to_string(),
            r"\b(?:(?:\+30|0030)[\s\-]?)?(?:2\d{9}|69\d{8})\b".to_string(),
            EnforcementAction::Redact,
            PiiCategory::ContactInfo,
        ));

        for (id, pat, action, category) in all_patterns {
            let re = Regex::new(&pat).map_err(|e| {
                SovereignError::ConfigError(format!(
                    "Failed to compile regex pattern {}: {}",
                    id, e
                ))
            })?;
            individual_regexes.push(re);
            regex_patterns.push(pat);
            regex_ids.push(id);
            regex_actions.push(action);
            regex_categories.push(category);
        }

        let regex_set = RegexSet::new(&regex_patterns)
            .map_err(|e| SovereignError::ConfigError(format!("Failed to build RegexSet: {}", e)))?;

        let dict_pattern_count = dict_patterns.len();
        let dictionary_automaton = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(dict_patterns)
            .map_err(|e| {
                SovereignError::ConfigError(format!("Failed to build AC automaton: {}", e))
            })?;

        Ok(Self {
            dictionary_automaton,
            regex_set,
            individual_regexes,
            rule_ids: [dict_ids, regex_ids].concat(),
            rule_actions: [dict_actions, regex_actions].concat(),
            rule_categories: [dict_categories, regex_categories].concat(),
            shadow_ner: ShadowNer::new(heuristics),
            dict_pattern_count,
            ai,
            confidence_threshold,
            pepper: pepper_clone,
        })
    }
}
