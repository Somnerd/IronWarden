use crate::config::WardenConfig;
use crate::engine::WardenEngine;
use iw_core::SovereignError;
use secrecy::SecretVec;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

const RULES_BASE: &str = include_str!("../../config/rules/rules.yaml");
const RULES_LEGAL: &str = include_str!("../../config/rules/rules_legal.yaml");
const RULES_MEDICAL: &str = include_str!("../../config/rules/rules_medical.yaml");
const RULES_SHIPPING: &str = include_str!("../../config/rules/rules_shipping.yaml");
const RULES_GR: &str = include_str!("../../config/rules/gr.yaml");
const RULES_EU: &str = include_str!("../../config/rules/eu.yaml");
const RULES_IN: &str = include_str!("../../config/rules/in.yaml");
const RULES_ME: &str = include_str!("../../config/rules/me.yaml");
const RULES_EAST_ASIA: &str = include_str!("../../config/rules/east_asia.yaml");

const PRESET_GDPR: &str = include_str!("../../config/presets/gdpr/rules.yaml");
const PRESET_HIPAA: &str = include_str!("../../config/presets/hipaa/rules.yaml");
const PRESET_PCI_DSS: &str = include_str!("../../config/presets/pci_dss/rules.yaml");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PresetId {
    #[default]
    FullSovereign,
    GreekEu,
    Gdpr,
    Hipaa,
    PciDss,
}

impl PresetId {
    pub const ALL: &'static [PresetId] = &[
        PresetId::FullSovereign,
        PresetId::GreekEu,
        PresetId::Gdpr,
        PresetId::Hipaa,
        PresetId::PciDss,
    ];

    pub fn all() -> &'static [PresetId] {
        Self::ALL
    }

    pub fn from_id(id: &str) -> Option<Self> {
        match id.trim().to_ascii_lowercase().as_str() {
            "full_sovereign" | "full" | "default" => Some(Self::FullSovereign),
            "greek_eu" | "greek" | "eu" | "gr" => Some(Self::GreekEu),
            "gdpr" => Some(Self::Gdpr),
            "hipaa" | "medical" => Some(Self::Hipaa),
            "pci_dss" | "pci" | "financial" => Some(Self::PciDss),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::FullSovereign => "full_sovereign",
            Self::GreekEu => "greek_eu",
            Self::Gdpr => "gdpr",
            Self::Hipaa => "hipaa",
            Self::PciDss => "pci_dss",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            Self::FullSovereign => "Full Sovereign",
            Self::GreekEu => "Greek & EU",
            Self::Gdpr => "GDPR",
            Self::Hipaa => "HIPAA / Medical",
            Self::PciDss => "PCI-DSS / Payment",
        }
    }

    pub fn description(&self) -> &'static str {
        match self {
            Self::FullSovereign => {
                "All global rules: financial, legal, medical, shipping, GR/EU, India, GCC, and East Asia."
            }
            Self::GreekEu => {
                "Core secrets & payment cards plus Greek (AFM, AMKA, names) and EU identifiers."
            }
            Self::Gdpr => {
                "EU GDPR identifiers (IBAN, passport, national ID, email, phone, IP) plus Greek AFM/AMKA."
            }
            Self::Hipaa => "HIPAA Safe Harbor PHI rules (MRN, NPI, MBI, SSN, DEA, Rx, ICD, medications).",
            Self::PciDss => "Payment card PANs (Visa/MC/Amex/Discover), CVV, expiry, and ABA routing numbers.",
        }
    }

    fn embedded_yaml_sources(&self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::FullSovereign => &[
                ("rules.yaml", RULES_BASE),
                ("rules_legal.yaml", RULES_LEGAL),
                ("rules_medical.yaml", RULES_MEDICAL),
                ("rules_shipping.yaml", RULES_SHIPPING),
                ("gr.yaml", RULES_GR),
                ("eu.yaml", RULES_EU),
                ("in.yaml", RULES_IN),
                ("me.yaml", RULES_ME),
                ("east_asia.yaml", RULES_EAST_ASIA),
            ],
            Self::GreekEu => &[
                ("rules.yaml", RULES_BASE),
                ("eu.yaml", RULES_EU),
                ("gr.yaml", RULES_GR),
            ],
            Self::Gdpr => &[
                ("presets/gdpr/rules.yaml", PRESET_GDPR),
                ("gr.yaml", RULES_GR),
            ],
            Self::Hipaa => &[("presets/hipaa/rules.yaml", PRESET_HIPAA)],
            Self::PciDss => &[("presets/pci_dss/rules.yaml", PRESET_PCI_DSS)],
        }
    }

    /// Parses and merges the compile-time embedded YAML manifests for this preset
    /// without touching the filesystem.
    pub fn build_warden_config(&self, ai_enabled: bool) -> Result<WardenConfig, SovereignError> {
        let mut combined = WardenConfig::default();
        let mut seen_rule_ids = HashSet::new();
        let mut seen_heuristics = HashSet::new();

        for (label, yaml) in self.embedded_yaml_sources() {
            let parsed: WardenConfig = serde_yml::from_str(yaml).map_err(|e| {
                SovereignError::ConfigError(format!(
                    "Failed to parse embedded preset YAML '{}' for '{}': {}",
                    label,
                    self.as_str(),
                    e
                ))
            })?;

            for rule in parsed.rules {
                if seen_rule_ids.insert(rule.id.clone()) {
                    combined.rules.push(rule);
                }
            }
            for heuristic in parsed.heuristics {
                let key = (heuristic.label.clone(), heuristic.pattern.clone());
                if seen_heuristics.insert(key) {
                    combined.heuristics.push(heuristic);
                }
            }
            combined.ai_confidence_threshold = parsed.ai_confidence_threshold;
        }

        combined.ai_enabled = ai_enabled;
        Ok(combined)
    }

    pub fn compile_engine(
        &self,
        pepper: &SecretVec<u8>,
        ai_enabled: bool,
    ) -> Result<WardenEngine, SovereignError> {
        self.build_warden_config(ai_enabled)?.compile_engine(pepper)
    }

    /// Compiles this preset after optionally merging enterprise policy YAML rules and heuristics.
    /// Extra rules with an existing `rule.id` replace the preset rule; new rules are appended.
    pub fn compile_engine_with_extra_yaml(
        &self,
        pepper: &SecretVec<u8>,
        ai_enabled: bool,
        extra_yaml: Option<&str>,
    ) -> Result<WardenEngine, SovereignError> {
        let mut config = self.build_warden_config(ai_enabled)?;
        if let Some(y) = extra_yaml.map(str::trim).filter(|s| !s.is_empty()) {
            let extra: WardenConfig = serde_yml::from_str(y).map_err(|e| {
                SovereignError::ConfigError(format!(
                    "Failed to parse extra enterprise policy YAML for '{}': {}",
                    self.as_str(),
                    e
                ))
            })?;
            for rule in extra.rules {
                if let Some(pos) = config.rules.iter().position(|r| r.id == rule.id) {
                    config.rules[pos] = rule;
                } else {
                    config.rules.push(rule);
                }
            }
            for heuristic in extra.heuristics {
                if let Some(pos) = config
                    .heuristics
                    .iter()
                    .position(|h| h.label == heuristic.label && h.pattern == heuristic.pattern)
                {
                    config.heuristics[pos] = heuristic;
                } else {
                    config.heuristics.push(heuristic);
                }
            }
        }
        config.compile_engine(pepper)
    }
}
