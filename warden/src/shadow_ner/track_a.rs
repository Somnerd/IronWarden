use super::patterns::*;
use super::{ShadowMatch, ShadowNer};
use iw_core::traits::EnforcementAction;
use iw_core::PiiCategory;
use regex::Regex;

fn trim_leading_greetings(text: &str, mut start: usize, end: usize) -> Option<(usize, &str)> {
    let mut span_text = &text[start..end];
    while let Some(first_space) =
        span_text.find(|c: char| c.is_whitespace() || c == '-' || c == '\'')
    {
        let first_word = &span_text[..first_space];
        if COMMON_SENTENCE_STARTERS.contains(first_word) || GREETINGS_BLOCKLIST.contains(first_word)
        {
            let next_start = start + first_space;
            let remaining = text[next_start..end].trim_start();
            start = end - remaining.len();
            span_text = &text[start..end];
        } else {
            break;
        }
    }

    let word_count = span_text
        .split(|c: char| c.is_whitespace() || c == '-' || c == '\'')
        .filter(|s| !s.is_empty())
        .take(2)
        .count();
    (word_count >= 2).then_some((start, span_text))
}

impl ShadowNer {
    #[allow(clippy::too_many_arguments)]
    fn scan_track(
        &self,
        re: &Regex,
        clean_text: &str,
        orig_text: &str,
        label: &str,
        skip_sentence_start: bool,
        action: EnforcementAction,
        category: PiiCategory,
        is_ascii: bool,
        dedup_overlap: bool,
        matches: &mut Vec<ShadowMatch>,
    ) {
        for mat in re.find_iter(clean_text) {
            let start = mat.start();
            let end = mat.end();
            if skip_sentence_start && self.is_at_sentence_start(orig_text, start) {
                continue;
            }
            if !Self::is_valid_name_span(orig_text, start, end) {
                continue;
            }
            if dedup_overlap && matches.iter().any(|m| start < m.end && end > m.start) {
                continue;
            }
            matches.push(ShadowMatch {
                start,
                end,
                label: label.to_string(),
                action,
                category,
                is_ascii,
            });
        }
    }

    /// Scans the text and returns Track A High-Certainty heuristic matches.
    pub fn analyze(&self, unicode_text: &str, ascii_text: &str) -> Vec<ShadowMatch> {
        let mut matches = Vec::new();

        let clean_ascii = ascii_text.replace('_', " ");
        let clean_unicode = unicode_text.replace('_', " ");

        // 1. Configured Heuristics (Unicode + ASCII homoglyph resilience V-15)
        for (pattern, label, skip_sentence_start, action, category) in &self.patterns {
            self.scan_track(
                pattern,
                &clean_unicode,
                unicode_text,
                label,
                *skip_sentence_start,
                *action,
                *category,
                false,
                false,
                &mut matches,
            );
            let homoglyph_label = format!("{}_homoglyph", label);
            self.scan_track(
                pattern,
                &clean_ascii,
                ascii_text,
                &homoglyph_label,
                *skip_sentence_start,
                *action,
                *category,
                true,
                false,
                &mut matches,
            );
        }

        // 2. Track A Branch 1: GLOBAL_NAME_RE on ASCII (Full names, initials, nobiliary particles)
        for mat in GLOBAL_NAME_RE.find_iter(&clean_ascii) {
            let end = mat.end();
            let Some((start, span_text)) = trim_leading_greetings(&clean_ascii, mat.start(), end)
            else {
                continue;
            };
            if span_text == "My name"
                || span_text == "The client"
                || !Self::is_valid_name_span(ascii_text, start, end)
            {
                continue;
            }
            matches.push(ShadowMatch {
                start,
                end,
                label: "POTENTIAL_GLOBAL_NAME".to_string(),
                action: EnforcementAction::Redact,
                category: PiiCategory::IndividualName,
                is_ascii: true,
            });
        }

        // 3. Track A Branch 2: INITIAL_NAME_RE on ASCII (Abbreviated first initial + Surname)
        for mat in INITIAL_NAME_RE.find_iter(&clean_ascii) {
            let mat_str = mat.as_str().to_lowercase();
            if mat_str.starts_with("e.g.") || mat_str.starts_with("i.e.") {
                continue;
            }
            if (mat.start() >= 1 && ascii_text.as_bytes()[mat.start() - 1] == b'.')
                || (mat.start() >= 2 && ascii_text.as_bytes()[mat.start() - 2] == b'.')
            {
                continue;
            }
            if !Self::is_valid_name_span(ascii_text, mat.start(), mat.end()) {
                continue;
            }
            let surname = mat.as_str().split_whitespace().last().unwrap_or("");
            if COMMON_SENTENCE_STARTERS.contains(surname)
                || TECH_AND_COMMON_STOPWORDS.contains(surname)
            {
                continue;
            }
            matches.push(ShadowMatch {
                start: mat.start(),
                end: mat.end(),
                label: "POTENTIAL_INITIAL_NAME".to_string(),
                action: EnforcementAction::Redact,
                category: PiiCategory::IndividualName,
                is_ascii: true,
            });
        }

        // 4. Track A Branch 3: HONORIFIC_NAME_RE on ASCII (Strict personal titles)
        self.scan_track(
            &HONORIFIC_NAME_RE,
            &clean_ascii,
            ascii_text,
            "POTENTIAL_HONORIFIC_NAME",
            false,
            EnforcementAction::Redact,
            PiiCategory::IndividualName,
            true,
            false,
            &mut matches,
        );

        // 5. Greek & Arabic morphological name passes across ASCII + Unicode
        let dual_passes: &[(&Regex, &str, bool)] = &[
            (&GREEK_NAME_PAIR_RE, "POTENTIAL_GREEK_NAME", false),
            (&GREEK_PATRONYMIC_RE, "POTENTIAL_GREEK_NAME", true),
            (&ARABIC_MORPHOLOGICAL_RE, "POTENTIAL_ARABIC_NAME", true),
        ];
        for &(re, label, dedup_overlap) in dual_passes {
            self.scan_track(
                re,
                &clean_ascii,
                ascii_text,
                label,
                false,
                EnforcementAction::Redact,
                PiiCategory::IndividualName,
                true,
                dedup_overlap,
                &mut matches,
            );
            self.scan_track(
                re,
                &clean_unicode,
                unicode_text,
                label,
                false,
                EnforcementAction::Redact,
                PiiCategory::IndividualName,
                false,
                dedup_overlap,
                &mut matches,
            );
        }

        // 6. Unicode-aware Greek Title-Case Chain Heuristic
        for mat in self.greek_name_re.find_iter(&clean_unicode) {
            let end = mat.end();
            let Some((start, _)) = trim_leading_greetings(&clean_unicode, mat.start(), end) else {
                continue;
            };
            if !Self::is_valid_name_span(unicode_text, start, end) {
                continue;
            }
            matches.push(ShadowMatch {
                start,
                end,
                label: "POTENTIAL_GREEK_NAME_CHAIN".to_string(),
                action: EnforcementAction::Redact,
                category: PiiCategory::IndividualName,
                is_ascii: false,
            });
        }

        matches.sort_by(|a, b| {
            a.start
                .cmp(&b.start)
                .then_with(|| (b.end - b.start).cmp(&(a.end - a.start)))
        });

        matches
    }
}
