use super::patterns::*;
use super::{AmbiguousCandidate, ShadowNer};

fn is_nobiliary_particle(w_lower: &str) -> bool {
    matches!(
        w_lower,
        "van"
            | "von"
            | "de"
            | "da"
            | "del"
            | "della"
            | "der"
            | "den"
            | "di"
            | "du"
            | "al"
            | "el"
            | "ibn"
            | "bin"
            | "la"
    )
}

fn is_base_stopword(w: &str, w_lower: &str) -> bool {
    LOWERCASE_STOPWORDS.contains(w_lower)
        || ROLE_NOUN_BLOCKLIST.contains(w)
        || TECH_AND_COMMON_STOPWORDS.contains(w)
}

fn is_trailing_non_name(
    w: &str,
    w_lower: &str,
    allow_nobiliary: bool,
    include_time_words: bool,
) -> bool {
    let is_verb_or_adv = (w_lower.ends_with("ed")
        || w_lower.ends_with("ly")
        || w_lower.ends_with("ing")
        || matches!(
            w_lower,
            "delay" | "delayed" | "complained" | "reported" | "urgently" | "immediately"
        )
        || if include_time_words {
            matches!(w_lower, "yesterday" | "today" | "tomorrow" | "now")
        } else {
            matches!(
                w_lower,
                "approved" | "rejected" | "called" | "sent" | "said" | "tells" | "asks" | "asked"
            )
        })
        && !PROTECTED_SURNAMES.contains(w_lower);

    let nobiliary = allow_nobiliary && is_nobiliary_particle(w_lower);
    (!nobiliary && LOWERCASE_STOPWORDS.contains(w_lower))
        || ROLE_NOUN_BLOCKLIST.contains(w)
        || TECH_AND_COMMON_STOPWORDS.contains(w)
        || is_verb_or_adv
}

fn prune_conversational_candidate(
    raw_cand: &str,
    start: usize,
    orig_end: usize,
) -> Option<(usize, String)> {
    let words: Vec<&str> = raw_cand
        .split(|c: char| c.is_whitespace() || c == '-')
        .filter(|s| !s.is_empty())
        .collect();
    if words.is_empty() || words.len() > 4 {
        return None;
    }

    let w1 = words[0];
    let w1_lower = w1.to_lowercase();
    if is_base_stopword(w1, &w1_lower) {
        return None;
    }
    if words.len() == 1 {
        return Some((orig_end, raw_cand.to_string()));
    }

    let w2 = words[1];
    let w2_lower = w2.to_lowercase();
    if is_trailing_non_name(w2, &w2_lower, true, false) {
        return Some((start + w1.len(), w1.to_string()));
    }
    if words.len() == 2 {
        return Some((orig_end, raw_cand.to_string()));
    }

    let w3 = words[2];
    let w3_lower = w3.to_lowercase();
    if is_trailing_non_name(w3, &w3_lower, false, true) {
        return Some((start + w1.len() + 1 + w2.len(), format!("{} {}", w1, w2)));
    }
    if words.len() == 3 {
        return Some((orig_end, format!("{} {} {}", w1, w2, w3)));
    }

    let w4 = words[3];
    let w4_lower = w4.to_lowercase();
    if is_trailing_non_name(w4, &w4_lower, false, true) {
        Some((
            start + w1.len() + 1 + w2.len() + 1 + w3.len(),
            format!("{} {} {}", w1, w2, w3),
        ))
    } else {
        Some((orig_end, format!("{} {} {} {}", w1, w2, w3, w4)))
    }
}

impl ShadowNer {
    /// Discovers Track B Ambiguous Candidates (Role anchors, mid-sentence capitalized words, OOV sentence starters)
    /// Excludes spans already covered by Track A or Tier 1 matches.
    pub fn find_ambiguous_tokens(
        &self,
        text: &str,
        confirmed_spans: &[(usize, usize)],
    ) -> Vec<AmbiguousCandidate> {
        let mut candidates = Vec::new();

        let is_span_covered = |start: usize, end: usize, list: &[(usize, usize)]| {
            list.iter().any(|(s, e)| start < *e && end > *s)
        };

        // 1. Role Context Anchors (Patient, Per, Attn, Client, Customer)
        for cap in CONTEXT_ROLE_RE.captures_iter(text) {
            if let Some(mat) = cap.get(1) {
                let word = mat.as_str();
                let start = mat.start();
                let end = mat.end();

                if ROLE_NOUN_BLOCKLIST.contains(word)
                    || TECH_AND_COMMON_STOPWORDS.contains(word)
                    || is_span_covered(start, end, confirmed_spans)
                {
                    continue;
                }

                candidates.push(AmbiguousCandidate {
                    start,
                    end,
                    text: word.to_string(),
                    needs_synthetic_casing: false,
                });
            }
        }

        // 2. Capitalized tokens: mid-sentence or OOV sentence starters
        let clean_text = text.replace('_', " ");
        for mat in CAPITALIZED_WORD_RE.find_iter(&clean_text) {
            let word = mat.as_str();
            let start = mat.start();
            let end = mat.end();

            if TECH_AND_COMMON_STOPWORDS.contains(word)
                || ROLE_NOUN_BLOCKLIST.contains(word)
                || is_span_covered(start, end, confirmed_spans)
                || candidates.iter().any(|c| start < c.end && end > c.start)
            {
                continue;
            }

            if !COMMON_SENTENCE_STARTERS.contains(word) {
                candidates.push(AmbiguousCandidate {
                    start,
                    end,
                    text: word.to_string(),
                    needs_synthetic_casing: false,
                });
            }
        }

        // 3. Conversational Introducer Triggers (Case-Insensitive Lowercase/Mixed)
        for cap in CONVERSATIONAL_INTRO_RE.captures_iter(text) {
            if let Some(mat) = cap.get(1) {
                let mut raw_cand = mat.as_str();
                let mut start = mat.start();
                let mut end = mat.end();

                // Strip optional enclosing quotes from span
                if raw_cand.starts_with('\'') || raw_cand.starts_with('"') {
                    start += 1;
                    raw_cand = &raw_cand[1..];
                }
                if raw_cand.ends_with('\'') || raw_cand.ends_with('"') {
                    end -= 1;
                    raw_cand = &raw_cand[..raw_cand.len() - 1];
                }

                let Some((pruned_end, candidate_text)) =
                    prune_conversational_candidate(raw_cand, start, end)
                else {
                    continue;
                };
                end = pruned_end;

                if is_span_covered(start, end, confirmed_spans)
                    || candidates.iter().any(|c| start < c.end && end > c.start)
                {
                    continue;
                }

                candidates.push(AmbiguousCandidate {
                    start,
                    end,
                    text: candidate_text,
                    needs_synthetic_casing: true,
                });
            }
        }

        // 4. Single-word Greek morphological matches demoted to Track B (requires ONNX confirmation)
        for mat in GREEK_MORPHOLOGICAL_RE.find_iter(text) {
            let start = mat.start();
            let end = mat.end();
            let word = mat.as_str();
            let word_lower = word.to_lowercase();
            if is_base_stopword(word, &word_lower) {
                continue;
            }
            if !is_span_covered(start, end, confirmed_spans)
                && !candidates.iter().any(|c| start < c.end && end > c.start)
            {
                candidates.push(AmbiguousCandidate {
                    start,
                    end,
                    text: word.to_string(),
                    needs_synthetic_casing: word.chars().next().is_some_and(|c| c.is_lowercase()),
                });
            }
        }

        candidates
    }
}
