use super::patterns::*;
use super::{ShadowMatch, ShadowNer};
use iw_core::traits::EnforcementAction;
use iw_core::PiiCategory;
use regex::Regex;

fn is_identity_stopword(w: &str, w_lower: &str) -> bool {
    LOWERCASE_STOPWORDS.contains(w_lower)
        || ROLE_NOUN_BLOCKLIST.contains(w)
        || TECH_AND_COMMON_STOPWORDS.contains(w)
        || matches!(
            w_lower,
            "not"
                | "no"
                | "none"
                | "nothing"
                | "nobody"
                | "someone"
                | "anyone"
                | "unknown"
                | "anonymous"
                | "is"
                | "was"
                | "were"
                | "am"
                | "be"
                | "been"
                | "being"
                | "you"
                | "she"
                | "they"
                | "them"
                | "my"
                | "your"
                | "their"
                | "this"
                | "these"
                | "those"
                | "who"
                | "which"
                | "what"
                | "where"
                | "when"
                | "why"
                | "how"
                | "so"
                | "if"
                | "then"
                | "than"
                | "because"
                | "while"
                | "live"
                | "living"
                | "work"
                | "working"
                | "need"
                | "want"
                | "calling"
                | "writing"
                | "asking"
                | "email"
                | "phone"
                | "number"
                | "και"
                | "από"
                | "απο"
                | "στο"
                | "στη"
                | "στην"
                | "στον"
                | "στα"
                | "στις"
                | "στους"
                | "με"
                | "για"
                | "που"
                | "ότι"
                | "οτι"
                | "δεν"
                | "μην"
                | "είμαι"
                | "ειμαι"
                | "έχω"
                | "εχω"
                | "μένω"
                | "μενω"
                | "θέλω"
                | "θελω"
        )
}

fn is_single_initial(token: &str) -> bool {
    let trimmed = token.trim_end_matches('.');
    trimmed.chars().count() == 1 && trimmed.chars().all(|c| c.is_alphabetic())
}

fn is_identity_particle(w_lower: &str) -> bool {
    matches!(
        w_lower,
        "da" | "de"
            | "del"
            | "della"
            | "der"
            | "den"
            | "di"
            | "du"
            | "van"
            | "von"
            | "ibn"
            | "bin"
            | "al"
            | "el"
            | "la"
    )
}

fn prune_explicit_identity_span(
    text: &str,
    mut start: usize,
    mut end: usize,
) -> Option<(usize, usize)> {
    let mut raw = &text[start..end];
    if raw.starts_with('\'') || raw.starts_with('"') {
        start += 1;
        raw = &text[start..end];
    }
    if raw.ends_with('\'') || raw.ends_with('"') {
        end -= 1;
        raw = &text[start..end];
    }
    if raw.is_empty() {
        return None;
    }

    // Collect whitespace-separated token byte ranges relative to `start`.
    let mut tokens: Vec<(usize, usize, &str)> = Vec::new();
    let mut i = 0;
    let bytes = raw.as_bytes();
    while i < bytes.len() {
        while i < bytes.len() && raw[i..].starts_with(char::is_whitespace) {
            i += raw[i..].chars().next().unwrap().len_utf8();
        }
        let tok_start = i;
        while i < bytes.len() && !raw[i..].starts_with(char::is_whitespace) {
            i += raw[i..].chars().next().unwrap().len_utf8();
        }
        if tok_start < i {
            tokens.push((tok_start, i, &raw[tok_start..i]));
        }
    }
    if tokens.is_empty() {
        return None;
    }

    let mut kept: Vec<(usize, usize, &str)> = Vec::new();
    for (idx, &(ts, te, tok)) in tokens.iter().enumerate() {
        let lower = tok.to_lowercase();
        if idx == 0 {
            if is_single_initial(tok) || is_identity_stopword(tok, &lower) {
                return None;
            }
            kept.push((ts, te, tok));
            continue;
        }
        if is_single_initial(tok) {
            // Allow middle initials like "j" / "j." only if another non-stopword token follows.
            if idx + 1 < tokens.len() {
                let next_tok = tokens[idx + 1].2;
                let next_lower = next_tok.to_lowercase();
                if !is_single_initial(next_tok) && !is_identity_stopword(next_tok, &next_lower) {
                    kept.push((ts, te, tok));
                    continue;
                }
            }
            break;
        }
        if is_identity_particle(&lower) && idx + 1 < tokens.len() {
            kept.push((ts, te, tok));
            continue;
        }
        if is_identity_stopword(tok, &lower) {
            break;
        }
        kept.push((ts, te, tok));
    }

    while let Some(&(_, _, last_tok)) = kept.last() {
        let last_lower = last_tok.to_lowercase();
        if is_single_initial(last_tok) || is_identity_particle(&last_lower) {
            kept.pop();
        } else {
            break;
        }
    }

    let (_, last_end, _) = *kept.last()?;
    let final_end = start + last_end;
    (final_end > start).then_some((start, final_end))
}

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

        // 7. Explicit Self-Introduction & Labelled Identity Cues (case-insensitive, EN + GR)
        // Ensures lowercase introductions like "my name is donald j trump" redact even when AI NER is off.
        for cap in EXPLICIT_IDENTITY_INTRO_RE.captures_iter(&clean_unicode) {
            if let Some(mat) = cap.get(1) {
                if let Some((start, end)) =
                    prune_explicit_identity_span(&clean_unicode, mat.start(), mat.end())
                {
                    if !matches
                        .iter()
                        .any(|m| !m.is_ascii && m.start <= start && m.end >= end)
                    {
                        matches.push(ShadowMatch {
                            start,
                            end,
                            label: "EXPLICIT_IDENTITY_NAME".to_string(),
                            action: EnforcementAction::Redact,
                            category: PiiCategory::IndividualName,
                            is_ascii: false,
                        });
                    }
                }
            }
        }
        for cap in EXPLICIT_IDENTITY_INTRO_RE.captures_iter(&clean_ascii) {
            if let Some(mat) = cap.get(1) {
                if let Some((start, end)) =
                    prune_explicit_identity_span(&clean_ascii, mat.start(), mat.end())
                {
                    if !matches.iter().any(|m| m.start <= start && m.end >= end) {
                        matches.push(ShadowMatch {
                            start,
                            end,
                            label: "EXPLICIT_IDENTITY_NAME".to_string(),
                            action: EnforcementAction::Redact,
                            category: PiiCategory::IndividualName,
                            is_ascii: true,
                        });
                    }
                }
            }
        }

        matches.sort_by(|a, b| {
            a.start
                .cmp(&b.start)
                .then_with(|| (b.end - b.start).cmp(&(a.end - a.start)))
        });

        matches
    }
}
