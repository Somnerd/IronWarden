use super::{guardrails::*, WardenEngine};
use crate::normalize::{Normalizer, OffsetMap};
use crate::shadow_ner::{AmbiguousCandidate, ShadowNer};
use async_trait::async_trait;
use iw_core::{
    EnforcementAction, PiiCategory, PiiShield, PotentialMiss, Redaction, ScrubbingReport,
    SessionContext, SovereignError, TokenMap,
};
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::time::Instant;

const SEMANTIC_CACHE_THRESHOLD: f64 = 0.95;

thread_local! {
    static NORMALIZATION_BUFFER: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

struct PendingAiShadow {
    unicode_start: usize,
    unicode_end: usize,
    miss: PotentialMiss,
    ascii_text: String,
    label: String,
    action: EnforcementAction,
    category: PiiCategory,
    should_force_promote: bool,
}

struct NeedAiState {
    normalized_unicode: String,
    unicode_to_original: OffsetMap,
    all_confirmed: Vec<UnifiedMatch>,
    all_potentials: Vec<UnifiedMatch>,
    pending_ai_shadows: Vec<PendingAiShadow>,
    ambiguous_candidates: Vec<AmbiguousCandidate>,
}

enum SyncPhaseOutcome {
    Complete(ScrubbingReport),
    NeedsAi(NeedAiState),
}

impl WardenEngine {
    #[allow(clippy::too_many_arguments)]
    fn finalize_scrubbing_report(
        input: &str,
        normalized: &str,
        offset_map: &OffsetMap,
        session: Option<&SessionContext>,
        start_time: Instant,
        mut all_confirmed: Vec<UnifiedMatch>,
        mut all_potentials: Vec<UnifiedMatch>,
    ) -> ScrubbingReport {
        let mut token_map = TokenMap::new();
        let mut redactions = Vec::new();
        let mut potential_misses = Vec::new();
        let mut is_blocked = false;

        // 4. Resolve Overlaps & Sort Timeline
        all_confirmed.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| b.end.cmp(&a.end)));

        // --- GLOBAL IDENTITY FIX: Aggressive confirmed+potential fusion ---
        let mut final_matches: Vec<UnifiedMatch> = Vec::new();
        for mat in all_confirmed {
            let mut merged = mat;

            // Look forward for adjacent potentials
            loop {
                let current_end = merged.end;
                if let Some(pos) = all_potentials.iter().position(|p| {
                    if p.start < current_end {
                        return false;
                    }
                    let gap = &normalized[current_end..p.start];
                    gap.trim().is_empty()
                        || gap == " bin "
                        || gap == " al "
                        || gap == " da "
                        || gap == " de "
                        || gap == " van "
                        || gap == " von "
                }) {
                    let pot = all_potentials.remove(pos);
                    let gap = &normalized[merged.end..pot.start];
                    merged.end = pot.end;
                    merged.text.push_str(gap);
                    merged.text.push_str(&pot.text);
                    merged.rule_id.push_str("+fused");
                    merged.action = combine_actions(merged.action, pot.action);
                } else {
                    break;
                }
            }

            if let Some(last) = final_matches.last_mut() {
                if merged.start >= last.end {
                    let gap = &normalized[last.end..merged.start];
                    if gap.trim().is_empty() {
                        last.end = merged.end;
                        last.text.push_str(gap);
                        last.text.push_str(&merged.text);
                        let merged_rule_str = merged.rule_id.as_str();
                        if !last.rule_id.split('+').any(|id| id == merged_rule_str) {
                            last.rule_id.push('+');
                            last.rule_id.push_str(merged_rule_str);
                        }
                        last.action = combine_actions(last.action, merged.action);
                        continue;
                    }
                } else {
                    // Overlap merge
                    let last_len = last.end - last.start;
                    let merged_len = merged.end - merged.start;

                    if merged.end > last.end {
                        let overlap_start = last.end - merged.start;
                        if overlap_start < merged.text.len() {
                            last.text.push_str(&merged.text[overlap_start..]);
                        }
                        last.end = merged.end;
                    }

                    let get_prio = |a: &EnforcementAction| -> u8 {
                        match a {
                            EnforcementAction::Block => 4,
                            EnforcementAction::Redact => 3,
                            EnforcementAction::Mask => 2,
                            EnforcementAction::AuditOnly => 1,
                        }
                    };
                    let last_prio = get_prio(&last.action);
                    let merged_prio = get_prio(&merged.action);

                    if merged_prio > last_prio
                        || (merged_prio == last_prio && merged_len > last_len)
                    {
                        last.rule_id = merged.rule_id.clone();
                        last.action = merged.action;
                    } else if merged_prio == last_prio && merged_len == last_len {
                        let merged_rule_str = merged.rule_id.as_str();
                        if !last.rule_id.split('+').any(|id| id == merged_rule_str) {
                            last.rule_id.push('+');
                            last.rule_id.push_str(merged_rule_str);
                        }
                    }

                    last.action = combine_actions(last.action, merged.action);
                    last.end = std::cmp::max(last.end, merged.end);
                    continue;
                }
            }
            final_matches.push(merged);
        }

        // Fast return if no redactions/blocks are required
        if final_matches.is_empty() {
            for mat in all_potentials {
                potential_misses.push(PotentialMiss {
                    text: mat.text,
                    offset: offset_map.get_original_offset(mat.start),
                    label: mat.rule_id,
                });
            }

            return ScrubbingReport {
                sanitized_text: input.to_string(),
                is_blocked,
                redactions,
                token_map,
                potential_misses,
                execution_time_ms: start_time.elapsed().as_millis() as u64,
            };
        }

        let mut generated_tokens: Vec<(
            usize,
            usize,
            String,
            String,
            EnforcementAction,
            PiiCategory,
            String,
        )> = Vec::new();
        let mut local_unique_tokens: HashMap<String, String> = HashMap::new();
        let mut last_pos = 0;

        for mat in &final_matches {
            if mat.start < last_pos {
                continue;
            }

            if mat.action == EnforcementAction::Block {
                is_blocked = true;
            }

            let orig_start = offset_map.get_original_offset(mat.start);
            let orig_end = offset_map.get_original_offset(mat.end);

            if mat.action == EnforcementAction::AuditOnly {
                redactions.push(Redaction {
                    rule_id: mat.rule_id.clone(),
                    action: mat.action,
                    offset: orig_start,
                    length: if orig_end >= orig_start {
                        orig_end - orig_start
                    } else {
                        mat.text.len()
                    },
                    placeholder: String::new(),
                    category: mat.category,
                });
                last_pos = mat.end;
                continue;
            }

            let token = if let Some(ctx) = session {
                let text_lower = mat.text.to_lowercase();
                let mut existing_token = None;

                let is_person_like = mat.category == PiiCategory::IndividualName
                    || mat.category == PiiCategory::HighConfidenceAi;

                if is_person_like {
                    if let Some(t) = ctx.identities.get(&text_lower) {
                        existing_token = Some(t.value().clone());
                    }

                    if existing_token.is_none() {
                        for entry in ctx.identities.iter() {
                            let known_id = entry.key();
                            if is_standalone_word(known_id, &text_lower) && text_lower.len() > 3 {
                                existing_token = Some(entry.value().clone());
                                break;
                            }
                        }
                    }

                    if existing_token.is_none() {
                        let mut upgrade_candidate = None;
                        for entry in ctx.identities.iter() {
                            let known_id = entry.key();
                            if is_standalone_word(&text_lower, known_id) && known_id.len() > 3 {
                                let token = entry.value().clone();
                                upgrade_candidate = Some((text_lower.clone(), token));
                                break;
                            }
                        }
                        if let Some((new_key, token)) = upgrade_candidate {
                            existing_token = Some(token.clone());
                            ctx.identities.insert(new_key, token);
                        }
                    }
                }

                let t = if let Some(t) = existing_token {
                    t
                } else {
                    let key = format!("{:?}:{}", mat.category, text_lower);
                    ctx.pii_to_token
                        .entry(key)
                        .or_insert_with(|| {
                            let id = ctx.next_id.fetch_add(1, Ordering::SeqCst);
                            let t = Self::generate_placeholder(mat.category, &mat.rule_id, id);
                            ctx.token_to_pii.insert(t.clone(), mat.text.clone());
                            if is_person_like {
                                ctx.identities.insert(text_lower.clone(), t.clone());
                            }
                            t
                        })
                        .value()
                        .clone()
                };

                token_map.insert(t.clone(), mat.text.clone());
                t
            } else {
                let next_id = local_unique_tokens.len() + 1;
                local_unique_tokens
                    .entry(mat.text.to_lowercase())
                    .or_insert_with(|| {
                        let t = Self::generate_placeholder(mat.category, &mat.rule_id, next_id);
                        token_map.insert(t.clone(), mat.text.clone());
                        t
                    })
                    .clone()
            };

            token_map.insert(token.clone(), mat.text.clone());
            generated_tokens.push((
                orig_start,
                orig_end,
                token,
                mat.rule_id.clone(),
                mat.action,
                mat.category,
                mat.text.clone(),
            ));
            last_pos = mat.end;
        }

        // Zero-Copy Slicing Re-hydration
        let mut exact_capacity = input.len();
        for (orig_start, orig_end, token, ..) in &generated_tokens {
            exact_capacity += token.len();
            exact_capacity -= (*orig_end).saturating_sub(*orig_start);
        }

        let mut sanitized_text = String::with_capacity(exact_capacity);
        let mut orig_last_pos = 0;
        for (orig_start, orig_end, token, rule_id, action, category, original_text) in
            generated_tokens
        {
            if orig_start > orig_last_pos {
                sanitized_text.push_str(&input[orig_last_pos..orig_start]);
            }
            sanitized_text.push_str(&token);
            orig_last_pos = orig_end;

            redactions.push(Redaction {
                rule_id,
                action,
                offset: orig_start,
                length: if orig_end >= orig_start {
                    orig_end - orig_start
                } else {
                    original_text.len()
                },
                placeholder: token,
                category,
            });
        }
        if orig_last_pos < input.len() {
            sanitized_text.push_str(&input[orig_last_pos..]);
        }

        for mat in all_potentials {
            let is_covered = redactions.iter().any(|r| {
                let orig_start = offset_map.get_original_offset(mat.start);
                orig_start >= r.offset && orig_start < (r.offset + r.length)
            });
            if !is_covered {
                potential_misses.push(PotentialMiss {
                    text: mat.text,
                    offset: offset_map.get_original_offset(mat.start),
                    label: mat.rule_id,
                });
            }
        }

        ScrubbingReport {
            sanitized_text,
            is_blocked,
            redactions,
            token_map,
            potential_misses,
            execution_time_ms: start_time.elapsed().as_millis() as u64,
        }
    }
}

#[async_trait]
impl PiiShield for WardenEngine {
    async fn sanitize_prompt(
        &self,
        input: &str,
        session: Option<&SessionContext>,
    ) -> Result<ScrubbingReport, SovereignError> {
        self.sanitize_prompt_opts(input, session, true).await
    }

    async fn sanitize_prompt_opts(
        &self,
        input: &str,
        session: Option<&SessionContext>,
        check_injection: bool,
    ) -> Result<ScrubbingReport, SovereignError> {
        // --- SECURITY FIX (Finding 4): Dual-Layer Prompt Injection Guardrails ---
        if check_injection {
            // Layer 1: Robust Heuristic Tree
            let has_match = NORMALIZATION_BUFFER.with(|buf_cell| {
                let mut buf = buf_cell.borrow_mut();
                buf.clear();
                for c in input.chars() {
                    if c.is_alphanumeric() {
                        for lowercase_c in c.to_lowercase() {
                            buf.push(lowercase_c);
                        }
                    }
                }
                let input_search = aho_corasick::Input::new(&*buf);
                INJECTION_BLOCKLIST.find(input_search).is_some()
            });

            if has_match {
                return Err(SovereignError::UnauthorizedAccess(
                    "Prompt injection attempt blocked by Layer 1 Heuristic Guardrail".into(),
                ));
            }

            // Layer 1.5: Shannon Entropy Analyzer (Base64 Smuggling Detection)
            if Self::check_shannon_entropy_smuggling(input) {
                return Err(SovereignError::UnauthorizedAccess(
                    "Prompt injection attempt blocked by Layer 1.5 Entropy Guardrail (Token Smuggling)"
                        .into(),
                ));
            }

            // Layer 2: ML Classifier Sidecar
            if check_ml_sidecar(input).await? {
                return Err(SovereignError::UnauthorizedAccess(
                    "Prompt injection attempt blocked by Layer 2 ML Guardrail".into(),
                ));
            }
        }

        let start_time = Instant::now();
        let has_ai = self.ai.is_some();

        // Execute synchronous normalization, deterministic matching, and heuristic discovery
        // inside the thread-local NORM_BUFFER borrow so clean/heuristic prompts avoid cloning all 8 buffers.
        let sync_outcome = Normalizer::with_normalized(input, |norm_res| {
            let normalized = &norm_res.normalized_unicode;
            let mut all_confirmed: Vec<UnifiedMatch> = Vec::new();
            let mut all_potentials: Vec<UnifiedMatch> = Vec::new();
            let mut pending_ai_shadows: Vec<PendingAiShadow> = Vec::new();

            // 1. Collect Dictionary Matches (on ASCII for homoglyphs)
            for mat in self
                .dictionary_automaton
                .find_overlapping_iter(&norm_res.normalized_ascii)
            {
                let before_ok = mat.start() == 0
                    || !norm_res.normalized_ascii[..mat.start()]
                        .ends_with(|c: char| c.is_alphanumeric());
                let after_ok = mat.end() == norm_res.normalized_ascii.len()
                    || !norm_res.normalized_ascii[mat.end()..]
                        .starts_with(|c: char| c.is_alphanumeric());

                if !before_ok || !after_ok {
                    continue;
                }

                let idx = mat.pattern().as_usize();
                if let (Some(id), Some(action), Some(category)) = (
                    self.rule_ids.get(idx),
                    self.rule_actions.get(idx),
                    self.rule_categories.get(idx),
                ) {
                    let orig_start = norm_res.ascii_to_original.get_original_offset(mat.start());
                    let orig_end = norm_res.ascii_to_original.get_original_offset(mat.end());

                    let unicode_start = norm_res.original_to_unicode[orig_start];
                    let unicode_end = norm_res.original_to_unicode[orig_end];

                    all_confirmed.push(UnifiedMatch {
                        start: unicode_start,
                        end: unicode_end,
                        text: normalized[unicode_start..unicode_end].to_string(),
                        rule_id: id.clone(),
                        is_confirmed: true,
                        action: *action,
                        category: *category,
                    });
                }
            }

            // 1b. Collect Dictionary Matches (on Stripped for flexible separators)
            for mat in self
                .dictionary_automaton
                .find_overlapping_iter(&norm_res.stripped)
            {
                let before_ok = mat.start() == 0
                    || !norm_res.stripped[..mat.start()].ends_with(|c: char| c.is_alphanumeric());
                let after_ok = mat.end() == norm_res.stripped.len()
                    || !norm_res.stripped[mat.end()..].starts_with(|c: char| c.is_alphanumeric());
                if !before_ok || !after_ok {
                    continue;
                }

                let idx = mat.pattern().as_usize();
                if let (Some(id), Some(action), Some(category)) = (
                    self.rule_ids.get(idx),
                    self.rule_actions.get(idx),
                    self.rule_categories.get(idx),
                ) {
                    let orig_start = norm_res
                        .stripped_to_original
                        .get_original_offset(mat.start());
                    let orig_end = if mat.end() > mat.start() {
                        let last_stripped_idx = mat.end() - 1;
                        let orig_last = norm_res
                            .stripped_to_original
                            .get_original_offset(last_stripped_idx);
                        let mut next_orig = orig_last + 1;
                        while next_orig <= input.len() && !input.is_char_boundary(next_orig) {
                            next_orig += 1;
                        }
                        next_orig
                    } else {
                        orig_start
                    };

                    let ascii_start = norm_res.original_to_ascii[orig_start];
                    let ascii_end = norm_res.original_to_ascii[orig_end];

                    let before_ok = ascii_start == 0
                        || !norm_res.normalized_ascii[..ascii_start]
                            .ends_with(|c: char| c.is_alphanumeric());
                    let after_ok = ascii_end == norm_res.normalized_ascii.len()
                        || !norm_res.normalized_ascii[ascii_end..]
                            .starts_with(|c: char| c.is_alphanumeric());
                    if !before_ok || !after_ok {
                        continue;
                    }

                    let unicode_start = norm_res.original_to_unicode[orig_start];
                    let unicode_end = norm_res.original_to_unicode[orig_end];

                    all_confirmed.push(UnifiedMatch {
                        start: unicode_start,
                        end: unicode_end,
                        text: normalized[unicode_start..unicode_end].to_string(),
                        rule_id: id.clone(),
                        is_confirmed: true,
                        action: *action,
                        category: *category,
                    });
                }
            }

            // 2. Collect Individual Regex Matches (pre-filtered via single-pass RegexSet)
            for i in self.regex_set.matches(normalized).iter() {
                let re = &self.individual_regexes[i];
                // V-12 Fix applied: 1-character advancement to prevent overlap masking
                let mut search_start = 0;
                while search_start < normalized.len() {
                    if let Some(mat) = re.find_at(normalized, search_start) {
                        let idx = self.dict_pattern_count + i;
                        let id = &self.rule_ids[idx];
                        let action = self.rule_actions[idx];
                        let category = self.rule_categories[idx];

                        all_confirmed.push(UnifiedMatch {
                            start: mat.start(),
                            end: mat.end(),
                            text: mat.as_str().to_string(),
                            rule_id: id.clone(),
                            is_confirmed: true,
                            action,
                            category,
                        });
                        if mat.start() == mat.end() {
                            if let Some(c) = normalized[search_start..].chars().next() {
                                search_start += c.len_utf8();
                            } else {
                                break;
                            }
                        } else {
                            search_start = mat.start()
                                + normalized[mat.start()..].chars().next().unwrap().len_utf8();
                        }
                    } else {
                        break;
                    }
                }
            }

            // 3. Shadow NER Pass (Dual track: ASCII for homoglyph resilience, Unicode for script awareness)
            all_confirmed.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| b.end.cmp(&a.end)));

            let shadow_matches = self
                .shadow_ner
                .analyze(&norm_res.normalized_unicode, &norm_res.normalized_ascii);

            for shadow in shadow_matches {
                let (orig_start, orig_end) = if shadow.is_ascii {
                    (
                        norm_res.ascii_to_original.get_original_offset(shadow.start),
                        norm_res.ascii_to_original.get_original_offset(shadow.end),
                    )
                } else {
                    (
                        norm_res
                            .unicode_to_original
                            .get_original_offset(shadow.start),
                        norm_res.unicode_to_original.get_original_offset(shadow.end),
                    )
                };

                let unicode_start = norm_res.original_to_unicode[orig_start];
                let unicode_end = norm_res.original_to_unicode[orig_end];

                if let Some(existing) = all_confirmed
                    .iter_mut()
                    .find(|m| unicode_start < m.end && unicode_end > m.start)
                {
                    if unicode_start < existing.start || unicode_end > existing.end {
                        existing.start = existing.start.min(unicode_start);
                        existing.end = existing.end.max(unicode_end);
                        existing.text = normalized[existing.start..existing.end].to_string();
                    }
                    existing.action = combine_actions(existing.action, shadow.action);
                    continue;
                }

                let ascii_start = norm_res.original_to_ascii[orig_start];
                let ascii_end = norm_res.original_to_ascii[orig_end];
                let ascii_text = norm_res.normalized_ascii[ascii_start..ascii_end].to_string();

                let miss = PotentialMiss {
                    text: normalized[unicode_start..unicode_end].to_string(),
                    offset: orig_start,
                    label: shadow.label.clone(),
                };

                // --- WP #77: SEMANTIC CACHE CHECK (0.1ms bypass) ---
                let mut cache_hit = None;
                if let Some(ctx) = session {
                    let cache_key = ascii_text.to_lowercase();
                    if let Some((label, score)) = ctx.semantic_cache.get(&cache_key) {
                        if score >= SEMANTIC_CACHE_THRESHOLD {
                            cache_hit = Some((label.clone(), score));
                        }
                    }
                }

                if let Some((label, _score)) = cache_hit {
                    all_confirmed.push(UnifiedMatch {
                        start: unicode_start,
                        end: unicode_end,
                        text: miss.text,
                        rule_id: format!("ai_cache_{}", label),
                        is_confirmed: true,
                        action: shadow.action,
                        category: PiiCategory::HighConfidenceAi,
                    });
                    continue;
                }

                if shadow.action == EnforcementAction::AuditOnly {
                    all_confirmed.push(UnifiedMatch {
                        start: unicode_start,
                        end: unicode_end,
                        text: miss.text,
                        rule_id: shadow.label,
                        is_confirmed: true,
                        action: shadow.action,
                        category: shadow.category,
                    });
                    continue;
                }

                let should_force_promote = shadow.category == PiiCategory::IndividualName;
                if has_ai {
                    pending_ai_shadows.push(PendingAiShadow {
                        unicode_start,
                        unicode_end,
                        miss,
                        ascii_text,
                        label: shadow.label,
                        action: shadow.action,
                        category: shadow.category,
                        should_force_promote,
                    });
                } else if should_force_promote {
                    all_confirmed.push(UnifiedMatch {
                        start: unicode_start,
                        end: unicode_end,
                        text: miss.text,
                        rule_id: format!("heuristic_promotion_{}", shadow.label),
                        is_confirmed: true,
                        action: shadow.action,
                        category: PiiCategory::IndividualName,
                    });
                } else {
                    all_potentials.push(UnifiedMatch {
                        start: unicode_start,
                        end: unicode_end,
                        text: miss.text,
                        rule_id: shadow.label,
                        is_confirmed: false,
                        action: shadow.action,
                        category: shadow.category,
                    });
                }
            }

            if !has_ai {
                return SyncPhaseOutcome::Complete(Self::finalize_scrubbing_report(
                    input,
                    normalized,
                    &norm_res.unicode_to_original,
                    session,
                    start_time,
                    all_confirmed,
                    all_potentials,
                ));
            }

            let ambiguous_candidates = if pending_ai_shadows.is_empty() {
                let confirmed_spans: Vec<(usize, usize)> =
                    all_confirmed.iter().map(|m| (m.start, m.end)).collect();
                self.shadow_ner
                    .find_ambiguous_tokens(normalized, &confirmed_spans)
            } else {
                Vec::new()
            };

            if pending_ai_shadows.is_empty() && ambiguous_candidates.is_empty() {
                return SyncPhaseOutcome::Complete(Self::finalize_scrubbing_report(
                    input,
                    normalized,
                    &norm_res.unicode_to_original,
                    session,
                    start_time,
                    all_confirmed,
                    all_potentials,
                ));
            }

            SyncPhaseOutcome::NeedsAi(NeedAiState {
                normalized_unicode: norm_res.normalized_unicode.clone(),
                unicode_to_original: norm_res.unicode_to_original.clone(),
                all_confirmed,
                all_potentials,
                pending_ai_shadows,
                ambiguous_candidates,
            })
        });

        let mut state = match sync_outcome {
            SyncPhaseOutcome::Complete(report) => return Ok(report),
            SyncPhaseOutcome::NeedsAi(s) => s,
        };

        let pool = self
            .ai
            .as_ref()
            .expect("NeedsAi requires an initialized HybridNerPool");
        let normalized = &state.normalized_unicode;

        // Async Track A ONNX validation for pending shadows
        let had_pending_shadows = !state.pending_ai_shadows.is_empty();
        for pending in state.pending_ai_shadows {
            let ai_instance_opt = pool.get().await;
            if let Some(ai_instance) = ai_instance_opt {
                if let Some(ai_entity) =
                    ai_instance.validate_miss(&pending.miss, normalized, session)
                {
                    if ai_entity.score >= self.confidence_threshold || pending.should_force_promote
                    {
                        if let Some(ctx) = session {
                            if ai_entity.score >= SEMANTIC_CACHE_THRESHOLD {
                                ctx.semantic_cache.insert(
                                    pending.ascii_text.to_lowercase(),
                                    (ai_entity.label.clone(), ai_entity.score),
                                );
                            }
                        }
                        state.all_confirmed.push(UnifiedMatch {
                            start: pending.unicode_start,
                            end: pending.unicode_end,
                            text: pending.miss.text,
                            rule_id: format!("ai_hybrid_{}", pending.label),
                            is_confirmed: true,
                            action: pending.action,
                            category: PiiCategory::HighConfidenceAi,
                        });
                    } else {
                        state.all_potentials.push(UnifiedMatch {
                            start: pending.unicode_start,
                            end: pending.unicode_end,
                            text: pending.miss.text,
                            rule_id: pending.label,
                            is_confirmed: false,
                            action: pending.action,
                            category: pending.category,
                        });
                    }
                } else if pending.should_force_promote {
                    state.all_confirmed.push(UnifiedMatch {
                        start: pending.unicode_start,
                        end: pending.unicode_end,
                        text: pending.miss.text,
                        rule_id: format!("heuristic_promotion_{}", pending.label),
                        is_confirmed: true,
                        action: pending.action,
                        category: PiiCategory::IndividualName,
                    });
                } else {
                    state.all_potentials.push(UnifiedMatch {
                        start: pending.unicode_start,
                        end: pending.unicode_end,
                        text: pending.miss.text,
                        rule_id: pending.label,
                        is_confirmed: false,
                        action: pending.action,
                        category: pending.category,
                    });
                }
                pool.release(ai_instance);
            } else if pending.should_force_promote {
                state.all_confirmed.push(UnifiedMatch {
                    start: pending.unicode_start,
                    end: pending.unicode_end,
                    text: pending.miss.text,
                    rule_id: format!("pool_timeout_promotion_{}", pending.label),
                    is_confirmed: true,
                    action: pending.action,
                    category: PiiCategory::IndividualName,
                });
            }
        }

        // 3.5. Tier 2 Track B: Ambiguous Candidate Window-Batched ONNX Disambiguation
        let ambiguous_candidates = if had_pending_shadows {
            let confirmed_spans: Vec<(usize, usize)> = state
                .all_confirmed
                .iter()
                .map(|m| (m.start, m.end))
                .collect();
            self.shadow_ner
                .find_ambiguous_tokens(normalized, &confirmed_spans)
        } else {
            state.ambiguous_candidates
        };

        if !ambiguous_candidates.is_empty() {
            let text_bytes = normalized.as_bytes();
            let text_len = normalized.len();
            let mut windows: Vec<(usize, usize)> = Vec::new();

            for cand in &ambiguous_candidates {
                if text_len <= 512 {
                    if windows.is_empty() {
                        windows.push((0, text_len));
                    }
                } else {
                    let mut w_start = text_bytes[..cand.start]
                        .iter()
                        .rposition(|&b| b == b'.' || b == b'!' || b == b'?' || b == b'\n')
                        .map(|pos| pos + 1)
                        .unwrap_or(0);

                    let mut w_end = text_bytes[cand.end..]
                        .iter()
                        .position(|&b| b == b'.' || b == b'!' || b == b'?' || b == b'\n')
                        .map(|pos| cand.end + pos + 1)
                        .unwrap_or(text_len);

                    while w_start < text_len && !normalized.is_char_boundary(w_start) {
                        w_start += 1;
                    }
                    while w_end > 0 && !normalized.is_char_boundary(w_end) {
                        w_end -= 1;
                    }
                    if w_start < w_end {
                        let mut merged = false;
                        for w in &mut windows {
                            if w_start <= w.1 && w_end >= w.0 {
                                w.0 = w.0.min(w_start);
                                w.1 = w.1.max(w_end);
                                merged = true;
                                break;
                            }
                        }
                        if !merged {
                            windows.push((w_start, w_end));
                        }
                    }
                }
            }

            if let Some(ai_instance) = pool.get().await {
                for (w_start, w_end) in windows {
                    let original_window_text = &normalized[w_start..w_end];
                    let cands_requiring_casing: Vec<&AmbiguousCandidate> = ambiguous_candidates
                        .iter()
                        .filter(|c| {
                            c.start >= w_start && c.end <= w_end && c.needs_synthetic_casing
                        })
                        .collect();

                    let synthetic_window_text = {
                        let mut buf = original_window_text.as_bytes().to_vec();

                        for b in buf.iter_mut() {
                            if *b == b'[' || *b == b'<' {
                                *b = b'(';
                            } else if *b == b']' || *b == b'>' {
                                *b = b')';
                            } else if *b == b'_' {
                                *b = b' ';
                            }
                        }

                        for cand in &cands_requiring_casing {
                            let rel_start = cand.start - w_start;
                            let rel_end = cand.end - w_start;
                            if rel_end <= buf.len()
                                && original_window_text.is_char_boundary(rel_start)
                                && original_window_text.is_char_boundary(rel_end)
                            {
                                if rel_start >= 4 {
                                    let prefix_bytes = &buf[..rel_start];
                                    if prefix_bytes.ends_with(b"dr. ")
                                        || prefix_bytes.ends_with(b"mr. ")
                                        || prefix_bytes.ends_with(b"ms. ")
                                    {
                                        let honorific_pos = rel_start - 4;
                                        buf[honorific_pos] =
                                            buf[honorific_pos].to_ascii_uppercase();
                                    } else if rel_start >= 5 && prefix_bytes.ends_with(b"mrs. ") {
                                        let honorific_pos = rel_start - 5;
                                        buf[honorific_pos] =
                                            buf[honorific_pos].to_ascii_uppercase();
                                    }
                                }

                                let cand_slice = &original_window_text[rel_start..rel_end];
                                let mut at_word_boundary = true;
                                for (char_offset, ch) in cand_slice.char_indices() {
                                    if ch == ' ' || ch == '-' || ch == '\'' {
                                        at_word_boundary = true;
                                    } else if at_word_boundary {
                                        if let Some(upper_ch) = ch.to_uppercase().next() {
                                            if upper_ch.len_utf8() == ch.len_utf8() {
                                                let byte_pos = rel_start + char_offset;
                                                upper_ch.encode_utf8(
                                                    &mut buf[byte_pos..byte_pos + ch.len_utf8()],
                                                );
                                            }
                                        }
                                        at_word_boundary = false;
                                    }
                                }
                            }
                        }
                        String::from_utf8(buf).unwrap_or_else(|_| original_window_text.to_string())
                    };

                    let entities = ai_instance.analyze(&synthetic_window_text);

                    for entity in entities {
                        let global_start = w_start + entity.start;
                        let global_end = w_start + entity.end;

                        if global_start < global_end && global_end <= text_len {
                            if let Some(cand) = ambiguous_candidates
                                .iter()
                                .find(|c| global_start < c.end && global_end > c.start)
                            {
                                let min_thresh = if cand.needs_synthetic_casing {
                                    self.confidence_threshold.min(0.65)
                                } else {
                                    self.confidence_threshold.min(0.70)
                                };

                                let is_valid =
                                    ShadowNer::is_valid_name_span(normalized, cand.start, cand.end)
                                        && ShadowNer::is_valid_name_span(
                                            normalized,
                                            global_start,
                                            global_end,
                                        );

                                let is_agentive_or_starter = self
                                    .shadow_ner
                                    .is_at_sentence_start(normalized, cand.start)
                                    || {
                                        let prefix =
                                            normalized[..cand.start].trim_end_matches(|c: char| {
                                                c == '<'
                                                    || c == '['
                                                    || c == '('
                                                    || c == ' '
                                                    || c == ':'
                                            });
                                        prefix.ends_with("by")
                                            || prefix.ends_with("from")
                                            || prefix.ends_with("for")
                                    };

                                let label_matches = if entity.label.ends_with("PER") {
                                    is_valid
                                } else if entity.label.ends_with("ORG") {
                                    is_valid
                                        && (cand.needs_synthetic_casing || is_agentive_or_starter)
                                } else {
                                    false
                                };

                                if entity.score >= min_thresh && label_matches {
                                    let match_start = global_start.min(cand.start);
                                    let match_end = global_end.max(cand.end);

                                    let already_covered = state
                                        .all_confirmed
                                        .iter()
                                        .any(|m| match_start < m.end && match_end > m.start);

                                    if !already_covered {
                                        if let Some(ctx) = session {
                                            if entity.score >= SEMANTIC_CACHE_THRESHOLD {
                                                ctx.semantic_cache.insert(
                                                    cand.text.to_lowercase(),
                                                    (entity.label.clone(), entity.score),
                                                );
                                            }
                                        }

                                        state.all_confirmed.push(UnifiedMatch {
                                            start: match_start,
                                            end: match_end,
                                            text: normalized[match_start..match_end].to_string(),
                                            rule_id: format!("ai_hybrid_{}", entity.label),
                                            is_confirmed: true,
                                            action: EnforcementAction::Redact,
                                            category: PiiCategory::HighConfidenceAi,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }

                // Targeted validation for remaining unconfirmed ambiguous candidates (roster lists & agentive delimiters)
                for cand in &ambiguous_candidates {
                    let already_covered = state
                        .all_confirmed
                        .iter()
                        .any(|m| cand.start < m.end && cand.end > m.start);
                    if !already_covered {
                        if !ShadowNer::is_valid_name_span(normalized, cand.start, cand.end) {
                            continue;
                        }

                        let is_in_list = state.all_confirmed.iter().any(|m| {
                            if m.end <= cand.start {
                                let gap = &normalized[m.end..cand.start];
                                gap == ", " || gap == ", and " || gap == " and " || gap == " & "
                            } else if cand.end <= m.start {
                                let gap = &normalized[cand.end..m.start];
                                gap == ", " || gap == ", and " || gap == " and " || gap == " & "
                            } else {
                                false
                            }
                        });

                        let last_word = normalized[..cand.start]
                            .split(|c: char| {
                                c.is_whitespace()
                                    || c == '<'
                                    || c == '['
                                    || c == '('
                                    || c == ':'
                                    || c == '"'
                                    || c == '\''
                                    || c == '*'
                                    || c == '`'
                                    || c == '.'
                                    || c == ','
                                    || c == '>'
                                    || c == ']'
                                    || c == ')'
                            })
                            .rfind(|s| !s.is_empty())
                            .unwrap_or("")
                            .to_lowercase();

                        let is_agentive = matches!(
                            last_word.as_str(),
                            "by" | "from"
                                | "for"
                                | "to"
                                | "user"
                                | "attendees"
                                | "assigned"
                                | "lead"
                                | "patient"
                                | "per"
                                | "dr"
                                | "mr"
                                | "mrs"
                                | "ms"
                                | "ask"
                                | "ping"
                                | "contact"
                                | "email"
                                | "dm"
                                | "cc"
                                | "attn"
                        ) || cand.needs_synthetic_casing;

                        if is_in_list || is_agentive {
                            let capitalized_cand = {
                                let mut chars = cand.text.chars();
                                match chars.next() {
                                    None => String::new(),
                                    Some(first) => {
                                        first.to_uppercase().collect::<String>() + chars.as_str()
                                    }
                                }
                            };
                            let probe_john = format!("John {}", capitalized_cand);
                            let probe_doc = format!("Doctor {}", capitalized_cand);
                            let matched = {
                                let p1 = ai_instance.analyze(&probe_john);
                                let m1 = p1.iter().any(|pe| {
                                    pe.score >= self.confidence_threshold.min(0.70)
                                        && (pe.label.ends_with("PER") || pe.label.ends_with("ORG"))
                                });
                                if m1 {
                                    true
                                } else {
                                    let p2 = ai_instance.analyze(&probe_doc);
                                    p2.iter().any(|pe| {
                                        pe.score >= self.confidence_threshold.min(0.70)
                                            && (pe.label.ends_with("PER")
                                                || pe.label.ends_with("ORG"))
                                    })
                                }
                            };

                            if matched {
                                state.all_confirmed.push(UnifiedMatch {
                                    start: cand.start,
                                    end: cand.end,
                                    text: normalized[cand.start..cand.end].to_string(),
                                    rule_id: "ai_hybrid_roster_B-PER".to_string(),
                                    is_confirmed: true,
                                    action: EnforcementAction::Redact,
                                    category: PiiCategory::HighConfidenceAi,
                                });
                            }
                        }
                    }
                }

                pool.release(ai_instance);
            }
        }

        Ok(Self::finalize_scrubbing_report(
            input,
            normalized,
            &state.unicode_to_original,
            session,
            start_time,
            state.all_confirmed,
            state.all_potentials,
        ))
    }

    fn restore_prompt(&self, response: &str, map: &TokenMap) -> Result<String, SovereignError> {
        if map.is_empty() {
            return Ok(response.to_string());
        }

        let mut keys = Vec::with_capacity(map.len());
        let mut values = Vec::with_capacity(map.len());
        for (k, v) in map {
            keys.push(k);
            values.push(v);
        }

        let ac = aho_corasick::AhoCorasick::builder()
            .match_kind(aho_corasick::MatchKind::LeftmostLongest)
            .build(&keys)
            .map_err(|e| SovereignError::InternalError(e.to_string()))?;

        let result = ac.replace_all(response, &values);

        Ok(result)
    }
}
