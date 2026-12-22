use aho_corasick::{AhoCorasick, MatchKind};
use criterion::{black_box, criterion_group, criterion_main, Criterion};
use regex::Regex;
use std::collections::HashMap;

fn regex_restore(response: &str, map: &HashMap<String, String>) -> String {
    if map.is_empty() {
        return response.to_string();
    }

    let mut sorted_keys: Vec<&String> = map.keys().collect();
    sorted_keys.sort_by_key(|b| std::cmp::Reverse(b.len()));

    let tokens: Vec<String> = sorted_keys.into_iter().map(|k| regex::escape(k)).collect();
    let pattern = format!("({})", tokens.join("|"));
    let re = Regex::new(&pattern).unwrap();

    let result = re.replace_all(response, |caps: &regex::Captures| {
        let token = &caps[0];
        map.get(token).cloned().unwrap_or_else(|| token.to_string())
    });

    result.into_owned()
}

fn aho_restore(response: &str, map: &HashMap<String, String>) -> String {
    if map.is_empty() {
        return response.to_string();
    }

    let keys: Vec<&String> = map.keys().collect();
    let values: Vec<&String> = map.values().collect();

    let ac = AhoCorasick::builder()
        .match_kind(MatchKind::LeftmostLongest)
        .build(&keys)
        .unwrap();

    let mut result = String::new();
    ac.replace_all_with(response, &mut result, |mat, _, dst| {
        dst.push_str(values[mat.pattern()]);
        true
    });

    result
}

fn bench_restoration(c: &mut Criterion) {
    let mut map = HashMap::new();
    for i in 0..100 {
        map.insert(format!("{{{{TOKEN_{}}}}}", i), format!("Replacement_{}", i));
    }

    let response = "This is a response with {{TOKEN_10}} and {{TOKEN_50}} and maybe a {{TOKEN_99}} here and there.";

    let mut group = c.benchmark_group("restore_prompt");
    group.bench_function("regex_approach", |b| {
        b.iter(|| regex_restore(black_box(response), black_box(&map)))
    });
    group.bench_function("aho_corasick_approach", |b| {
        b.iter(|| aho_restore(black_box(response), black_box(&map)))
    });
    group.finish();
}

criterion_group!(benches, bench_restoration);

fn replace_restore(response: &str, map: &HashMap<String, String>) -> String {
    let mut restored = response.to_string();
    let mut sorted_keys: Vec<&String> = map.keys().collect();
    sorted_keys.sort_by_key(|b| std::cmp::Reverse(b.len()));

    for token in sorted_keys {
        if let Some(original) = map.get(token) {
            restored = restored.replace(token, original);
        }
    }

    restored
}

fn bench_restoration2(c: &mut Criterion) {
    let mut map = HashMap::new();
    for i in 0..100 {
        map.insert(format!("{{{{TOKEN_{}}}}}", i), format!("Replacement_{}", i));
    }

    let response = "This is a response with {{TOKEN_10}} and {{TOKEN_50}} and maybe a {{TOKEN_99}} here and there.";

    let mut group = c.benchmark_group("restore_prompt_compare");
    group.bench_function("replace_approach", |b| {
        b.iter(|| replace_restore(black_box(response), black_box(&map)))
    });
    group.bench_function("aho_corasick_approach", |b| {
        b.iter(|| aho_restore(black_box(response), black_box(&map)))
    });
    group.finish();
}

criterion_group!(benches2, bench_restoration2);

fn replace_fast_restore(response: &str, map: &HashMap<String, String>) -> String {
    if map.is_empty() {
        return response.to_string();
    }

    let mut result =
        String::with_capacity(response.len() + map.values().map(|v| v.len()).sum::<usize>());
    let mut last_end = 0;

    // Find all occurrences of {{TOKEN_...}}
    let token_re = Regex::new(r"\{\{TOKEN_[0-9]+\}\}").unwrap();

    for mat in token_re.find_iter(response) {
        result.push_str(&response[last_end..mat.start()]);
        let token = mat.as_str();
        if let Some(replacement) = map.get(token) {
            result.push_str(replacement);
        } else {
            result.push_str(token);
        }
        last_end = mat.end();
    }

    result.push_str(&response[last_end..]);
    result
}

fn bench_restoration3(c: &mut Criterion) {
    let mut map = HashMap::new();
    for i in 0..100 {
        map.insert(format!("{{{{TOKEN_{}}}}}", i), format!("Replacement_{}", i));
    }

    let response = "This is a response with {{TOKEN_10}} and {{TOKEN_50}} and maybe a {{TOKEN_99}} here and there.";

    let mut group = c.benchmark_group("restore_prompt_compare_all");
    group.bench_function("replace_fast_approach", |b| {
        b.iter(|| replace_fast_restore(black_box(response), black_box(&map)))
    });
    group.bench_function("aho_corasick_approach", |b| {
        b.iter(|| aho_restore(black_box(response), black_box(&map)))
    });
    group.finish();
}

criterion_group!(benches3, bench_restoration3);

fn bench_sanitize_prompt(c: &mut Criterion) {
    use iw_core::traits::PiiShield;
    use iw_warden::{EnforcementAction, PiiCategory, WardenEngine};
    use secrecy::SecretVec;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let dict_rules = vec![
        (
            "DICT_SECRET".to_string(),
            "Project Helios".to_string(),
            EnforcementAction::Redact,
            PiiCategory::InternalAsset,
        ),
        (
            "DICT_CLIENT".to_string(),
            "Aegean Maritime Holdings".to_string(),
            EnforcementAction::Redact,
            PiiCategory::Other,
        ),
    ];
    let pattern_rules = vec![
        (
            "EMAIL".to_string(),
            r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}".to_string(),
            EnforcementAction::Redact,
            PiiCategory::ContactInfo,
        ),
        (
            "IBAN".to_string(),
            r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b".to_string(),
            EnforcementAction::Redact,
            PiiCategory::FinancialData,
        ),
        (
            "SSN".to_string(),
            r"\b\d{3}-\d{2}-\d{4}\b".to_string(),
            EnforcementAction::Redact,
            PiiCategory::IdentificationNumber,
        ),
    ];
    let pepper = SecretVec::new(vec![0x42u8; 32]);
    let engine = WardenEngine::new(dict_rules, pattern_rules, vec![], None, 0.85, &pepper)
        .expect("Benchmark WardenEngine initialization must succeed");

    let clean_prompt =
        "Summarize quarterly server latency metrics and explain HTTP/2 multiplexing improvements across EU edge regions.";
    let pii_prompt =
        "Please send the contract for Georgios Papadopoulos on Project Helios to georgios.p@example.com or call +30 6912345678 regarding AMKA 01019012345.";

    let mut group = c.benchmark_group("sanitize_prompt");
    group.bench_function("clean_fast_path", |b| {
        b.iter(|| {
            rt.block_on(engine.sanitize_prompt(black_box(clean_prompt), None))
                .unwrap()
        })
    });
    group.bench_function("pii_regex_and_ner", |b| {
        b.iter(|| {
            rt.block_on(engine.sanitize_prompt(black_box(pii_prompt), None))
                .unwrap()
        })
    });
    group.finish();
}

criterion_group!(benches_sanitize, bench_sanitize_prompt);
criterion_main!(benches, benches2, benches3, benches_sanitize);
