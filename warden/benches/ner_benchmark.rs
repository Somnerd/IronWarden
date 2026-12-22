use criterion::{black_box, criterion_group, criterion_main, Criterion};
use iw_warden::shadow_ner::ShadowNer;

fn criterion_benchmark(c: &mut Criterion) {
    let ner = ShadowNer::new(vec![]);
    let text = "This is a test of the analyze function with multiple names like Juan Pablo Garcia de la Cruz and Mohammad bin Rashid. And Georgios Papadopoulos is here too.";

    c.bench_function("shadow_ner_analyze", |b| {
        b.iter(|| ner.analyze(black_box(text), black_box(text)))
    });

    let paragraph = "In Athens yesterday, Dr. Georgios Papadopoulos and Maria Nikolaou met outside Syntagma Square near the Ministry regarding policy compliance, while Nikos Vrettos reviewed the Athens regional schedule.\n";
    let large_doc = paragraph.repeat(110); // ~20 KB realistic document
    c.bench_function("shadow_ner_is_valid_name_span_large_doc", |b| {
        b.iter(|| ner.analyze(black_box(&large_doc), black_box(&large_doc)))
    });
}

criterion_group!(benches, criterion_benchmark);
criterion_main!(benches);
