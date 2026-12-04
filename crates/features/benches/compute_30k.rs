use std::{
    hint::black_box,
    time::{Duration, Instant},
};

use criterion::{Criterion, SamplingMode};
use features::{FeatureConfig, compute};
use plx::Plx;

#[path = "../../plx/benches/support/synthetic_30k.rs"]
mod synthetic_30k;

use synthetic_30k::{FUNCTION_COUNT, generate};

const COMPUTE_BUDGET: Duration = Duration::from_secs(20);

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut criterion = Criterion::default().configure_from_args();
    let scratch = tempfile::tempdir()?;
    let path = scratch.path().join("compute-30k.plx");
    generate(&path)?;
    let plx = Plx::open(&path)?;
    let config = FeatureConfig::default();

    let start = Instant::now();
    let features = compute(&plx, &config)?;
    let elapsed = start.elapsed();
    assert_eq!(features.functions.len(), FUNCTION_COUNT);
    println!(
        "Computed features for {FUNCTION_COUNT} functions in {:.3} s ({} Rayon threads)",
        elapsed.as_secs_f64(),
        rayon::current_num_threads()
    );
    assert!(
        elapsed <= COMPUTE_BUDGET,
        "Feature computation budget exceeded: {elapsed:?}"
    );
    drop(black_box(features));

    let mut group = criterion.benchmark_group("features");
    group
        .sampling_mode(SamplingMode::Flat)
        .sample_size(10)
        .measurement_time(Duration::from_secs(10));
    group.bench_function("compute_30k", |bencher| {
        bencher.iter(|| {
            let features = compute(black_box(&plx), black_box(&config)).unwrap();
            assert_eq!(features.functions.len(), FUNCTION_COUNT);
            black_box(features)
        });
    });
    group.finish();
    criterion.final_summary();
    Ok(())
}
