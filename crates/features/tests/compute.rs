use std::collections::BTreeMap;

use features::{FeatureConfig, FeatureError, compute, normalized_hash};
use plx::{FuncId, Plx};
use rayon::ThreadPoolBuilder;
use rusqlite::Connection;
use xxhash_rust::xxh3::xxh3_64;

const SCHEMA: &str = include_str!("../../../schemas/plx-v1.sql");
const FIXTURE: &str = include_str!("../../../testdata/fixtures/plx/minimal.sql");

#[test]
fn computes_ordered_features_from_a_plx_snapshot() {
    let scratch = tempfile::tempdir().unwrap();
    let path = scratch.path().join("minimal.plx");
    let connection = Connection::open(&path).unwrap();
    connection.execute_batch(SCHEMA).unwrap();
    connection.execute_batch(FIXTURE).unwrap();
    connection
        .execute("INSERT INTO ref VALUES (2, 2, 4, 'const', '0x1')", [])
        .unwrap();
    drop(connection);

    let cfg = FeatureConfig {
        ngram_size: 2,
        minhash_size: 8,
        ..FeatureConfig::default()
    };
    let run = |threads| {
        ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap()
            .install(|| compute(&Plx::open(&path).unwrap(), &cfg).unwrap())
    };
    let features = run(1);
    assert_eq!(features, run(3));
    assert_eq!(
        features.functions.keys().copied().collect::<Vec<_>>(),
        [FuncId(1), FuncId(2), FuncId(3)]
    );

    let zero = &features.functions[&FuncId(1)];
    assert_eq!(
        zero.instructions.mnemonic_ngrams,
        BTreeMap::from([(vec!["xor".to_owned(), "ret".to_owned()], 1)])
    );
    let one = &features.functions[&FuncId(2)];
    assert_eq!(one.references.constants.len(), 1);
    assert!(one.references.constants.contains("0x1"));

    let caller = &features.functions[&FuncId(3)];
    assert_eq!(caller.blocks.keys().copied().collect::<Vec<_>>(), [3, 4]);
    assert_eq!(
        caller.instructions.byte_hash,
        xxh3_64(&[0xe8, 0xef, 0xff, 0xff, 0xff, 0xc3])
    );
    assert_eq!(
        caller.instructions.normalized_hash,
        normalized_hash(&["call fn:2", "ret"], &BTreeMap::new())
    );
    assert!(caller.instructions.mnemonic_ngrams.is_empty());
    assert_eq!((caller.graph.blocks, caller.graph.edges), (2, 1));
    assert_eq!(caller.minhash.len(), 8);
    assert!(features.call_graph_md_index.is_finite());
    assert!(features.call_graph_md_index > 0.0);
}

#[test]
fn rejects_zero_ngram_and_signature_sizes() {
    let scratch = tempfile::tempdir().unwrap();
    let path = scratch.path().join("minimal.plx");
    let connection = Connection::open(&path).unwrap();
    connection.execute_batch(SCHEMA).unwrap();
    drop(connection);
    let plx = Plx::open(&path).unwrap();

    let mut cfg = FeatureConfig {
        ngram_size: 0,
        ..FeatureConfig::default()
    };
    assert!(matches!(
        compute(&plx, &cfg),
        Err(FeatureError::InvalidConfig("n-gram size"))
    ));
    cfg.ngram_size = 3;
    cfg.minhash_size = 0;
    assert!(matches!(
        compute(&plx, &cfg),
        Err(FeatureError::InvalidConfig("MinHash size"))
    ));
}
