use std::collections::BTreeMap;

use features::{FeatureConfig, FeatureError, compute, compute_for_matching, normalized_hash};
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
fn matching_features_preserve_cross_batch_symbols_and_whole_program_graph() {
    let scratch = tempfile::tempdir().unwrap();
    let path = scratch.path().join("sharded.plx");
    let connection = Connection::open(&path).unwrap();
    connection.execute_batch(SCHEMA).unwrap();
    connection.execute_batch(FIXTURE).unwrap();
    connection
        .execute_batch(
            "WITH RECURSIVE ids(id) AS (
                VALUES(4) UNION ALL SELECT id + 1 FROM ids WHERE id < 520
             )
             INSERT INTO function
             SELECT id, id * 16 + 32, 'named_' || id, 'dwarf', NULL, 1, 1, 1, 0 FROM ids;
             INSERT INTO function_chunk SELECT id, entry_rva, entry_rva + 1 FROM function WHERE id >= 4;
             INSERT INTO block
             SELECT id + 1, id, entry_rva, entry_rva + 1, 1, 3 FROM function WHERE id >= 4;
             INSERT INTO insn
             SELECT id, 0, start_rva, X'c3', 'ret', '', 'ret' FROM block WHERE function_id >= 4;
             UPDATE program SET file_size = 8353, symbol_source = 'dwarf';
             UPDATE call SET callee_id = 520 WHERE caller_id = 3;
             UPDATE insn SET bytes = X'e88b200000', operands = '0x4020a0', norm = 'call fn:520'
             WHERE block_id = 3;",
        )
        .unwrap();
    drop(connection);

    let plx = Plx::open(&path).unwrap();
    let cfg = FeatureConfig::default();
    let mut full = compute(&plx, &cfg).unwrap();
    assert_eq!(full.functions.len(), 520);
    let caller = &full.functions[&FuncId(3)];
    assert_eq!(
        caller.instructions.normalized_hash,
        normalized_hash(
            &["call fn:520", "ret"],
            &BTreeMap::from([(520, "named_520".to_owned())])
        ),
    );
    assert_eq!(caller.blocks.len(), 2);
    assert!(full.call_graph_md_index > 0.0);
    for function in full.functions.values_mut() {
        function.blocks.clear();
    }
    for threads in [1, 3] {
        let lean = ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap()
            .install(|| compute_for_matching(&Plx::open(&path).unwrap(), &cfg).unwrap());
        assert_eq!(lean, full);
    }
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
