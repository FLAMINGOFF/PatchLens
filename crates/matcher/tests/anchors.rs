use std::path::Path;

use features::{FeatureConfig, ReferenceFeatures, compute};
use matcher::{Anchor, Evidence, Side, Stage, match_anchors};
use plx::{FuncId, Plx};
use rusqlite::{Connection, params};

const SCHEMA: &str = include_str!("../../../schemas/plx-v1.sql");

#[derive(Clone, Copy)]
struct FixtureFunction<'a> {
    name: Option<&'a str>,
    name_source: &'a str,
    bytes: &'a [u8],
    norm: &'a str,
    references: &'a [(&'a str, &'a str)],
}

fn function<'a>(bytes: &'a [u8], norm: &'a str) -> FixtureFunction<'a> {
    FixtureFunction {
        name: None,
        name_source: "inferred",
        bytes,
        norm,
        references: &[],
    }
}

fn write_fixture(path: &Path, functions: &[FixtureFunction<'_>]) -> Plx {
    let mut connection = Connection::open(path).unwrap();
    connection
        .pragma_update(None, "foreign_keys", true)
        .unwrap();
    connection.execute_batch(SCHEMA).unwrap();
    let transaction = connection.transaction().unwrap();
    transaction
        .execute(
            "INSERT INTO program (sha256, file_name, file_size, format, arch, bits, endian,
                                  image_base, symbol_source)
             VALUES (?1, 'fixture.bin', ?2, 'raw', 'x86_64', 64, 'le', 0, 'none')",
            params!["0".repeat(64), functions.len() as i64 * 16],
        )
        .unwrap();
    for (offset, function) in functions.iter().enumerate() {
        let id = offset as i64 + 1;
        let rva = offset as i64 * 16;
        let size = function.bytes.len() as i64;
        let end = rva + size;
        let (mnemonic, operands) = function.norm.split_once(' ').unwrap_or((function.norm, ""));
        transaction
            .execute(
                "INSERT INTO function (id, entry_rva, name, name_source, size, n_blocks, n_insns)
                 VALUES (?1, ?2, ?3, ?4, ?5, 1, 1)",
                params![id, rva, function.name, function.name_source, size],
            )
            .unwrap();
        transaction
            .execute(
                "INSERT INTO function_chunk VALUES (?1, ?2, ?3)",
                params![id, rva, end],
            )
            .unwrap();
        transaction
            .execute(
                "INSERT INTO block VALUES (?1, ?1, ?2, ?3, 1, 3)",
                params![id, rva, end],
            )
            .unwrap();
        transaction
            .execute(
                "INSERT INTO insn VALUES (?1, 0, ?2, ?3, ?4, ?5, ?6)",
                params![id, rva, function.bytes, mnemonic, operands, function.norm],
            )
            .unwrap();
        for (kind, value) in function.references {
            transaction
                .execute(
                    "INSERT INTO ref VALUES (?1, ?1, ?2, ?3, ?4)",
                    params![id, rva, kind, value],
                )
                .unwrap();
        }
    }
    transaction.commit().unwrap();
    drop(connection);

    let plx = Plx::open(path).unwrap();
    let issues = plx.validate();
    assert!(issues.is_empty(), "{issues:?}");
    plx
}

fn match_pair(old: &Plx, new: &Plx) -> (Vec<Anchor>, features::FeatureSet) {
    let cfg = FeatureConfig::default();
    let old_features = compute(old, &cfg).unwrap();
    let new_features = compute(new, &cfg).unwrap();
    let anchors = match_anchors(
        Side {
            plx: old,
            features: &old_features,
        },
        Side {
            plx: new,
            features: &new_features,
        },
    )
    .unwrap();
    (anchors, old_features)
}

#[test]
fn records_the_first_matching_stage_and_its_evidence() {
    let scratch = tempfile::tempdir().unwrap();
    let stable_refs = [("string", "fixture color value"), ("import", "demo!paint")];
    let named_int = FixtureFunction {
        name: Some("_ZN4demo5startEi.isra.4"),
        name_source: "dwarf",
        references: &[("string", "named fixture"), ("import", "demo!open")],
        ..function(&[0x50], "push rax")
    };
    let named_double = FixtureFunction {
        name: Some("_ZN4demo5startEd"),
        name_source: "dwarf",
        ..function(&[0x21, 0xca], "and edx ecx")
    };
    let same_bytes = FixtureFunction {
        name: Some("guessed_color"),
        references: &[("import", "demo!next")],
        ..function(&[0xe8, 0, 0, 0, 0], "call imp:demo!next")
    };
    let old = write_fixture(
        &scratch.path().join("old.plx"),
        &[
            named_int,
            same_bytes,
            function(&[0x31, 0xc0], "xor eax eax"),
            FixtureFunction {
                name: Some("guessed_number"),
                references: &stable_refs,
                ..function(&[0x8d, 0x04, 0x37], "lea eax rdi rsi")
            },
            named_double,
        ],
    );
    let new = write_fixture(
        &scratch.path().join("new.plx"),
        &[
            function(&[0x40, 0x31, 0xc0], "xor eax eax"),
            FixtureFunction {
                name: Some("guessed_color"),
                references: &stable_refs,
                ..function(&[0x01, 0xf8], "add eax edi")
            },
            FixtureFunction {
                name: Some("_ZN4demo5startEi.constprop.8"),
                ..named_int
            },
            FixtureFunction {
                name: named_double.name,
                name_source: "dwarf",
                ..function(&[0x09, 0xca], "or edx ecx")
            },
            FixtureFunction {
                name: Some("guessed_number"),
                ..same_bytes
            },
        ],
    );

    let (anchors, features) = match_pair(&old, &new);
    assert_eq!(
        anchors
            .iter()
            .map(|a| (a.old.0, a.new.0, a.stage))
            .collect::<Vec<_>>(),
        [
            (1, 3, Stage::AnchorName),
            (2, 5, Stage::AnchorHash),
            (3, 1, Stage::AnchorHash),
            (4, 2, Stage::AnchorRef),
            (5, 4, Stage::AnchorName),
        ]
    );
    assert_eq!(
        anchors[0].evidence,
        [Evidence::Name("demo::start(int)".into())]
    );

    let byte_features = &features.functions[&FuncId(2)].instructions;
    assert_eq!(
        anchors[1].evidence,
        [
            Evidence::ByteHash(byte_features.byte_hash),
            Evidence::NormalizedHash(byte_features.normalized_hash.clone()),
        ]
    );
    assert_eq!(
        anchors[2].evidence,
        [Evidence::NormalizedHash(
            features.functions[&FuncId(3)]
                .instructions
                .normalized_hash
                .clone()
        )]
    );

    assert_eq!(
        anchors[3].evidence,
        [Evidence::UniqueReferences(ReferenceFeatures {
            strings: ["fixture color value".to_owned()].into(),
            constants: Default::default(),
            imports: ["demo!paint".to_owned()].into(),
        })]
    );

    assert_eq!(
        anchors[4].evidence,
        [Evidence::Name("demo::start(double)".into())]
    );
}

#[test]
fn preserves_ambiguity_after_consuming_a_name_anchor() {
    let scratch = tempfile::tempdir().unwrap();
    let duplicate_fingerprint = FixtureFunction {
        name: Some("same_guess"),
        references: &[("string", "duplicate fixture"), ("import", "demo!read")],
        ..function(&[0x90], "nop")
    };
    let pinned = FixtureFunction {
        name: Some("known_symbol"),
        name_source: "pdb",
        ..duplicate_fingerprint
    };
    let duplicate_name = FixtureFunction {
        name: Some("two_definitions"),
        name_source: "pdb",
        ..function(&[0xff, 0xc0], "inc eax")
    };
    let old = write_fixture(
        &scratch.path().join("old.plx"),
        &[
            pinned,
            duplicate_fingerprint,
            duplicate_name,
            FixtureFunction {
                bytes: &[0xff, 0xc3],
                norm: "inc ebx",
                ..duplicate_name
            },
        ],
    );
    let new = write_fixture(
        &scratch.path().join("new.plx"),
        &[
            duplicate_fingerprint,
            pinned,
            FixtureFunction {
                bytes: &[0xff, 0xc1],
                norm: "inc ecx",
                ..duplicate_name
            },
        ],
    );

    let (anchors, _) = match_pair(&old, &new);
    assert_eq!(anchors.len(), 1, "{anchors:?}");
    let anchor = &anchors[0];
    assert_eq!(
        (anchor.old, anchor.new, anchor.stage),
        (FuncId(1), FuncId(2), Stage::AnchorName)
    );
    assert_eq!(anchor.evidence, [Evidence::Name("known_symbol".into())]);
}

#[test]
fn conflicting_exact_hashes_cannot_be_decided_by_reference_evidence() {
    let scratch = tempfile::tempdir().unwrap();
    let old_call = FixtureFunction {
        references: &[("import", "demo!left")],
        ..function(&[0xe8, 0, 0, 0, 0], "call imp:demo!left")
    };
    let old = write_fixture(&scratch.path().join("old.plx"), &[old_call]);
    let new = write_fixture(
        &scratch.path().join("new.plx"),
        &[
            FixtureFunction {
                norm: "call imp:demo!right",
                references: &[("import", "demo!right")],
                ..old_call
            },
            FixtureFunction {
                bytes: &[0xe8, 0x10, 0, 0, 0],
                ..old_call
            },
        ],
    );

    // The unchanged bytes point to function 1, while normalization and
    // references both point to function 2. Neither pair is an exact anchor.
    let (anchors, _) = match_pair(&old, &new);
    assert!(anchors.is_empty(), "{anchors:?}");
}
