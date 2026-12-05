use super::*;
use crate::{PairPseudocodeLines, WriteEvidence, write_configured};
use rusqlite::{Connection, params, types::Value};

const PLX_SCHEMA: &str = include_str!("../../../schemas/plx-v1.sql");

fn generate(path: &Path, newer: bool) {
    let mut db = Connection::open(path).unwrap();
    let db = db.transaction().unwrap();
    db.execute_batch(PLX_SCHEMA).unwrap();
    db.execute(
        "INSERT INTO program
         (sha256,file_name,file_size,format,arch,bits,endian,image_base,symbol_source)
         VALUES (?1, 'synthetic.elf', 128, 'elf', 'x86_64', 64, 'le', 0, 'dwarf')",
        [if newer {
            "a".repeat(64)
        } else {
            "b".repeat(64)
        }],
    )
    .unwrap();
    let names = if newer {
        [
            "sample_reachable",
            "sample_added",
            "sample_anchor",
            "sample_nested",
        ]
    } else {
        [
            "sample_anchor",
            "sample_reachable",
            "sample_nested",
            "sample_retired",
        ]
    };
    let locations: BTreeMap<_, _> = names
        .into_iter()
        .enumerate()
        .map(|(index, name)| (name, (index as i64 + 1, index as i64 * 16)))
        .collect();
    for (name, (id, rva)) in &locations {
        let flags = if *name == "sample_anchor" { 64 } else { 0 };
        db.execute(
            "INSERT INTO function VALUES (?1, ?2, ?3, 'dwarf', NULL, 6, 1, 2, ?4)",
            params![id, rva, name, flags],
        )
        .unwrap();
        db.execute(
            "INSERT INTO function_chunk VALUES (?1, ?2, ?3)",
            params![id, rva, rva + 6],
        )
        .unwrap();
        db.execute(
            "INSERT INTO block VALUES (?1, ?1, ?2, ?3, 2, 3)",
            params![id, rva, rva + 6],
        )
        .unwrap();
        if *name == "sample_reachable" {
            let (callee, target) = locations["sample_nested"];
            db.execute(
                "INSERT INTO insn VALUES (?1, 0, ?2, X'e800000000', 'call', ?3, ?4)",
                params![
                    id,
                    rva,
                    format!("0x{target:x}"),
                    format!("call fn:{callee}")
                ],
            )
            .unwrap();
        } else {
            let imm: u8 = match *name {
                "sample_anchor" if newer => 7,
                "sample_anchor" => 3,
                "sample_nested" => 8,
                "sample_added" => 10,
                _ => 11,
            };
            db.execute(
                "INSERT INTO insn VALUES (?1, 0, ?2, ?3, 'mov', ?4, ?5)",
                params![
                    id,
                    rva,
                    vec![0xb8_u8, imm, 0, 0, 0],
                    format!("eax, {imm}"),
                    format!("mov eax {imm:#x}")
                ],
            )
            .unwrap();
        }
        db.execute(
            "INSERT INTO insn VALUES (?1, 1, ?2, X'c3', 'ret', '', 'ret')",
            params![id, rva + 5],
        )
        .unwrap();
    }
    let (caller, site) = locations["sample_reachable"];
    let (callee, _) = locations["sample_nested"];
    db.execute(
        "INSERT INTO call VALUES (?1, 0, ?2, ?3, NULL, 'direct')",
        params![caller, site, callee],
    )
    .unwrap();
    let (anchor, anchor_rva) = locations["sample_anchor"];
    db.execute(
        "INSERT INTO ref VALUES (?1, ?1, ?2, 'func_ptr', ?3)",
        params![anchor, anchor_rva, format!("0x{site:x}")],
    )
    .unwrap();
    let text = if newer {
        "sample() {\n  return 7;\n}\n"
    } else {
        "sample() {\n  return 3;\n}\n"
    };
    db.execute(
        "INSERT INTO pseudocode VALUES (?1, 'ok', ?2)",
        params![anchor, zstd::bulk::compress(text.as_bytes(), 1).unwrap()],
    )
    .unwrap();
    db.execute(
        "INSERT INTO ast_node VALUES (?1, 0, NULL, 'return', NULL, 2, ?2, ?2)",
        params![anchor, anchor_rva],
    )
    .unwrap();
    db.commit().unwrap();
    assert!(Plx::open(path).unwrap().validate().is_empty());
}

type Tables = BTreeMap<String, Vec<Vec<Value>>>;

fn snapshot(path: &Path) -> Tables {
    let db = Connection::open(path).unwrap();
    let mut tables = db
        .prepare("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")
        .unwrap();
    tables
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .map(|name| {
            let name = name.unwrap();
            let filter = if name == "meta" {
                " WHERE key != 'created_at'"
            } else {
                ""
            };
            let mut sql = db
                .prepare(&format!("SELECT * FROM {name}{filter} ORDER BY rowid"))
                .unwrap();
            let columns = sql.column_count();
            let rows = sql
                .query_map([], |row| {
                    (0..columns).map(|column| row.get(column)).collect()
                })
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            (name, rows)
        })
        .collect()
}

fn eager_reference(old_path: &Path, new_path: &Path, output: &Path) -> MatchStats {
    let config = Config::parse("{}").unwrap();
    let old = Plx::open(old_path).unwrap();
    let new = Plx::open(new_path).unwrap();
    let old_features = features::compute(&old, &config.features).unwrap();
    let new_features = features::compute(&new, &config.features).unwrap();
    let result = match_functions(
        Side {
            plx: &old,
            features: &old_features,
        },
        Side {
            plx: &new,
            features: &new_features,
        },
        &config.matcher,
    )
    .unwrap();
    let old_functions = old.all_details().unwrap();
    let new_functions = new.all_details().unwrap();
    let old_program = old.program().unwrap();
    let new_program = new.program().unwrap();
    let old_index: BTreeMap<_, _> = old_functions
        .iter()
        .map(|body| (body.function.id, body))
        .collect();
    let new_index: BTreeMap<_, _> = new_functions
        .iter()
        .map(|body| (body.function.id, body))
        .collect();
    let callees = callee_map(&old_functions, &new_functions, &result);
    let lookup = callees.lookup();
    let diffs: Vec<_> = result
        .matches
        .iter()
        .filter(|row| row.kind == MatchKind::Matched)
        .map(|row| {
            lookup.diff_function(
                old_index[&row.old.unwrap()],
                new_index[&row.new.unwrap()],
                &config.differ,
            )
        })
        .collect();
    let inline = inline_coverage(
        &old_program,
        &new_program,
        |id| Ok(old_index.get(&id).map(|&body| body.clone())),
        |id| Ok(new_index.get(&id).map(|&body| body.clone())),
        &callees.old_to_new,
        &result,
    )
    .unwrap();
    let pair = PairInput {
        path: None,
        old: SideInput {
            plx_path: None,
            program: &old_program,
            functions: &old_functions,
            pseudocode: &old.pseudocode().unwrap(),
        },
        new: SideInput {
            plx_path: None,
            program: &new_program,
            functions: &new_functions,
            pseudocode: &new.pseudocode().unwrap(),
        },
    };
    write_configured(
        output,
        &pair,
        &result,
        &diffs,
        &config.json,
        WriteEvidence {
            lines: PairPseudocodeLines {
                old: &old.pseudocode_lines().unwrap(),
                new: &new.pseudocode_lines().unwrap(),
            },
            inline: &inline,
        },
    )
    .unwrap();
    result.stats
}

#[test]
fn sharded_sessions_match_eager_rows_with_out_of_order_endpoints() {
    let scratch = tempfile::tempdir().unwrap();
    let old = scratch.path().join("old.plx");
    let new = scratch.path().join("new.plx");
    let eager = scratch.path().join("reference.pldb");
    generate(&old, false);
    generate(&new, true);
    let stats = eager_reference(&old, &new, &eager);
    assert_eq!((stats.added, stats.removed), (1, 1));
    let expected = snapshot(&eager);

    for size in [1, 2, RELATIONS_PER_BATCH] {
        let output = scratch.path().join(format!("batch-{size}.pldb"));
        let summary = match_in_batches(&old, &new, &output, "{}", size).unwrap();
        assert_eq!(summary.stats, stats);
        assert_eq!(snapshot(&output), expected);
    }
}

#[test]
fn a_failed_later_batch_leaves_the_destination_intact() {
    let scratch = tempfile::tempdir().unwrap();
    let old = scratch.path().join("old.plx");
    let new = scratch.path().join("new.plx");
    let output = scratch.path().join("keep.pldb");
    generate(&old, false);
    generate(&new, true);
    let db = Connection::open(&old).unwrap();
    // The old-only final function fails while encoding its saved text.
    db.execute("INSERT INTO pseudocode VALUES (4, 'ok', X'00')", [])
        .unwrap();
    drop(db);
    std::fs::write(&output, b"previous destination").unwrap();

    assert!(matches!(
        match_in_batches(&old, &new, &output, "{}", 1),
        Err(PldbError::Io(_))
    ));
    assert_eq!(std::fs::read(&output).unwrap(), b"previous destination");
    assert_eq!(scratch.path().read_dir().unwrap().count(), 3);
}
