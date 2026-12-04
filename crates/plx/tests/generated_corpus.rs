use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use plx::Plx;

const CASE_COUNT: usize = 19;
const TARGETS: [&str; 4] = [
    "elf-x86_64-gcc",
    "elf-x86_64-clang",
    "elf-aarch64",
    "pe-x64",
];
const SIDES: [&str; 2] = ["old", "new"];
const SYMBOL_PROFILES: [&str; 2] = ["debug", "stripped"];

fn collect_plx(directory: &Path, files: &mut BTreeSet<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let path = entry.path();
        if file_type.is_dir() {
            collect_plx(&path, files)?;
        } else if path.extension().is_some_and(|extension| extension == "plx") {
            assert!(
                file_type.is_file(),
                "{} is not a regular PLX file",
                path.display()
            );
            assert!(
                files.insert(path.clone()),
                "duplicate PLX: {}",
                path.display()
            );
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires the generated Ghidra corpus"]
fn reads_the_generated_ghidra_corpus() {
    let corpus = PathBuf::from(
        env::var_os("PATCHLENS_PLX_CORPUS")
            .expect("set PATCHLENS_PLX_CORPUS to the export directory"),
    );
    let mut files = BTreeSet::new();
    collect_plx(&corpus, &mut files)
        .unwrap_or_else(|error| panic!("cannot list {}: {error}", corpus.display()));
    assert_eq!(
        files.len(),
        CASE_COUNT * TARGETS.len() * SIDES.len() * SYMBOL_PROFILES.len(),
        "unexpected number of PLX files in {}",
        corpus.display()
    );

    let cases: BTreeSet<_> = files
        .iter()
        .map(|file| {
            file.strip_prefix(&corpus)
                .unwrap()
                .components()
                .next()
                .unwrap()
                .as_os_str()
        })
        .collect();
    assert_eq!(cases.len(), CASE_COUNT);
    for case in cases {
        for target in TARGETS {
            for side in SIDES {
                for symbols in SYMBOL_PROFILES {
                    let path = corpus
                        .join(case)
                        .join(target)
                        .join(side)
                        .join(symbols)
                        .join("sample.plx");
                    assert!(files.contains(&path), "missing PLX: {}", path.display());
                }
            }
        }
    }

    for file in files {
        let path = file.display();
        let plx = Plx::open(&file).unwrap_or_else(|error| panic!("open {path}: {error}"));
        let program = plx
            .program()
            .unwrap_or_else(|error| panic!("read program in {path}: {error}"));
        assert_eq!(program.sha256.len(), 64, "invalid program digest in {path}");
        let call_graph = plx
            .call_graph()
            .unwrap_or_else(|error| panic!("read call graph in {path}: {error}"));
        let functions = plx
            .functions()
            .unwrap_or_else(|error| panic!("read functions in {path}: {error}"));
        assert!(!functions.is_empty(), "no functions in {path}");
        assert_eq!(
            call_graph.function_ids,
            functions
                .iter()
                .map(|function| function.id)
                .collect::<Vec<_>>(),
            "unexpected call graph function IDs in {path}"
        );
        let all_details = plx
            .all_details()
            .unwrap_or_else(|error| panic!("read all function details in {path}: {error}"));
        assert_eq!(all_details.len(), functions.len(), "bulk details in {path}");
        for (function, bulk_detail) in functions.into_iter().zip(all_details) {
            let id = function.id;
            let detail = plx
                .detail(id)
                .unwrap_or_else(|error| panic!("read function {id:?} in {path}: {error}"));
            assert_eq!(
                detail.function, function,
                "unexpected detail function in {path}"
            );
            assert_eq!(detail, bulk_detail, "bulk detail for {id:?} in {path}");
            assert_eq!(
                (
                    i64::try_from(detail.blocks.len()).unwrap(),
                    i64::try_from(detail.instructions.len()).unwrap()
                ),
                (function.n_blocks, function.n_insns),
                "unexpected detail counts for function {id:?} in {path}"
            );
        }
        let issues = plx.validate();
        assert!(issues.is_empty(), "invalid PLX {path}: {issues:?}");
    }
}
