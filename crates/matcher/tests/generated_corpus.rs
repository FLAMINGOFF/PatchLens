use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use features::{FeatureConfig, compute};
use matcher::{Anchor, Side, Stage, match_anchors};
use plx::{FuncId, FunctionInfo, Plx};

const CASE_COUNT: usize = 19;
const TARGETS: [&str; 4] = [
    "elf-x86_64-gcc",
    "elf-x86_64-clang",
    "elf-aarch64",
    "pe-x64",
];

fn plx_count(root: &Path) -> io::Result<usize> {
    let mut count = 0;
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            count += plx_count(&entry.path())?;
        } else if kind.is_file() && entry.path().extension().is_some_and(|ext| ext == "plx") {
            count += 1;
        }
    }
    Ok(count)
}

fn open(case: &Path, target: &str, side: &str, profile: &str) -> Plx {
    let path = case
        .join(target)
        .join(side)
        .join(profile)
        .join("sample.plx");
    assert!(
        path.is_file() && !path.is_symlink(),
        "missing regular PLX: {}",
        path.display()
    );
    Plx::open(&path).unwrap_or_else(|error| panic!("open {}: {error}", path.display()))
}

fn anchors(old: &Plx, new: &Plx, context: &str) -> Vec<Anchor> {
    let config = FeatureConfig::default();
    let old_features =
        compute(old, &config).unwrap_or_else(|error| panic!("old features for {context}: {error}"));
    let new_features =
        compute(new, &config).unwrap_or_else(|error| panic!("new features for {context}: {error}"));
    let result = match_anchors(
        Side {
            plx: old,
            features: &old_features,
        },
        Side {
            plx: new,
            features: &new_features,
        },
    )
    .unwrap_or_else(|error| panic!("anchors for {context}: {error}"));
    let old_ids: BTreeSet<_> = result.iter().map(|anchor| anchor.old).collect();
    let new_ids: BTreeSet<_> = result.iter().map(|anchor| anchor.new).collect();
    assert_eq!(
        old_ids.len(),
        result.len(),
        "duplicate old endpoint for {context}"
    );
    assert_eq!(
        new_ids.len(),
        result.len(),
        "duplicate new endpoint for {context}"
    );
    assert!(
        result.iter().all(|anchor| !anchor.evidence.is_empty()),
        "missing evidence for {context}"
    );
    result
}

fn debug_labels(functions: &[FunctionInfo]) -> BTreeMap<&str, &FunctionInfo> {
    let mut candidates = BTreeMap::new();
    for function in functions {
        if matches!(function.name_source.as_str(), "pdb" | "dwarf" | "export")
            && let Some(name) = function.name.as_deref().filter(|name| !name.is_empty())
        {
            candidates
                .entry(name)
                .and_modify(|entry| *entry = None)
                .or_insert(Some(function));
        }
    }
    candidates
        .into_iter()
        .filter_map(|(name, function)| function.map(|function| (name, function)))
        .collect()
}

fn stripped_labels<'a>(
    labels: &BTreeMap<&'a str, &FunctionInfo>,
    stripped: &[FunctionInfo],
) -> BTreeMap<FuncId, &'a str> {
    let by_rva: BTreeMap<_, _> = labels
        .iter()
        .map(|(&name, function)| (function.entry_rva, name))
        .collect();
    stripped
        .iter()
        .filter_map(|function| {
            by_rva
                .get(&function.entry_rva)
                .map(|&name| (function.id, name))
        })
        .collect()
}

#[derive(Default)]
struct Accuracy {
    correct: usize,
    incorrect: usize,
    unlabelled: usize,
}

impl Accuracy {
    fn observe(&mut self, old_name: Option<&str>, new_name: Option<&str>) {
        match (old_name, new_name) {
            (Some(old), Some(new)) if old == new => self.correct += 1,
            (Some(_), Some(_)) => self.incorrect += 1,
            _ => self.unlabelled += 1,
        }
    }

    fn report(&self, stage: &str) {
        // Count unknown truth conservatively in the denominator.
        let total = self.correct + self.incorrect + self.unlabelled;
        assert!(total > 0, "the corpus must exercise stripped {stage}");
        let precision = self.correct as f64 * 100.0 / total as f64;
        println!(
            "Stripped {stage}: {}/{total} correct ({precision:.2}%), {} wrong, {} unlabelled",
            self.correct, self.incorrect, self.unlabelled
        );
        assert!(
            self.correct * 100 >= total * 99,
            "{stage} precision below 99%"
        );
    }
}

#[test]
#[ignore = "requires the generated Ghidra corpus"]
fn anchor_accuracy_on_the_generated_corpus() {
    let root = PathBuf::from(
        env::var_os("PATCHLENS_PLX_CORPUS")
            .expect("set PATCHLENS_PLX_CORPUS to the export directory"),
    );
    let mut cases: Vec<_> = fs::read_dir(&root)
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.file_type().unwrap().is_dir())
        .map(|entry| entry.path())
        .collect();
    cases.sort();
    assert_eq!(cases.len(), CASE_COUNT);
    assert_eq!(
        plx_count(&root).unwrap(),
        CASE_COUNT * TARGETS.len() * 2 * 2
    );

    let mut named = 0;
    let mut hash = Accuracy::default();
    let mut reference = Accuracy::default();
    for case in cases {
        for target in TARGETS {
            let context = format!("{}/{target}", case.display());
            let old_debug = open(&case, target, "old", "debug");
            let new_debug = open(&case, target, "new", "debug");
            let old_functions = old_debug.functions().unwrap();
            let new_functions = new_debug.functions().unwrap();
            let old_names = debug_labels(&old_functions);
            let new_names = debug_labels(&new_functions);
            let expected: BTreeSet<_> = old_names
                .iter()
                .filter_map(|(name, old)| new_names.get(name).map(|new| (old.id, new.id)))
                .collect();
            assert!(
                !expected.is_empty(),
                "no same-named debug functions in {context}"
            );
            let actual: BTreeSet<_> = anchors(&old_debug, &new_debug, &context)
                .into_iter()
                .filter(|anchor| anchor.stage == Stage::AnchorName)
                .map(|anchor| (anchor.old, anchor.new))
                .collect();
            assert_eq!(
                actual, expected,
                "name equality must yield exactly the name anchors for {context}"
            );
            named += actual.len();

            let old_stripped = open(&case, target, "old", "stripped");
            let new_stripped = open(&case, target, "new", "stripped");
            // The paired debug and stripped files for each side retain executable layout.
            let old_labels = stripped_labels(&old_names, &old_stripped.functions().unwrap());
            let new_labels = stripped_labels(&new_names, &new_stripped.functions().unwrap());
            for anchor in anchors(&old_stripped, &new_stripped, &context) {
                let accuracy = match anchor.stage {
                    Stage::AnchorName => continue,
                    Stage::AnchorHash => &mut hash,
                    Stage::AnchorRef => &mut reference,
                };
                let old_name = old_labels.get(&anchor.old).copied();
                let new_name = new_labels.get(&anchor.new).copied();
                if old_name.is_none() || old_name != new_name {
                    eprintln!(
                        "Unverified {:?} anchor in {context}: {old_name:?} -> {new_name:?}; {:?}",
                        anchor.stage, anchor.evidence
                    );
                }
                accuracy.observe(old_name, new_name);
            }
        }
    }
    println!("Debug names: {named}/{named} correct, 100% coverage and precision");
    hash.report("hash anchors");
    reference.report("reference anchors");
}
