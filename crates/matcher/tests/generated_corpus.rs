use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use features::{FeatureConfig, compute};
use matcher::{
    Anchor, MatchConfig, MatchKind, MatchResult, Side, Stage, match_anchors, match_functions,
};
use plx::{FuncId, FunctionInfo, Plx};
use rayon::ThreadPoolBuilder;
use rusqlite::Connection;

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

fn corpus_cases() -> Vec<PathBuf> {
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
    cases
}

fn sample_path(case: &Path, target: &str, side: &str, profile: &str) -> PathBuf {
    case.join(target)
        .join(side)
        .join(profile)
        .join("sample.plx")
}

fn open(case: &Path, target: &str, side: &str, profile: &str) -> Plx {
    let path = sample_path(case, target, side, profile);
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
    let mut named = 0;
    let mut hash = Accuracy::default();
    let mut reference = Accuracy::default();
    for case in corpus_cases() {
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
                    stage => panic!("unexpected {stage:?} from the anchor-only API in {context}"),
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

#[derive(Clone, Copy)]
struct MatchCounts {
    correct: usize,
    predicted: usize,
    expected: usize,
}

impl MatchCounts {
    fn f1(self) -> f64 {
        2.0 * self.correct as f64 / (self.predicted + self.expected) as f64
    }
}

fn summarize_matches(scope: &str, counts: &[MatchCounts]) -> f64 {
    let macro_f1 = counts.iter().map(|counts| counts.f1()).sum::<f64>() / counts.len() as f64;
    let total = MatchCounts {
        correct: counts.iter().map(|counts| counts.correct).sum(),
        predicted: counts.iter().map(|counts| counts.predicted).sum(),
        expected: counts.iter().map(|counts| counts.expected).sum(),
    };
    println!(
        "Stripped {scope}: {} pairs, macro F1 {macro_f1:.4}, micro F1 {:.4}, {} correct, {} predicted, {} expected",
        counts.len(),
        total.f1(),
        total.correct,
        total.predicted,
        total.expected
    );
    macro_f1
}

fn match_pair(old: &Plx, new: &Plx, context: &str) -> MatchResult {
    let config = FeatureConfig::default();
    let old_features =
        compute(old, &config).unwrap_or_else(|error| panic!("old features for {context}: {error}"));
    let new_features =
        compute(new, &config).unwrap_or_else(|error| panic!("new features for {context}: {error}"));
    match_functions(
        Side {
            plx: old,
            features: &old_features,
        },
        Side {
            plx: new,
            features: &new_features,
        },
        &MatchConfig::default(),
    )
    .unwrap_or_else(|error| panic!("match functions for {context}: {error}"))
}

struct Prediction {
    old_rva: i64,
    new_rva: i64,
    similarity: f64,
    stage: Option<Stage>,
}

fn predictions(result: &MatchResult, old: &Plx, new: &Plx, context: &str) -> Vec<Prediction> {
    let old_rvas: BTreeMap<_, _> = old
        .functions()
        .unwrap()
        .into_iter()
        .map(|f| (f.id, f.entry_rva))
        .collect();
    let new_rvas: BTreeMap<_, _> = new
        .functions()
        .unwrap()
        .into_iter()
        .map(|f| (f.id, f.entry_rva))
        .collect();
    let mut old_matches = BTreeSet::new();
    let mut new_matches = BTreeSet::new();
    let mut predicted = Vec::new();
    for entry in &result.matches {
        if entry.kind != MatchKind::Matched {
            continue;
        }
        let old_rva = old_rvas[&entry.old.expect("matched old function")];
        let new_rva = new_rvas[&entry.new.expect("matched new function")];
        assert!(
            old_matches.insert(old_rva),
            "repeated old match in {context}"
        );
        assert!(
            new_matches.insert(new_rva),
            "repeated new match in {context}"
        );
        predicted.push(Prediction {
            old_rva,
            new_rva,
            similarity: entry.similarity,
            stage: entry.stage,
        });
    }
    predicted
}

fn measure_matches(
    predictions: &[Prediction],
    old_names: &BTreeMap<&str, &FunctionInfo>,
    new_names: &BTreeMap<&str, &FunctionInfo>,
    context: &str,
) -> MatchCounts {
    let expected: BTreeSet<_> = old_names
        .iter()
        .filter_map(|(name, old)| {
            new_names
                .get(name)
                .map(|new| (old.entry_rva, new.entry_rva))
        })
        .collect();
    assert!(!expected.is_empty(), "missing match truth for {context}");
    let old_labels: BTreeMap<_, _> = old_names
        .iter()
        .map(|(&name, function)| (function.entry_rva, name))
        .collect();
    let new_labels: BTreeMap<_, _> = new_names
        .iter()
        .map(|(&name, function)| (function.entry_rva, name))
        .collect();
    let mut predicted = BTreeSet::new();
    for &Prediction {
        old_rva,
        new_rva,
        stage,
        ..
    } in predictions
    {
        let old_name = old_labels.get(&old_rva);
        let new_name = new_labels.get(&new_rva);
        // The baseline benchmark scopes predictions by either endpoint.
        if old_name.is_some() || new_name.is_some() {
            predicted.insert((old_rva, new_rva));
            if !expected.contains(&(old_rva, new_rva)) {
                eprintln!(
                    "False match in {context}: {old_name:?} ({old_rva:#x}) -> {new_name:?} ({new_rva:#x}), {stage:?}"
                );
            }
        }
    }
    let counts = MatchCounts {
        correct: predicted.intersection(&expected).count(),
        predicted: predicted.len(),
        expected: expected.len(),
    };
    if counts.correct != counts.expected || counts.correct != counts.predicted {
        let missing: Vec<_> = expected
            .difference(&predicted)
            .map(|(old_rva, _)| old_labels[old_rva])
            .collect();
        eprintln!(
            "Stripped {context}: F1 {:.4}, {} correct, {} predicted, {} expected, missing {missing:?}",
            counts.f1(),
            counts.correct,
            counts.predicted,
            counts.expected
        );
    }
    counts
}

#[test]
#[ignore = "requires the generated Ghidra corpus"]
fn stripped_matching_on_the_generated_corpus() {
    let cases = corpus_cases();
    let serial = ThreadPoolBuilder::new().num_threads(1).build().unwrap();
    let parallel = ThreadPoolBuilder::new().num_threads(8).build().unwrap();
    let mut report = env::var_os("PATCHLENS_MATCHER_PREDICTIONS").map(|path| {
        let path = PathBuf::from(path);
        let file = fs::File::create_new(&path)
            .unwrap_or_else(|error| panic!("create {}: {error}", path.display()));
        let mut report = BufWriter::new(file);
        writeln!(report, "patchlens.matcher-bench/v1").unwrap();
        report
    });
    let mut all_counts = Vec::new();
    for target in TARGETS {
        let mut target_counts = Vec::new();
        for case in &cases {
            let context = format!("{}/{target}", case.display());
            let old_debug = open(case, target, "old", "debug");
            let new_debug = open(case, target, "new", "debug");
            let old_functions = old_debug.functions().unwrap();
            let new_functions = new_debug.functions().unwrap();
            let old_names = debug_labels(&old_functions);
            let new_names = debug_labels(&new_functions);
            let run = || {
                let old = open(case, target, "old", "stripped");
                let new = open(case, target, "new", "stripped");
                match_pair(&old, &new, &context)
            };
            let started = Instant::now();
            let result = parallel.install(run);
            let elapsed = started.elapsed().as_secs_f64();
            assert_eq!(
                result,
                parallel.install(run),
                "parallel repeat in {context}"
            );
            assert_eq!(result, serial.install(run), "thread count in {context}");
            let old = open(case, target, "old", "stripped");
            let new = open(case, target, "new", "stripped");
            let entries = predictions(&result, &old, &new, &context);
            if let Some(report) = &mut report {
                let case_id = case.file_name().and_then(|name| name.to_str()).unwrap();
                let old_digest = old.program().unwrap().sha256;
                let new_digest = new.program().unwrap().sha256;
                writeln!(
                    report,
                    "pair\t{case_id}\t{target}\t{old_digest}\t{new_digest}\t{elapsed}"
                )
                .unwrap();
                for entry in &entries {
                    writeln!(
                        report,
                        "match\t{}\t{}\t{}",
                        entry.old_rva, entry.new_rva, entry.similarity
                    )
                    .unwrap();
                }
            }
            target_counts.push(measure_matches(&entries, &old_names, &new_names, &context));
        }
        summarize_matches(target, &target_counts);
        all_counts.extend(target_counts);
    }
    if let Some(report) = &mut report {
        report.flush().unwrap();
    }
    assert_eq!(all_counts.len(), CASE_COUNT * TARGETS.len());
    let macro_f1 = summarize_matches("corpus", &all_counts);
    assert!(macro_f1 >= 0.95, "macro F1 below 0.95: {macro_f1:.4}");
}

fn reinsert_functions_in_reverse(source: &Path, destination: &Path) -> Plx {
    fs::copy(source, destination).unwrap();
    let mut connection = Connection::open(destination).unwrap();
    // Keep all function IDs and dependent rows intact while replacing insertion order.
    connection
        .pragma_update(None, "foreign_keys", false)
        .unwrap();
    let transaction = connection.transaction().unwrap();
    transaction
        .execute_batch(
            "CREATE TEMP TABLE original_functions AS SELECT * FROM function;
             DELETE FROM function;
             INSERT INTO function SELECT * FROM original_functions ORDER BY id DESC;
             DROP TABLE original_functions;",
        )
        .unwrap();
    transaction.commit().unwrap();
    drop(connection);
    let plx = Plx::open(destination).unwrap();
    let issues = plx.validate();
    assert!(issues.is_empty(), "reordered PLX is invalid: {issues:?}");
    plx
}

#[test]
#[ignore = "requires the generated Ghidra corpus"]
fn function_insertion_order_does_not_change_matches() {
    let case = corpus_cases()
        .into_iter()
        .find(|case| {
            case.file_name()
                .is_some_and(|name| name == "function-layout")
        })
        .expect("missing function-layout case");
    let target = "elf-x86_64-gcc";
    let old = open(&case, target, "old", "stripped");
    let new = open(&case, target, "new", "stripped");
    let scratch = tempfile::tempdir().unwrap();
    let reordered_old = reinsert_functions_in_reverse(
        &sample_path(&case, target, "old", "stripped"),
        &scratch.path().join("old.plx"),
    );
    let reordered_new = reinsert_functions_in_reverse(
        &sample_path(&case, target, "new", "stripped"),
        &scratch.path().join("new.plx"),
    );
    assert_eq!(
        match_pair(&old, &new, "original PLX order"),
        match_pair(&reordered_old, &reordered_new, "reverse insertion order")
    );
}

#[test]
#[ignore = "requires the generated Ghidra corpus"]
fn inlining_relations_on_the_generated_corpus() {
    let case = corpus_cases()
        .into_iter()
        .find(|case| case.file_name().is_some_and(|name| name == "inlining"))
        .expect("missing inlining case");
    let mut verified = 0;
    for target in TARGETS {
        let old_debug = open(&case, target, "old", "debug");
        let new_debug = open(&case, target, "new", "debug");
        let old_functions = old_debug.functions().unwrap();
        let new_functions = new_debug.functions().unwrap();
        let old_names = debug_labels(&old_functions);
        let new_names = debug_labels(&new_functions);
        assert!(
            !new_names.contains_key("patchlens_inline_step"),
            "new debug binary still contains an out-of-line helper for {target}"
        );
        // Map each label to the RVA in its own build. IDs and RVAs can change across versions.
        let old_helper = old_names["patchlens_inline_step"].entry_rva;
        let old_receiver = old_names["patchlens_case"].entry_rva;
        let new_receiver = new_names["patchlens_case"].entry_rva;
        for profile in ["debug", "stripped"] {
            let context = format!("inlining/{target}/{profile}");
            let old = open(&case, target, "old", profile);
            let new = open(&case, target, "new", profile);
            let old_functions = old.functions().unwrap();
            let new_functions = new.functions().unwrap();
            let find_id = |functions: &[FunctionInfo], rva| {
                functions
                    .iter()
                    .find(|function| function.entry_rva == rva)
                    .unwrap_or_else(|| panic!("missing entry RVA {rva:#x} in {context}"))
                    .id
            };
            let old_helper = find_id(&old_functions, old_helper);
            let old_receiver = find_id(&old_functions, old_receiver);
            let new_receiver = find_id(&new_functions, new_receiver);
            let result = match_pair(&old, &new, &context);
            let helper_rows: Vec<_> = result
                .matches
                .iter()
                .filter(|entry| entry.old == Some(old_helper))
                .map(|entry| (entry.kind, entry.new))
                .collect();
            assert_eq!(
                helper_rows,
                [(MatchKind::Inlined, Some(new_receiver))],
                "old helper relationship in {context}"
            );
            let matched_receivers: Vec<_> = result
                .matches
                .iter()
                .filter(|entry| entry.kind == MatchKind::Matched && entry.new == Some(new_receiver))
                .map(|entry| entry.old)
                .collect();
            assert_eq!(
                matched_receivers,
                [Some(old_receiver)],
                "receiver's one-to-one match in {context}"
            );
            verified += 1;
        }
    }
    println!("Inlined the helper into its matched receiver in {verified} target/profile pairs");
}
