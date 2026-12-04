use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::path::{Path, PathBuf};

use differ::{
    BlockStatus, CallSite, CalleeMap, DiffConfig, FunctionDiff, InstructionView, diff_function,
};
use plx::{FunctionDetail, Plx};
use serde_json::Value;

const TRUTH: &str = include_str!("../../../testdata/synth/truth.json");
const TARGETS: [&str; 4] = [
    "elf-x86_64-gcc",
    "elf-x86_64-clang",
    "elf-aarch64",
    "pe-x64",
];

type NamedFunctions<'a> = BTreeMap<&'a str, &'a FunctionDetail>;

fn corpus_root() -> PathBuf {
    PathBuf::from(
        env::var_os("PATCHLENS_PLX_CORPUS")
            .expect("set PATCHLENS_PLX_CORPUS to the Ghidra export directory"),
    )
}

fn details(root: &Path, case: &str, target: &str, side: &str) -> Vec<FunctionDetail> {
    let path = root
        .join(case)
        .join(target)
        .join(side)
        .join("debug/sample.plx");
    assert!(
        path.is_file() && !path.is_symlink(),
        "missing {}",
        path.display()
    );
    Plx::open(&path)
        .and_then(|plx| plx.all_details())
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

fn named(functions: &[FunctionDetail]) -> NamedFunctions<'_> {
    let mut named = BTreeMap::new();
    for detail in functions {
        let function = &detail.function;
        if matches!(function.name_source.as_str(), "dwarf" | "pdb" | "export")
            && let Some(name) = function.name.as_deref().filter(|name| !name.is_empty())
        {
            assert!(
                named.insert(name, detail).is_none(),
                "duplicate debug symbol {name}"
            );
        }
    }
    named
}

fn callees(old: &NamedFunctions<'_>, new: &NamedFunctions<'_>) -> CalleeMap {
    CalleeMap {
        old_names: old
            .iter()
            .map(|(&name, detail)| (detail.function.id, name.to_owned()))
            .collect(),
        new_names: new
            .iter()
            .map(|(&name, detail)| (detail.function.id, name.to_owned()))
            .collect(),
        old_to_new: old
            .iter()
            .filter_map(|(name, old)| new.get(name).map(|new| (old.function.id, new.function.id)))
            .collect(),
    }
}

fn symbols<'a>(case: &'a Value, field: &str) -> BTreeSet<&'a str> {
    case[field]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect()
}

fn assert_unchanged(diff: &FunctionDiff, context: &str) {
    assert!(!diff.changed, "unexpected change in {context}: {diff:#?}");
    assert!(
        diff.edges.is_empty() && diff.insns.is_empty(),
        "nonempty edits in {context}"
    );
    assert!(
        diff.blocks
            .iter()
            .all(|block| block.status == BlockStatus::Unchanged),
        "changed block in {context}"
    );
    assert!(
        diff.summary.calls_added.is_empty()
            && diff.summary.calls_removed.is_empty()
            && !diff.summary.ir_changed,
        "unexpected diff summary in {context}: {:?}",
        diff.summary
    );
}

fn new_insns(diff: &FunctionDiff) -> impl Iterator<Item = &InstructionView> {
    diff.insns.iter().filter_map(|edit| edit.new.as_ref())
}

fn expect_new_mnemonic(diff: &FunctionDiff, mnemonics: &[&str], context: &str) {
    assert!(
        new_insns(diff).any(|insn| {
            mnemonics
                .iter()
                .any(|mnemonic| insn.mnemonic.eq_ignore_ascii_case(mnemonic))
        }),
        "missing instruction edit for {mnemonics:?} in {context}"
    );
}

fn expect_error_return(diff: &FunctionDiff, context: &str) {
    assert!(
        new_insns(diff).any(|insn| {
            insn.mnemonic.eq_ignore_ascii_case("mov")
                && insn
                    .text
                    .split(|c: char| c.is_whitespace() || c == ',' || c == '#')
                    .any(|part| matches!(part, "0xffffffea" | "0xFFFFFFEA" | "-0x16" | "-22"))
        }),
        "missing new error value -22 in {context}"
    );
}

fn call_rva(calls: &[CallSite], target: &str, context: &str) -> i64 {
    calls
        .iter()
        .find(|call| call.target == target)
        .unwrap_or_else(|| panic!("missing call change for {target} in {context}: {calls:?}"))
        .rva
}

fn key_changes(
    case: &str,
    target: &str,
    old: &FunctionDetail,
    new: &FunctionDetail,
    map: &CalleeMap,
    diff: &FunctionDiff,
) {
    let context = format!("{case}/{target}");
    let added = &diff.summary.calls_added;
    let removed = &diff.summary.calls_removed;
    match case {
        "added-length-check" => {
            assert!(
                new_insns(diff).any(|insn| {
                    insn.mnemonic.eq_ignore_ascii_case("cmp")
                        && insn.normalized.split_whitespace().last() == Some("0x20")
                }),
                "missing new length bound 32 in {context}"
            );
            expect_new_mnemonic(diff, &["ja", "jbe", "b.ls"], &context);
            expect_error_return(diff, &context);
        }
        "integer-overflow-check" => {
            call_rva(added, "RtlULongAdd", &context);
            expect_new_mnemonic(diff, &["jnz", "cmovz", "csel"], &context);
            expect_error_return(diff, &context);
        }
        "signed-to-unsigned" => {
            // All four compilers reuse the comparison and change its condition code.
            for detail in [old, new] {
                assert!(
                    detail.instructions.iter().any(|insn| {
                        insn.mnemonic.eq_ignore_ascii_case("cmp")
                            && insn.norm.split_whitespace().last() == Some("0x18")
                    }),
                    "missing comparison against 24 in {context}"
                );
            }
            let (signed, unsigned) = match target {
                "elf-x86_64-gcc" => ("jg", "ja"),
                "elf-aarch64" => ("b.le", "b.ls"),
                _ => ("jle", "jbe"),
            };
            assert!(
                diff.insns
                    .iter()
                    .filter_map(|edit| edit.old.as_ref())
                    .any(|insn| insn.mnemonic.eq_ignore_ascii_case(signed)),
                "missing signed condition replacement in {context}"
            );
            expect_new_mnemonic(diff, &[unsigned], &context);
        }
        "null-check" => {
            if target == "elf-aarch64" {
                expect_new_mnemonic(diff, &["cbz"], &context);
            } else {
                expect_new_mnemonic(diff, &["test"], &context);
                expect_new_mnemonic(diff, &["jz"], &context);
            }
            expect_error_return(diff, &context);
        }
        "reference-count" => {
            let retain = call_rva(added, "ObReferenceObject", &context);
            let release = call_rva(added, "ObDereferenceObject", &context);
            assert!(
                new.instructions.iter().any(|insn| {
                    retain < insn.rva
                        && insn.rva < release
                        && insn
                            .norm
                            .split_whitespace()
                            .last()
                            .is_some_and(|token| token.starts_with("var"))
                        && matches!(
                            insn.norm.split_whitespace().next(),
                            Some("mov" | "add" | "ldr" | "ldur")
                        )
                }),
                "missing local read between the added calls in {context}"
            );
        }
        "user-pointer-check" => {
            call_rva(added, "ProbeForRead", &context);
        }
        "permission-check" => {
            call_rva(added, "SeAccessCheck", &context);
            expect_new_mnemonic(diff, &["cmovnz", "csel"], &context);
        }
        "path-validation" => {
            call_rva(added, "IsParentComponent", &context);
        }
        "memory-initialization" => {
            call_rva(added, "RtlZeroMemory", &context);
        }
        "safer-api" => {
            call_rva(removed, "memcpy", &context);
            call_rva(added, "memcpy_s", &context);
        }
        "clear-after-release" => {
            let release = new
                .calls
                .iter()
                .find(|call| {
                    call.callee_id
                        .and_then(|id| map.new_names.get(&id))
                        .is_some_and(|name| name == "ExFreePoolWithTag")
                })
                .unwrap_or_else(|| panic!("missing original release call in {context}"));
            assert!(
                new_insns(diff).any(|insn| {
                    insn.rva > release.site_rva
                        && (insn
                            .normalized
                            .strip_prefix("mov var")
                            .is_some_and(|op| op.ends_with(" 0x0"))
                            || insn.normalized.starts_with("str xzr var"))
                }),
                "missing new zero store to a local pointer slot after release in {context}"
            );
        }
        "feature-flag" => {
            call_rva(added, "Feature_1234__private_IsEnabled", &context);
            call_rva(added, "EnabledMode", &context);
            expect_new_mnemonic(diff, &["cbz", "jz", "jnz"], &context);
        }
        "reduced-surface" => {
            call_rva(removed, "LegacyAction", &context);
        }
        _ => panic!("missing key-change assertion for {case}"),
    }
}

#[test]
#[ignore = "requires the generated Ghidra corpus"]
fn generated_patch_functions_report_the_key_changes() {
    let truth: Value = serde_json::from_str(TRUTH).unwrap();
    let patches: Vec<_> = truth["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|case| case["kind"] == "patch")
        .collect();
    assert_eq!(patches.len(), 13);
    let root = corpus_root();
    let config = DiffConfig::default();
    let mut fixed_count = 0;
    let mut unchanged_count = 0;
    let mut specialized_count = 0;
    for patch in patches {
        let case = patch["id"].as_str().unwrap();
        let fixed = symbols(patch, "fixed_functions");
        let changed = symbols(patch, "changed_functions");
        assert_eq!(fixed, BTreeSet::from(["patchlens_case"]));
        assert!(
            fixed.is_subset(&changed),
            "inconsistent changed functions in {case}"
        );
        for target in TARGETS {
            let old = details(&root, case, target, "old");
            let new = details(&root, case, target, "new");
            let old = named(&old);
            let new = named(&new);
            let map = callees(&old, &new);
            let before = old["patchlens_case"];
            let after = new["patchlens_case"];
            let diff = diff_function(before, after, &map, &config);
            assert!(
                diff.changed,
                "missing changed repair function in {case}/{target}"
            );
            key_changes(case, target, before, after, &map, &diff);
            fixed_count += 1;

            for (&name, &before) in &old {
                let Some(&after) = new.get(name) else {
                    continue;
                };
                if changed.contains(name) {
                    continue;
                }
                let context = format!("{case}/{target}/{name}");
                let diff = diff_function(before, after, &map, &config);
                // Caller checks can let the compiler eliminate redundant work in a helper.
                if matches!(
                    (case, target, name),
                    ("null-check", _, "ReadOptional")
                        | ("added-length-check", "elf-x86_64-gcc", "CountValue")
                        | ("signed-to-unsigned", "elf-x86_64-gcc", "AcceptedValue")
                ) {
                    assert!(
                        diff.changed && !diff.insns.is_empty(),
                        "missing optimizer change in {context}"
                    );
                    specialized_count += 1;
                } else {
                    assert_unchanged(&diff, &context);
                    unchanged_count += 1;
                }
            }
        }
    }
    assert_eq!(fixed_count, 52);
    assert_eq!(unchanged_count, 1214);
    assert_eq!(specialized_count, 6);
    println!(
        "Verified {fixed_count} patch functions, {unchanged_count} unchanged functions, and {specialized_count} optimizer changes"
    );
}

#[test]
#[ignore = "requires the generated Ghidra corpus"]
fn generated_function_relocation_has_no_edits() {
    let root = corpus_root();
    let config = DiffConfig::default();
    let case = "function-layout";
    let mut checked = 0;
    for target in TARGETS {
        let old = details(&root, case, target, "old");
        let new = details(&root, case, target, "new");
        let old = named(&old);
        let new = named(&new);
        assert_eq!(
            old.keys().collect::<Vec<_>>(),
            new.keys().collect::<Vec<_>>()
        );
        let map = callees(&old, &new);
        let first = "patchlens_layout_first";
        let second = "patchlens_layout_second";
        assert!(old[first].function.entry_rva < old[second].function.entry_rva);
        assert!(new[first].function.entry_rva > new[second].function.entry_rva);
        for (&name, &before) in &old {
            let diff = diff_function(before, new[name], &map, &config);
            assert_unchanged(&diff, &format!("{case}/{target}/{name}"));
            checked += 1;
        }
    }
    assert_eq!(checked, 104);
    println!("Verified empty diffs for {checked} function-layout pairs");
}
