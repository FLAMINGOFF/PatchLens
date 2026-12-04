use std::collections::BTreeSet;

use plx::FunctionDetail;
use xxhash_rust::xxh3::{Xxh3, xxh3_64_with_seed};

use crate::InstructionFeatures;

/// Distinct PLX string literals, immediate constants, and imported names.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ReferenceFeatures {
    pub strings: BTreeSet<String>,
    pub constants: BTreeSet<String>,
    pub imports: BTreeSet<String>,
}

pub(crate) fn reference_features(detail: &FunctionDetail) -> ReferenceFeatures {
    let mut features = ReferenceFeatures::default();
    for reference in &detail.references {
        let values = match reference.kind.as_str() {
            "string" => &mut features.strings,
            "const" => &mut features.constants,
            "import" if !reference.value.is_empty() => &mut features.imports,
            _ => continue,
        };
        values.insert(reference.value.clone());
    }
    features.imports.extend(
        detail
            .calls
            .iter()
            .filter_map(|call| call.callee_ext.as_ref())
            .filter(|name| !name.is_empty())
            .cloned(),
    );
    features
}

// The version 1 seed namespace is the ASCII byte sequence "PLXMINV1".
const FIRST_COMPONENT_SEED: u64 = 0x504c_584d_494e_5631;

/// Compute one seeded minimum per slot over the distinct typed feature values.
/// An empty feature set has `size` entries of `u64::MAX`.
pub(crate) fn minhash(
    instructions: &InstructionFeatures,
    refs: &ReferenceFeatures,
    size: usize,
) -> Vec<u64> {
    let mut signature = vec![u64::MAX; size];
    if size == 0 {
        return signature;
    }
    for mnemonic in instructions.mnemonic_histogram.keys() {
        add_minima(&mut signature, b'm', [mnemonic.as_str()]);
    }
    for ngram in instructions.mnemonic_ngrams.keys() {
        add_minima(&mut signature, b'n', ngram.iter().map(String::as_str));
    }
    for (kind, values) in [
        (b's', &refs.strings),
        (b'c', &refs.constants),
        (b'i', &refs.imports),
    ] {
        for value in values {
            add_minima(&mut signature, kind, [value.as_str()]);
        }
    }
    signature
}

fn add_minima<'a>(signature: &mut [u64], kind: u8, parts: impl IntoIterator<Item = &'a str>) {
    let mut identifier = Xxh3::new();
    identifier.update(&[kind]);
    for part in parts {
        identifier.update(part.as_bytes());
        // This byte cannot occur in UTF-8, so adjacent n-gram parts remain distinct.
        identifier.update(&[0xff]);
    }
    let bytes = identifier.digest().to_le_bytes();
    for (index, minimum) in signature.iter_mut().enumerate() {
        let seed = FIRST_COMPONENT_SEED.wrapping_add(index as u64);
        *minimum = (*minimum).min(xxh3_64_with_seed(&bytes, seed));
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use plx::{Call, FuncId, FunctionInfo, Reference};

    use super::*;

    #[test]
    fn collects_distinct_reference_values_and_external_calls() {
        let mut detail = FunctionDetail {
            function: FunctionInfo {
                id: FuncId(1),
                entry_rva: 0,
                name: None,
                name_source: "none".into(),
                demangled: None,
                size: 0,
                n_blocks: 0,
                n_insns: 0,
                flags: 0,
            },
            chunks: vec![],
            blocks: vec![],
            instructions: vec![],
            edges: vec![],
            calls: [Some("demo!note"), Some("demo!next"), None, Some("")]
                .into_iter()
                .enumerate()
                .map(|(index, name)| Call {
                    caller_id: FuncId(1),
                    site_index: index as i64,
                    site_rva: index as i64,
                    callee_id: None,
                    callee_ext: name.map(str::to_owned),
                    kind: if name.is_some() { "import" } else { "indirect" }.into(),
                })
                .collect(),
            references: [
                ("const", "0x10"),
                ("const", "0x10"),
                ("string", "0x10"),
                ("string", ""),
                ("import", "demo!note"),
                ("import", ""),
                ("global", "unrelated_data"),
                ("func_ptr", "0x30"),
            ]
            .into_iter()
            .map(|(kind, value)| Reference {
                function_id: FuncId(1),
                block_id: 1,
                insn_rva: 0,
                kind: kind.to_owned(),
                value: value.to_owned(),
            })
            .collect(),
            ir_summary: None,
            tags: vec![],
        };
        let expected = ReferenceFeatures {
            strings: ["".to_owned(), "0x10".to_owned()].into(),
            constants: ["0x10".to_owned()].into(),
            imports: ["demo!next".to_owned(), "demo!note".to_owned()].into(),
        };
        assert_eq!(reference_features(&detail), expected);
        detail.calls.reverse();
        detail.references.reverse();
        assert_eq!(reference_features(&detail), expected);
    }

    #[test]
    fn sketch_has_one_minimum_per_seed_and_ignores_counts() {
        let mut instructions = InstructionFeatures {
            byte_hash: 0,
            normalized_hash: String::new(),
            mnemonic_histogram: ["ret", "nop", "call"]
                .into_iter()
                .map(|mnemonic| (mnemonic.to_owned(), 1))
                .collect(),
            mnemonic_ngrams: [(vec!["ret".to_owned(), "nop".to_owned()], 1)].into(),
            prime_product: 1,
        };
        let refs = ReferenceFeatures {
            strings: ["ret".to_owned()].into(),
            constants: ["0x10".to_owned()].into(),
            imports: ["demo!next".to_owned()].into(),
        };
        // Compare the seed-specific minima of mret\xff, mnop\xff, mcall\xff,
        // nret\xffnop\xff, sret\xff, c0x10\xff, and idemo!next\xff. The
        // winners are the string, import, string, constant, mnemonic, and n-gram.
        let expected = [
            0x0736_ea40_c668_7e47,
            0x3f61_de4f_7f0e_c142,
            0x30e6_c979_81c3_70ae,
            0x0573_d8ce_3536_11f9,
            0x0017_d9ec_4c0c_1830,
            0x720e_0818_ff6f_d603,
        ];
        assert_eq!(minhash(&instructions, &refs, 6), expected);
        instructions
            .mnemonic_histogram
            .values_mut()
            .for_each(|n| *n = 40);
        instructions
            .mnemonic_ngrams
            .values_mut()
            .for_each(|n| *n = 20);
        assert_eq!(minhash(&instructions, &refs, 6), expected);
        assert!(minhash(&instructions, &refs, 0).is_empty());

        // These n-grams concatenate to the same text but frame differently.
        let mut left = [u64::MAX; 2];
        let mut right = [u64::MAX; 2];
        add_minima(&mut left, b'n', ["a", "bc"]);
        add_minima(&mut right, b'n', ["ab", "c"]);
        assert_ne!(left, right);
    }

    #[test]
    fn empty_sketch_has_a_fixed_sentinel_in_every_slot() {
        let empty = InstructionFeatures {
            byte_hash: 0,
            normalized_hash: String::new(),
            mnemonic_histogram: BTreeMap::new(),
            mnemonic_ngrams: BTreeMap::new(),
            prime_product: 1,
        };
        assert_eq!(
            minhash(&empty, &ReferenceFeatures::default(), 3),
            [u64::MAX; 3]
        );
    }
}
