use std::{borrow::Cow, collections::BTreeMap};

use plx::{FunctionDetail, Instruction};
use xxhash_rust::xxh3::{Xxh3, xxh3_64};

use crate::normalized_hash;

const PRIME_COUNT: usize = 1024;
const MNEMONIC_PRIMES: [u64; PRIME_COUNT] = odd_primes();
// The largest prime below 2^64 keeps every nonzero prime product nonzero.
const PRODUCT_MODULUS: u128 = 18_446_744_073_709_551_557;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InstructionFeatures {
    pub byte_hash: u64,
    pub normalized_hash: String,
    pub mnemonic_histogram: BTreeMap<String, u32>,
    pub mnemonic_ngrams: BTreeMap<Vec<String>, u32>,
    pub prime_product: u64,
}

pub(crate) fn instruction_features(
    detail: &FunctionDetail,
    symbols: &BTreeMap<i64, String>,
    ngram_size: usize,
    keep_blocks: bool,
) -> (
    InstructionFeatures,
    BTreeMap<i64, InstructionFeatures>,
    BTreeMap<i64, u64>,
) {
    let mut instructions_by_block: BTreeMap<i64, Vec<&Instruction>> = BTreeMap::new();
    for instruction in &detail.instructions {
        instructions_by_block
            .entry(instruction.block_id)
            .or_default()
            .push(instruction);
    }

    let (byte_hash, normalized_hash) = hashes(&detail.instructions, symbols);
    let mut function = InstructionFeatures {
        byte_hash,
        normalized_hash,
        mnemonic_histogram: BTreeMap::new(),
        mnemonic_ngrams: BTreeMap::new(),
        prime_product: 1,
    };
    let mut blocks = BTreeMap::new();
    let mut labels = BTreeMap::new();
    for block in &detail.blocks {
        let instructions = instructions_by_block
            .get(&block.id)
            .map_or(&[][..], Vec::as_slice);
        let summary = block_features(instructions, symbols, ngram_size);
        merge_counts(
            &mut function.mnemonic_histogram,
            &summary.mnemonic_histogram,
        );
        // Do not introduce instruction adjacency between different basic blocks.
        merge_counts(&mut function.mnemonic_ngrams, &summary.mnemonic_ngrams);
        function.prime_product = multiply(function.prime_product, summary.prime_product);
        labels.insert(
            block.id,
            wl_seed(instructions, symbols, &summary.normalized_hash),
        );
        if keep_blocks {
            blocks.insert(block.id, summary);
        }
    }
    (function, blocks, labels)
}

fn block_features(
    instructions: &[&Instruction],
    symbols: &BTreeMap<i64, String>,
    ngram_size: usize,
) -> InstructionFeatures {
    let (byte_hash, normalized_hash) = hashes(instructions.iter().copied(), symbols);
    let mnemonics: Vec<_> = instructions
        .iter()
        .map(|instruction| instruction.mnemonic.to_ascii_lowercase())
        .collect();
    let mut mnemonic_histogram = BTreeMap::new();
    let mut prime_product = 1;
    for mnemonic in &mnemonics {
        *mnemonic_histogram.entry(mnemonic.clone()).or_default() += 1;
        let bucket = (xxh3_64(mnemonic.as_bytes()) % PRIME_COUNT as u64) as usize;
        prime_product = multiply(prime_product, MNEMONIC_PRIMES[bucket]);
    }
    let mut mnemonic_ngrams = BTreeMap::new();
    if ngram_size != 0 {
        for window in mnemonics.windows(ngram_size) {
            *mnemonic_ngrams.entry(window.to_vec()).or_default() += 1;
        }
    }
    InstructionFeatures {
        byte_hash,
        normalized_hash,
        mnemonic_histogram,
        mnemonic_ngrams,
        prime_product,
    }
}

fn hashes<'a>(
    instructions: impl IntoIterator<Item = &'a Instruction>,
    symbols: &BTreeMap<i64, String>,
) -> (u64, String) {
    let mut bytes = Xxh3::new();
    let mut normalized = Vec::new();
    for instruction in instructions {
        bytes.update(&instruction.bytes);
        normalized.push(instruction.norm.as_str());
    }
    (bytes.digest(), normalized_hash(&normalized, symbols))
}

fn wl_seed(
    instructions: &[&Instruction],
    symbols: &BTreeMap<i64, String>,
    block_hash: &str,
) -> u64 {
    // The graph's edges encode branch structure independently of block numbering.
    let hash = if instructions
        .iter()
        .any(|instruction| instruction.norm.contains("bb:"))
    {
        let normalized: Vec<_> = instructions
            .iter()
            .map(|instruction| {
                if !instruction.norm.contains("bb:") {
                    return Cow::Borrowed(instruction.norm.as_str());
                }
                let tokens = instruction
                    .norm
                    .split_whitespace()
                    .map(|token| {
                        if token
                            .strip_prefix("bb:")
                            .is_some_and(|number| number.parse::<i64>().is_ok())
                        {
                            "bb"
                        } else {
                            token
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(" ");
                Cow::Owned(tokens)
            })
            .collect();
        Cow::Owned(normalized_hash(&normalized, symbols))
    } else {
        Cow::Borrowed(block_hash)
    };
    u64::from_str_radix(&hash, 16).expect("normalized_hash returns a hexadecimal u64")
}

fn merge_counts<K: Clone + Ord>(total: &mut BTreeMap<K, u32>, block: &BTreeMap<K, u32>) {
    for (key, count) in block {
        *total.entry(key.clone()).or_default() += count;
    }
}

fn multiply(left: u64, right: u64) -> u64 {
    ((u128::from(left) * u128::from(right)) % PRODUCT_MODULUS) as u64
}

const fn odd_primes() -> [u64; PRIME_COUNT] {
    let mut primes = [0; PRIME_COUNT];
    let mut count = 0;
    let mut candidate = 3u64;
    while count < PRIME_COUNT {
        let mut divisor = 3;
        while divisor * divisor <= candidate && !candidate.is_multiple_of(divisor) {
            divisor += 2;
        }
        if divisor * divisor > candidate {
            primes[count] = candidate;
            count += 1;
        }
        candidate += 2;
    }
    primes
}

#[cfg(test)]
mod tests {
    use plx::{Block, FuncId, FunctionInfo};
    use proptest::prelude::*;

    use super::*;

    const MOV: u8 = 0;
    const NOP: u8 = 1;
    const RET: u8 = 2;

    fn detail_with_blocks(shapes: &[&[u8]]) -> FunctionDetail {
        let mut blocks = Vec::new();
        let mut instructions = Vec::new();
        let mut rva = 0;
        for (index, shape) in shapes.iter().enumerate() {
            let block_id = i64::try_from(index).unwrap() + 10;
            let start_rva = rva;
            for (idx, value) in shape.iter().enumerate() {
                let (mnemonic, bytes, operands, normalized): (&str, &[u8], &str, &str) =
                    match *value {
                        MOV => ("MOV", &[0x89, 0xc0], "eax, eax", "mov eax eax"),
                        NOP => ("NOP", &[0x90], "", "nop"),
                        RET => ("RET", &[0xc3], "", "ret"),
                        _ => unreachable!(),
                    };
                instructions.push(Instruction {
                    block_id,
                    idx: i64::try_from(idx).unwrap(),
                    rva,
                    bytes: bytes.to_vec(),
                    mnemonic: mnemonic.to_owned(),
                    operands: operands.to_owned(),
                    norm: normalized.to_owned(),
                });
                rva += i64::try_from(bytes.len()).unwrap();
            }
            blocks.push(Block {
                id: block_id,
                function_id: FuncId(1),
                start_rva,
                end_rva: rva,
                n_insns: i64::try_from(shape.len()).unwrap(),
                flags: 0,
            });
        }
        FunctionDetail {
            function: FunctionInfo {
                id: FuncId(1),
                entry_rva: 0,
                name: None,
                name_source: "inferred".to_owned(),
                demangled: None,
                size: rva,
                n_blocks: i64::try_from(blocks.len()).unwrap(),
                n_insns: i64::try_from(instructions.len()).unwrap(),
                flags: 0,
            },
            chunks: Vec::new(),
            blocks,
            instructions,
            edges: Vec::new(),
            calls: Vec::new(),
            references: Vec::new(),
            ir_summary: None,
            tags: Vec::new(),
        }
    }

    #[test]
    fn measures_instruction_features_at_each_granularity() {
        let detail = detail_with_blocks(&[&[MOV, NOP, RET], &[MOV, RET, NOP]]);
        let (function, blocks, labels) = instruction_features(&detail, &BTreeMap::new(), 3, true);

        assert_eq!(function.byte_hash, 0x2fb5612af31b9b55);
        assert_eq!(function.normalized_hash, "c338c5e8823dc58e");
        assert_eq!(
            function.mnemonic_histogram,
            BTreeMap::from([("mov".into(), 2), ("nop".into(), 2), ("ret".into(), 2)]),
        );
        assert_eq!(
            function.mnemonic_ngrams,
            BTreeMap::from([
                (vec!["mov".into(), "nop".into(), "ret".into()], 1),
                (vec!["mov".into(), "ret".into(), "nop".into()], 1),
            ]),
        );
        assert_eq!(function.prime_product, 15_640_793_930_504_017_247);

        assert_eq!(blocks[&10].byte_hash, 0x36fe3beadb25a84e);
        assert_eq!(blocks[&10].normalized_hash, "7eec6243cea26ee7");
        assert_eq!(labels[&10], 0x7eec6243cea26ee7);
        assert_eq!(blocks[&11].byte_hash, 0x7dec8da6d3402641);
        assert_eq!(blocks[&11].normalized_hash, "a2c1f5d0e6d46f56");
        assert_eq!(
            blocks[&10].mnemonic_histogram,
            BTreeMap::from([("mov".into(), 1), ("nop".into(), 1), ("ret".into(), 1)]),
        );
        assert_eq!(
            blocks[&10].mnemonic_ngrams,
            BTreeMap::from([(vec!["mov".into(), "nop".into(), "ret".into()], 1)]),
        );
        // The mnemonic buckets for mov, nop and ret map to these odd primes.
        assert_eq!(blocks[&10].prime_product, 3613 * 6301 * 2687);
        assert_eq!(blocks[&10].prime_product, blocks[&11].prime_product);
    }

    #[test]
    fn graph_seed_ignores_branch_destination_ordinals() {
        let mut detail = detail_with_blocks(&[&[MOV, NOP, RET]]);
        let symbols = BTreeMap::new();
        detail.instructions[1].norm = "jmp bb:1".to_owned();
        let (before, blocks_before, labels_before) =
            instruction_features(&detail, &symbols, 3, true);
        detail.instructions[1].norm = "jmp bb:8".to_owned();
        let (after, blocks_after, labels_after) = instruction_features(&detail, &symbols, 3, true);

        assert_ne!(before.normalized_hash, after.normalized_hash);
        assert_ne!(
            blocks_before[&10].normalized_hash,
            blocks_after[&10].normalized_hash
        );
        assert_eq!(labels_before, labels_after);
    }

    proptest! {
        #[test]
        fn reordering_blocks_preserves_histogram_ngrams_and_prime_product(
            shapes in prop::collection::vec(prop::collection::vec(0u8..3, 1..8), 0..6),
            ngram_size in 1usize..6,
        ) {
            let forward: Vec<_> = shapes.iter().map(Vec::as_slice).collect();
            let backward: Vec<_> = forward.iter().rev().copied().collect();
            let symbols = BTreeMap::new();
            let original = instruction_features(&detail_with_blocks(&forward), &symbols, ngram_size, true).0;
            let reordered = instruction_features(&detail_with_blocks(&backward), &symbols, ngram_size, true).0;

            prop_assert_eq!(original.mnemonic_histogram, reordered.mnemonic_histogram);
            prop_assert_eq!(original.mnemonic_ngrams, reordered.mnemonic_ngrams);
            prop_assert_eq!(original.prime_product, reordered.prime_product);
            prop_assert_ne!(original.prime_product, 0);
        }
    }
}
