//! Explainable contributions to a local session ranking.

use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Weights {
    pub(crate) magnitude: f64,
    pub(crate) reach: f64,
    pub(crate) advisory: f64,
    pub(crate) noise: f64,
}

impl Default for Weights {
    fn default() -> Self {
        Self {
            magnitude: 0.35,
            reach: 0.12,
            advisory: 0.30,
            noise: 0.30,
        }
    }
}

#[derive(Debug, Serialize)]
pub(crate) struct Breakdown {
    pub(crate) rules: f64,
    pub(crate) magnitude: f64,
    pub(crate) reach: f64,
    pub(crate) advisory: f64,
    pub(crate) noise: f64,
}

impl Breakdown {
    pub(crate) fn total(&self) -> f64 {
        self.rules + self.magnitude + self.reach + self.advisory + self.noise
    }
}

#[derive(Default)]
pub(crate) struct Edits {
    pub(crate) added: u64,
    pub(crate) removed: u64,
    pub(crate) modified: u64,
    pub(crate) edges: u64,
    pub(crate) instructions: u64,
}

#[derive(Default)]
pub(crate) struct Size {
    pub(crate) blocks: u64,
    pub(crate) instructions: u64,
    pub(crate) one_sided: bool,
}

pub(crate) fn contributions(
    weights: &Weights,
    edits: &Edits,
    size: &Size,
    rules: f64,
    entry_distance: Option<u64>,
    advisory_match: f64,
    noise_ratio: f64,
) -> Breakdown {
    Breakdown {
        rules,
        magnitude: weights.magnitude * magnitude(edits, size),
        reach: entry_distance.map_or(0.0, |distance| weights.reach / (1.0 + distance as f64)),
        advisory: weights.advisory * advisory_match,
        noise: 0.0 - weights.noise * noise_ratio,
    }
}

fn magnitude(edits: &Edits, size: &Size) -> f64 {
    let changed_blocks = edits
        .added
        .saturating_add(edits.removed)
        .saturating_add(edits.modified);
    let width = changed_blocks
        .max(edits.edges.div_ceil(2))
        .max(edits.instructions.div_ceil(16));
    if width == 0 {
        return 0.0;
    }

    // Prefer one to five new blocks and reduce the contribution of broad rewrites.
    let added_scale = match edits.added {
        0 => 0.80,
        1..=5 => 1.0,
        added => (5.0 / added as f64).sqrt(),
    };
    let width_scale = (5.0 / width.max(5) as f64).sqrt();
    let block_ratio = ratio(changed_blocks, size.blocks);
    let instruction_ratio = ratio(edits.instructions, size.instructions);
    let relative_change = (block_ratio + instruction_ratio) / 2.0;
    let concentration = 0.65 + 0.35 * 4.0 * relative_change * (1.0 - relative_change);
    let relation_scale = if size.one_sided { 0.25 } else { 1.0 };
    added_scale * width_scale * concentration * relation_scale
}

fn ratio(edited: u64, total: u64) -> f64 {
    edited.min(total) as f64 / total.max(1) as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shipped_scoring_weights_match_the_defaults() {
        let shipped: serde_json::Value =
            serde_json::from_str(include_str!("../../../python/patchlens/data/weights.json"))
                .unwrap();
        let weights: Weights = serde_json::from_value(shipped["scoring"].clone()).unwrap();
        let defaults = Weights::default();
        assert_eq!(
            [
                weights.magnitude,
                weights.reach,
                weights.advisory,
                weights.noise
            ],
            [
                defaults.magnitude,
                defaults.reach,
                defaults.advisory,
                defaults.noise
            ]
        );
    }

    #[test]
    fn contributions_match_hand_computed_example() {
        let edits = Edits {
            added: 2,
            modified: 1,
            instructions: 10,
            ..Edits::default()
        };
        let size = Size {
            blocks: 6,
            instructions: 20,
            one_sided: false,
        };
        let breakdown = contributions(&Weights::default(), &edits, &size, 0.48, Some(2), 0.0, 0.25);
        assert!((breakdown.rules - 0.48).abs() < 1e-12);
        assert!((breakdown.magnitude - 0.35).abs() < 1e-12);
        assert!((breakdown.reach - 0.04).abs() < 1e-12);
        assert_eq!(breakdown.advisory, 0.0);
        assert!((breakdown.noise - (-0.075)).abs() < 1e-12);
        assert!((breakdown.total() - 0.795).abs() < 1e-12);

        let matched = contributions(&Weights::default(), &edits, &size, 0.48, Some(2), 0.5, 0.25);
        assert!((matched.advisory - 0.15).abs() < 1e-12);
        assert!((matched.total() - 0.945).abs() < 1e-12);
    }

    #[test]
    fn concentrated_edits_outweigh_rewrites_and_whole_function_changes() {
        let size = Size {
            blocks: 20,
            instructions: 80,
            one_sided: false,
        };
        let local = Edits {
            added: 3,
            instructions: 12,
            ..Edits::default()
        };
        let broad = Edits {
            added: 18,
            instructions: 65,
            ..Edits::default()
        };
        let one_sided = Size {
            one_sided: true,
            ..size
        };
        let local_score = magnitude(&local, &size);
        assert!(local_score > magnitude(&broad, &size));
        assert!((magnitude(&local, &one_sided) - local_score / 4.0).abs() < 1e-12);
        assert_eq!(magnitude(&Edits::default(), &Size::default()), 0.0);
    }
}
