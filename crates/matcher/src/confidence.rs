//! Logistic match confidence from the matching stage and candidate evidence.

use crate::Stage;

/// Logistic coefficients for match confidence.
///
/// `confidence = 1 / (1 + exp(-(prior[stage] + similarity * s + margin * m + neighbors * a)))`.
/// The defaults are hand-set; `scripts/fit_weights.py` fits them on labeled pairs.
#[derive(Clone, Debug, PartialEq)]
pub struct ConfidenceWeights {
    pub plugin: f64,
    pub anchor_name: f64,
    pub anchor_hash: f64,
    pub anchor_ref: f64,
    pub propagation: f64,
    pub assignment: f64,
    pub similarity: f64,
    pub margin: f64,
    pub neighbor_agreement: f64,
}

impl Default for ConfidenceWeights {
    fn default() -> Self {
        Self {
            plugin: 4.0,
            anchor_name: 3.2,
            anchor_hash: 2.65,
            anchor_ref: 2.0,
            propagation: -0.5,
            assignment: -1.3,
            similarity: 2.2,
            margin: 1.5,
            neighbor_agreement: 1.1,
        }
    }
}

/// The candidate measurements that enter the confidence formula besides similarity.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ConfidenceInputs {
    /// Similarity lead over the best alternative for either endpoint; zero for anchors.
    pub margin: f64,
    /// Share of already matched neighbors that keep the same relation.
    pub neighbor_agreement: f64,
}

impl ConfidenceWeights {
    /// Return the stage prior, the logistic intercept for that stage.
    pub fn prior(&self, stage: Stage) -> f64 {
        match stage {
            Stage::Plugin => self.plugin,
            Stage::AnchorName => self.anchor_name,
            Stage::AnchorHash => self.anchor_hash,
            Stage::AnchorRef => self.anchor_ref,
            Stage::Propagation => self.propagation,
            Stage::Assignment => self.assignment,
        }
    }

    /// Return every coefficient, for validation by configuration readers.
    pub fn values(&self) -> [f64; 9] {
        [
            self.plugin,
            self.anchor_name,
            self.anchor_hash,
            self.anchor_ref,
            self.propagation,
            self.assignment,
            self.similarity,
            self.margin,
            self.neighbor_agreement,
        ]
    }

    pub(crate) fn confidence(
        &self,
        stage: Stage,
        similarity: f64,
        inputs: ConfidenceInputs,
    ) -> f64 {
        let logit = self.prior(stage)
            + self.similarity * similarity
            + self.margin * inputs.margin
            + self.neighbor_agreement * inputs.neighbor_agreement;
        1.0 / (1.0 + (-logit).exp())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_keep_the_hand_set_formula() {
        let weights = ConfidenceWeights::default();
        let inputs = ConfidenceInputs {
            margin: 0.2,
            neighbor_agreement: 0.5,
        };
        let expected = 1.0 / (1.0 + (-(-0.5 + 2.2 * 0.8 + 1.5 * 0.2 + 1.1 * 0.5_f64)).exp());
        assert!((weights.confidence(Stage::Propagation, 0.8, inputs) - expected).abs() < 1e-12);
        assert!(
            weights.confidence(Stage::AnchorName, 0.5, ConfidenceInputs::default())
                > weights.confidence(Stage::Assignment, 0.5, ConfidenceInputs::default())
        );
    }

    #[test]
    fn coefficients_change_the_result() {
        let weights = ConfidenceWeights {
            assignment: 0.0,
            similarity: 0.0,
            margin: 0.0,
            neighbor_agreement: 0.0,
            ..ConfidenceWeights::default()
        };
        let inputs = ConfidenceInputs {
            margin: 1.0,
            neighbor_agreement: 1.0,
        };
        assert_eq!(weights.confidence(Stage::Assignment, 1.0, inputs), 0.5);
    }
}
