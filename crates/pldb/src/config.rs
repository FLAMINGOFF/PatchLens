use differ::DiffConfig;
use features::FeatureConfig;
use matcher::{ConfidenceWeights, MatchConfig, MatchWeights};
use plx::FuncId;
use serde::Deserialize;
use serde_json::Value;

use crate::PldbError;

pub(crate) struct Config {
    pub(crate) json: String,
    pub(crate) features: FeatureConfig,
    pub(crate) matcher: MatchConfig,
    pub(crate) differ: DiffConfig,
}

impl Config {
    pub(crate) fn parse(input: &str) -> Result<Self, PldbError> {
        let value: Value = serde_json::from_str(input)?;
        if !value.is_object() {
            return Err(PldbError::Input(
                "Session configuration must be a JSON object".to_owned(),
            ));
        }
        for (name, section) in [
            ("features", value.get("features")),
            ("matcher", value.get("matcher")),
            ("differ", value.get("differ")),
            (
                "matcher.weights",
                value
                    .get("matcher")
                    .and_then(|section| section.get("weights")),
            ),
            (
                "matcher.confidence",
                value
                    .get("matcher")
                    .and_then(|section| section.get("confidence")),
            ),
        ] {
            if section.is_some_and(|section| !section.is_object()) {
                return Err(PldbError::Input(format!("{name} must be a JSON object")));
            }
        }
        let settings: Settings = serde_json::from_str(input)?;
        let json = serde_json::to_string(&value)?;
        if settings.features.ngram_size == 0 || settings.features.minhash_size == 0 {
            return Err(PldbError::Input(
                "Feature n-gram and MinHash sizes must be positive".to_owned(),
            ));
        }
        for (label, value) in [
            ("matcher.min_similarity", settings.matcher.min_similarity),
            ("differ.deletion_cost", settings.differ.deletion_cost),
        ] {
            if !(0.0..=1.0).contains(&value) {
                return Err(PldbError::Input(format!("{label} must be between 0 and 1")));
            }
        }
        let weights = settings.matcher.weights;
        if [
            weights.mnemonic_histogram,
            weights.mnemonic_ngrams,
            weights.cfg,
            weights.references,
            weights.minhash,
            weights.normalized,
        ]
        .into_iter()
        .any(|value| !value.is_finite() || value < 0.0)
        {
            return Err(PldbError::Input(
                "Matching weights must be finite and nonnegative".to_owned(),
            ));
        }
        let confidence = settings.matcher.confidence;
        if confidence
            .values()
            .into_iter()
            .any(|value| !value.is_finite())
        {
            return Err(PldbError::Input(
                "Confidence coefficients must be finite".to_owned(),
            ));
        }
        Ok(Self {
            json,
            features: FeatureConfig {
                ngram_size: settings.features.ngram_size,
                wl_rounds: settings.features.wl_rounds,
                minhash_size: settings.features.minhash_size,
            },
            matcher: MatchConfig {
                min_similarity: settings.matcher.min_similarity,
                top_k: settings.matcher.top_k,
                seed_pairs: settings
                    .matcher
                    .seed_pairs
                    .into_iter()
                    .map(|(old, new)| (FuncId(old), FuncId(new)))
                    .collect(),
                weights: MatchWeights {
                    mnemonic_histogram: weights.mnemonic_histogram,
                    mnemonic_ngrams: weights.mnemonic_ngrams,
                    cfg: weights.cfg,
                    references: weights.references,
                    minhash: weights.minhash,
                    normalized: weights.normalized,
                },
                confidence: confidence.into(),
            },
            differ: DiffConfig {
                top_k: settings.differ.top_k,
                deletion_cost: settings.differ.deletion_cost,
            },
        })
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Settings {
    features: FeatureSettings,
    matcher: MatcherSettings,
    differ: DiffSettings,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FeatureSettings {
    ngram_size: usize,
    wl_rounds: usize,
    minhash_size: usize,
}

impl Default for FeatureSettings {
    fn default() -> Self {
        let defaults = FeatureConfig::default();
        Self {
            ngram_size: defaults.ngram_size,
            wl_rounds: defaults.wl_rounds,
            minhash_size: defaults.minhash_size,
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct MatcherSettings {
    min_similarity: f64,
    top_k: usize,
    seed_pairs: Vec<(i64, i64)>,
    weights: WeightSettings,
    confidence: ConfidenceSettings,
}

impl Default for MatcherSettings {
    fn default() -> Self {
        let defaults = MatchConfig::default();
        Self {
            min_similarity: defaults.min_similarity,
            top_k: defaults.top_k,
            seed_pairs: Vec::new(),
            weights: WeightSettings::default(),
            confidence: ConfidenceSettings::default(),
        }
    }
}

/// Logistic confidence coefficients; stage priors are named after the stages.
#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ConfidenceSettings {
    plugin: f64,
    anchor_name: f64,
    anchor_hash: f64,
    anchor_ref: f64,
    propagation: f64,
    assignment: f64,
    similarity: f64,
    margin: f64,
    neighbor_agreement: f64,
}

impl ConfidenceSettings {
    fn values(&self) -> [f64; 9] {
        ConfidenceWeights::from(self).values()
    }
}

impl Default for ConfidenceSettings {
    fn default() -> Self {
        let defaults = ConfidenceWeights::default();
        Self {
            plugin: defaults.plugin,
            anchor_name: defaults.anchor_name,
            anchor_hash: defaults.anchor_hash,
            anchor_ref: defaults.anchor_ref,
            propagation: defaults.propagation,
            assignment: defaults.assignment,
            similarity: defaults.similarity,
            margin: defaults.margin,
            neighbor_agreement: defaults.neighbor_agreement,
        }
    }
}

impl From<&ConfidenceSettings> for ConfidenceWeights {
    fn from(settings: &ConfidenceSettings) -> Self {
        Self {
            plugin: settings.plugin,
            anchor_name: settings.anchor_name,
            anchor_hash: settings.anchor_hash,
            anchor_ref: settings.anchor_ref,
            propagation: settings.propagation,
            assignment: settings.assignment,
            similarity: settings.similarity,
            margin: settings.margin,
            neighbor_agreement: settings.neighbor_agreement,
        }
    }
}

impl From<ConfidenceSettings> for ConfidenceWeights {
    fn from(settings: ConfidenceSettings) -> Self {
        Self::from(&settings)
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct WeightSettings {
    mnemonic_histogram: f64,
    mnemonic_ngrams: f64,
    cfg: f64,
    references: f64,
    minhash: f64,
    normalized: f64,
}

impl Default for WeightSettings {
    fn default() -> Self {
        let defaults = MatchWeights::default();
        Self {
            mnemonic_histogram: defaults.mnemonic_histogram,
            mnemonic_ngrams: defaults.mnemonic_ngrams,
            cfg: defaults.cfg,
            references: defaults.references,
            minhash: defaults.minhash,
            normalized: defaults.normalized,
        }
    }
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct DiffSettings {
    top_k: usize,
    deletion_cost: f64,
}

impl Default for DiffSettings {
    fn default() -> Self {
        let defaults = DiffConfig::default();
        Self {
            top_k: defaults.top_k,
            deletion_cost: defaults.deletion_cost,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_options_and_serializes_the_supplied_subset_canonically() {
        let config = Config::parse(
            r#"{"matcher":{"seed_pairs":[[2,4]],"weights":{"normalized":0.5}},"features":{"ngram_size":2}}"#,
        )
        .unwrap();
        assert_eq!(config.features.ngram_size, 2);
        assert_eq!(config.matcher.seed_pairs, [(FuncId(2), FuncId(4))]);
        assert_eq!(config.matcher.weights.normalized, 0.5);
        assert_eq!(
            config.differ.deletion_cost,
            DiffConfig::default().deletion_cost
        );
        assert_eq!(
            config.json,
            r#"{"features":{"ngram_size":2},"matcher":{"seed_pairs":[[2,4]],"weights":{"normalized":0.5}}}"#
        );
    }

    #[test]
    fn reads_confidence_coefficients_and_keeps_other_defaults() {
        let config =
            Config::parse(r#"{"matcher":{"confidence":{"assignment":-2.0,"margin":3.0}}}"#)
                .unwrap();
        let defaults = matcher::ConfidenceWeights::default();
        assert_eq!(
            config.matcher.confidence,
            matcher::ConfidenceWeights {
                assignment: -2.0,
                margin: 3.0,
                ..defaults
            }
        );
    }

    #[test]
    fn shipped_confidence_weights_match_the_defaults() {
        let shipped: Value =
            serde_json::from_str(include_str!("../../../python/patchlens/data/weights.json"))
                .unwrap();
        let config = Config::parse(
            &serde_json::json!({"matcher": {"confidence": shipped["confidence"]}}).to_string(),
        )
        .unwrap();
        assert_eq!(config.matcher.confidence, ConfidenceWeights::default());
    }

    #[test]
    fn rejects_invalid_or_unknown_configuration_before_comparing() {
        for config in [
            "null",
            "[]",
            r#"{"features":[1,0,1]}"#,
            r#"{"matcher":{"weights":[0.25,0.25,0.25,0.25,0,0]}}"#,
            r#"{"features":{"minhash_size":0}}"#,
            r#"{"features":{"ngram_size":null}}"#,
            r#"{"differ":{"deletion_cost":1.1}}"#,
            r#"{"matcher":{"weights":{"references":-1}}}"#,
            r#"{"matcher":{"topk":2}}"#,
            r#"{"matcher":{"confidence":[4.0]}}"#,
            r#"{"matcher":{"confidence":{"anchor":1.0}}}"#,
        ] {
            assert!(Config::parse(config).is_err(), "configuration: {config}");
        }
    }
}
