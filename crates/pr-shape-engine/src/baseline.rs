use crate::canonical::canonical_sha256;
use crate::error::{EngineError, EngineResult};
use crate::features::FeatureExtractor;
use crate::model::{
    BASELINE_CONTRACT, BaselinePopulation, FeatureDistributions, PullRequestEvidence,
    RepositoryBaseline,
};

#[derive(Clone, Debug)]
pub struct BaselineBuilder {
    pub selection: String,
    pub observed_from: Option<String>,
    pub observed_until: Option<String>,
}

impl BaselineBuilder {
    pub fn build(
        &self,
        repository: &str,
        history: &[PullRequestEvidence],
    ) -> EngineResult<RepositoryBaseline> {
        if history.is_empty() {
            return Err(EngineError::EmptyBaseline);
        }
        let mut distributions = FeatureDistributions::default();
        let extractor = FeatureExtractor;
        for evidence in history {
            if !evidence.repository.eq_ignore_ascii_case(repository) {
                return Err(EngineError::InvalidEvidence(format!(
                    "{} does not belong to {repository}",
                    evidence.id
                )));
            }
            let features = extractor.extract(evidence)?;
            push_features(&mut distributions, &features);
        }
        sort_distributions(&mut distributions);
        Ok(RepositoryBaseline {
            contract_version: BASELINE_CONTRACT.into(),
            repository: repository.into(),
            population: BaselinePopulation {
                pull_request_count: history.len() as u64,
                observed_from: self.observed_from.clone(),
                observed_until: self.observed_until.clone(),
                selection: self.selection.clone(),
            },
            distributions,
            source_evidence_sha256: canonical_sha256(&history)?,
        })
    }
}

fn push_features(distributions: &mut FeatureDistributions, features: &crate::model::RawFeatures) {
    if let Some(value) = features.churn {
        distributions.churn.push(value);
    }
    if let Some(value) = features.changed_files {
        distributions.changed_files.push(value);
    }
    if let Some(value) = features.commits {
        distributions.commits.push(value);
    }
    distributions.module_count.push(features.module_count);
    if let Some(value) = features.normalized_file_entropy {
        distributions.normalized_file_entropy.push(value);
    }
}

fn sort_distributions(distributions: &mut FeatureDistributions) {
    distributions.churn.sort_unstable();
    distributions.changed_files.sort_unstable();
    distributions.commits.sort_unstable();
    distributions.module_count.sort_unstable();
    distributions
        .normalized_file_entropy
        .sort_by(f64::total_cmp);
}

/// Mid-rank empirical CDF. Equal values receive the centre of their rank band,
/// making ties deterministic and preventing a baseline median from becoming 1.
pub fn empirical_percentile<T: PartialOrd + PartialEq>(value: &T, sorted: &[T]) -> Option<f64> {
    if sorted.is_empty() {
        return None;
    }
    let less = sorted.iter().filter(|sample| *sample < value).count();
    let equal = sorted.iter().filter(|sample| *sample == value).count();
    Some((less as f64 + equal as f64 / 2.0) / sorted.len() as f64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empirical_percentile_uses_midrank_for_ties() {
        assert_eq!(empirical_percentile(&20, &[10, 20, 20, 40]), Some(0.5));
        assert_eq!(empirical_percentile(&5, &[10, 20, 20, 40]), Some(0.0));
        assert_eq!(empirical_percentile(&50, &[10, 20, 20, 40]), Some(1.0));
        assert_eq!(empirical_percentile(&1, &[]), None);
    }
}
