use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};

use crate::error::{EngineError, EngineResult};

pub const ERROR_ANALYSIS_PROTOCOL: &str = "pr-shape-v2-v1-error-taxonomy-dev1";

#[derive(Clone, Debug, Deserialize)]
pub struct V1GoldRow {
    pub source_id: String,
    pub external_contract_change: bool,
    pub touched_surfaces: Vec<String>,
    pub breaking_plausibility: String,
    pub rationale: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct V1PredictionRow {
    pub id: String,
    pub status: String,
    pub external_contract_change: Option<bool>,
    pub touched_surfaces: Vec<String>,
    pub breaking_plausibility: String,
    pub confidence: String,
    pub rationale: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct V1CohortRow {
    pub id: String,
    pub split: String,
    pub population: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct V1ErrorAnalysis {
    pub protocol: &'static str,
    pub evaluated_rows: u64,
    pub classifier_abstentions: u64,
    pub external_contract: BinaryErrors,
    pub breaking_plausibility: BinaryErrors,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct BinaryErrors {
    pub false_negative_count: u64,
    pub false_positive_count: u64,
    pub false_negatives_by_population: BTreeMap<String, u64>,
    pub false_negatives_by_surface: BTreeMap<String, u64>,
    pub false_negatives_by_taxonomy: BTreeMap<String, u64>,
    pub false_negatives: Vec<ErrorCase>,
    pub false_positives: Vec<ErrorCase>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ErrorCase {
    pub id: String,
    pub split: String,
    pub population: String,
    pub classifier_status: String,
    pub confidence: String,
    pub gold_surfaces: Vec<String>,
    pub predicted_surfaces: Vec<String>,
    pub missed_surfaces: Vec<String>,
    pub taxonomy: Vec<String>,
    pub gold_rationale: String,
    pub predicted_rationale: String,
}

pub fn analyze_v1_errors(
    gold: Vec<V1GoldRow>,
    predictions: Vec<V1PredictionRow>,
    cohort: Vec<V1CohortRow>,
) -> EngineResult<V1ErrorAnalysis> {
    let predictions = prediction_index(predictions)?;
    let cohort = cohort_index(cohort)?;
    let mut external = BinaryErrors::default();
    let mut breaking = BinaryErrors::default();
    let mut evaluated_rows = 0;
    let mut abstentions = 0;
    for gold in gold {
        let Some(meta) = cohort.get(&gold.source_id) else {
            return Err(missing("cohort", &gold.source_id));
        };
        if meta.split == "calibration" {
            continue;
        }
        let Some(prediction) = predictions.get(&gold.source_id) else {
            return Err(missing("prediction", &gold.source_id));
        };
        evaluated_rows += 1;
        abstentions += u64::from(prediction.status != "classified");
        record_external(&mut external, &gold, prediction, meta);
        record_breaking(&mut breaking, &gold, prediction, meta);
    }
    sort_cases(&mut external);
    sort_cases(&mut breaking);
    Ok(V1ErrorAnalysis {
        protocol: ERROR_ANALYSIS_PROTOCOL,
        evaluated_rows,
        classifier_abstentions: abstentions,
        external_contract: external,
        breaking_plausibility: breaking,
    })
}

fn prediction_index(rows: Vec<V1PredictionRow>) -> EngineResult<HashMap<String, V1PredictionRow>> {
    unique_index(rows, |row| &row.id, "prediction")
}

fn cohort_index(rows: Vec<V1CohortRow>) -> EngineResult<HashMap<String, V1CohortRow>> {
    unique_index(rows, |row| &row.id, "cohort")
}

fn unique_index<T, F>(rows: Vec<T>, key: F, kind: &str) -> EngineResult<HashMap<String, T>>
where
    F: Fn(&T) -> &String,
{
    let mut index = HashMap::new();
    for row in rows {
        let id = key(&row).clone();
        if index.insert(id.clone(), row).is_some() {
            return Err(EngineError::InvalidEvidence(format!(
                "duplicate {kind} row for {id}"
            )));
        }
    }
    Ok(index)
}

fn record_external(
    errors: &mut BinaryErrors,
    gold: &V1GoldRow,
    prediction: &V1PredictionRow,
    meta: &V1CohortRow,
) {
    match (
        gold.external_contract_change,
        prediction.external_contract_change,
    ) {
        (true, Some(false) | None) => record_false_negative(errors, gold, prediction, meta),
        (false, Some(true)) => record_false_positive(errors, gold, prediction, meta),
        _ => {}
    }
}

fn record_breaking(
    errors: &mut BinaryErrors,
    gold: &V1GoldRow,
    prediction: &V1PredictionRow,
    meta: &V1CohortRow,
) {
    let gold_positive = gold.breaking_plausibility == "plausible";
    let predicted_positive = prediction.breaking_plausibility == "plausible";
    match (gold_positive, predicted_positive) {
        (true, false) => record_false_negative(errors, gold, prediction, meta),
        (false, true) => record_false_positive(errors, gold, prediction, meta),
        _ => {}
    }
}

fn record_false_negative(
    errors: &mut BinaryErrors,
    gold: &V1GoldRow,
    prediction: &V1PredictionRow,
    meta: &V1CohortRow,
) {
    let case = error_case(gold, prediction, meta);
    errors.false_negative_count += 1;
    increment(&mut errors.false_negatives_by_population, &meta.population);
    for surface in &gold.touched_surfaces {
        increment(&mut errors.false_negatives_by_surface, surface);
    }
    for category in &case.taxonomy {
        increment(&mut errors.false_negatives_by_taxonomy, category);
    }
    errors.false_negatives.push(case);
}

fn record_false_positive(
    errors: &mut BinaryErrors,
    gold: &V1GoldRow,
    prediction: &V1PredictionRow,
    meta: &V1CohortRow,
) {
    errors.false_positive_count += 1;
    errors
        .false_positives
        .push(error_case(gold, prediction, meta));
}

fn error_case(gold: &V1GoldRow, prediction: &V1PredictionRow, meta: &V1CohortRow) -> ErrorCase {
    let predicted: BTreeSet<&str> = prediction
        .touched_surfaces
        .iter()
        .map(String::as_str)
        .collect();
    let missed_surfaces: Vec<String> = gold
        .touched_surfaces
        .iter()
        .filter(|surface| !predicted.contains(surface.as_str()))
        .cloned()
        .collect();
    ErrorCase {
        id: gold.source_id.clone(),
        split: meta.split.clone(),
        population: meta.population.clone(),
        classifier_status: prediction.status.clone(),
        confidence: prediction.confidence.clone(),
        gold_surfaces: gold.touched_surfaces.clone(),
        predicted_surfaces: prediction.touched_surfaces.clone(),
        taxonomy: taxonomy(&gold.touched_surfaces),
        missed_surfaces,
        gold_rationale: gold.rationale.clone(),
        predicted_rationale: prediction.rationale.clone(),
    }
}

fn taxonomy(surfaces: &[String]) -> Vec<String> {
    let mut categories = BTreeSet::new();
    for surface in surfaces {
        categories.insert(surface_taxonomy(surface).to_string());
    }
    categories.into_iter().collect()
}

fn surface_taxonomy(surface: &str) -> &str {
    match surface {
        "event_contract" => "wire_or_event_contract",
        "platform_toolchain_compatibility" => "platform_or_toolchain_contract",
        "configuration" | "environment" | "deployment" => "operator_contract",
        "database" => "persisted_data_contract",
        "public_api" | "cli" => "direct_user_interface_contract",
        "dependency" => "dependency_or_integration_contract",
        "auth_security" => "security_policy_contract",
        _ => "unmapped_surface",
    }
}

fn increment(counts: &mut BTreeMap<String, u64>, key: &str) {
    *counts.entry(key.into()).or_default() += 1;
}

fn sort_cases(errors: &mut BinaryErrors) {
    errors
        .false_negatives
        .sort_by(|left, right| left.id.cmp(&right.id));
    errors
        .false_positives
        .sort_by(|left, right| left.id.cmp(&right.id));
}

fn missing(kind: &str, id: &str) -> EngineError {
    EngineError::InvalidEvidence(format!("missing {kind} row for {id}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excludes_calibration_and_groups_test_false_negatives() {
        let gold = vec![gold("calibration#1", true), gold("test#1", true)];
        let predictions = vec![
            prediction("calibration#1", false),
            prediction("test#1", false),
        ];
        let cohort = vec![
            cohort("calibration#1", "calibration"),
            cohort("test#1", "test_population"),
        ];
        let report =
            analyze_v1_errors(gold, predictions, cohort).unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(report.evaluated_rows, 1);
        assert_eq!(report.external_contract.false_negative_count, 1);
        assert_eq!(
            report.external_contract.false_negatives_by_taxonomy["wire_or_event_contract"],
            1
        );
    }

    fn gold(id: &str, external: bool) -> V1GoldRow {
        V1GoldRow {
            source_id: id.into(),
            external_contract_change: external,
            touched_surfaces: vec!["event_contract".into()],
            breaking_plausibility: "not_demonstrated".into(),
            rationale: "gold rationale".into(),
        }
    }

    fn prediction(id: &str, external: bool) -> V1PredictionRow {
        V1PredictionRow {
            id: id.into(),
            status: "classified".into(),
            external_contract_change: Some(external),
            touched_surfaces: Vec::new(),
            breaking_plausibility: "not_demonstrated".into(),
            confidence: "high".into(),
            rationale: "prediction rationale".into(),
        }
    }

    fn cohort(id: &str, split: &str) -> V1CohortRow {
        V1CohortRow {
            id: id.into(),
            split: split.into(),
            population: "oss".into(),
        }
    }
}
