//! The single source of truth for a change set's headline numbers.
//!
//! Every count a change set reports — PRs, repos, shared files, dependency
//! edges, collision edges — is produced here, once, from one derivation. The old
//! divergence (an edge count in one resolver, a deduped-file count in a signal, a
//! unique-peer count in the shape facts) is exactly the class of bug this type
//! exists to make impossible: two numbers for the same thing in the same block.
//!
//! The tri-state [`Count`] also refuses to conflate "measured zero" with "not
//! measured". A `SCORED` count carries a value; an `UNSCORED`/`UNAVAILABLE` count
//! carries none, so a frontend can render "not scored" instead of a misleading
//! `0`. Invariant 1 (`SCORED ⟺ value present`) is guaranteed by construction:
//! the only way to build a `Count` is through the constructors below.

/// Whether a count was measured, is measurable but not yet computed, or is not
/// measurable for this object at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeasurementState {
    /// Value computed and trustworthy.
    Scored,
    /// Measurable, not yet computed (a missing trigger, not a real zero).
    Unscored,
    /// Not measurable for this object (source data absent).
    Unavailable,
}

/// One headline number of a change set, kept honest about whether it was
/// actually measured. Fields are private so invariant 1 cannot be violated: a
/// `Scored` count always has a value and a non-`Scored` count never does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Count {
    value: Option<i32>,
    state: MeasurementState,
}

impl Count {
    /// A measured value.
    pub fn scored(value: i32) -> Self {
        Self {
            value: Some(value),
            state: MeasurementState::Scored,
        }
    }

    /// Measurable, but not computed yet.
    pub fn unscored() -> Self {
        Self {
            value: None,
            state: MeasurementState::Unscored,
        }
    }

    /// Not measurable for this object.
    pub fn unavailable() -> Self {
        Self {
            value: None,
            state: MeasurementState::Unavailable,
        }
    }

    pub fn value(&self) -> Option<i32> {
        self.value
    }

    pub fn state(&self) -> MeasurementState {
        self.state
    }

    pub fn is_scored(&self) -> bool {
        self.state == MeasurementState::Scored
    }
}

/// Which invariant a [`ChangeSetMetrics`] violated, as returned by
/// [`ChangeSetMetrics::validate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetricsInvariant {
    /// Invariant 1: `state == Scored ⟺ value is present`.
    ValueStateMismatch,
    /// Invariant 2: a scored `prCount` is at least 2 (a group of one is not a group).
    PrCountBelowTwo,
    /// Invariant 3: `repoCount <= prCount`.
    RepoCountExceedsPrCount,
    /// Invariant 4: collisions cannot be scored without PRs being scored.
    CollisionsScoredWithoutPrs,
}

/// The five headline counts of a change set, all from one derivation, all under
/// one scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChangeSetMetrics {
    pub pr_count: Count,
    pub repo_count: Count,
    pub shared_file_count: Count,
    pub dependency_count: Count,
    pub collision_count: Count,
}

impl ChangeSetMetrics {
    /// Check the four cross-count invariants. Nothing on the detection path calls
    /// this — there they hold by construction, as `build_change_set` sets out —
    /// so its callers today are the tests, which exercise it directly and on the
    /// sets [`super::derive`] actually returns.
    pub fn validate(&self) -> Result<(), MetricsInvariant> {
        for c in [
            self.pr_count,
            self.repo_count,
            self.shared_file_count,
            self.dependency_count,
            self.collision_count,
        ] {
            if c.is_scored() != c.value.is_some() {
                return Err(MetricsInvariant::ValueStateMismatch);
            }
        }

        if let Some(pr) = scored_value(self.pr_count) {
            if pr < 2 {
                return Err(MetricsInvariant::PrCountBelowTwo);
            }
        }

        if let (Some(repos), Some(prs)) =
            (scored_value(self.repo_count), scored_value(self.pr_count))
        {
            if repos > prs {
                return Err(MetricsInvariant::RepoCountExceedsPrCount);
            }
        }

        if self.collision_count.is_scored() && !self.pr_count.is_scored() {
            return Err(MetricsInvariant::CollisionsScoredWithoutPrs);
        }

        Ok(())
    }
}

fn scored_value(c: Count) -> Option<i32> {
    if c.is_scored() { c.value } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scored_count_carries_a_value_unscored_never_does() {
        assert_eq!(Count::scored(3).value(), Some(3));
        assert_eq!(Count::scored(3).state(), MeasurementState::Scored);
        assert_eq!(Count::unscored().value(), None);
        assert_eq!(Count::unavailable().value(), None);
        assert!(!Count::unscored().is_scored());
    }

    fn valid() -> ChangeSetMetrics {
        ChangeSetMetrics {
            pr_count: Count::scored(3),
            repo_count: Count::scored(2),
            shared_file_count: Count::scored(5),
            dependency_count: Count::scored(1),
            collision_count: Count::scored(4),
        }
    }

    #[test]
    fn a_well_formed_change_set_validates() {
        assert_eq!(valid().validate(), Ok(()));
    }

    #[test]
    fn invariant_2_rejects_a_group_of_one() {
        let m = ChangeSetMetrics {
            pr_count: Count::scored(1),
            ..valid()
        };
        assert_eq!(m.validate(), Err(MetricsInvariant::PrCountBelowTwo));
    }

    #[test]
    fn invariant_3_rejects_more_repos_than_prs() {
        let m = ChangeSetMetrics {
            pr_count: Count::scored(2),
            repo_count: Count::scored(3),
            ..valid()
        };
        assert_eq!(m.validate(), Err(MetricsInvariant::RepoCountExceedsPrCount));
    }

    #[test]
    fn invariant_4_rejects_collisions_scored_without_prs() {
        // The `Dev` failure: 109 collisions reported while PRs are unscored.
        let m = ChangeSetMetrics {
            pr_count: Count::unscored(),
            collision_count: Count::scored(109),
            ..valid()
        };
        assert_eq!(
            m.validate(),
            Err(MetricsInvariant::CollisionsScoredWithoutPrs)
        );
    }

    #[test]
    fn a_partially_scored_change_set_is_honest_not_zero() {
        // Acceptance fixture (§1): 3 PRs / 2 repos, shared files not yet computed.
        // The unscored metric carries no value at all — never a bare `0`.
        let m = ChangeSetMetrics {
            pr_count: Count::scored(3),
            repo_count: Count::scored(2),
            shared_file_count: Count::unscored(),
            dependency_count: Count::scored(0),
            collision_count: Count::scored(0),
        };
        assert_eq!(m.validate(), Ok(()));
        assert_eq!(m.shared_file_count.value(), None);
        assert_eq!(m.shared_file_count.state(), MeasurementState::Unscored);
        // A measured zero stays a zero — reserved for what was actually counted.
        assert_eq!(m.dependency_count.value(), Some(0));
    }
}
