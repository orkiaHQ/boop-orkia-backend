use sea_orm_migration::prelude::*;

mod m20260731_000001_bootstrap;
mod m20260731_000002_operational_guards;
mod m20260731_000003_repository_metadata;
mod m20260731_000004_user_profiles;
mod m20260731_000005_user_profile_revisions;
mod m20260801_000006_pull_request_shapes;
mod m20260801_000007_pull_request_commits;
mod m20260801_000008_code_analysis_and_change_sets;
mod m20260802_000009_canonical_changesets;

pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m20260731_000001_bootstrap::Migration),
            Box::new(m20260731_000002_operational_guards::Migration),
            Box::new(m20260731_000003_repository_metadata::Migration),
            Box::new(m20260731_000004_user_profiles::Migration),
            Box::new(m20260731_000005_user_profile_revisions::Migration),
            Box::new(m20260801_000006_pull_request_shapes::Migration),
            Box::new(m20260801_000007_pull_request_commits::Migration),
            Box::new(m20260801_000008_code_analysis_and_change_sets::Migration),
            Box::new(m20260802_000009_canonical_changesets::Migration),
        ]
    }
}
