use orkia_application::OrkiaStore;
use orkia_domain::{CreateIssue, WebhookEnvelope};
use orkia_infrastructure::{PostgresStore, TokenCipher, crypto};
use orkia_migration::Migrator;
use sea_orm::{ConnectionTrait, Database, DbBackend, Statement};
use sea_orm_migration::MigratorTrait;
use serde_json::json;
use uuid::Uuid;

#[tokio::test]
async fn mutation_is_durable_idempotent_and_queued_before_github() {
    let Some(base_url) = std::env::var("ORKIA_TEST_DATABASE_URL").ok() else {
        return;
    };
    let database_name = format!("orkia_test_{}", Uuid::new_v4().simple());
    let mut admin_url = url::Url::parse(&base_url).expect("valid test database URL");
    admin_url.set_path("/postgres");
    let admin = Database::connect(admin_url.as_str())
        .await
        .expect("connect admin database");
    admin
        .execute_unprepared(&format!("CREATE DATABASE {database_name}"))
        .await
        .expect("create isolated database");
    let mut test_url = admin_url.clone();
    test_url.set_path(&format!("/{database_name}"));
    let db = Database::connect(test_url.as_str())
        .await
        .expect("connect isolated database");
    Migrator::up(&db, None).await.expect("apply migrations");

    let user_id = Uuid::new_v4();
    let namespace_id = Uuid::new_v4();
    let repository_id = Uuid::new_v4();
    db.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "INSERT INTO users (id, login) VALUES ($1, 'integration-user')",
        vec![user_id.into()],
    ))
    .await
    .expect("seed user");
    db.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres, "INSERT INTO namespaces (id, slug, display_name, kind) VALUES ($1, 'integration', 'Integration', 'organization')", vec![namespace_id.into()])).await.expect("seed namespace");
    db.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "INSERT INTO memberships (namespace_id, user_id, role) VALUES ($1, $2, 'owner')",
        vec![namespace_id.into(), user_id.into()],
    ))
    .await
    .expect("seed membership");
    db.execute_raw(Statement::from_sql_and_values(DbBackend::Postgres, "INSERT INTO repositories (id, namespace_id, slug, display_name, visibility) VALUES ($1, $2, 'repo', 'Repo', 'private')", vec![repository_id.into(), namespace_id.into()])).await.expect("seed repository");

    let cipher = TokenCipher::from_base64("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        .expect("test cipher");
    let store = PostgresStore::connect(test_url.as_str(), cipher)
        .await
        .expect("connect store");
    let input = CreateIssue {
        title: "Durable first".into(),
        body: "GitHub may be unavailable".into(),
    };
    let first = store
        .create_issue(user_id, repository_id, "same-command", input.clone())
        .await
        .expect("create issue");
    let replay = store
        .create_issue(user_id, repository_id, "same-command", input)
        .await
        .expect("replay issue command");
    assert_eq!(first.id, replay.id);
    assert_eq!(first.sync_state.as_str(), "pending");

    let profile = store
        .update_profile(
            user_id,
            &json!({
                "display_name": "Integration Person",
                "headline": "Building durable collaboration",
                "note": {"title": "Why I build", "body": "People stay responsible."}
            }),
        )
        .await
        .expect("update canonical profile");
    assert_eq!(profile["display_name"], "Integration Person");
    assert_eq!(profile["projects"][0]["id"], repository_id.to_string());
    assert_eq!(profile["roles"][0]["role"], "owner");
    assert_eq!(
        profile["contribution_rhythm"]
            .as_array()
            .expect("profile rhythm")
            .len(),
        91
    );
    assert!(profile["contribution_rhythm"][90]["date"].is_string());
    assert!(
        profile["contribution_rhythm"][90]["orkia"]
            .as_i64()
            .is_some_and(|count| count > 0)
    );
    assert_eq!(profile["contribution_rhythm"][90]["github"], 0);
    assert_eq!(
        profile["activity"]
            .as_array()
            .expect("profile activity")
            .len(),
        2
    );

    let counts = db.query_one_raw(Statement::from_sql_and_values(DbBackend::Postgres,
        "SELECT (SELECT count(*) FROM issues WHERE id = $1) AS issues, (SELECT count(*) FROM entity_versions WHERE entity_id = $1) AS versions, (SELECT count(*) FROM audit_events WHERE entity_id = $1) AS audits, (SELECT count(*) FROM sync_operations WHERE entity_id = $1) AS operations, (SELECT count(*) FROM outbox_messages WHERE aggregate_id = $1) AS outbox",
        vec![first.id.into()],
    )).await.expect("query durable records").expect("count row");
    for column in ["issues", "versions", "audits", "operations", "outbox"] {
        assert_eq!(
            counts.try_get::<i64>("", column).expect("count"),
            1,
            "{column}"
        );
    }

    let claimed = store
        .claim_outbox(10)
        .await
        .expect("claim transactional outbox");
    let issue_message = claimed
        .iter()
        .find(|message| message.aggregate_id == first.id)
        .expect("issue outbox message");
    store
        .mark_outbox_failed(issue_message.id, "NATS unavailable")
        .await
        .expect("return failed publish to outbox");
    let outbox_state = db
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT state FROM outbox_messages WHERE id = $1",
            vec![issue_message.id.into()],
        ))
        .await
        .expect("query outbox state")
        .expect("outbox row");
    assert_eq!(
        outbox_state.try_get::<String>("", "state").expect("state"),
        "pending"
    );

    assert!(
        store
            .record_consumer_receipt("test-consumer", "message-1")
            .await
            .expect("first receipt")
    );
    assert!(
        !store
            .record_consumer_receipt("test-consumer", "message-1")
            .await
            .expect("duplicate receipt")
    );
    let payload = json!({"action":"deleted","repository":{"id":991,"name":"gone","owner":{"login":"integration"}}});
    let body = payload.to_string();
    let webhook = WebhookEnvelope {
        delivery_id: "delivery-1".into(),
        event: "repository".into(),
        action: Some("deleted".into()),
        signature: "test".into(),
        headers: json!({}),
        payload,
        checksum: crypto::sha256_hex(body),
    };
    assert!(
        store
            .persist_webhook(webhook.clone())
            .await
            .expect("first webhook")
    );
    assert!(
        !store
            .persist_webhook(webhook)
            .await
            .expect("duplicate webhook")
    );
    let deleted = json!({"action":"deleted","repository":{"id":991,"name":"gone","owner":{"login":"integration"}}});
    store
        .apply_github_webhook("delivery-1", &deleted)
        .await
        .expect("normalize webhook");
    store
        .apply_github_webhook("delivery-1", &deleted)
        .await
        .expect("replay normalized webhook");
    let projection_count = db.query_one_raw(Statement::from_sql_and_values(DbBackend::Postgres, "SELECT count(*) AS count FROM feed_entries WHERE dedupe_key = 'github:repository:991:deleted'", vec![])).await.expect("query feed projection").expect("projection row");
    assert_eq!(
        projection_count.try_get::<i64>("", "count").expect("count"),
        1
    );

    drop(store);
    db.close().await.expect("close test database");
    admin
        .execute_unprepared(&format!("DROP DATABASE {database_name}"))
        .await
        .expect("drop isolated database");
    admin.close().await.expect("close admin database");
}
