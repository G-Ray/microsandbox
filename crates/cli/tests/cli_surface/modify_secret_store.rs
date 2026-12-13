//! `--secret NAME:store=REF@HOST` coverage through the real CLI, without starting a VM.

use std::{
    path::Path,
    process::{Output, Stdio},
    time::Duration,
};

use microsandbox::SandboxConfig;
use microsandbox_db::{DbWriteConnection, entity::sandbox};
use microsandbox_migration::{Migrator, MigratorTrait};
use microsandbox_types::{
    HostPattern, SecretEntry, SecretSource, SecretSubstitution, SecretsConfig,
};
use sea_orm::{ActiveModelTrait, EntityTrait, Set};
use tokio::{io::AsyncWriteExt, process::Command, time::timeout};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const SANDBOX: &str = "modify-secret-store";
const SECRET_ENV: &str = "MSB_MODIFY_STORE_TOKEN";
const REFERENCE: &str = "tests/modify-store-token";
const STORED_SENTINEL: &str = "cli-store-secret-sentinel-9c41d2";
const HOST: &str = "api.example.test";
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Build an `msb` command isolated to `home` and the file secret store.
fn msb(home: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_msb"));
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("MSB_") {
            command.env_remove(key);
        }
    }
    command
        .env("MSB_HOME", home)
        .env("MSB_BACKEND", "local")
        .env("MSB_SECRET_STORE", "file")
        .env("NO_COLOR", "1")
        .kill_on_drop(true);
    command
}

async fn run(mut command: Command) -> Output {
    timeout(COMMAND_TIMEOUT, command.output())
        .await
        .expect("msb must finish without a running VM")
        .expect("spawn freshly built msb")
}

async fn secret_set(home: &Path, reference: &str, value: &str) -> Output {
    let mut command = msb(home);
    command
        .args(["secret", "set", reference, "--value-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("spawn freshly built msb");
    let mut stdin = child.stdin.take().expect("piped stdin");
    stdin.write_all(value.as_bytes()).await.unwrap();
    drop(stdin);

    timeout(COMMAND_TIMEOUT, child.wait_with_output())
        .await
        .expect("secret set must finish")
        .expect("collect secret set output")
}

async fn modify_secret(home: &Path, spec: &str) -> Output {
    let mut command = msb(home);
    command.args(["modify", SANDBOX, "--secret", spec]);
    run(command).await
}

/// Seed a stopped sandbox whose secret currently reads from the environment.
async fn seed_sandbox(home: &Path) -> (DbWriteConnection, i32, String) {
    let db_dir = home.join(microsandbox_utils::DB_SUBDIR);
    std::fs::create_dir_all(&db_dir).expect("create isolated database directory");
    let database = DbWriteConnection::open(
        &db_dir.join(microsandbox_utils::DB_FILENAME),
        Duration::from_secs(5),
        Duration::from_secs(5),
    )
    .await
    .expect("open fixture database");
    Migrator::up(database.inner(), None)
        .await
        .expect("apply real database migrations");

    let mut config = SandboxConfig::default();
    config.spec.name = SANDBOX.to_string();
    config.spec.network.secrets = Some(SecretsConfig {
        secrets: vec![SecretEntry {
            env_var: SECRET_ENV.to_string(),
            value: zeroize::Zeroizing::new(String::new()),
            source: Some(SecretSource::env(SECRET_ENV)),
            placeholder: format!("$MSB_{SECRET_ENV}"),
            allowed_hosts: vec![HostPattern::Exact(HOST.to_string())],
            substitution: SecretSubstitution::default(),
            passthrough_hosts: Vec::new(),
            violation_action: None,
            require_tls_identity: true,
        }],
        ..SecretsConfig::default()
    });
    let original_config = serde_json::to_string(&config).expect("serialize fixture config");
    let model = sandbox::ActiveModel {
        name: Set(SANDBOX.to_string()),
        config: Set(original_config.clone()),
        active_config: Set(None),
        status: Set(sandbox::SandboxStatus::Stopped),
        ephemeral: Set(false),
        created_at: Set(None),
        updated_at: Set(None),
        ..Default::default()
    }
    .insert(&database)
    .await
    .expect("insert stopped sandbox");

    (database, model.id, original_config)
}

async fn stored_config(database: &DbWriteConnection, id: i32) -> String {
    sandbox::Entity::find_by_id(id)
        .one(database)
        .await
        .unwrap()
        .expect("sandbox row remains")
        .config
}

fn assert_success(output: &Output, action: &str) {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stdout.contains(STORED_SENTINEL),
        "{action} exposed the secret"
    );
    assert!(
        !stderr.contains(STORED_SENTINEL),
        "{action} exposed the secret"
    );
    assert!(
        output.status.success(),
        "{action} failed: stdout={stdout}; stderr={stderr}"
    );
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[tokio::test]
async fn modify_records_store_reference_without_secret_value() {
    let home = tempfile::tempdir().expect("isolated home");
    let (database, id, _) = seed_sandbox(home.path()).await;

    assert_success(
        &secret_set(home.path(), REFERENCE, STORED_SENTINEL).await,
        "secret set",
    );

    let spec = format!("{SECRET_ENV}:store={REFERENCE}@{HOST}");
    let output = modify_secret(home.path(), &spec).await;

    assert_success(&output, "modify");
    let applied = stored_config(&database, id).await;
    assert!(
        !applied.contains(STORED_SENTINEL),
        "config must hold only the reference"
    );
    let config: SandboxConfig = serde_json::from_str(&applied).unwrap();
    let secrets = config
        .spec
        .network
        .secrets
        .expect("persisted secret policy");
    assert_eq!(secrets.secrets.len(), 1);
    assert!(secrets.secrets[0].value.is_empty());
    assert_eq!(
        secrets.secrets[0].source,
        Some(SecretSource::Store {
            reference: REFERENCE.to_string(),
        })
    );
    assert_eq!(
        secrets.secrets[0].allowed_hosts,
        vec![HostPattern::Exact(HOST.to_string())]
    );

    database.inner().clone().close().await.unwrap();
}

#[tokio::test]
async fn modify_rejects_reserved_store_reference_before_mutation() {
    let home = tempfile::tempdir().expect("isolated home");
    let (database, id, original_config) = seed_sandbox(home.path()).await;

    let spec = format!("{SECRET_ENV}:store=msb-managed/forged@{HOST}");
    let output = modify_secret(home.path(), &spec).await;

    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("msb-managed/"),
        "unexpected error: {stderr}"
    );
    assert_eq!(stored_config(&database, id).await, original_config);

    database.inner().clone().close().await.unwrap();
}
