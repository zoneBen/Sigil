use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use sigil_agent::{collect_profile, run, RunOptions};
use sigil_format::{MachineMode, Quota, QuotaRules};
use sigil_issuer::{issue_with_key, IssueConfig, IssuerMachine};

const DEV_SECRET: &str = "3945208f7b2144b13f36e38ac6d39f95889393692860b51a42fb81ef4df7c5b8";

fn core_wasm() -> Option<PathBuf> {
    let Some(value) = std::env::var_os("SIGIL_TEST_CORE_WASM") else {
        eprintln!("SKIP: SIGIL_TEST_CORE_WASM is not set");
        return None;
    };
    let path = PathBuf::from(value);
    if !path.exists() {
        eprintln!("SKIP: SIGIL_TEST_CORE_WASM points to a missing file");
        return None;
    }
    Some(fs::canonicalize(&path).unwrap_or(path))
}

fn temp_dir() -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "sigil-e2e-{}-{}-{unique}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn config() -> IssueConfig {
    IssueConfig {
        fmt: 1,
        license_id: "LIC-E2E".into(),
        product: "sigil-e2e".into(),
        issued_at: Some(0),
        not_before: Some(0),
        expires_at: None,
        modules: vec!["core".into(), "ai".into()],
        quotas: Some(QuotaRules {
            global: Some(Quota {
                total: Some(100),
                daily: Some(10),
                ..Default::default()
            }),
            modules: BTreeMap::from([(
                "ai".to_owned(),
                Quota {
                    daily: Some(2),
                    ..Default::default()
                },
            )]),
        }),
        machine: None,
        limits: None,
        metadata: None,
    }
}

fn issue_config(config: &IssueConfig, profile: Option<&sigil_format::MachineProfile>, path: &Path) {
    let secret: [u8; 32] = hex::decode(DEV_SECRET).unwrap().try_into().unwrap();
    let bytes = issue_with_key(config, &secret, profile, 1_000).unwrap();
    fs::write(path, bytes)
        .unwrap_or_else(|error| panic!("failed to write {}: {error}", path.display()));
}

fn issue(path: &Path) {
    issue_config(&config(), None, path);
}

fn options<'a>(
    op: &'a str,
    now: i64,
    license: &'a Path,
    core: &'a Path,
    state: &'a Path,
    anchor: &'a Path,
    secret: &'a Path,
) -> RunOptions<'a> {
    RunOptions {
        op,
        license,
        core,
        state: Some(state),
        anchor: Some(anchor),
        secret: Some(secret),
        now: Some(now),
        module: None,
        amount: None,
        require_pinned_core: false,
    }
}

#[test]
fn end_to_end_quota_flow() {
    let Some(core) = core_wasm() else {
        return;
    };
    let dir = temp_dir();
    let license_path = dir.join("demo.sigil");
    let state_path = dir.join("sigil.state");
    let anchor_path = dir.join("demo.anchor");
    let secret_path = dir.join("device.secret");
    issue(&license_path);

    // First quota call initializes state and consumes 2 of the module's daily 2.
    let mut consume = options(
        "quota",
        1_000,
        &license_path,
        &core,
        &state_path,
        &anchor_path,
        &secret_path,
    );
    consume.module = Some("ai");
    consume.amount = Some(2);
    let outcome = run(&consume).unwrap();
    assert!(outcome.response.ok, "{:?}", outcome.response);
    assert!(outcome.response.state_created);
    assert!(state_path.exists());
    assert!(anchor_path.exists());
    assert!(secret_path.exists());

    // A different device secret cannot decrypt the existing state.
    let other_secret = dir.join("other-device.secret");
    let wrong = options(
        "status",
        1_000,
        &license_path,
        &core,
        &state_path,
        &anchor_path,
        &other_secret,
    );
    let outcome = run(&wrong).unwrap();
    assert!(!outcome.response.ok);
    assert_eq!(outcome.response.code, 10);

    // The next call must be denied by the module quota.
    let mut denied = options(
        "quota",
        1_001,
        &license_path,
        &core,
        &state_path,
        &anchor_path,
        &secret_path,
    );
    denied.module = Some("ai");
    denied.amount = Some(1);
    let outcome = run(&denied).unwrap();
    assert!(!outcome.response.ok);
    assert_eq!(outcome.response.code, 8);
    assert_eq!(outcome.exit_code(), 2);

    // Rollback past the skew window is rejected.
    let rollback = options(
        "status",
        100,
        &license_path,
        &core,
        &state_path,
        &anchor_path,
        &secret_path,
    );
    let outcome = run(&rollback).unwrap();
    assert!(!outcome.response.ok);
    assert_eq!(outcome.response.code, 9);

    // Checking at the current time still works.
    let status = options(
        "status",
        1_002,
        &license_path,
        &core,
        &state_path,
        &anchor_path,
        &secret_path,
    );
    let outcome = run(&status).unwrap();
    assert!(outcome.response.ok, "{:?}", outcome.response);
    assert_eq!(outcome.response.license.unwrap().license_id, "LIC-E2E");

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn hardware_binding_flow() {
    let Some(core) = core_wasm() else {
        return;
    };
    let dir = temp_dir();
    let profile = collect_profile();

    let flex_path = dir.join("flex.sigil");
    let flex_state = dir.join("flex.state");
    let flex_anchor = dir.join("flex.anchor");
    let secret_path = dir.join("device.secret");
    let mut flex = config();
    flex.license_id = "LIC-FLEX".into();
    flex.machine = Some(IssuerMachine {
        mode: MachineMode::Flexible,
        threshold_bp: Some(7_000),
        weights: BTreeMap::new(),
    });
    issue_config(&flex, Some(&profile), &flex_path);

    let outcome = run(&options(
        "status",
        1_000,
        &flex_path,
        &core,
        &flex_state,
        &flex_anchor,
        &secret_path,
    ))
    .unwrap();
    assert!(outcome.response.ok, "{:?}", outcome.response);
    assert!(
        outcome.response.license.unwrap().machine_score_bp >= 7_000,
        "flexible binding should meet its threshold"
    );

    let strict_path = dir.join("strict.sigil");
    let mut strict = config();
    strict.license_id = "LIC-STRICT".into();
    strict.machine = Some(IssuerMachine {
        mode: MachineMode::Strict,
        threshold_bp: None,
        weights: BTreeMap::new(),
    });
    let mut fake = profile;
    fake.machine_id = "b".repeat(64);
    issue_config(&strict, Some(&fake), &strict_path);

    let outcome = run(&options(
        "status",
        1_000,
        &strict_path,
        &core,
        &dir.join("strict.state"),
        &dir.join("strict.anchor"),
        &secret_path,
    ))
    .unwrap();
    assert!(!outcome.response.ok);
    assert_eq!(outcome.response.code, 6);

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn rejects_missing_license() {
    let Some(core) = core_wasm() else {
        return;
    };
    let dir = temp_dir();
    let license = dir.join("missing.sigil");
    let options = RunOptions {
        op: "status",
        license: &license,
        core: &core,
        state: None,
        anchor: None,
        secret: None,
        now: Some(1_000),
        module: None,
        amount: None,
        require_pinned_core: false,
    };
    let error = run(&options).unwrap_err();
    assert_eq!(error.exit_code(), 3);
    let _ = fs::remove_dir_all(dir);
}
