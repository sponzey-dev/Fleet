//! Storage settings must be resolved before bootstrap touches identities or data.

use super::*;
use fleet_application::storage_observation::StorageProtectionSettings;

fn settings(cli: Cli) -> StorageProtectionSettings {
    match cli.command {
        Command::Controller(ControllerCommand {
            command: ControllerSubcommand::Start { storage, .. },
        })
        | Command::Agent(AgentCommand {
            command: AgentSubcommand::Start { storage, .. },
        }) => storage.settings().unwrap(),
        _ => panic!("expected a process start command"),
    }
}

#[test]
fn both_roles_use_the_same_validated_storage_defaults() {
    for role in ["controller", "agent"] {
        assert_eq!(
            settings(Cli::try_parse_from(["fleet", role, "start"]).unwrap()),
            StorageProtectionSettings::default()
        );
    }
}

#[test]
fn both_roles_parse_explicit_byte_thresholds_without_losing_precision() {
    for role in ["controller", "agent"] {
        let settings = settings(
            Cli::try_parse_from([
                "fleet",
                role,
                "start",
                "--storage-block-bytes",
                "9007199254740993",
                "--storage-warn-bytes",
                "18446744073709551615",
            ])
            .unwrap(),
        );
        assert_eq!(
            settings.admission_policy().block_bytes(),
            9_007_199_254_740_993
        );
        assert_eq!(settings.admission_policy().warn_bytes(), u64::MAX);
    }
}

#[test]
fn invalid_thresholds_fail_before_any_data_directory_or_identity_is_created() {
    let root = tempfile::tempdir().unwrap();
    for role in ["controller", "agent"] {
        for (hard, warning) in [("0", "1"), ("5", "5"), ("6", "5")] {
            let data = root.path().join(format!("{role}-{hard}-{warning}"));
            let cli = Cli::try_parse_from([
                "fleet",
                role,
                "start",
                "--data-dir",
                data.to_str().unwrap(),
                "--storage-block-bytes",
                hard,
                "--storage-warn-bytes",
                warning,
            ])
            .unwrap();
            let error = execute(cli).unwrap_err().to_string();
            assert!(
                error.contains("0 < block < warn"),
                "unexpected error: {error}"
            );
            assert!(!data.exists());
        }
    }
}

#[test]
fn overflowing_or_negative_byte_inputs_are_rejected_by_the_parser() {
    for role in ["controller", "agent"] {
        for bad in ["18446744073709551616", "-1"] {
            assert!(
                Cli::try_parse_from(["fleet", role, "start", "--storage-block-bytes", bad])
                    .is_err()
            );
        }
    }
}

#[test]
fn reconnects_keep_one_storage_owner_and_its_bootstrap_settings() {
    let root = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let config = LocalAgentConfig {
        url: "https://localhost:1".to_owned(),
        tls_ca_cert: None,
        agent_id: "agent-observer".to_owned(),
        fingerprint: "fixture".to_owned(),
        private_key: "unused-synthetic-identity".to_owned(),
        controller_fingerprint: "fixture".to_owned(),
        replay_store_path: root.path().join("nonce"),
        delivery_journal_path: root.path().join("journal/reports.sqlite3"),
        controller_trust_bundle_path: root.path().join("trust.json"),
        controller_trust_bundle: None,
    };
    let settings = StorageProtectionSettings::new(123, 456).unwrap();
    let mut runtime = agent_session_runtime(&config, settings).unwrap();
    let owner = Arc::clone(&runtime.task_state.storage);
    let client = owner.client();
    let options = AgentHeartbeatOptions {
        once: false,
        heartbeat_interval: Duration::from_secs(1),
        facts_interval: Duration::from_secs(1),
        metrics_interval: Duration::from_secs(1),
        log_upload: AgentLogUploadOptions {
            enabled: false,
            interval: Duration::from_secs(1),
        },
        max_reconnect_attempts: 2,
    };
    let mut calls = 0;
    let result = run_agent_session_loop_with_state(
        &mut runtime,
        options,
        |runtime| {
            calls += 1;
            assert!(Arc::ptr_eq(&runtime.task_state.storage, &owner));
            assert_eq!(runtime.task_state.storage.settings(), settings);
            Err(CliError::Http("synthetic disconnect".to_owned()))
        },
        |_| {},
    );
    assert!(result.is_err());
    assert_eq!(calls, 3);
    drop(owner);
    drop(runtime);
    assert!(matches!(
        client.latest(),
        Err(fleet_store::storage_monitor::StorageMonitorError::Stopped)
    ));
}
