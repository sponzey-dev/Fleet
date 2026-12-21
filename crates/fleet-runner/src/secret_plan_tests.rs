//! Characterizes secret-bearing plan containment and provider-free inspection.
use super::*;

fn fixture() -> Runbook {
    fleet_domain::parse_runbook_document(
        r#"
apiVersion: fleet.sponzey.dev/v1alpha1
kind: Runbook
name: mixed-secret-plan
selector: role=web
steps:
  - id: secret
    file.template:
      dest: /tmp/fleet-secret-plan-test.conf
      content: token={{ token }}
      secretRefs: token=secret://fixture/token
  - id: public
    file.template:
      dest: /tmp/fleet-public-plan-test.conf
      content: public-value
"#,
    )
    .unwrap()
}

#[test]
fn secret_plan_debug_redacts_content_and_all_artifact_bodies() {
    let plan = build_runbook_execution_plan_with_secret_resolver(
        &fixture(),
        LinuxPackageManager::Apt,
        |_| Ok("secret-plan-sentinel".to_owned()),
    )
    .unwrap();
    let RunbookExecutionAction::FileCopy(spec) = &plan.steps[0].action else {
        panic!("file step")
    };
    let bytes_debug = format!("{:?}", spec.content);
    assert!(
        !format!("{plan:?}").contains(&bytes_debug),
        "plan Debug exposed bytes"
    );
    assert!(
        !format!("{spec:?}").contains(&bytes_debug),
        "spec Debug exposed bytes"
    );
    let report = execute_runbook_execution_plan_with(
        &plan,
        RunbookExecutionOptions::default(),
        |_, _| panic!("unexpected command"),
        |spec| {
            Ok(FileCopyResult {
                changed: true,
                before_checksum: None,
                after_checksum: "safe-checksum".to_owned(),
                bytes_written: spec.content.len(),
                audit_metadata: "safe-metadata".to_owned(),
                atomic: true,
            })
        },
    )
    .unwrap();
    assert!(
        report
            .outcomes
            .iter()
            .filter_map(|o| o.artifact.as_ref())
            .all(|a| a.content_bytes.is_none())
    );
}

#[test]
fn secret_plan_preview_never_resolves_or_mutates_and_keeps_low_risk_checks() {
    for dry_run in [false, true] {
        let mut runbook = fixture();
        runbook.dry_run = dry_run;
        runbook.check_mode = !dry_run;
        let plan = build_runbook_execution_plan_with_secret_resolver(
            &runbook,
            LinuxPackageManager::Apt,
            |_| panic!("preview contacted provider"),
        )
        .unwrap();
        let report = execute_runbook_execution_plan_with(
            &plan,
            RunbookExecutionOptions {
                dry_run,
                check_mode: !dry_run,
                ..Default::default()
            },
            |_, _| panic!("unexpected command"),
            |_| panic!("preview mutated file"),
        )
        .unwrap();
        assert!(
            report
                .outcomes
                .iter()
                .all(|o| o.status == PrimitiveResultStatus::Skipped)
        );
        assert!(report.outcomes[0].message.contains("secret"));
        assert!(
            execute_runbook_execution_plan_with(
                &plan,
                RunbookExecutionOptions::default(),
                |_, _| panic!("unexpected command"),
                |_| panic!("symbolic plan executed")
            )
            .is_err()
        );
    }
}

#[test]
fn secret_plan_mixed_body_omission_is_independent_of_debug_redaction() {
    let plan = build_runbook_execution_plan_with_secret_resolver(
        &fixture(),
        LinuxPackageManager::Apt,
        |_| Ok("sentinel".to_owned()),
    )
    .unwrap();
    assert!(plan.steps.iter().all(|step| matches!(&step.action,
        RunbookExecutionAction::FileCopy(spec) if !spec.include_artifact_content)));
}

#[test]
fn public_template_planning_preserves_previous_size_behavior() {
    let mut runbook = fixture();
    runbook.tasks.remove(0);
    let RunbookTask::FileTemplate(template) = &mut runbook.tasks[0] else {
        panic!("template")
    };
    template.content =
        "p".repeat(fleet_domain::secret_preparation::SECRET_MAX_RENDERED_FILE_BYTES + 1);
    assert!(build_runbook_execution_plan(&runbook, LinuxPackageManager::Apt).is_ok());
}

#[test]
fn secret_plan_rejects_empty_artifact_before_effect_but_accepts_real_empty_string_with_prefix() {
    let mut runbook = fixture();
    let RunbookTask::FileTemplate(template) = &mut runbook.tasks[0] else {
        panic!("template")
    };
    template.content = "{{ token }}".to_owned();
    assert!(
        build_runbook_execution_plan_with_secret_resolver(
            &runbook,
            LinuxPackageManager::Apt,
            |_| Ok(String::new())
        )
        .is_err()
    );
    let RunbookTask::FileTemplate(template) = &mut runbook.tasks[0] else {
        panic!("template")
    };
    template.content = "token={{ token }}".to_owned();
    let plan = build_runbook_execution_plan_with_secret_resolver(
        &runbook,
        LinuxPackageManager::Apt,
        |_| Ok(String::new()),
    )
    .unwrap();
    assert!(
        matches!(&plan.steps[0].action, RunbookExecutionAction::FileCopy(spec) if spec.content == b"token=")
    );
}

#[test]
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn secret_copy_error_preserves_typed_publication_category() {
    let spec = FileCopySpec {
        sensitive: true,
        destination: PathBuf::from("/not-created"),
        content: b"fixture".to_vec(),
        mode: Some(0o644),
        artifact_retention_class: None,
        include_artifact_content: false,
    };
    assert_eq!(
        copy_file_atomic(&spec),
        Err(PrimitiveError::SensitiveFile(
            sensitive_file::SensitiveFileError::InvalidMode
        ))
    );
}

#[test]
fn secret_plan_keeps_prior_metadata_for_cancel_or_failed_probe() {
    for canceled in [false, true] {
        let mut plan = build_runbook_execution_plan_with_secret_resolver(
            &fixture(),
            LinuxPackageManager::Apt,
            |_| Ok("fixture".to_owned()),
        )
        .unwrap();
        let action = if canceled {
            RunbookExecutionAction::Command(PrimitiveCommand {
                program: "fixture-command".to_owned(),
                args: Vec::new(),
                high_risk: false,
            })
        } else {
            RunbookExecutionAction::ProcessCheck(ProcessCheckSpec {
                name: "fixture".to_owned(),
            })
        };
        plan.steps.insert(
            1,
            RunbookExecutionStep {
                id: "failure".to_owned(),
                action,
            },
        );
        let mut copies = 0;
        let report = execute_runbook_execution_plan_with_hooks(
            &plan,
            RunbookExecutionOptions::default(),
            |_, _| Err(RunnerError::Canceled),
            |spec| {
                copies += 1;
                Ok(FileCopyResult {
                    changed: true,
                    before_checksum: None,
                    after_checksum: "a".repeat(64),
                    bytes_written: spec.content.len(),
                    audit_metadata: "safe".to_owned(),
                    atomic: true,
                })
            },
            |_| panic!("no port"),
            |_| Ok(PrimitiveProbeResult::unmatched("probe failed", "safe")),
            |_| panic!("no snapshot"),
        )
        .unwrap();
        assert_eq!(copies, 1);
        assert_eq!(report.outcomes.len(), 2);
        assert!(report.outcomes[0].artifact.is_some());
        assert_eq!(
            report.aggregate_status(),
            if canceled {
                PrimitiveResultStatus::Canceled
            } else {
                PrimitiveResultStatus::Failed
            }
        );
    }
}

#[test]
fn public_plan_preserves_original_adapter_error_contract() {
    let mut runbook = fixture();
    runbook.tasks.remove(0);
    let plan = build_runbook_execution_plan(&runbook, LinuxPackageManager::Apt).unwrap();
    let error = execute_runbook_execution_plan_with(
        &plan,
        RunbookExecutionOptions::default(),
        |_, _| panic!("no command"),
        |_| Err(PrimitiveError::Io("ordinary-io-fixture".to_owned())),
    )
    .unwrap_err();
    assert!(error.to_string().contains("ordinary-io-fixture"));
}

#[test]
#[cfg(unix)]
fn secret_plan_keeps_prior_applied_metadata_on_later_error_and_stops() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let root = temp.path().canonicalize().unwrap();
    let mut runbook = fixture();
    let third = runbook.tasks[1].clone();
    runbook.tasks.push(third);
    for (index, task) in runbook.tasks.iter_mut().enumerate() {
        if let RunbookTask::FileTemplate(template) = task {
            template.id = format!("step-{index}");
            template.dest = root.join(format!("{index}.conf")).display().to_string();
        }
    }
    let plan = build_runbook_execution_plan_with_secret_resolver(
        &runbook,
        LinuxPackageManager::Apt,
        |_| Ok("partial-secret-fixture".to_owned()),
    )
    .unwrap();
    let mut calls = 0;
    let result = execute_runbook_execution_plan_with(
        &plan,
        RunbookExecutionOptions::default(),
        |_, _| panic!("no command"),
        |spec| {
            calls += 1;
            if calls == 1 {
                copy_file_atomic(spec)
            } else {
                Err(PrimitiveError::Io(
                    "opaque-partial-error-fixture".to_owned(),
                ))
            }
        },
    );
    let report = result.expect("prior application must not disappear behind Err");
    assert_eq!(calls, 2);
    assert_eq!(report.aggregate_status(), PrimitiveResultStatus::Failed);
    assert_eq!(report.outcomes.len(), 2);
    assert_eq!(report.outcomes[0].status, PrimitiveResultStatus::Changed);
    assert!(
        report.outcomes[0]
            .artifact
            .as_ref()
            .unwrap()
            .content_bytes
            .is_none()
    );
    assert_eq!(
        std::fs::read(root.join("0.conf")).unwrap(),
        b"token=partial-secret-fixture"
    );
    assert!(!root.join("2.conf").exists());
    let encoded = serde_json::to_string(&report).unwrap();
    assert!(!encoded.contains("partial-secret-fixture"));
    assert!(!encoded.contains("opaque-partial-error-fixture"));
}

#[test]
fn secret_plan_reports_published_but_uncertain_durability_without_body() {
    let plan = build_runbook_execution_plan_with_secret_resolver(
        &fixture(),
        LinuxPackageManager::Apt,
        |_| Ok("published-secret-fixture".to_owned()),
    )
    .unwrap();
    let mut copies = 0;
    let report = execute_runbook_execution_plan_with(
        &plan,
        RunbookExecutionOptions::default(),
        |_, _| panic!("no command"),
        |_| {
            copies += 1;
            Err(PrimitiveError::SensitiveFile(
                sensitive_file::SensitiveFileError::PublishedDurabilityUnknown,
            ))
        },
    )
    .expect("published state must be reported");
    assert_eq!(copies, 1);
    assert_eq!(report.outcomes[0].status, PrimitiveResultStatus::Failed);
    assert_eq!(report.outcomes[0].changed, Some(true));
    assert!(report.outcomes[0].message.contains("published"));
    assert!(
        report.outcomes[0]
            .artifact
            .as_ref()
            .unwrap()
            .content_bytes
            .is_none()
    );
    assert!(
        !serde_json::to_string(&report)
            .unwrap()
            .contains("published-secret-fixture")
    );
}

#[test]
fn secret_plan_symbolic_guard_precedes_every_host_effect() {
    let mut runbook = fixture();
    runbook.check_mode = true;
    runbook.tasks.swap(0, 1);
    let plan = build_runbook_execution_plan(&runbook, LinuxPackageManager::Apt).unwrap();
    let mut effects = 0;
    let result = execute_runbook_execution_plan_with(
        &plan,
        RunbookExecutionOptions::default(),
        |_, _| panic!("unexpected command"),
        |spec| {
            effects += 1;
            Ok(FileCopyResult {
                changed: true,
                before_checksum: None,
                after_checksum: "safe".to_owned(),
                bytes_written: spec.content.len(),
                audit_metadata: "safe".to_owned(),
                atomic: true,
            })
        },
    );
    assert!(result.is_err());
    assert_eq!(
        effects, 0,
        "symbolic plan must fail before earlier public effects"
    );
}

#[test]
fn secret_plan_check_keeps_low_risk_probe_and_borrowed_limits() {
    let mut runbook = fixture();
    runbook.check_mode = true;
    let mut plan = build_runbook_execution_plan(&runbook, LinuxPackageManager::Apt).unwrap();
    plan.steps.push(RunbookExecutionStep {
        id: "probe".to_owned(),
        action: RunbookExecutionAction::ProcessCheck(ProcessCheckSpec {
            name: "fixture".to_owned(),
        }),
    });
    let mut probes = 0;
    let report = execute_runbook_execution_plan_with_hooks(
        &plan,
        RunbookExecutionOptions {
            check_mode: true,
            ..Default::default()
        },
        |_, _| panic!("no commands"),
        |_| panic!("no writes"),
        |_| panic!("no port"),
        |_| {
            probes += 1;
            Ok(PrimitiveProbeResult::matched("probe ok", "safe"))
        },
        |_| panic!("no snapshot"),
    );
    assert!(report.is_ok());
    assert_eq!(probes, 1);
    let mut runbook = fixture();
    if let RunbookTask::FileTemplate(template) = &mut runbook.tasks[0] {
        template.content = "{{ token }}".repeat(65);
    }
    let value = "x".repeat(fleet_domain::secret_preparation::SECRET_MAX_VALUE_BYTES);
    assert!(
        build_runbook_execution_plan_with_resolved_secrets(
            &runbook,
            LinuxPackageManager::Apt,
            |_| Ok(value.as_str())
        )
        .is_err()
    );
}

#[test]
#[cfg(unix)]
fn secret_plan_execution_uses_private_file_path_and_rejects_public_mode() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let root = temp.path().canonicalize().unwrap();
    let mut runbook = fixture();
    for (index, task) in runbook.tasks.iter_mut().enumerate() {
        if let RunbookTask::FileTemplate(template) = task {
            template.dest = root.join(format!("{index}.conf")).display().to_string();
        }
    }
    let plan = build_runbook_execution_plan_with_secret_resolver(
        &runbook,
        LinuxPackageManager::Apt,
        |_| Ok("sentinel".to_owned()),
    )
    .unwrap();
    execute_runbook_execution_plan(&plan, RunbookExecutionOptions::default()).unwrap();
    assert_eq!(
        std::fs::metadata(root.join("0.conf"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    if let RunbookTask::FileTemplate(template) = &mut runbook.tasks[0] {
        template.mode = Some("0644".to_owned());
    }
    assert!(
        build_runbook_execution_plan_with_secret_resolver(
            &runbook,
            LinuxPackageManager::Apt,
            |_| Ok("sentinel".to_owned())
        )
        .is_err()
    );
    if let RunbookTask::FileTemplate(template) = &mut runbook.tasks[0] {
        template.mode = Some("not-octal".to_owned());
    }
    assert!(
        build_runbook_execution_plan_with_secret_resolver(
            &runbook,
            LinuxPackageManager::Apt,
            |_| Ok("sentinel".to_owned())
        )
        .is_err()
    );
}

#[test]
fn secret_plan_omits_command_output_but_public_plan_keeps_it() {
    const CANARY: &str = "synthetic-output-canary";
    let command = RunbookExecutionStep {
        id: "print".into(),
        action: RunbookExecutionAction::Command(PrimitiveCommand {
            program: "printf".into(),
            args: vec!["opaque".into()],
            high_risk: false,
        }),
    };
    for secret in [true, false] {
        let mut plan = if secret {
            build_runbook_execution_plan_with_secret_resolver(
                &fixture(),
                LinuxPackageManager::Apt,
                |_| Ok("synthetic-value".into()),
            )
            .unwrap()
        } else {
            RunbookExecutionPlan {
                runbook_name: "public".into(),
                steps: vec![],
            }
        };
        plan.steps.insert(0, command.clone());
        let report = execute_runbook_execution_plan_with(
            &plan,
            RunbookExecutionOptions::default(),
            |_, _| {
                Ok(CommandOutput {
                    exit_code: 0,
                    stdout: CANARY.into(),
                    stderr: CANARY.into(),
                    truncated: false,
                })
            },
            |spec| {
                Ok(FileCopyResult {
                    changed: true,
                    before_checksum: None,
                    after_checksum: "a".repeat(64),
                    bytes_written: spec.content.len(),
                    audit_metadata: "safe".into(),
                    atomic: true,
                })
            },
        )
        .unwrap();
        if secret {
            assert!(report.outcomes[0].stdout.is_empty() && report.outcomes[0].stderr.is_empty());
            assert!(!format!("{report:?}").contains(CANARY));
        } else {
            assert_eq!(report.outcomes[0].stdout, CANARY);
            assert_eq!(report.outcomes[0].stderr, CANARY);
        }
    }
}

#[test]
fn secret_preparation_cancellation_preserves_runner_category() {
    assert!(matches!(
        RunnerError::from(PrimitiveError::SecretPreparation(
            fleet_domain::secret_preparation::SecretPreparationFailure::Cancelled
        )),
        RunnerError::Canceled
    ));
    assert!(matches!(
        RunnerError::from(PrimitiveError::SecretPreparation(
            fleet_domain::secret_preparation::SecretPreparationFailure::DeadlineExceeded
        )),
        RunnerError::Timeout
    ));
}
