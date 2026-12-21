#[cfg(any(target_os = "linux", target_os = "macos"))]
mod process_stream;
pub mod sensitive_file;

#[cfg(test)]
mod secret_plan_tests;

use fleet_domain::{
    AgentId, ControllerSigningTrustBundle, ControllerSigningTrustVerification,
    DriftAcknowledgement, DriftReport, DriftSeverity, DriftStatus, JobError, PackageState, Policy,
    PolicyCheck, Runbook, RunbookTask, ServicePrimitiveState, ServiceState, SigningKeyFingerprint,
    SigningTrustBundleError, TaskEnvelope,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fmt::{Display, Formatter};
use std::fs::{self, OpenOptions};
#[cfg(any(test, not(any(target_os = "linux", target_os = "macos"))))]
use std::io::Read;
use std::io::Write;
use std::net::{TcpStream, ToSocketAddrs};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
use std::process::{Command, Stdio};
#[cfg(any(test, not(any(target_os = "linux", target_os = "macos"))))]
use std::sync::mpsc;
#[cfg(any(test, not(any(target_os = "linux", target_os = "macos"))))]
use std::thread;
use std::time::{Duration, Instant, SystemTime};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub timeout: Duration,
    pub max_output_bytes: usize,
    pub env: BTreeMap<String, String>,
}

impl CommandSpec {
    pub fn new(program: impl Into<String>, args: Vec<String>, timeout: Duration) -> Self {
        Self {
            program: program.into(),
            args,
            timeout,
            max_output_bytes: 1024 * 1024,
            env: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunnerError {
    Io(String),
    Job(JobError),
    InvalidSignature,
    UnknownControllerSigningKey,
    ExpiredControllerSigningTrust,
    ReplayedNonce,
    ReplayStoreUnavailable(String),
    Timeout,
    Canceled,
    OutputLimitExceeded,
    Stream(String),
    HighRiskConfirmationRequired(String),
    Primitive(String),
}

impl Display for RunnerError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "runner io error: {error}"),
            Self::Job(error) => write!(formatter, "{error}"),
            Self::InvalidSignature => write!(formatter, "task envelope signature is invalid"),
            Self::UnknownControllerSigningKey => {
                write!(formatter, "controller signing fingerprint is not trusted")
            }
            Self::ExpiredControllerSigningTrust => {
                write!(
                    formatter,
                    "controller signing trust entry is outside its valid window"
                )
            }
            Self::ReplayedNonce => write!(formatter, "task envelope nonce was already used"),
            Self::ReplayStoreUnavailable(error) => {
                write!(formatter, "task nonce replay store is unavailable: {error}")
            }
            Self::Timeout => write!(formatter, "command timed out"),
            Self::Canceled => write!(formatter, "command was canceled"),
            Self::OutputLimitExceeded => write!(formatter, "command output limit exceeded"),
            Self::Stream(error) => write!(formatter, "command stream error: {error}"),
            Self::HighRiskConfirmationRequired(step_id) => {
                write!(
                    formatter,
                    "high-risk runbook step requires confirmation: {step_id}"
                )
            }
            Self::Primitive(error) => write!(formatter, "primitive execution error: {error}"),
        }
    }
}

impl std::error::Error for RunnerError {}

impl From<std::io::Error> for RunnerError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value.to_string())
    }
}

impl From<PrimitiveError> for RunnerError {
    fn from(value: PrimitiveError) -> Self {
        match value {
            PrimitiveError::SecretPreparation(
                fleet_domain::secret_preparation::SecretPreparationFailure::Cancelled,
            ) => Self::Canceled,
            PrimitiveError::SecretPreparation(
                fleet_domain::secret_preparation::SecretPreparationFailure::DeadlineExceeded,
            ) => Self::Timeout,
            other => Self::Primitive(other.to_string()),
        }
    }
}

pub trait TaskSignatureVerifier {
    fn verify(&self, payload_hash: &str, signature: &str) -> bool;
}

pub trait ControllerSigningMaterialVerifier {
    fn verify(&self, public_key: &str, payload_hash: &str, signature: &str) -> bool;
}

#[derive(Debug, Default)]
pub struct NonceReplayGuard {
    seen: HashSet<String>,
    store_path: Option<PathBuf>,
}

impl NonceReplayGuard {
    pub fn file_backed(path: impl AsRef<Path>) -> Result<Self, RunnerError> {
        let path = path.as_ref().to_path_buf();
        let mut guard = Self {
            seen: HashSet::new(),
            store_path: Some(path.clone()),
        };
        if !path.exists() {
            return Ok(guard);
        }
        let body = fs::read_to_string(&path).map_err(|error| {
            RunnerError::ReplayStoreUnavailable(format!(
                "failed to read nonce store {}: {error}",
                path.display()
            ))
        })?;
        for (index, line) in body.lines().enumerate() {
            let Some(record) = line.strip_prefix("v1:") else {
                return Err(RunnerError::ReplayStoreUnavailable(format!(
                    "invalid nonce store record at line {}",
                    index + 1
                )));
            };
            if record.len() != 64
                || !record
                    .chars()
                    .all(|character| character.is_ascii_hexdigit())
            {
                return Err(RunnerError::ReplayStoreUnavailable(format!(
                    "invalid nonce store digest at line {}",
                    index + 1
                )));
            }
            guard.seen.insert(record.to_owned());
        }
        Ok(guard)
    }

    pub fn accept_once(&mut self, nonce: &str) -> Result<(), RunnerError> {
        let record = nonce_replay_record(nonce);
        if !self.seen.insert(record.clone()) {
            return Err(RunnerError::ReplayedNonce);
        }
        if let Some(path) = &self.store_path {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(|error| {
                    RunnerError::ReplayStoreUnavailable(format!(
                        "failed to create nonce store directory {}: {error}",
                        parent.display()
                    ))
                })?;
            }
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map_err(|error| {
                    RunnerError::ReplayStoreUnavailable(format!(
                        "failed to open nonce store {}: {error}",
                        path.display()
                    ))
                })?;
            writeln!(file, "v1:{record}").map_err(|error| {
                RunnerError::ReplayStoreUnavailable(format!(
                    "failed to write nonce store {}: {error}",
                    path.display()
                ))
            })?;
            file.sync_all().map_err(|error| {
                RunnerError::ReplayStoreUnavailable(format!(
                    "failed to sync nonce store {}: {error}",
                    path.display()
                ))
            })?;
        }
        Ok(())
    }
}

fn nonce_replay_record(nonce: &str) -> String {
    let digest = Sha256::digest(nonce.as_bytes());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandOutputStream {
    Stdout,
    Stderr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutputChunk {
    pub stream: CommandOutputStream,
    pub sequence: u64,
    pub data: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxPackageManager {
    Apt,
    Dnf,
    Yum,
    Apk,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrimitiveCommand {
    pub program: String,
    pub args: Vec<String>,
    pub high_risk: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackagePresentSpec {
    pub name: String,
    pub manager: LinuxPackageManager,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceApplySpec {
    pub name: String,
    pub state: ServicePrimitiveState,
    pub enabled: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunbookExecutionPlan {
    pub runbook_name: String,
    pub steps: Vec<RunbookExecutionStep>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunbookExecutionOptions {
    pub confirmed_high_risk: bool,
    pub check_mode: bool,
    pub dry_run: bool,
    pub command_timeout: Duration,
    pub max_output_bytes: usize,
}

impl Default for RunbookExecutionOptions {
    fn default() -> Self {
        Self {
            confirmed_high_risk: false,
            check_mode: false,
            dry_run: false,
            command_timeout: Duration::from_secs(60),
            max_output_bytes: 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RunbookExecutionReport {
    pub runbook_name: String,
    pub outcomes: Vec<RunbookStepOutcome>,
}

impl RunbookExecutionReport {
    pub fn aggregate_status(&self) -> PrimitiveResultStatus {
        if self
            .outcomes
            .iter()
            .any(|outcome| outcome.status == PrimitiveResultStatus::Canceled)
        {
            PrimitiveResultStatus::Canceled
        } else if self
            .outcomes
            .iter()
            .any(|outcome| outcome.status == PrimitiveResultStatus::Rejected)
        {
            PrimitiveResultStatus::Rejected
        } else if self
            .outcomes
            .iter()
            .any(|outcome| outcome.status == PrimitiveResultStatus::Failed)
        {
            PrimitiveResultStatus::Failed
        } else if self
            .outcomes
            .iter()
            .any(|outcome| outcome.status == PrimitiveResultStatus::Changed)
        {
            PrimitiveResultStatus::Changed
        } else if !self.outcomes.is_empty()
            && self
                .outcomes
                .iter()
                .all(|outcome| outcome.status == PrimitiveResultStatus::Skipped)
        {
            PrimitiveResultStatus::Skipped
        } else {
            PrimitiveResultStatus::Success
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RunbookStepOutcome {
    pub id: String,
    pub status: PrimitiveResultStatus,
    pub changed: Option<bool>,
    pub message: String,
    pub diff: Option<PrimitiveDiff>,
    pub started_at_ms: u64,
    pub completed_at_ms: u64,
    pub duration_ms: u64,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub audit_metadata: String,
    pub artifact: Option<RunbookArtifactOutcome>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RunbookArtifactOutcome {
    pub step_id: String,
    pub destination: String,
    pub checksum_sha256: String,
    pub size_bytes: u64,
    pub retention_class: String,
    pub content_bytes: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PrimitiveResultStatus {
    Success,
    Changed,
    Skipped,
    Failed,
    Rejected,
    Canceled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PrimitiveDiff {
    pub format: String,
    pub before: Option<String>,
    pub after: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunbookExecutionStep {
    pub id: String,
    pub action: RunbookExecutionAction,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunbookExecutionAction {
    Command(PrimitiveCommand),
    PackagePresent(PackagePresentSpec),
    ServiceApply(ServiceApplySpec),
    FileCopy(FileCopySpec),
    /// Unresolved template with no material; only inspection modes may consume it.
    SecretTemplatePreview,
    PortCheck(PortCheckSpec),
    ProcessCheck(ProcessCheckSpec),
    Snapshot(SnapshotSpec),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortCheckSpec {
    pub host: String,
    pub port: u16,
    pub timeout: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessCheckSpec {
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotSpec {
    pub kind: SnapshotKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotKind {
    Facts,
    Metrics,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrimitiveProbeResult {
    pub matched: bool,
    pub message: String,
    pub detail: String,
}

impl PrimitiveProbeResult {
    pub fn matched(message: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            matched: true,
            message: message.into(),
            detail: detail.into(),
        }
    }

    pub fn unmatched(message: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            matched: false,
            message: message.into(),
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotResult {
    pub message: String,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrimitiveCheckStatus {
    pub desired: String,
    pub actual: String,
    pub changed: Option<bool>,
}

impl PrimitiveCheckStatus {
    pub fn already_desired(desired: impl Into<String>, actual: impl Into<String>) -> Self {
        Self {
            desired: desired.into(),
            actual: actual.into(),
            changed: Some(false),
        }
    }

    pub fn would_change(desired: impl Into<String>, actual: impl Into<String>) -> Self {
        Self {
            desired: desired.into(),
            actual: actual.into(),
            changed: Some(true),
        }
    }

    pub fn unknown(desired: impl Into<String>, actual: impl Into<String>) -> Self {
        Self {
            desired: desired.into(),
            actual: actual.into(),
            changed: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemdActiveState {
    Active,
    Inactive,
    Failed,
    Activating,
    Deactivating,
    Unknown,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrimitiveError {
    EmptyName,
    UnsupportedPackageManager,
    UnsafeServiceName(String),
    UnsafeHost(String),
    UnsafeProcessName(String),
    UnsafePath(String),
    ParentDirectoryMissing(String),
    PermissionDenied(String),
    TemplateRender(String),
    SensitiveFile(sensitive_file::SensitiveFileError),
    SecretPreparation(fleet_domain::secret_preparation::SecretPreparationFailure),
    Io(String),
}

impl Display for PrimitiveError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SecretPreparation(failure) => Display::fmt(failure, formatter),
            Self::SensitiveFile(error) => Display::fmt(error, formatter),
            Self::EmptyName => write!(formatter, "primitive name cannot be empty"),
            Self::UnsupportedPackageManager => write!(formatter, "unsupported package manager"),
            Self::UnsafeServiceName(name) => write!(formatter, "unsafe service name: {name}"),
            Self::UnsafeHost(host) => write!(formatter, "unsafe host value: {host}"),
            Self::UnsafeProcessName(name) => write!(formatter, "unsafe process name: {name}"),
            Self::UnsafePath(path) => write!(formatter, "unsafe file destination: {path}"),
            Self::ParentDirectoryMissing(path) => {
                write!(
                    formatter,
                    "file destination parent directory is missing: {path}"
                )
            }
            Self::PermissionDenied(path) => write!(formatter, "permission denied: {path}"),
            Self::TemplateRender(error) => write!(formatter, "template render error: {error}"),
            Self::Io(error) => write!(formatter, "primitive io error: {error}"),
        }
    }
}

impl std::error::Error for PrimitiveError {}

impl From<std::io::Error> for PrimitiveError {
    fn from(value: std::io::Error) -> Self {
        primitive_error_from_io(None, value)
    }
}

pub fn detect_linux_package_manager(paths: &[&str]) -> Option<LinuxPackageManager> {
    if paths.iter().any(|path| path.ends_with("/apt-get")) {
        Some(LinuxPackageManager::Apt)
    } else if paths.iter().any(|path| path.ends_with("/dnf")) {
        Some(LinuxPackageManager::Dnf)
    } else if paths.iter().any(|path| path.ends_with("/yum")) {
        Some(LinuxPackageManager::Yum)
    } else if paths.iter().any(|path| path.ends_with("/apk")) {
        Some(LinuxPackageManager::Apk)
    } else {
        None
    }
}

pub fn detect_local_linux_package_manager() -> Option<LinuxPackageManager> {
    const CANDIDATES: &[(&str, LinuxPackageManager)] = &[
        ("/usr/bin/apt-get", LinuxPackageManager::Apt),
        ("/bin/apt-get", LinuxPackageManager::Apt),
        ("/usr/bin/dnf", LinuxPackageManager::Dnf),
        ("/bin/dnf", LinuxPackageManager::Dnf),
        ("/usr/bin/yum", LinuxPackageManager::Yum),
        ("/bin/yum", LinuxPackageManager::Yum),
        ("/sbin/apk", LinuxPackageManager::Apk),
        ("/usr/bin/apk", LinuxPackageManager::Apk),
    ];
    CANDIDATES
        .iter()
        .find_map(|(path, manager)| Path::new(path).exists().then_some(*manager))
}

pub fn package_install_command(
    manager: LinuxPackageManager,
    package_name: &str,
) -> Result<PrimitiveCommand, PrimitiveError> {
    validate_simple_name(package_name).map_err(|_| PrimitiveError::EmptyName)?;
    let (program, args) = match manager {
        LinuxPackageManager::Apt => (
            "apt-get",
            vec!["install", "-y", "--no-install-recommends", package_name],
        ),
        LinuxPackageManager::Dnf => ("dnf", vec!["install", "-y", package_name]),
        LinuxPackageManager::Yum => ("yum", vec!["install", "-y", package_name]),
        LinuxPackageManager::Apk => ("apk", vec!["add", package_name]),
    };
    Ok(PrimitiveCommand {
        program: program.to_owned(),
        args: args.into_iter().map(str::to_owned).collect(),
        high_risk: true,
    })
}

pub fn package_present_check_command(
    package_name: &str,
) -> Result<PrimitiveCommand, PrimitiveError> {
    validate_simple_name(package_name).map_err(|_| PrimitiveError::EmptyName)?;
    Ok(PrimitiveCommand {
        program: "sh".to_owned(),
        args: vec![
            "-c".to_owned(),
            format!(
                "dpkg -s {package_name} >/dev/null 2>&1 || rpm -q {package_name} >/dev/null 2>&1 || apk info -e {package_name} >/dev/null 2>&1"
            ),
        ],
        high_risk: false,
    })
}

pub fn package_present_status(
    package_name: &str,
    check_exit_code: i32,
) -> Result<PrimitiveCheckStatus, PrimitiveError> {
    validate_simple_name(package_name).map_err(|_| PrimitiveError::EmptyName)?;
    let desired = format!("package {package_name} present");
    if check_exit_code == 0 {
        Ok(PrimitiveCheckStatus::already_desired(desired, "present"))
    } else {
        Ok(PrimitiveCheckStatus::would_change(desired, "missing"))
    }
}

pub fn systemd_service_status_command(
    service_name: &str,
) -> Result<PrimitiveCommand, PrimitiveError> {
    validate_service_name(service_name)?;
    Ok(PrimitiveCommand {
        program: "systemctl".to_owned(),
        args: vec!["is-active".to_owned(), service_name.to_owned()],
        high_risk: false,
    })
}

pub fn parse_systemd_active_state(stdout: &str, exit_code: Option<i32>) -> SystemdActiveState {
    match stdout.trim() {
        "active" => SystemdActiveState::Active,
        "inactive" => SystemdActiveState::Inactive,
        "failed" => SystemdActiveState::Failed,
        "activating" => SystemdActiveState::Activating,
        "deactivating" => SystemdActiveState::Deactivating,
        "unknown" => SystemdActiveState::Unknown,
        _ if exit_code.is_none() => SystemdActiveState::Unavailable,
        _ => SystemdActiveState::Unknown,
    }
}

pub fn systemd_service_running_status(
    service_name: &str,
    stdout: &str,
    exit_code: Option<i32>,
) -> Result<PrimitiveCheckStatus, PrimitiveError> {
    validate_service_name(service_name)?;
    let desired = format!("service {service_name} running");
    let state = parse_systemd_active_state(stdout, exit_code);
    Ok(match state {
        SystemdActiveState::Active => PrimitiveCheckStatus::already_desired(desired, "active"),
        SystemdActiveState::Inactive
        | SystemdActiveState::Failed
        | SystemdActiveState::Activating
        | SystemdActiveState::Deactivating => {
            PrimitiveCheckStatus::would_change(desired, format!("{state:?}").to_lowercase())
        }
        SystemdActiveState::Unknown | SystemdActiveState::Unavailable => {
            PrimitiveCheckStatus::unknown(desired, format!("{state:?}").to_lowercase())
        }
    })
}

pub fn systemd_service_start_command(
    service_name: &str,
) -> Result<PrimitiveCommand, PrimitiveError> {
    validate_service_name(service_name)?;
    Ok(PrimitiveCommand {
        program: "systemctl".to_owned(),
        args: vec!["start".to_owned(), service_name.to_owned()],
        high_risk: true,
    })
}

pub fn systemd_service_restart_command(
    service_name: &str,
) -> Result<PrimitiveCommand, PrimitiveError> {
    validate_service_name(service_name)?;
    Ok(PrimitiveCommand {
        program: "systemctl".to_owned(),
        args: vec!["restart".to_owned(), service_name.to_owned()],
        high_risk: true,
    })
}

pub fn systemd_service_enable_command(
    service_name: &str,
) -> Result<PrimitiveCommand, PrimitiveError> {
    validate_service_name(service_name)?;
    Ok(PrimitiveCommand {
        program: "systemctl".to_owned(),
        args: vec!["enable".to_owned(), service_name.to_owned()],
        high_risk: true,
    })
}

/// Builds an execution plan; signed preview flags never resolve secret references.
pub fn build_runbook_execution_plan(
    runbook: &Runbook,
    package_manager: LinuxPackageManager,
) -> Result<RunbookExecutionPlan, PrimitiveError> {
    build_runbook_execution_plan_internal(
        runbook,
        package_manager,
        runbook.dry_run || runbook.check_mode,
        None::<
            fn(
                &fleet_domain::SecretRef,
            ) -> Result<&'static str, fleet_domain::TemplateSecretResolutionFailure>,
        >,
    )
}

/// Performs local syntax/primitive validation without provider or credential access.
/// The returned symbolic plan cannot authorize ordinary execution.
pub fn build_runbook_validation_plan(
    runbook: &Runbook,
    package_manager: LinuxPackageManager,
) -> Result<RunbookExecutionPlan, PrimitiveError> {
    build_runbook_execution_plan_internal(
        runbook,
        package_manager,
        true,
        None::<
            fn(
                &fleet_domain::SecretRef,
            ) -> Result<&'static str, fleet_domain::TemplateSecretResolutionFailure>,
        >,
    )
}

/// Compatibility seam for owned resolvers; resolved material is scoped and wiped.
/// Actual Agent preparation should use the borrowed, already-resolved builder.
pub fn build_runbook_execution_plan_with_secret_resolver(
    runbook: &Runbook,
    package_manager: LinuxPackageManager,
    mut resolve_secret: impl FnMut(
        &fleet_domain::SecretRef,
    ) -> Result<String, fleet_domain::TemplateSecretResolutionFailure>,
) -> Result<RunbookExecutionPlan, PrimitiveError> {
    if runbook.dry_run || runbook.check_mode {
        return build_runbook_validation_plan(runbook, package_manager);
    }
    let mut values = BTreeMap::new();
    for task in &runbook.tasks {
        if let RunbookTask::FileTemplate(template) = task {
            fleet_domain::validate_template_content(&template.content, &template.variables)
                .map_err(|error| PrimitiveError::TemplateRender(error.to_string()))?;
            for (key, variable) in &template.variables {
                if let fleet_domain::TemplateVariableValue::SecretRef(reference) = variable {
                    if values.contains_key(reference.as_str()) {
                        continue;
                    }
                    if values.len() >= fleet_domain::secret_preparation::SECRET_MAX_REFS {
                        return Err(PrimitiveError::TemplateRender(
                            "secret reference limit exceeded".to_owned(),
                        ));
                    }
                    let value = Zeroizing::new(resolve_secret(reference).map_err(|reason| {
                        PrimitiveError::TemplateRender(
                            fleet_domain::TemplateRenderError::SecretRefResolutionFailed {
                                key: key.clone(),
                                reason,
                            }
                            .to_string(),
                        )
                    })?);
                    if value.len() > fleet_domain::secret_preparation::SECRET_MAX_VALUE_BYTES {
                        return Err(PrimitiveError::TemplateRender(
                            "secret value limit exceeded".to_owned(),
                        ));
                    }
                    values.insert(reference.as_str().to_owned(), value);
                }
            }
        }
    }
    build_runbook_execution_plan_with_resolved_secrets(runbook, package_manager, |reference| {
        values
            .get(reference.as_str())
            .map(|value| value.as_str())
            .ok_or(fleet_domain::TemplateSecretResolutionFailure::NotFound)
    })
}

/// Renders into bounded, wipe-on-drop plan material from borrowed preparation values.
/// This function performs no provider I/O and publishes no host effects.
pub fn build_runbook_execution_plan_with_resolved_secrets<'secret>(
    runbook: &Runbook,
    package_manager: LinuxPackageManager,
    resolve_secret: impl FnMut(
        &fleet_domain::SecretRef,
    )
        -> Result<&'secret str, fleet_domain::TemplateSecretResolutionFailure>,
) -> Result<RunbookExecutionPlan, PrimitiveError> {
    build_runbook_execution_plan_internal(
        runbook,
        package_manager,
        runbook.dry_run || runbook.check_mode,
        Some(resolve_secret),
    )
}

fn build_runbook_execution_plan_internal<'secret, F>(
    runbook: &Runbook,
    package_manager: LinuxPackageManager,
    preview: bool,
    mut resolve_secret: Option<F>,
) -> Result<RunbookExecutionPlan, PrimitiveError>
where
    F: FnMut(
        &fleet_domain::SecretRef,
    ) -> Result<&'secret str, fleet_domain::TemplateSecretResolutionFailure>,
{
    let secret_bearing = runbook.has_secret_references();
    let mut render_budget = fleet_domain::secret_preparation::SecretRenderBudget::default();
    let mut steps = Vec::new();
    for task in &runbook.tasks {
        match task {
            RunbookTask::Package(package) => match package.state {
                PackageState::Present => {
                    steps.push(RunbookExecutionStep {
                        id: format!("{}:package", package.id),
                        action: RunbookExecutionAction::PackagePresent(PackagePresentSpec {
                            name: package.name.clone(),
                            manager: package_manager,
                        }),
                    });
                }
            },
            RunbookTask::Service(service) => {
                steps.push(RunbookExecutionStep {
                    id: format!("{}:service", service.id),
                    action: RunbookExecutionAction::ServiceApply(ServiceApplySpec {
                        name: service.name.clone(),
                        state: service.state,
                        enabled: service.enabled,
                    }),
                });
            }
            RunbookTask::FileCopy(copy) => {
                steps.push(RunbookExecutionStep {
                    id: format!("{}:copy", copy.id),
                    action: RunbookExecutionAction::FileCopy(FileCopySpec {
                        sensitive: false,
                        destination: PathBuf::from(&copy.dest),
                        content: copy.content.as_bytes().to_vec(),
                        mode: copy.mode.as_deref().and_then(parse_octal_mode),
                        artifact_retention_class: None,
                        include_artifact_content: !secret_bearing,
                    }),
                });
            }
            RunbookTask::FileTemplate(template) => {
                let secret_backed = template.variables.values().any(|value| {
                    matches!(value, fleet_domain::TemplateVariableValue::SecretRef(_))
                });
                if secret_backed
                    && template
                        .mode
                        .as_deref()
                        .is_some_and(|mode| !matches!(parse_octal_mode(mode), Some(0o400 | 0o600)))
                {
                    return Err(PrimitiveError::TemplateRender(
                        "sensitive file mode rejected".to_owned(),
                    ));
                }
                fleet_domain::validate_template_content(&template.content, &template.variables)
                    .map_err(|error| PrimitiveError::TemplateRender(error.to_string()))?;
                if secret_backed && preview {
                    steps.push(RunbookExecutionStep {
                        id: format!("{}:template", template.id),
                        action: RunbookExecutionAction::SecretTemplatePreview,
                    });
                    continue;
                }
                if secret_backed && resolve_secret.is_none() {
                    let key = template
                        .variables
                        .iter()
                        .find_map(|(key, value)| {
                            matches!(value, fleet_domain::TemplateVariableValue::SecretRef(_))
                                .then_some(key)
                        })
                        .ok_or_else(|| {
                            PrimitiveError::TemplateRender(
                                "invalid secret template binding".to_owned(),
                            )
                        })?;
                    return Err(PrimitiveError::TemplateRender(
                        fleet_domain::TemplateRenderError::SecretRefRequiresProvider {
                            key: key.clone(),
                        }
                        .to_string(),
                    ));
                }
                let mut rendered = Zeroizing::new(Vec::new());
                if secret_bearing {
                    fleet_domain::write_bounded_template_content(
                        &template.content,
                        &template.variables,
                        render_budget.remaining_file_bytes(),
                        |reference| match resolve_secret.as_mut() {
                            Some(resolve) => resolve(reference),
                            None => Err(fleet_domain::TemplateSecretResolutionFailure::Denied),
                        },
                        |part| {
                            rendered.extend_from_slice(part.as_bytes());
                            Ok(())
                        },
                    )
                    .map_err(|error| PrimitiveError::TemplateRender(error.to_string()))?;
                    render_budget.commit_file(rendered.len()).map_err(|_| {
                        PrimitiveError::TemplateRender("template output limit exceeded".to_owned())
                    })?;
                } else {
                    rendered.extend_from_slice(
                        fleet_domain::render_template_content(
                            &template.content,
                            &template.variables,
                        )
                        .map_err(|error| PrimitiveError::TemplateRender(error.to_string()))?
                        .as_bytes(),
                    );
                }
                if secret_bearing && !preview && rendered.is_empty() {
                    return Err(PrimitiveError::TemplateRender(
                        "empty rendered artifact is not supported".to_owned(),
                    ));
                }
                steps.push(RunbookExecutionStep {
                    id: format!("{}:template", template.id),
                    action: RunbookExecutionAction::FileCopy(FileCopySpec {
                        sensitive: secret_backed,
                        destination: PathBuf::from(&template.dest),
                        content: std::mem::take(&mut *rendered),
                        mode: template.mode.as_deref().and_then(parse_octal_mode),
                        artifact_retention_class: Some(
                            fleet_domain::ArtifactRetentionClass::RenderedTemplate
                                .as_str()
                                .to_owned(),
                        ),
                        include_artifact_content: !secret_bearing,
                    }),
                });
            }
            RunbookTask::PortCheck(check) => {
                validate_host(&check.host)?;
                steps.push(RunbookExecutionStep {
                    id: format!("{}:port.check", check.id),
                    action: RunbookExecutionAction::PortCheck(PortCheckSpec {
                        host: check.host.clone(),
                        port: check.port,
                        timeout: Duration::from_secs(3),
                    }),
                });
            }
            RunbookTask::ProcessCheck(check) => {
                validate_process_name(&check.name)?;
                steps.push(RunbookExecutionStep {
                    id: format!("{}:process.check", check.id),
                    action: RunbookExecutionAction::ProcessCheck(ProcessCheckSpec {
                        name: check.name.clone(),
                    }),
                });
            }
            RunbookTask::FactsCollect(snapshot) => {
                steps.push(RunbookExecutionStep {
                    id: format!("{}:facts.collect", snapshot.id),
                    action: RunbookExecutionAction::Snapshot(SnapshotSpec {
                        kind: SnapshotKind::Facts,
                    }),
                });
            }
            RunbookTask::MetricsSnapshot(snapshot) => {
                steps.push(RunbookExecutionStep {
                    id: format!("{}:metrics.snapshot", snapshot.id),
                    action: RunbookExecutionAction::Snapshot(SnapshotSpec {
                        kind: SnapshotKind::Metrics,
                    }),
                });
            }
        }
    }
    Ok(RunbookExecutionPlan {
        runbook_name: runbook.name.clone(),
        steps,
    })
}

pub fn execute_runbook_execution_plan(
    plan: &RunbookExecutionPlan,
    options: RunbookExecutionOptions,
) -> Result<RunbookExecutionReport, RunnerError> {
    execute_runbook_execution_plan_with(
        plan,
        options,
        |command, spec| {
            let mut spec = spec.clone();
            spec.program = command.program.clone();
            spec.args = command.args.clone();
            run_command_with_spec(spec)
        },
        copy_file_atomic,
    )
}

pub fn execute_runbook_execution_plan_with(
    plan: &RunbookExecutionPlan,
    options: RunbookExecutionOptions,
    mut run_command: impl FnMut(&PrimitiveCommand, &CommandSpec) -> Result<CommandOutput, RunnerError>,
    mut copy_file: impl FnMut(&FileCopySpec) -> Result<FileCopyResult, PrimitiveError>,
) -> Result<RunbookExecutionReport, RunnerError> {
    execute_runbook_execution_plan_with_hooks(
        plan,
        options,
        |command, spec| run_command(command, spec),
        |spec| copy_file(spec),
        check_tcp_port,
        check_local_process,
        collect_local_snapshot,
    )
}

pub fn execute_runbook_execution_plan_with_hooks(
    plan: &RunbookExecutionPlan,
    options: RunbookExecutionOptions,
    mut run_command: impl FnMut(&PrimitiveCommand, &CommandSpec) -> Result<CommandOutput, RunnerError>,
    mut copy_file: impl FnMut(&FileCopySpec) -> Result<FileCopyResult, PrimitiveError>,
    mut check_port: impl FnMut(&PortCheckSpec) -> Result<PrimitiveProbeResult, PrimitiveError>,
    mut check_process: impl FnMut(&ProcessCheckSpec) -> Result<PrimitiveProbeResult, PrimitiveError>,
    mut collect_snapshot: impl FnMut(&SnapshotSpec) -> Result<SnapshotResult, PrimitiveError>,
) -> Result<RunbookExecutionReport, RunnerError> {
    if !options.dry_run
        && !options.check_mode
        && plan
            .steps
            .iter()
            .any(|step| matches!(step.action, RunbookExecutionAction::SecretTemplatePreview))
    {
        return Err(RunnerError::Primitive(
            "unresolved secret template requires inspection mode".to_owned(),
        ));
    }
    let secret_plan = plan.steps.iter().any(|step| match &step.action {
        RunbookExecutionAction::FileCopy(spec) => spec.sensitive,
        RunbookExecutionAction::SecretTemplatePreview => true,
        _ => false,
    });
    let mut outcomes = Vec::new();
    for step in &plan.steps {
        let started_at_ms = current_time_millis();
        let started = Instant::now();
        let mut file_failure = None;
        let outcome = (|| -> Result<RunbookStepOutcome, RunnerError> {
            Ok(match &step.action {
                RunbookExecutionAction::SecretTemplatePreview => {
                    if !options.dry_run && !options.check_mode {
                        return Err(RunnerError::Primitive(
                            "unresolved secret template requires inspection mode".to_owned(),
                        ));
                    }
                    skipped_outcome(
                        step.id.clone(),
                        "secret template: inspection only; provider not contacted",
                        started_at_ms,
                        started,
                    )
                }

                RunbookExecutionAction::Command(command) => {
                    if options.dry_run {
                        skipped_outcome(
                            step.id.clone(),
                            "dry-run: command step not executed",
                            started_at_ms,
                            started,
                        )
                    } else if options.check_mode && command.high_risk {
                        skipped_outcome(
                            step.id.clone(),
                            "check mode: high-risk command step skipped",
                            started_at_ms,
                            started,
                        )
                    } else {
                        if command.high_risk && !options.confirmed_high_risk {
                            return Err(RunnerError::HighRiskConfirmationRequired(step.id.clone()));
                        }
                        let mut spec = CommandSpec::new(
                            command.program.clone(),
                            command.args.clone(),
                            options.command_timeout,
                        );
                        spec.max_output_bytes = options.max_output_bytes;
                        let output = run_command(command, &spec)?;
                        let changed = if command.high_risk { Some(true) } else { None };
                        let status = if output.exit_code == 0 {
                            if changed == Some(true) {
                                PrimitiveResultStatus::Changed
                            } else {
                                PrimitiveResultStatus::Success
                            }
                        } else {
                            PrimitiveResultStatus::Failed
                        };
                        RunbookStepOutcome {
                            id: step.id.clone(),
                            status,
                            changed,
                            message: if output.exit_code == 0 {
                                "command completed".to_owned()
                            } else {
                                format!("command exited with status {}", output.exit_code)
                            },
                            diff: None,
                            started_at_ms,
                            completed_at_ms: current_time_millis(),
                            duration_ms: started.elapsed().as_millis() as u64,
                            exit_code: Some(output.exit_code),
                            stdout: output.stdout,
                            stderr: output.stderr,
                            audit_metadata: format!(
                                "primitive=command,program={},high_risk={}",
                                command.program, command.high_risk
                            ),
                            artifact: None,
                        }
                    }
                }
                RunbookExecutionAction::PackagePresent(spec) => {
                    if options.dry_run {
                        skipped_outcome(
                            step.id.clone(),
                            "dry-run: package step not executed",
                            started_at_ms,
                            started,
                        )
                    } else {
                        let check = package_present_check_command(&spec.name)?;
                        let check_output =
                            run_command(&check, &command_spec_for(&check, &options))?;
                        let current = package_present_status(&spec.name, check_output.exit_code)?;
                        if current.changed == Some(false) {
                            RunbookStepOutcome {
                                id: step.id.clone(),
                                status: PrimitiveResultStatus::Success,
                                changed: Some(false),
                                message: format!("package {} is already present", spec.name),
                                diff: None,
                                started_at_ms,
                                completed_at_ms: current_time_millis(),
                                duration_ms: started.elapsed().as_millis() as u64,
                                exit_code: Some(check_output.exit_code),
                                stdout: check_output.stdout,
                                stderr: check_output.stderr,
                                audit_metadata: format!(
                                    "primitive=package,name={},state=present,changed=false",
                                    spec.name
                                ),
                                artifact: None,
                            }
                        } else if options.check_mode {
                            RunbookStepOutcome {
                                id: step.id.clone(),
                                status: PrimitiveResultStatus::Skipped,
                                changed: Some(true),
                                message: format!(
                                    "check mode: package {} is missing; install skipped",
                                    spec.name
                                ),
                                diff: None,
                                started_at_ms,
                                completed_at_ms: current_time_millis(),
                                duration_ms: started.elapsed().as_millis() as u64,
                                exit_code: Some(check_output.exit_code),
                                stdout: check_output.stdout,
                                stderr: check_output.stderr,
                                audit_metadata: format!(
                                    "primitive=package,name={},state=present,changed=true,check_mode=true",
                                    spec.name
                                ),
                                artifact: None,
                            }
                        } else {
                            let install = package_install_command(spec.manager, &spec.name)?;
                            if !options.confirmed_high_risk {
                                return Err(RunnerError::HighRiskConfirmationRequired(
                                    step.id.clone(),
                                ));
                            }
                            let install_output =
                                run_command(&install, &command_spec_for(&install, &options))?;
                            let success = install_output.exit_code == 0;
                            RunbookStepOutcome {
                                id: step.id.clone(),
                                status: if success {
                                    PrimitiveResultStatus::Changed
                                } else {
                                    PrimitiveResultStatus::Failed
                                },
                                changed: Some(success),
                                message: if success {
                                    format!("package {} installed", spec.name)
                                } else {
                                    format!(
                                        "package {} install exited with status {}",
                                        spec.name, install_output.exit_code
                                    )
                                },
                                diff: None,
                                started_at_ms,
                                completed_at_ms: current_time_millis(),
                                duration_ms: started.elapsed().as_millis() as u64,
                                exit_code: Some(install_output.exit_code),
                                stdout: join_outputs(&check_output.stdout, &install_output.stdout),
                                stderr: join_outputs(&check_output.stderr, &install_output.stderr),
                                audit_metadata: format!(
                                    "primitive=package,name={},state=present,changed={success}",
                                    spec.name
                                ),
                                artifact: None,
                            }
                        }
                    }
                }
                RunbookExecutionAction::ServiceApply(spec) => {
                    if options.dry_run {
                        skipped_outcome(
                            step.id.clone(),
                            "dry-run: service step not executed",
                            started_at_ms,
                            started,
                        )
                    } else {
                        let status_command = systemd_service_status_command(&spec.name)?;
                        let status_output = run_command(
                            &status_command,
                            &command_spec_for(&status_command, &options),
                        )?;
                        let current = systemd_service_running_status(
                            &spec.name,
                            &status_output.stdout,
                            Some(status_output.exit_code),
                        )?;
                        let needs_apply = match spec.state {
                            ServicePrimitiveState::Started => current.changed != Some(false),
                            ServicePrimitiveState::Restarted => true,
                        };
                        let needs_enable = spec.enabled == Some(true);
                        if !needs_apply && !needs_enable {
                            RunbookStepOutcome {
                                id: step.id.clone(),
                                status: PrimitiveResultStatus::Success,
                                changed: Some(false),
                                message: format!("service {} is already running", spec.name),
                                diff: None,
                                started_at_ms,
                                completed_at_ms: current_time_millis(),
                                duration_ms: started.elapsed().as_millis() as u64,
                                exit_code: Some(status_output.exit_code),
                                stdout: status_output.stdout,
                                stderr: status_output.stderr,
                                audit_metadata: format!(
                                    "primitive=service,name={},state={:?},changed=false",
                                    spec.name, spec.state
                                ),
                                artifact: None,
                            }
                        } else if options.check_mode {
                            RunbookStepOutcome {
                                id: step.id.clone(),
                                status: PrimitiveResultStatus::Skipped,
                                changed: Some(true),
                                message: format!(
                                    "check mode: service {} requires apply; mutation skipped",
                                    spec.name
                                ),
                                diff: None,
                                started_at_ms,
                                completed_at_ms: current_time_millis(),
                                duration_ms: started.elapsed().as_millis() as u64,
                                exit_code: Some(status_output.exit_code),
                                stdout: status_output.stdout,
                                stderr: status_output.stderr,
                                audit_metadata: format!(
                                    "primitive=service,name={},state={:?},changed=true,check_mode=true",
                                    spec.name, spec.state
                                ),
                                artifact: None,
                            }
                        } else {
                            if !options.confirmed_high_risk {
                                return Err(RunnerError::HighRiskConfirmationRequired(
                                    step.id.clone(),
                                ));
                            }
                            let mut stdout = status_output.stdout;
                            let mut stderr = status_output.stderr;
                            let mut exit_code = status_output.exit_code;
                            let mut failed_outcome = None;
                            if needs_enable {
                                let enable = systemd_service_enable_command(&spec.name)?;
                                let output =
                                    run_command(&enable, &command_spec_for(&enable, &options))?;
                                exit_code = output.exit_code;
                                stdout = join_outputs(&stdout, &output.stdout);
                                stderr = join_outputs(&stderr, &output.stderr);
                                if output.exit_code != 0 {
                                    failed_outcome = Some(RunbookStepOutcome {
                                        id: step.id.clone(),
                                        status: PrimitiveResultStatus::Failed,
                                        changed: Some(false),
                                        message: format!(
                                            "service {} enable exited with status {}",
                                            spec.name, output.exit_code
                                        ),
                                        diff: None,
                                        started_at_ms,
                                        completed_at_ms: current_time_millis(),
                                        duration_ms: started.elapsed().as_millis() as u64,
                                        exit_code: Some(output.exit_code),
                                        stdout: stdout.clone(),
                                        stderr: stderr.clone(),
                                        audit_metadata: format!(
                                            "primitive=service,name={},state={:?},enable=true,changed=false",
                                            spec.name, spec.state
                                        ),
                                        artifact: None,
                                    });
                                }
                            }
                            if let Some(outcome) = failed_outcome {
                                outcome
                            } else {
                                if needs_apply {
                                    let apply = match spec.state {
                                        ServicePrimitiveState::Started => {
                                            systemd_service_start_command(&spec.name)?
                                        }
                                        ServicePrimitiveState::Restarted => {
                                            systemd_service_restart_command(&spec.name)?
                                        }
                                    };
                                    let output =
                                        run_command(&apply, &command_spec_for(&apply, &options))?;
                                    exit_code = output.exit_code;
                                    stdout = join_outputs(&stdout, &output.stdout);
                                    stderr = join_outputs(&stderr, &output.stderr);
                                }
                                let success = exit_code == 0;
                                RunbookStepOutcome {
                                    id: step.id.clone(),
                                    status: if success {
                                        PrimitiveResultStatus::Changed
                                    } else {
                                        PrimitiveResultStatus::Failed
                                    },
                                    changed: Some(success),
                                    message: if success {
                                        format!("service {} applied", spec.name)
                                    } else {
                                        format!(
                                            "service {} apply exited with status {}",
                                            spec.name, exit_code
                                        )
                                    },
                                    diff: None,
                                    started_at_ms,
                                    completed_at_ms: current_time_millis(),
                                    duration_ms: started.elapsed().as_millis() as u64,
                                    exit_code: Some(exit_code),
                                    stdout,
                                    stderr,
                                    audit_metadata: format!(
                                        "primitive=service,name={},state={:?},changed={success}",
                                        spec.name, spec.state
                                    ),
                                    artifact: None,
                                }
                            }
                        }
                    }
                }
                RunbookExecutionAction::FileCopy(spec) => {
                    if options.dry_run {
                        skipped_outcome(
                            step.id.clone(),
                            "dry-run: file copy step not executed",
                            started_at_ms,
                            started,
                        )
                    } else if options.check_mode {
                        skipped_outcome(
                            step.id.clone(),
                            "check mode: file copy mutation skipped",
                            started_at_ms,
                            started,
                        )
                    } else {
                        let result = copy_file(spec).map_err(|error| {
                            if let PrimitiveError::SensitiveFile(category) = &error {
                                file_failure = Some(*category);
                            }
                            RunnerError::from(error)
                        })?;
                        RunbookStepOutcome {
                            id: step.id.clone(),
                            status: if result.changed {
                                PrimitiveResultStatus::Changed
                            } else {
                                PrimitiveResultStatus::Success
                            },
                            changed: Some(result.changed),
                            message: if result.changed {
                                "file copied".to_owned()
                            } else {
                                "file already up to date".to_owned()
                            },
                            diff: Some(PrimitiveDiff {
                                format: "sha256".to_owned(),
                                before: result.before_checksum,
                                after: Some(result.after_checksum.clone()),
                            }),
                            started_at_ms,
                            completed_at_ms: current_time_millis(),
                            duration_ms: started.elapsed().as_millis() as u64,
                            exit_code: None,
                            stdout: String::new(),
                            stderr: String::new(),
                            audit_metadata: result.audit_metadata,
                            artifact: spec.artifact_retention_class.as_ref().map(
                                |retention_class| RunbookArtifactOutcome {
                                    step_id: step.id.clone(),
                                    destination: spec.destination.display().to_string(),
                                    checksum_sha256: result.after_checksum.clone(),
                                    size_bytes: result.bytes_written as u64,
                                    retention_class: retention_class.clone(),
                                    content_bytes: spec
                                        .include_artifact_content
                                        .then(|| spec.content.clone()),
                                },
                            ),
                        }
                    }
                }
                RunbookExecutionAction::PortCheck(spec) => {
                    if options.dry_run {
                        skipped_outcome(
                            step.id.clone(),
                            "dry-run: port check step not executed",
                            started_at_ms,
                            started,
                        )
                    } else {
                        let result = check_port(spec)?;
                        probe_outcome(
                            step.id.clone(),
                            result,
                            format!("primitive=port.check,host={},port={}", spec.host, spec.port),
                            started_at_ms,
                            started,
                        )
                    }
                }
                RunbookExecutionAction::ProcessCheck(spec) => {
                    if options.dry_run {
                        skipped_outcome(
                            step.id.clone(),
                            "dry-run: process check step not executed",
                            started_at_ms,
                            started,
                        )
                    } else {
                        let result = check_process(spec)?;
                        probe_outcome(
                            step.id.clone(),
                            result,
                            format!("primitive=process.check,name={}", spec.name),
                            started_at_ms,
                            started,
                        )
                    }
                }
                RunbookExecutionAction::Snapshot(spec) => {
                    if options.dry_run {
                        skipped_outcome(
                            step.id.clone(),
                            "dry-run: snapshot step not executed",
                            started_at_ms,
                            started,
                        )
                    } else {
                        let result = collect_snapshot(spec)?;
                        RunbookStepOutcome {
                            id: step.id.clone(),
                            status: PrimitiveResultStatus::Success,
                            changed: Some(false),
                            message: result.message,
                            diff: None,
                            started_at_ms,
                            completed_at_ms: current_time_millis(),
                            duration_ms: started.elapsed().as_millis() as u64,
                            exit_code: None,
                            stdout: result.body,
                            stderr: String::new(),
                            audit_metadata: format!("primitive={}", spec.kind.as_primitive_name()),
                            artifact: None,
                        }
                    }
                }
            })
        })();
        let mut outcome = match outcome {
            Ok(outcome) => outcome,
            Err(error) if !secret_plan => return Err(error),
            Err(error) => {
                secret_runbook_failure_outcome(step, &error, file_failure, started_at_ms, started)
            }
        };
        if secret_plan {
            outcome.stdout.zeroize();
            outcome.stderr.zeroize();
        }
        let stop = secret_plan
            && matches!(
                outcome.status,
                PrimitiveResultStatus::Failed
                    | PrimitiveResultStatus::Rejected
                    | PrimitiveResultStatus::Canceled
            );
        outcomes.push(outcome);
        if stop {
            break;
        }
    }
    Ok(RunbookExecutionReport {
        runbook_name: plan.runbook_name.clone(),
        outcomes,
    })
}

/// Retains observed application and omits opaque adapter diagnostics and artifact bodies.
fn secret_runbook_failure_outcome(
    step: &RunbookExecutionStep,
    error: &RunnerError,
    file_failure: Option<sensitive_file::SensitiveFileError>,
    started_at_ms: u64,
    started: Instant,
) -> RunbookStepOutcome {
    use sensitive_file::SensitiveFileError;
    let published = file_failure == Some(SensitiveFileError::PublishedDurabilityUnknown);
    let artifact = if published {
        match &step.action {
            RunbookExecutionAction::FileCopy(spec) => {
                spec.artifact_retention_class
                    .as_ref()
                    .map(|class| RunbookArtifactOutcome {
                        step_id: step.id.clone(),
                        destination: spec.destination.display().to_string(),
                        checksum_sha256: sha256_hex(&spec.content),
                        size_bytes: spec.content.len() as u64,
                        retention_class: class.clone(),
                        content_bytes: None,
                    })
            }
            _ => None,
        }
    } else {
        None
    };
    let message = match file_failure {
        Some(category) => category.to_string(),
        None => match error {
            RunnerError::Timeout => "command timed out",
            RunnerError::Canceled => "command was canceled",
            RunnerError::HighRiskConfirmationRequired(_) => "high-risk confirmation required",
            _ => "runbook primitive failed",
        }
        .to_owned(),
    };
    let status = match error {
        RunnerError::Canceled => PrimitiveResultStatus::Canceled,
        RunnerError::HighRiskConfirmationRequired(_) => PrimitiveResultStatus::Rejected,
        _ => PrimitiveResultStatus::Failed,
    };
    RunbookStepOutcome {
        id: step.id.clone(),
        status,
        changed: file_failure.map(|_| published),
        message,
        diff: None,
        started_at_ms,
        completed_at_ms: current_time_millis(),
        duration_ms: started.elapsed().as_millis() as u64,
        exit_code: None,
        stdout: String::new(),
        stderr: String::new(),
        audit_metadata: match file_failure {
            Some(_) if published => {
                "primitive=sensitive_file,publication=published_durability_unknown"
            }
            Some(_) => "primitive=sensitive_file,publication=not_published",
            None => "primitive=runbook,failure=host_operation_failed",
        }
        .to_owned(),
        artifact,
    }
}

fn skipped_outcome(
    id: String,
    message: impl Into<String>,
    started_at_ms: u64,
    started: Instant,
) -> RunbookStepOutcome {
    RunbookStepOutcome {
        id,
        status: PrimitiveResultStatus::Skipped,
        changed: None,
        message: message.into(),
        diff: None,
        started_at_ms,
        completed_at_ms: current_time_millis(),
        duration_ms: started.elapsed().as_millis() as u64,
        exit_code: None,
        stdout: String::new(),
        stderr: String::new(),
        audit_metadata: "primitive=skipped".to_owned(),
        artifact: None,
    }
}

fn command_spec_for(command: &PrimitiveCommand, options: &RunbookExecutionOptions) -> CommandSpec {
    let mut spec = CommandSpec::new(
        command.program.clone(),
        command.args.clone(),
        options.command_timeout,
    );
    spec.max_output_bytes = options.max_output_bytes;
    spec
}

fn join_outputs(left: &str, right: &str) -> String {
    match (left.is_empty(), right.is_empty()) {
        (true, true) => String::new(),
        (true, false) => right.to_owned(),
        (false, true) => left.to_owned(),
        (false, false) => format!("{left}\n{right}"),
    }
}

fn probe_outcome(
    id: String,
    result: PrimitiveProbeResult,
    audit_metadata: String,
    started_at_ms: u64,
    started: Instant,
) -> RunbookStepOutcome {
    RunbookStepOutcome {
        id,
        status: if result.matched {
            PrimitiveResultStatus::Success
        } else {
            PrimitiveResultStatus::Failed
        },
        changed: Some(false),
        message: result.message,
        diff: None,
        started_at_ms,
        completed_at_ms: current_time_millis(),
        duration_ms: started.elapsed().as_millis() as u64,
        exit_code: None,
        stdout: result.detail,
        stderr: String::new(),
        audit_metadata,
        artifact: None,
    }
}

impl SnapshotKind {
    fn as_primitive_name(self) -> &'static str {
        match self {
            Self::Facts => "facts.collect",
            Self::Metrics => "metrics.snapshot",
        }
    }
}

pub fn check_tcp_port(spec: &PortCheckSpec) -> Result<PrimitiveProbeResult, PrimitiveError> {
    validate_host(&spec.host)?;
    if spec.port == 0 {
        return Err(PrimitiveError::UnsafeHost(format!(
            "{}:{}",
            spec.host, spec.port
        )));
    }

    let addrs = match (spec.host.as_str(), spec.port).to_socket_addrs() {
        Ok(addrs) => addrs.collect::<Vec<_>>(),
        Err(error) => {
            return Ok(PrimitiveProbeResult::unmatched(
                format!("port {} on {} could not be resolved", spec.port, spec.host),
                error.to_string(),
            ));
        }
    };
    if addrs.is_empty() {
        return Ok(PrimitiveProbeResult::unmatched(
            format!(
                "port {} on {} has no resolved address",
                spec.port, spec.host
            ),
            "no socket address resolved",
        ));
    }
    for addr in addrs {
        if TcpStream::connect_timeout(&addr, spec.timeout).is_ok() {
            return Ok(PrimitiveProbeResult::matched(
                format!("port {} on {} is reachable", spec.port, spec.host),
                addr.to_string(),
            ));
        }
    }
    Ok(PrimitiveProbeResult::unmatched(
        format!("port {} on {} is not reachable", spec.port, spec.host),
        "connection failed",
    ))
}

pub fn check_local_process(
    spec: &ProcessCheckSpec,
) -> Result<PrimitiveProbeResult, PrimitiveError> {
    validate_process_name(&spec.name)?;
    let output = run_command_with_spec(CommandSpec::new(
        "pgrep",
        vec!["-x".to_owned(), spec.name.clone()],
        Duration::from_secs(3),
    ));
    match output {
        Ok(output) if output.exit_code == 0 => Ok(PrimitiveProbeResult::matched(
            format!("process {} is running", spec.name),
            output.stdout.trim().to_owned(),
        )),
        Ok(_) => Ok(PrimitiveProbeResult::unmatched(
            format!("process {} is not running", spec.name),
            "pgrep did not find an exact process name match",
        )),
        Err(error) => Ok(PrimitiveProbeResult::unmatched(
            format!("process {} could not be checked", spec.name),
            error.to_string(),
        )),
    }
}

pub fn collect_local_snapshot(spec: &SnapshotSpec) -> Result<SnapshotResult, PrimitiveError> {
    let system_time_ms = current_time_millis();
    let (kind, message) = match spec.kind {
        SnapshotKind::Facts => ("facts", "facts snapshot collected"),
        SnapshotKind::Metrics => ("metrics", "metrics snapshot collected"),
    };
    Ok(SnapshotResult {
        message: message.to_owned(),
        body: format!(
            "{{\"kind\":\"{kind}\",\"source\":\"runbook\",\"system_time_ms\":{system_time_ms}}}"
        ),
    })
}

fn current_time_millis() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

fn parse_octal_mode(value: &str) -> Option<u32> {
    u32::from_str_radix(value.trim_start_matches('0'), 8).ok()
}

#[derive(Clone, PartialEq, Eq)]
pub struct FileCopySpec {
    /// Host protection is independent of whole-Runbook artifact-body omission.
    pub sensitive: bool,
    pub destination: PathBuf,
    pub content: Vec<u8>,
    pub mode: Option<u32>,
    pub artifact_retention_class: Option<String>,
    pub include_artifact_content: bool,
}

impl std::fmt::Debug for FileCopySpec {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FileCopySpec")
            .field("sensitive", &self.sensitive)
            .field("destination", &self.destination)
            .field("content", &"[REDACTED]")
            .field("mode", &self.mode)
            .field("artifact_retention_class", &self.artifact_retention_class)
            .field("include_artifact_content", &self.include_artifact_content)
            .finish()
    }
}

impl Drop for FileCopySpec {
    fn drop(&mut self) {
        self.content.zeroize();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileCopyResult {
    pub changed: bool,
    pub before_checksum: Option<String>,
    pub after_checksum: String,
    pub bytes_written: usize,
    pub audit_metadata: String,
    pub atomic: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckObservation {
    Match { expected: String, actual: String },
    Mismatch { expected: String, actual: String },
    Unknown { expected: String, actual: String },
}

pub trait DriftProbe {
    fn service_running(&self, name: &str) -> CheckObservation;
    fn package_present(&self, name: &str) -> CheckObservation;
    fn file_sha256(&self, path: &str, expected_sha256: &str) -> CheckObservation;
}

pub struct LocalDriftProbe;

impl DriftProbe for LocalDriftProbe {
    fn service_running(&self, name: &str) -> CheckObservation {
        let expected = format!("service {name} running");
        let Ok(command) = systemd_service_status_command(name) else {
            return CheckObservation::Unknown {
                expected,
                actual: "invalid service name".to_owned(),
            };
        };
        match run_command_with_spec(CommandSpec::new(
            command.program,
            command.args,
            Duration::from_secs(5),
        )) {
            Ok(output) if output.exit_code == 0 && output.stdout.trim() == "active" => {
                CheckObservation::Match {
                    expected,
                    actual: "active".to_owned(),
                }
            }
            Ok(output) => CheckObservation::Mismatch {
                expected,
                actual: output.stdout.trim().to_owned(),
            },
            Err(error) => CheckObservation::Unknown {
                expected,
                actual: error.to_string(),
            },
        }
    }

    fn package_present(&self, name: &str) -> CheckObservation {
        let expected = format!("package {name} present");
        let Ok(command) = package_present_check_command(name) else {
            return CheckObservation::Unknown {
                expected,
                actual: "invalid package name".to_owned(),
            };
        };
        match run_command_with_spec(CommandSpec::new(
            command.program,
            command.args,
            Duration::from_secs(5),
        )) {
            Ok(output) if output.exit_code == 0 => CheckObservation::Match {
                expected,
                actual: "present".to_owned(),
            },
            Ok(_) => CheckObservation::Mismatch {
                expected,
                actual: "missing".to_owned(),
            },
            Err(error) => CheckObservation::Unknown {
                expected,
                actual: error.to_string(),
            },
        }
    }

    fn file_sha256(&self, path: &str, expected_sha256: &str) -> CheckObservation {
        let expected = format!("file {path} sha256 {expected_sha256}");
        match fs::read(path) {
            Ok(body) => {
                let actual_sha256 = sha256_hex(&body);
                if actual_sha256 == expected_sha256 {
                    CheckObservation::Match {
                        expected,
                        actual: actual_sha256,
                    }
                } else {
                    CheckObservation::Mismatch {
                        expected,
                        actual: actual_sha256,
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                CheckObservation::Mismatch {
                    expected,
                    actual: "missing".to_owned(),
                }
            }
            Err(error) => CheckObservation::Unknown {
                expected,
                actual: error.to_string(),
            },
        }
    }
}

pub fn evaluate_policy_drift(policy: &Policy, probe: &impl DriftProbe) -> DriftReport {
    let observations = policy
        .checks
        .iter()
        .map(|check| evaluate_policy_check(check, probe))
        .collect::<Vec<_>>();
    let expected = observations
        .iter()
        .map(CheckObservation::expected)
        .collect::<Vec<_>>()
        .join("; ");
    let actual = observations
        .iter()
        .map(CheckObservation::actual)
        .collect::<Vec<_>>()
        .join("; ");
    let status = if observations
        .iter()
        .any(|observation| matches!(observation, CheckObservation::Mismatch { .. }))
    {
        DriftStatus::Drifted
    } else if observations
        .iter()
        .any(|observation| matches!(observation, CheckObservation::Unknown { .. }))
    {
        DriftStatus::Unknown
    } else {
        DriftStatus::Compliant
    };

    DriftReport {
        policy_name: policy.name.clone(),
        severity: DriftSeverity::for_status(status.clone()),
        acknowledgement: DriftAcknowledgement::Open,
        status,
        expected,
        actual,
    }
}

fn evaluate_policy_check(check: &PolicyCheck, probe: &impl DriftProbe) -> CheckObservation {
    match check {
        PolicyCheck::Service {
            name,
            state: ServiceState::Running,
            ..
        } => probe.service_running(name),
        PolicyCheck::Package { name, present, .. } if *present => probe.package_present(name),
        PolicyCheck::Package { name, .. } => CheckObservation::Unknown {
            expected: format!("package {name} absent"),
            actual: "package absent checks are not supported in MVP".to_owned(),
        },
        PolicyCheck::FileChecksum { path, sha256, .. } => probe.file_sha256(path, sha256),
    }
}

impl CheckObservation {
    fn expected(&self) -> String {
        match self {
            Self::Match { expected, .. }
            | Self::Mismatch { expected, .. }
            | Self::Unknown { expected, .. } => expected.clone(),
        }
    }

    fn actual(&self) -> String {
        match self {
            Self::Match { actual, .. }
            | Self::Mismatch { actual, .. }
            | Self::Unknown { actual, .. } => actual.clone(),
        }
    }
}

/// Formats public file-copy execution metadata without host I/O. This material
/// belongs to task output, not operational logs; sensitive publication has its
/// separate redacted metadata path.
pub fn public_file_copy_audit_metadata(spec: &FileCopySpec, changed: bool, atomic: bool) -> String {
    format!(
        "destination={},changed={changed},bytes={},atomic={atomic}",
        spec.destination.display(),
        spec.content.len()
    )
}

pub fn copy_file_atomic(spec: &FileCopySpec) -> Result<FileCopyResult, PrimitiveError> {
    if spec.sensitive {
        return sensitive_file::copy_sensitive_file_atomic(spec)
            .map_err(PrimitiveError::SensitiveFile);
    }
    copy_file_with_rename(spec, |from, to| fs::rename(from, to))
}

fn copy_file_with_rename(
    spec: &FileCopySpec,
    mut rename: impl FnMut(&Path, &Path) -> std::io::Result<()>,
) -> Result<FileCopyResult, PrimitiveError> {
    validate_file_destination(&spec.destination)?;
    let parent = spec
        .destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .ok_or_else(|| {
            PrimitiveError::ParentDirectoryMissing(spec.destination.display().to_string())
        })?;
    if !parent.is_dir() {
        return Err(PrimitiveError::ParentDirectoryMissing(
            parent.display().to_string(),
        ));
    }

    let before = fs::read(&spec.destination).ok();
    let before_checksum = before.as_ref().map(|body| sha256_hex(body));
    let after_checksum = sha256_hex(&spec.content);
    if before.as_deref() == Some(spec.content.as_slice()) {
        return Ok(FileCopyResult {
            changed: false,
            before_checksum,
            after_checksum,
            bytes_written: spec.content.len(),
            audit_metadata: public_file_copy_audit_metadata(spec, false, true),
            atomic: true,
        });
    }

    let temp_path = temporary_copy_path(&spec.destination);
    fs::write(&temp_path, &spec.content)
        .map_err(|error| primitive_error_from_io(Some(&temp_path), error))?;
    if let Some(mode) = spec.mode {
        #[cfg(unix)]
        fs::set_permissions(&temp_path, fs::Permissions::from_mode(mode))
            .map_err(|error| primitive_error_from_io(Some(&temp_path), error))?;
    }
    let mut atomic = true;
    match rename(&temp_path, &spec.destination) {
        Ok(()) => {}
        Err(error) => {
            let _ = fs::remove_file(&temp_path);
            if error.kind() == std::io::ErrorKind::PermissionDenied {
                return Err(primitive_error_from_io(Some(&spec.destination), error));
            }
            atomic = false;
            fs::write(&spec.destination, &spec.content)
                .map_err(|error| primitive_error_from_io(Some(&spec.destination), error))?;
            if let Some(mode) = spec.mode {
                #[cfg(unix)]
                fs::set_permissions(&spec.destination, fs::Permissions::from_mode(mode))
                    .map_err(|error| primitive_error_from_io(Some(&spec.destination), error))?;
            }
        }
    }

    Ok(FileCopyResult {
        changed: true,
        before_checksum,
        after_checksum,
        bytes_written: spec.content.len(),
        audit_metadata: public_file_copy_audit_metadata(spec, true, atomic),
        atomic,
    })
}

fn primitive_error_from_io(path: Option<&Path>, error: std::io::Error) -> PrimitiveError {
    if error.kind() == std::io::ErrorKind::PermissionDenied {
        PrimitiveError::PermissionDenied(
            path.map(|path| path.display().to_string())
                .unwrap_or_else(|| error.to_string()),
        )
    } else {
        PrimitiveError::Io(error.to_string())
    }
}

fn validate_file_destination(path: &Path) -> Result<(), PrimitiveError> {
    if !path.is_absolute()
        || path == Path::new("/")
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(PrimitiveError::UnsafePath(path.display().to_string()));
    }
    Ok(())
}

fn temporary_copy_path(destination: &Path) -> PathBuf {
    let file_name = destination
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("copy");
    destination.with_file_name(format!(".{file_name}.fleet.tmp.{}", std::process::id()))
}

fn sha256_hex(body: &[u8]) -> String {
    let digest = Sha256::digest(body);
    digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>()
}

fn validate_simple_name(value: &str) -> Result<(), ()> {
    if value.is_empty()
        || !value.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '+' | '-')
        })
    {
        Err(())
    } else {
        Ok(())
    }
}

fn validate_service_name(value: &str) -> Result<(), PrimitiveError> {
    if value.is_empty()
        || !value.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '@' | '-')
        })
    {
        Err(PrimitiveError::UnsafeServiceName(value.to_owned()))
    } else {
        Ok(())
    }
}

fn validate_host(value: &str) -> Result<(), PrimitiveError> {
    if value.is_empty()
        || value == "0.0.0.0"
        || value == "::"
        || !value.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | ':' | '[' | ']')
        })
    {
        Err(PrimitiveError::UnsafeHost(value.to_owned()))
    } else {
        Ok(())
    }
}

fn validate_process_name(value: &str) -> Result<(), PrimitiveError> {
    if value.is_empty()
        || !value.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '+' | '-' | '@')
        })
    {
        Err(PrimitiveError::UnsafeProcessName(value.to_owned()))
    } else {
        Ok(())
    }
}

pub fn verify_envelope(
    envelope: &TaskEnvelope,
    agent_id: &AgentId,
    now: SystemTime,
) -> Result<(), JobError> {
    envelope.validate_for_agent(agent_id, now)
}

pub fn verify_signed_envelope(
    envelope: &TaskEnvelope,
    agent_id: &AgentId,
    now: SystemTime,
    verifier: &impl TaskSignatureVerifier,
) -> Result<(), RunnerError> {
    envelope
        .validate_for_agent(agent_id, now)
        .map_err(RunnerError::Job)?;
    let signature = envelope
        .signature
        .as_ref()
        .ok_or(RunnerError::Job(JobError::UnsignedTask))?;
    if verifier.verify(&envelope.payload_hash, signature.as_str()) {
        Ok(())
    } else {
        Err(RunnerError::InvalidSignature)
    }
}

pub fn verify_signed_envelope_once(
    envelope: &TaskEnvelope,
    agent_id: &AgentId,
    now: SystemTime,
    verifier: &impl TaskSignatureVerifier,
    replay_guard: &mut NonceReplayGuard,
) -> Result<(), RunnerError> {
    verify_signed_envelope(envelope, agent_id, now, verifier)?;
    replay_guard.accept_once(envelope.nonce.as_str())
}

pub fn verify_signed_envelope_with_controller_trust(
    envelope: &TaskEnvelope,
    agent_id: &AgentId,
    now: SystemTime,
    trust_bundle: &ControllerSigningTrustBundle,
    claimed_fingerprint: Option<&SigningKeyFingerprint>,
    verifier: &impl ControllerSigningMaterialVerifier,
) -> Result<ControllerSigningTrustVerification, RunnerError> {
    envelope
        .validate_for_agent(agent_id, now)
        .map_err(RunnerError::Job)?;
    let signature = envelope
        .signature
        .as_ref()
        .ok_or(RunnerError::Job(JobError::UnsignedTask))?;

    if let Some(claimed_fingerprint) = claimed_fingerprint {
        let entry = trust_bundle
            .entry_for_fingerprint(claimed_fingerprint, envelope.issued_at, now)
            .map_err(runner_error_from_trust_bundle_error)?;
        if verifier.verify(
            entry.public_key().as_str(),
            &envelope.payload_hash,
            signature.as_str(),
        ) {
            return Ok(ControllerSigningTrustVerification::from_role(entry.role()));
        }
        return Err(RunnerError::InvalidSignature);
    }

    for entry in trust_bundle.valid_entries(envelope.issued_at, now) {
        if verifier.verify(
            entry.public_key().as_str(),
            &envelope.payload_hash,
            signature.as_str(),
        ) {
            return Ok(ControllerSigningTrustVerification::from_role(entry.role()));
        }
    }

    Err(RunnerError::InvalidSignature)
}

pub fn verify_signed_envelope_once_with_controller_trust(
    envelope: &TaskEnvelope,
    agent_id: &AgentId,
    now: SystemTime,
    trust_bundle: &ControllerSigningTrustBundle,
    claimed_fingerprint: Option<&SigningKeyFingerprint>,
    verifier: &impl ControllerSigningMaterialVerifier,
    replay_guard: &mut NonceReplayGuard,
) -> Result<ControllerSigningTrustVerification, RunnerError> {
    let verification = verify_signed_envelope_with_controller_trust(
        envelope,
        agent_id,
        now,
        trust_bundle,
        claimed_fingerprint,
        verifier,
    )?;
    replay_guard.accept_once(envelope.nonce.as_str())?;
    Ok(verification)
}

fn runner_error_from_trust_bundle_error(error: SigningTrustBundleError) -> RunnerError {
    match error {
        SigningTrustBundleError::UnknownFingerprint => RunnerError::UnknownControllerSigningKey,
        SigningTrustBundleError::ExpiredTrust => RunnerError::ExpiredControllerSigningTrust,
        SigningTrustBundleError::EmptyBundle
        | SigningTrustBundleError::InvalidCurrentEntryCount
        | SigningTrustBundleError::DuplicateFingerprint
        | SigningTrustBundleError::InvalidPublicKey
        | SigningTrustBundleError::InvalidTimeWindow
        | SigningTrustBundleError::PreviousTrustRequiresExpiry => RunnerError::InvalidSignature,
    }
}

pub fn run_command(program: &str, args: &[String]) -> std::io::Result<CommandOutput> {
    run_command_with_spec(CommandSpec::new(
        program,
        args.to_vec(),
        Duration::from_secs(60),
    ))
    .map_err(std::io::Error::other)
}

pub fn run_command_with_spec(spec: CommandSpec) -> Result<CommandOutput, RunnerError> {
    run_command_with_cancel(spec, || false)
}

pub fn run_command_with_cancel(
    spec: CommandSpec,
    should_cancel: impl FnMut() -> bool,
) -> Result<CommandOutput, RunnerError> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        process_stream::run(spec, should_cancel, |_| Ok(()))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        run_command_with_cancel_fallback(spec, should_cancel)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn run_command_with_cancel_fallback(
    spec: CommandSpec,
    mut should_cancel: impl FnMut() -> bool,
) -> Result<CommandOutput, RunnerError> {
    let started_at = Instant::now();
    let mut child = Command::new(&spec.program)
        .args(&spec.args)
        .envs(&spec.env)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    loop {
        if child.try_wait()?.is_some() {
            let output = child.wait_with_output()?;
            return command_output_from_process_output(output, spec.max_output_bytes);
        }

        if should_cancel() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(RunnerError::Canceled);
        }

        if started_at.elapsed() >= spec.timeout {
            let _ = child.kill();
            let _ = child.wait();
            return Err(RunnerError::Timeout);
        }

        std::thread::sleep(Duration::from_millis(10));
    }
}

pub fn run_command_streaming(
    spec: CommandSpec,
    on_chunk: impl FnMut(CommandOutputChunk) -> Result<(), RunnerError>,
) -> Result<CommandOutput, RunnerError> {
    run_command_streaming_with_cancel(spec, || false, on_chunk)
}

/// Runs a bounded output stream. On Darwin/Linux a scoped process-group owner
/// terminates and reaps on callback failure/cancel/timeout, including inherited
/// pipes; no PID from an earlier Agent process is used for cleanup.
pub fn run_command_streaming_with_cancel(
    spec: CommandSpec,
    should_cancel: impl FnMut() -> bool,
    on_chunk: impl FnMut(CommandOutputChunk) -> Result<(), RunnerError>,
) -> Result<CommandOutput, RunnerError> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        process_stream::run(spec, should_cancel, on_chunk)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        run_command_streaming_fallback(spec, should_cancel, on_chunk)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn run_command_streaming_fallback(
    spec: CommandSpec,
    mut should_cancel: impl FnMut() -> bool,
    mut on_chunk: impl FnMut(CommandOutputChunk) -> Result<(), RunnerError>,
) -> Result<CommandOutput, RunnerError> {
    let started_at = Instant::now();
    let mut child = Command::new(&spec.program)
        .args(&spec.args)
        .envs(&spec.env)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let (sender, receiver) = mpsc::channel();
    let mut stdout_thread = stdout
        .map(|stream| spawn_output_reader(stream, CommandOutputStream::Stdout, sender.clone()));
    let mut stderr_thread = stderr
        .map(|stream| spawn_output_reader(stream, CommandOutputStream::Stderr, sender.clone()));
    drop(sender);

    let mut stdout_body = Vec::new();
    let mut stderr_body = Vec::new();
    let mut total_output = 0usize;
    let mut stdout_sequence = 0u64;
    let mut stderr_sequence = 0u64;

    loop {
        while let Ok(event) = receiver.try_recv() {
            let StreamingOutputEvent { stream, bytes } = event?;
            total_output += bytes.len();
            if total_output > spec.max_output_bytes {
                let _ = child.kill();
                let _ = child.wait();
                join_output_reader(&mut stdout_thread);
                join_output_reader(&mut stderr_thread);
                return Err(RunnerError::OutputLimitExceeded);
            }
            match stream {
                CommandOutputStream::Stdout => stdout_body.extend_from_slice(&bytes),
                CommandOutputStream::Stderr => stderr_body.extend_from_slice(&bytes),
            }
            let sequence = match stream {
                CommandOutputStream::Stdout => &mut stdout_sequence,
                CommandOutputStream::Stderr => &mut stderr_sequence,
            };
            on_chunk(CommandOutputChunk {
                stream,
                sequence: *sequence,
                data: String::from_utf8_lossy(&bytes).to_string(),
            })?;
            *sequence += 1;
        }

        if let Some(status) = child.try_wait()? {
            join_output_reader(&mut stdout_thread);
            join_output_reader(&mut stderr_thread);
            drain_streaming_receiver(
                &receiver,
                &mut stdout_body,
                &mut stderr_body,
                &mut total_output,
                spec.max_output_bytes,
                &mut stdout_sequence,
                &mut stderr_sequence,
                &mut on_chunk,
            )?;
            return Ok(CommandOutput {
                stdout: String::from_utf8_lossy(&stdout_body).to_string(),
                stderr: String::from_utf8_lossy(&stderr_body).to_string(),
                exit_code: status.code().unwrap_or(-1),
                truncated: false,
            });
        }

        if should_cancel() {
            let _ = child.kill();
            let _ = child.wait();
            join_output_reader(&mut stdout_thread);
            join_output_reader(&mut stderr_thread);
            return Err(RunnerError::Canceled);
        }

        if started_at.elapsed() >= spec.timeout {
            let _ = child.kill();
            let _ = child.wait();
            join_output_reader(&mut stdout_thread);
            join_output_reader(&mut stderr_thread);
            return Err(RunnerError::Timeout);
        }

        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(any(test, not(any(target_os = "linux", target_os = "macos"))))]
struct StreamingOutputEvent {
    stream: CommandOutputStream,
    bytes: Vec<u8>,
}

#[cfg(any(test, not(any(target_os = "linux", target_os = "macos"))))]
fn spawn_output_reader<R>(
    mut reader: R,
    stream: CommandOutputStream,
    sender: mpsc::Sender<Result<StreamingOutputEvent, RunnerError>>,
) -> thread::JoinHandle<()>
where
    R: Read + Send + 'static,
{
    thread::spawn(move || {
        let mut buffer = [0u8; 16 * 1024];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => return,
                Ok(count) => {
                    if sender
                        .send(Ok(StreamingOutputEvent {
                            stream,
                            bytes: buffer[..count].to_vec(),
                        }))
                        .is_err()
                    {
                        return;
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    let _ = sender.send(Err(RunnerError::Io(error.to_string())));
                    return;
                }
            }
        }
    })
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn drain_streaming_receiver(
    receiver: &mpsc::Receiver<Result<StreamingOutputEvent, RunnerError>>,
    stdout_body: &mut Vec<u8>,
    stderr_body: &mut Vec<u8>,
    total_output: &mut usize,
    max_output_bytes: usize,
    stdout_sequence: &mut u64,
    stderr_sequence: &mut u64,
    on_chunk: &mut impl FnMut(CommandOutputChunk) -> Result<(), RunnerError>,
) -> Result<(), RunnerError> {
    while let Ok(event) = receiver.try_recv() {
        let StreamingOutputEvent { stream, bytes } = event?;
        *total_output += bytes.len();
        if *total_output > max_output_bytes {
            return Err(RunnerError::OutputLimitExceeded);
        }
        match stream {
            CommandOutputStream::Stdout => stdout_body.extend_from_slice(&bytes),
            CommandOutputStream::Stderr => stderr_body.extend_from_slice(&bytes),
        }
        let sequence = match stream {
            CommandOutputStream::Stdout => stdout_sequence,
            CommandOutputStream::Stderr => stderr_sequence,
        };
        on_chunk(CommandOutputChunk {
            stream,
            sequence: *sequence,
            data: String::from_utf8_lossy(&bytes).to_string(),
        })?;
        *sequence += 1;
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn join_output_reader(handle: &mut Option<thread::JoinHandle<()>>) {
    if let Some(handle) = handle.take() {
        let _ = handle.join();
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn command_output_from_process_output(
    output: std::process::Output,
    max_output_bytes: usize,
) -> Result<CommandOutput, RunnerError> {
    let total_output = output.stdout.len() + output.stderr.len();
    if total_output > max_output_bytes {
        return Err(RunnerError::OutputLimitExceeded);
    }
    Ok(CommandOutput {
        stdout: String::from_utf8_lossy(&output.stdout).to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).to_string(),
        exit_code: output.status.code().unwrap_or(-1),
        truncated: false,
    })
}

pub fn chunk_command_output(output: &CommandOutput, chunk_size: usize) -> Vec<CommandOutputChunk> {
    let mut chunks = Vec::new();
    push_chunks(
        &mut chunks,
        CommandOutputStream::Stdout,
        &output.stdout,
        chunk_size,
    );
    push_chunks(
        &mut chunks,
        CommandOutputStream::Stderr,
        &output.stderr,
        chunk_size,
    );
    chunks
}

fn push_chunks(
    chunks: &mut Vec<CommandOutputChunk>,
    stream: CommandOutputStream,
    data: &str,
    chunk_size: usize,
) {
    if data.is_empty() {
        return;
    }
    let chunk_size = chunk_size.max(1);
    for (sequence, chunk) in data.as_bytes().chunks(chunk_size).enumerate() {
        chunks.push(CommandOutputChunk {
            stream,
            sequence: sequence as u64,
            data: String::from_utf8_lossy(chunk).to_string(),
        });
    }
}

pub fn runner_layer_ready() -> bool {
    fleet_domain::DOMAIN_LAYER == "fleet-domain"
}

#[cfg(test)]
mod tests {
    use super::*;
    use fleet_domain::{
        ControllerSigningPublicKey, ControllerSigningTrustEntry, ControllerSigningTrustRole, JobId,
        Policy, PolicyCheck, Selector, ServiceState, TaskExpiry, TaskId, TaskNonce, TaskSignature,
    };
    use std::fs;
    use std::time::Duration;

    #[test]
    fn detects_linux_package_manager_from_paths() {
        assert_eq!(
            detect_linux_package_manager(&["/usr/bin/dnf", "/usr/bin/rpm"]),
            Some(LinuxPackageManager::Dnf)
        );
        assert_eq!(
            detect_linux_package_manager(&["/usr/bin/apt-get"]),
            Some(LinuxPackageManager::Apt)
        );
        assert_eq!(detect_linux_package_manager(&["/bin/unknown"]), None);
    }

    #[test]
    fn builds_package_install_command() {
        let command = package_install_command(LinuxPackageManager::Apt, "nginx").unwrap();

        assert_eq!(command.program, "apt-get");
        assert_eq!(
            command.args,
            ["install", "-y", "--no-install-recommends", "nginx"]
        );
        assert!(command.high_risk);
    }

    #[test]
    fn builds_package_present_check_command() {
        let command = package_present_check_command("nginx").unwrap();

        assert_eq!(command.program, "sh");
        assert!(command.args.join(" ").contains("dpkg -s nginx"));
        assert!(!command.high_risk);
    }

    #[test]
    fn package_already_installed_returns_changed_false() {
        let status = package_present_status("nginx", 0).unwrap();

        assert_eq!(status.actual, "present");
        assert_eq!(status.changed, Some(false));
    }

    #[test]
    fn package_missing_returns_changed_true() {
        let status = package_present_status("nginx", 1).unwrap();

        assert_eq!(status.actual, "missing");
        assert_eq!(status.changed, Some(true));
    }

    #[test]
    fn builds_systemd_service_commands_with_risk_boundary() {
        let status = systemd_service_status_command("nginx.service").unwrap();
        let start = systemd_service_start_command("nginx.service").unwrap();
        let restart = systemd_service_restart_command("nginx.service").unwrap();
        let enable = systemd_service_enable_command("nginx.service").unwrap();

        assert_eq!(status.args, ["is-active", "nginx.service"]);
        assert!(!status.high_risk);
        assert_eq!(start.args, ["start", "nginx.service"]);
        assert!(start.high_risk);
        assert_eq!(restart.args, ["restart", "nginx.service"]);
        assert!(restart.high_risk);
        assert_eq!(enable.args, ["enable", "nginx.service"]);
        assert!(enable.high_risk);
    }

    #[test]
    fn runbook_execution_plan_links_package_service_and_file_copy_primitives() {
        let runbook = fleet_domain::parse_runbook_document(
            r#"
apiVersion: fleet.sponzey.dev/v1alpha1
kind: Runbook
metadata:
  name: bootstrap-web
spec:
  targets:
    selector: role=web
  tasks:
    - id: nginx-package
      package:
        name: nginx
        state: present
    - id: nginx-config
      file.copy:
        dest: /etc/nginx/conf.d/fleet.conf
        content: server { listen 8080; }
        mode: 0644
    - id: nginx-service
      service:
        name: nginx.service
        state: started
        enabled: true
"#,
        )
        .unwrap();

        let plan = build_runbook_execution_plan(&runbook, LinuxPackageManager::Apt).unwrap();

        assert_eq!(plan.runbook_name, "bootstrap-web");
        assert_eq!(plan.steps.len(), 3);
        assert_eq!(plan.steps[0].id, "nginx-package:package");
        assert!(matches!(
            &plan.steps[0].action,
            RunbookExecutionAction::PackagePresent(spec)
                if spec.name == "nginx" && spec.manager == LinuxPackageManager::Apt
        ));
        assert!(matches!(
            &plan.steps[1].action,
            RunbookExecutionAction::FileCopy(spec)
                if spec.destination == Path::new("/etc/nginx/conf.d/fleet.conf")
                    && spec.mode == Some(0o644)
        ));
        assert!(matches!(
            &plan.steps[2].action,
            RunbookExecutionAction::ServiceApply(spec)
                if spec.name == "nginx.service"
                    && spec.state == ServicePrimitiveState::Started
                    && spec.enabled == Some(true)
        ));
    }

    #[test]
    fn runbook_execution_plan_renders_file_template_to_file_copy() {
        let runbook = fleet_domain::parse_runbook_document(
            r#"
apiVersion: fleet.sponzey.dev/v1alpha1
kind: Runbook
name: template-web
selector: role=web
steps:
  - id: nginx-template
    file.template:
      dest: /etc/nginx/conf.d/fleet.conf
      content: server { listen {{ port }}; server_name {{ host }}; }
      mode: "0644"
      variables: port=8080,host=example.test
"#,
        )
        .unwrap();

        let plan = build_runbook_execution_plan(&runbook, LinuxPackageManager::Apt).unwrap();

        assert_eq!(plan.steps.len(), 1);
        assert_eq!(plan.steps[0].id, "nginx-template:template");
        assert!(matches!(
            &plan.steps[0].action,
            RunbookExecutionAction::FileCopy(spec)
                if spec.destination == Path::new("/etc/nginx/conf.d/fleet.conf")
                    && spec.content == b"server { listen 8080; server_name example.test; }"
                    && spec.mode == Some(0o644)
        ));
    }

    #[test]
    fn runbook_execution_plan_rejects_unresolved_secret_template_values() {
        let runbook = fleet_domain::parse_runbook_document(
            r#"
apiVersion: fleet.sponzey.dev/v1alpha1
kind: Runbook
name: secret-template
selector: role=web
steps:
  - id: secret-template
    file.template:
      dest: /tmp/app.conf
      content: token={{ api_token }}
      secretRefs: api_token=secret://app/token
"#,
        )
        .unwrap();

        let error = build_runbook_execution_plan(&runbook, LinuxPackageManager::Apt).unwrap_err();

        assert_eq!(
            error,
            PrimitiveError::TemplateRender(
                "secret variable requires provider: api_token".to_owned()
            )
        );
        assert!(!error.to_string().contains("secret://app/token"));
    }

    #[test]
    fn runbook_execution_plan_renders_secret_template_with_explicit_resolver() {
        let runbook = fleet_domain::parse_runbook_document(
            r#"
apiVersion: fleet.sponzey.dev/v1alpha1
kind: Runbook
name: secret-template
selector: role=web
steps:
  - id: secret-template
    file.template:
      dest: /tmp/app.conf
      content: token={{ api_token }}
      secretRefs: api_token=secret://app/token
"#,
        )
        .unwrap();

        let plan = build_runbook_execution_plan_with_secret_resolver(
            &runbook,
            LinuxPackageManager::Apt,
            |reference| {
                assert_eq!(reference.as_str(), "secret://app/token");
                Ok("resolved-secret-value".to_owned())
            },
        )
        .unwrap();

        assert!(matches!(
            &plan.steps[0].action,
            RunbookExecutionAction::FileCopy(spec)
                if spec.content == b"token=resolved-secret-value"
                    && !spec.include_artifact_content
        ));
    }

    #[test]
    fn secret_template_resolver_errors_are_redacted() {
        let runbook = fleet_domain::parse_runbook_document(
            r#"
apiVersion: fleet.sponzey.dev/v1alpha1
kind: Runbook
name: secret-template
selector: role=web
steps:
  - id: secret-template
    file.template:
      dest: /tmp/app.conf
      content: token={{ api_token }}
      secretRefs: api_token=secret://app/token
"#,
        )
        .unwrap();

        let error = build_runbook_execution_plan_with_secret_resolver(
            &runbook,
            LinuxPackageManager::Apt,
            |_| Err(fleet_domain::TemplateSecretResolutionFailure::Denied),
        )
        .unwrap_err();

        assert!(matches!(error, PrimitiveError::TemplateRender(_)));
        assert!(error.to_string().contains("api_token"));
        assert!(!error.to_string().contains("secret://app/token"));
    }

    #[test]
    fn runbook_execution_records_artifact_summary_for_file_template_only() {
        let dir = temp_test_dir("runbook-file-template-artifact");
        let template_destination = dir.join("app.conf");
        let copy_destination = dir.join("copy.conf");
        let runbook = fleet_domain::parse_runbook_document(&format!(
            r#"
apiVersion: fleet.sponzey.dev/v1alpha1
kind: Runbook
name: template-artifact
selector: role=web
steps:
  - id: template
    file.template:
      dest: {}
      content: port={{{{ port }}}}
      variables: port=8080
  - id: copy
    file.copy:
      dest: {}
      content: copied
"#,
            template_destination.display(),
            copy_destination.display()
        ))
        .unwrap();
        let plan = build_runbook_execution_plan(&runbook, LinuxPackageManager::Apt).unwrap();

        let report =
            execute_runbook_execution_plan(&plan, RunbookExecutionOptions::default()).unwrap();

        let template_artifact = report.outcomes[0].artifact.as_ref().unwrap();
        assert_eq!(template_artifact.step_id, "template:template");
        assert_eq!(
            template_artifact.destination,
            template_destination.display().to_string()
        );
        assert_eq!(
            template_artifact.size_bytes,
            fs::metadata(&template_destination).unwrap().len()
        );
        assert_eq!(
            template_artifact.retention_class,
            fleet_domain::ArtifactRetentionClass::RenderedTemplate.as_str()
        );
        assert_eq!(
            template_artifact.content_bytes.as_deref(),
            Some(&b"port=8080"[..])
        );
        assert!(report.outcomes[1].artifact.is_none());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn secret_template_execution_omits_artifact_body_from_report() {
        let dir = temp_test_dir("secret-template-no-artifact-body")
            .canonicalize()
            .unwrap();
        #[cfg(unix)]
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let template_destination = dir.join("app.conf");
        let raw_secret = "raw-secret-render-fixture";
        let runbook = fleet_domain::parse_runbook_document(&format!(
            r#"
apiVersion: fleet.sponzey.dev/v1alpha1
kind: Runbook
name: secret-template-artifact
selector: role=web
steps:
  - id: template
    file.template:
      dest: {}
      content: token={{{{ api_token }}}}
      secretRefs: api_token=secret://app/token
"#,
            template_destination.display()
        ))
        .unwrap();
        let plan = build_runbook_execution_plan_with_secret_resolver(
            &runbook,
            LinuxPackageManager::Apt,
            |_| Ok(raw_secret.to_owned()),
        )
        .unwrap();

        let report =
            execute_runbook_execution_plan(&plan, RunbookExecutionOptions::default()).unwrap();

        assert_eq!(
            fs::read_to_string(&template_destination).unwrap(),
            format!("token={raw_secret}")
        );
        let artifact = report.outcomes[0].artifact.as_ref().unwrap();
        assert_eq!(artifact.content_bytes, None);
        let serialized = serde_json::to_string(&report).unwrap();
        assert!(!serialized.contains(raw_secret));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn template_artifact_checksum_can_drive_file_drift_policy() {
        let dir = temp_test_dir("template-artifact-drift");
        let template_destination = dir.join("app.conf");
        let runbook = fleet_domain::parse_runbook_document(&format!(
            r#"
apiVersion: fleet.sponzey.dev/v1alpha1
kind: Runbook
name: template-drift
selector: role=web
steps:
  - id: template
    file.template:
      dest: {}
      content: port={{ port }}
      variables: port=8080
"#,
            template_destination.display()
        ))
        .unwrap();
        let plan = build_runbook_execution_plan(&runbook, LinuxPackageManager::Apt).unwrap();
        let report =
            execute_runbook_execution_plan(&plan, RunbookExecutionOptions::default()).unwrap();
        let artifact = report.outcomes[0].artifact.as_ref().unwrap();
        let policy = fleet_domain::parse_policy_document(&format!(
            r#"
apiVersion: fleet.sponzey.dev/v1alpha1
kind: Policy
metadata:
  name: template-drift-policy
spec:
  selector:
    matchLabels:
      role: web
  checks:
    - id: rendered-template
      file:
        path: {}
        sha256: {}
"#,
            template_destination.display(),
            artifact.checksum_sha256
        ))
        .unwrap();

        let compliant = evaluate_policy_drift(&policy, &LocalDriftProbe);
        assert_eq!(compliant.status, DriftStatus::Compliant);
        assert!(compliant.expected.contains(&artifact.checksum_sha256));
        assert!(compliant.actual.contains(&artifact.checksum_sha256));

        fs::write(&template_destination, "port=9090").unwrap();
        let drifted = evaluate_policy_drift(&policy, &LocalDriftProbe);
        assert_eq!(drifted.status, DriftStatus::Drifted);
        assert!(!drifted.actual.contains(&artifact.checksum_sha256));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn runbook_execution_rejects_unconfirmed_high_risk_command() {
        let plan = RunbookExecutionPlan {
            runbook_name: "high-risk".to_owned(),
            steps: vec![RunbookExecutionStep {
                id: "install:package".to_owned(),
                action: RunbookExecutionAction::Command(PrimitiveCommand {
                    program: "apt-get".to_owned(),
                    args: vec!["install".to_owned(), "-y".to_owned(), "nginx".to_owned()],
                    high_risk: true,
                }),
            }],
        };

        let result = execute_runbook_execution_plan_with(
            &plan,
            RunbookExecutionOptions::default(),
            |_command, _spec| panic!("unconfirmed high-risk command must not execute"),
            |_spec| panic!("file copy must not execute"),
        );

        assert_eq!(
            result,
            Err(RunnerError::HighRiskConfirmationRequired(
                "install:package".to_owned()
            ))
        );
    }

    #[test]
    fn runbook_execution_runs_file_copy_step() {
        let dir = temp_test_dir("runbook-file-copy");
        let destination = dir.join("app.conf");
        let runbook = fleet_domain::parse_runbook_document(&format!(
            r#"
apiVersion: fleet.sponzey.dev/v1alpha1
kind: Runbook
metadata:
  name: copy-config
spec:
  targets:
    selector: role=web
  tasks:
    - id: config
      file.copy:
        dest: {}
        content: worker_processes 2;
        mode: 0600
"#,
            destination.display()
        ))
        .unwrap();
        let plan = build_runbook_execution_plan(&runbook, LinuxPackageManager::Apt).unwrap();

        let report =
            execute_runbook_execution_plan(&plan, RunbookExecutionOptions::default()).unwrap();

        assert_eq!(report.runbook_name, "copy-config");
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].id, "config:copy");
        assert_eq!(report.outcomes[0].status, PrimitiveResultStatus::Changed);
        assert_eq!(report.outcomes[0].changed, Some(true));
        assert_eq!(
            report.outcomes[0]
                .diff
                .as_ref()
                .map(|diff| diff.format.as_str()),
            Some("sha256")
        );
        assert!(report.outcomes[0].completed_at_ms >= report.outcomes[0].started_at_ms);
        assert!(report.outcomes[0].audit_metadata.contains("changed=true"));
        assert!(report.outcomes[0].artifact.is_none());
        assert_eq!(
            fs::read_to_string(&destination).unwrap(),
            "worker_processes 2;"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn runbook_execution_invokes_confirmed_command_steps() {
        let plan = RunbookExecutionPlan {
            runbook_name: "commands".to_owned(),
            steps: vec![
                RunbookExecutionStep {
                    id: "check".to_owned(),
                    action: RunbookExecutionAction::Command(PrimitiveCommand {
                        program: "sh".to_owned(),
                        args: vec!["-c".to_owned(), "true".to_owned()],
                        high_risk: false,
                    }),
                },
                RunbookExecutionStep {
                    id: "start".to_owned(),
                    action: RunbookExecutionAction::Command(PrimitiveCommand {
                        program: "systemctl".to_owned(),
                        args: vec!["start".to_owned(), "nginx.service".to_owned()],
                        high_risk: true,
                    }),
                },
            ],
        };
        let mut executed = Vec::new();

        let report = execute_runbook_execution_plan_with(
            &plan,
            RunbookExecutionOptions {
                confirmed_high_risk: true,
                ..RunbookExecutionOptions::default()
            },
            |command, spec| {
                executed.push((command.program.clone(), spec.args.clone()));
                Ok(CommandOutput {
                    stdout: "ok".to_owned(),
                    stderr: String::new(),
                    exit_code: 0,
                    truncated: false,
                })
            },
            |_spec| panic!("file copy must not execute"),
        )
        .unwrap();

        assert_eq!(
            executed,
            vec![
                ("sh".to_owned(), vec!["-c".to_owned(), "true".to_owned()]),
                (
                    "systemctl".to_owned(),
                    vec!["start".to_owned(), "nginx.service".to_owned()]
                )
            ]
        );
        assert_eq!(report.outcomes[0].changed, None);
        assert_eq!(report.outcomes[1].changed, Some(true));
        assert_eq!(report.outcomes[0].status, PrimitiveResultStatus::Success);
        assert_eq!(report.outcomes[1].status, PrimitiveResultStatus::Changed);
        assert_eq!(report.aggregate_status(), PrimitiveResultStatus::Changed);
    }

    #[test]
    fn package_present_skips_install_when_already_installed() {
        let plan = RunbookExecutionPlan {
            runbook_name: "package-idempotency".to_owned(),
            steps: vec![RunbookExecutionStep {
                id: "nginx:package".to_owned(),
                action: RunbookExecutionAction::PackagePresent(PackagePresentSpec {
                    name: "nginx".to_owned(),
                    manager: LinuxPackageManager::Apt,
                }),
            }],
        };
        let mut programs = Vec::new();

        let report = execute_runbook_execution_plan_with(
            &plan,
            RunbookExecutionOptions::default(),
            |command, _spec| {
                programs.push(command.program.clone());
                if command.program == "apt-get" {
                    panic!("install must not run for an already-present package");
                }
                Ok(CommandOutput {
                    stdout: String::new(),
                    stderr: String::new(),
                    exit_code: 0,
                    truncated: false,
                })
            },
            |_spec| panic!("file copy must not execute"),
        )
        .unwrap();

        assert_eq!(programs, vec!["sh"]);
        assert_eq!(report.outcomes[0].status, PrimitiveResultStatus::Success);
        assert_eq!(report.outcomes[0].changed, Some(false));
        assert!(report.outcomes[0].message.contains("already present"));
    }

    #[test]
    fn package_present_installs_missing_package_when_confirmed() {
        let plan = RunbookExecutionPlan {
            runbook_name: "package-install".to_owned(),
            steps: vec![RunbookExecutionStep {
                id: "nginx:package".to_owned(),
                action: RunbookExecutionAction::PackagePresent(PackagePresentSpec {
                    name: "nginx".to_owned(),
                    manager: LinuxPackageManager::Apt,
                }),
            }],
        };
        let mut programs = Vec::new();

        let report = execute_runbook_execution_plan_with(
            &plan,
            RunbookExecutionOptions {
                confirmed_high_risk: true,
                ..RunbookExecutionOptions::default()
            },
            |command, _spec| {
                programs.push(command.program.clone());
                Ok(CommandOutput {
                    stdout: String::new(),
                    stderr: String::new(),
                    exit_code: if command.program == "sh" { 1 } else { 0 },
                    truncated: false,
                })
            },
            |_spec| panic!("file copy must not execute"),
        )
        .unwrap();

        assert_eq!(programs, vec!["sh", "apt-get"]);
        assert_eq!(report.outcomes[0].status, PrimitiveResultStatus::Changed);
        assert_eq!(report.outcomes[0].changed, Some(true));
    }

    #[test]
    fn service_started_skips_start_when_already_active() {
        let plan = RunbookExecutionPlan {
            runbook_name: "service-idempotency".to_owned(),
            steps: vec![RunbookExecutionStep {
                id: "nginx:service".to_owned(),
                action: RunbookExecutionAction::ServiceApply(ServiceApplySpec {
                    name: "nginx.service".to_owned(),
                    state: ServicePrimitiveState::Started,
                    enabled: None,
                }),
            }],
        };
        let mut commands = Vec::new();

        let report = execute_runbook_execution_plan_with(
            &plan,
            RunbookExecutionOptions::default(),
            |command, _spec| {
                commands.push(command.args.join(" "));
                Ok(CommandOutput {
                    stdout: "active\n".to_owned(),
                    stderr: String::new(),
                    exit_code: 0,
                    truncated: false,
                })
            },
            |_spec| panic!("file copy must not execute"),
        )
        .unwrap();

        assert_eq!(commands, vec!["is-active nginx.service"]);
        assert_eq!(report.outcomes[0].status, PrimitiveResultStatus::Success);
        assert_eq!(report.outcomes[0].changed, Some(false));
    }

    #[test]
    fn service_started_runs_start_when_inactive_and_confirmed() {
        let plan = RunbookExecutionPlan {
            runbook_name: "service-apply".to_owned(),
            steps: vec![RunbookExecutionStep {
                id: "nginx:service".to_owned(),
                action: RunbookExecutionAction::ServiceApply(ServiceApplySpec {
                    name: "nginx.service".to_owned(),
                    state: ServicePrimitiveState::Started,
                    enabled: None,
                }),
            }],
        };
        let mut commands = Vec::new();

        let report = execute_runbook_execution_plan_with(
            &plan,
            RunbookExecutionOptions {
                confirmed_high_risk: true,
                ..RunbookExecutionOptions::default()
            },
            |command, _spec| {
                commands.push(command.args.join(" "));
                Ok(CommandOutput {
                    stdout: if command.args.first().map(String::as_str) == Some("is-active") {
                        "inactive\n".to_owned()
                    } else {
                        String::new()
                    },
                    stderr: String::new(),
                    exit_code: 0,
                    truncated: false,
                })
            },
            |_spec| panic!("file copy must not execute"),
        )
        .unwrap();

        assert_eq!(
            commands,
            vec!["is-active nginx.service", "start nginx.service"]
        );
        assert_eq!(report.outcomes[0].status, PrimitiveResultStatus::Changed);
        assert_eq!(report.outcomes[0].changed, Some(true));
    }

    #[test]
    fn file_copy_execution_returns_no_change_checksum_diff() {
        let plan = RunbookExecutionPlan {
            runbook_name: "file-idempotency".to_owned(),
            steps: vec![RunbookExecutionStep {
                id: "config:copy".to_owned(),
                action: RunbookExecutionAction::FileCopy(FileCopySpec {
                    sensitive: false,
                    destination: PathBuf::from("/tmp/app.conf"),
                    content: b"same".to_vec(),
                    mode: None,
                    artifact_retention_class: None,
                    include_artifact_content: true,
                }),
            }],
        };

        let report = execute_runbook_execution_plan_with(
            &plan,
            RunbookExecutionOptions::default(),
            |_command, _spec| panic!("command must not execute"),
            |_spec| {
                Ok(FileCopyResult {
                    changed: false,
                    before_checksum: Some("abc".to_owned()),
                    after_checksum: "abc".to_owned(),
                    bytes_written: 4,
                    audit_metadata: "primitive=file.copy,changed=false".to_owned(),
                    atomic: true,
                })
            },
        )
        .unwrap();

        assert_eq!(report.outcomes[0].status, PrimitiveResultStatus::Success);
        assert_eq!(report.outcomes[0].changed, Some(false));
        assert_eq!(
            report.outcomes[0].diff.as_ref().unwrap().before,
            Some("abc".to_owned())
        );
        assert_eq!(
            report.outcomes[0].diff.as_ref().unwrap().after,
            Some("abc".to_owned())
        );
    }

    #[test]
    fn port_and_process_checks_report_success_and_failure_without_changed_state() {
        let plan = RunbookExecutionPlan {
            runbook_name: "checks".to_owned(),
            steps: vec![
                RunbookExecutionStep {
                    id: "open:port.check".to_owned(),
                    action: RunbookExecutionAction::PortCheck(PortCheckSpec {
                        host: "127.0.0.1".to_owned(),
                        port: 80,
                        timeout: Duration::from_millis(10),
                    }),
                },
                RunbookExecutionStep {
                    id: "closed:port.check".to_owned(),
                    action: RunbookExecutionAction::PortCheck(PortCheckSpec {
                        host: "127.0.0.1".to_owned(),
                        port: 81,
                        timeout: Duration::from_millis(10),
                    }),
                },
                RunbookExecutionStep {
                    id: "running:process.check".to_owned(),
                    action: RunbookExecutionAction::ProcessCheck(ProcessCheckSpec {
                        name: "nginx".to_owned(),
                    }),
                },
                RunbookExecutionStep {
                    id: "missing:process.check".to_owned(),
                    action: RunbookExecutionAction::ProcessCheck(ProcessCheckSpec {
                        name: "redis".to_owned(),
                    }),
                },
            ],
        };

        let report = execute_runbook_execution_plan_with_hooks(
            &plan,
            RunbookExecutionOptions::default(),
            |_command, _spec| panic!("command must not execute"),
            |_spec| panic!("file copy must not execute"),
            |spec| {
                Ok(if spec.port == 80 {
                    PrimitiveProbeResult::matched("port reachable", "127.0.0.1:80")
                } else {
                    PrimitiveProbeResult::unmatched("port not reachable", "connection failed")
                })
            },
            |spec| {
                Ok(if spec.name == "nginx" {
                    PrimitiveProbeResult::matched("process running", "123")
                } else {
                    PrimitiveProbeResult::unmatched("process not running", "not found")
                })
            },
            |_spec| panic!("snapshot must not execute"),
        )
        .unwrap();

        assert_eq!(report.outcomes[0].status, PrimitiveResultStatus::Success);
        assert_eq!(report.outcomes[0].changed, Some(false));
        assert_eq!(report.outcomes[1].status, PrimitiveResultStatus::Failed);
        assert_eq!(report.outcomes[1].changed, Some(false));
        assert_eq!(report.outcomes[2].status, PrimitiveResultStatus::Success);
        assert_eq!(report.outcomes[2].changed, Some(false));
        assert_eq!(report.outcomes[3].status, PrimitiveResultStatus::Failed);
        assert_eq!(report.outcomes[3].changed, Some(false));
    }

    #[test]
    fn facts_and_metrics_snapshots_return_schema_without_store_side_effects() {
        let plan = RunbookExecutionPlan {
            runbook_name: "snapshots".to_owned(),
            steps: vec![
                RunbookExecutionStep {
                    id: "facts:facts.collect".to_owned(),
                    action: RunbookExecutionAction::Snapshot(SnapshotSpec {
                        kind: SnapshotKind::Facts,
                    }),
                },
                RunbookExecutionStep {
                    id: "metrics:metrics.snapshot".to_owned(),
                    action: RunbookExecutionAction::Snapshot(SnapshotSpec {
                        kind: SnapshotKind::Metrics,
                    }),
                },
            ],
        };

        let report = execute_runbook_execution_plan_with_hooks(
            &plan,
            RunbookExecutionOptions::default(),
            |_command, _spec| panic!("command must not execute"),
            |_spec| panic!("file copy must not execute"),
            |_spec| panic!("port check must not execute"),
            |_spec| panic!("process check must not execute"),
            |spec| {
                let kind = match spec.kind {
                    SnapshotKind::Facts => "facts",
                    SnapshotKind::Metrics => "metrics",
                };
                Ok(SnapshotResult {
                    message: format!("{kind} snapshot collected"),
                    body: format!(
                        "{{\"kind\":\"{kind}\",\"source\":\"runbook\",\"system_time_ms\":10}}"
                    ),
                })
            },
        )
        .unwrap();

        for outcome in &report.outcomes {
            assert_eq!(outcome.status, PrimitiveResultStatus::Success);
            assert_eq!(outcome.changed, Some(false));
            let value: serde_json::Value = serde_json::from_str(&outcome.stdout).unwrap();
            assert_eq!(value["source"], "runbook");
            assert_eq!(value["system_time_ms"], 10);
        }
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&report.outcomes[0].stdout).unwrap()["kind"],
            "facts"
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&report.outcomes[1].stdout).unwrap()["kind"],
            "metrics"
        );
    }

    #[test]
    fn primitive_result_serializes_common_schema() {
        let outcome = RunbookStepOutcome {
            id: "config:copy".to_owned(),
            status: PrimitiveResultStatus::Changed,
            changed: Some(true),
            message: "file copied".to_owned(),
            diff: Some(PrimitiveDiff {
                format: "sha256".to_owned(),
                before: Some("old".to_owned()),
                after: Some("new".to_owned()),
            }),
            started_at_ms: 10,
            completed_at_ms: 25,
            duration_ms: 15,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            audit_metadata: "primitive=file.copy".to_owned(),
            artifact: None,
        };

        let value = serde_json::to_value(&outcome).unwrap();

        assert_eq!(value["status"], "changed");
        assert_eq!(value["changed"], true);
        assert_eq!(value["diff"]["format"], "sha256");
        assert_eq!(value["started_at_ms"], 10);
        assert_eq!(value["duration_ms"], 15);
    }

    #[test]
    fn check_mode_skips_mutations_but_runs_low_risk_checks() {
        let plan = RunbookExecutionPlan {
            runbook_name: "check-mode".to_owned(),
            steps: vec![
                RunbookExecutionStep {
                    id: "check".to_owned(),
                    action: RunbookExecutionAction::Command(PrimitiveCommand {
                        program: "sh".to_owned(),
                        args: vec!["-c".to_owned(), "true".to_owned()],
                        high_risk: false,
                    }),
                },
                RunbookExecutionStep {
                    id: "install".to_owned(),
                    action: RunbookExecutionAction::Command(PrimitiveCommand {
                        program: "apt-get".to_owned(),
                        args: vec!["install".to_owned(), "-y".to_owned(), "nginx".to_owned()],
                        high_risk: true,
                    }),
                },
            ],
        };
        let mut executed = Vec::new();

        let report = execute_runbook_execution_plan_with(
            &plan,
            RunbookExecutionOptions {
                check_mode: true,
                ..RunbookExecutionOptions::default()
            },
            |command, _spec| {
                executed.push(command.program.clone());
                Ok(CommandOutput {
                    stdout: String::new(),
                    stderr: String::new(),
                    exit_code: 0,
                    truncated: false,
                })
            },
            |_spec| panic!("check mode must not mutate files"),
        )
        .unwrap();

        assert_eq!(executed, vec!["sh"]);
        assert_eq!(report.outcomes[0].status, PrimitiveResultStatus::Success);
        assert_eq!(report.outcomes[1].status, PrimitiveResultStatus::Skipped);
        assert_eq!(report.aggregate_status(), PrimitiveResultStatus::Success);
    }

    #[test]
    fn dry_run_skips_every_step_without_side_effects() {
        let plan = RunbookExecutionPlan {
            runbook_name: "dry-run".to_owned(),
            steps: vec![RunbookExecutionStep {
                id: "copy".to_owned(),
                action: RunbookExecutionAction::FileCopy(FileCopySpec {
                    sensitive: false,
                    destination: PathBuf::from("/tmp/fleet-dry-run"),
                    content: b"hello".to_vec(),
                    mode: None,
                    artifact_retention_class: None,
                    include_artifact_content: true,
                }),
            }],
        };

        let report = execute_runbook_execution_plan_with(
            &plan,
            RunbookExecutionOptions {
                dry_run: true,
                ..RunbookExecutionOptions::default()
            },
            |_command, _spec| panic!("dry-run must not run commands"),
            |_spec| panic!("dry-run must not copy files"),
        )
        .unwrap();

        assert_eq!(report.outcomes[0].status, PrimitiveResultStatus::Skipped);
        assert_eq!(report.outcomes[0].changed, None);
        assert_eq!(report.aggregate_status(), PrimitiveResultStatus::Skipped);
    }

    #[test]
    #[ignore = "requires Linux, root privileges, a package manager, and systemd"]
    fn manual_linux_nginx_runbook_executes() {
        assert_eq!(std::env::consts::OS, "linux");

        let package_manager_paths = [
            "/usr/bin/apt-get",
            "/bin/apt-get",
            "/usr/bin/dnf",
            "/bin/dnf",
            "/usr/bin/yum",
            "/bin/yum",
            "/sbin/apk",
            "/usr/bin/apk",
        ];
        let package_manager = detect_linux_package_manager(&package_manager_paths)
            .expect("manual smoke requires apt-get, dnf, yum, or apk");
        assert!(
            Path::new("/bin/systemctl").exists() || Path::new("/usr/bin/systemctl").exists(),
            "manual smoke requires systemd"
        );

        let body = fs::read_to_string("examples/runbooks/nginx-basic.yml")
            .expect("nginx runbook fixture must be readable from workspace root");
        let runbook = fleet_domain::parse_runbook_document(&body).unwrap();
        let plan = build_runbook_execution_plan(&runbook, package_manager).unwrap();
        let report = execute_runbook_execution_plan(
            &plan,
            RunbookExecutionOptions {
                confirmed_high_risk: true,
                command_timeout: Duration::from_secs(180),
                ..RunbookExecutionOptions::default()
            },
        )
        .unwrap();

        assert_eq!(report.runbook_name, "nginx-basic");
        assert!(report.outcomes.iter().any(|outcome| {
            outcome.id == "nginx-service:apply" && outcome.exit_code == Some(0)
        }));
    }

    #[test]
    fn parses_systemd_service_status() {
        assert_eq!(
            parse_systemd_active_state("active\n", Some(0)),
            SystemdActiveState::Active
        );
        assert_eq!(
            parse_systemd_active_state("inactive\n", Some(3)),
            SystemdActiveState::Inactive
        );
        assert_eq!(
            parse_systemd_active_state("failed\n", Some(3)),
            SystemdActiveState::Failed
        );
    }

    #[test]
    fn systemd_unavailable_returns_unknown_changed_state() {
        let status = systemd_service_running_status("nginx.service", "", None).unwrap();

        assert_eq!(status.actual, "unavailable");
        assert_eq!(status.changed, None);
    }

    #[test]
    fn service_already_running_returns_changed_false() {
        let status = systemd_service_running_status("nginx.service", "active\n", Some(0)).unwrap();

        assert_eq!(status.actual, "active");
        assert_eq!(status.changed, Some(false));
    }

    #[test]
    fn stopped_service_returns_changed_true() {
        let status =
            systemd_service_running_status("nginx.service", "inactive\n", Some(3)).unwrap();

        assert_eq!(status.actual, "inactive");
        assert_eq!(status.changed, Some(true));
    }

    #[test]
    fn rejects_unsafe_service_name() {
        assert!(matches!(
            systemd_service_start_command("nginx;reboot"),
            Err(PrimitiveError::UnsafeServiceName(_))
        ));
    }

    #[test]
    fn copy_file_creates_file_with_checksum_metadata() {
        let dir = temp_test_dir("copy-create");
        let destination = dir.join("app.conf");

        let result = copy_file_atomic(&FileCopySpec {
            sensitive: false,
            destination: destination.clone(),
            content: b"worker_processes 2;\n".to_vec(),
            mode: Some(0o600),
            artifact_retention_class: None,
            include_artifact_content: true,
        })
        .unwrap();

        assert!(result.changed);
        assert_eq!(result.before_checksum, None);
        assert_eq!(result.bytes_written, 20);
        assert!(result.audit_metadata.contains("changed=true"));
        assert_eq!(
            fs::read_to_string(&destination).unwrap(),
            "worker_processes 2;\n"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn unchanged_file_copy_returns_changed_false() {
        let dir = temp_test_dir("copy-unchanged");
        let destination = dir.join("app.conf");
        fs::write(&destination, "same").unwrap();

        let result = copy_file_atomic(&FileCopySpec {
            sensitive: false,
            destination: destination.clone(),
            content: b"same".to_vec(),
            mode: None,
            artifact_retention_class: None,
            include_artifact_content: true,
        })
        .unwrap();

        assert!(!result.changed);
        assert_eq!(result.before_checksum, Some(result.after_checksum.clone()));
        assert_eq!(fs::read_to_string(&destination).unwrap(), "same");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn file_copy_rejects_unsafe_destination() {
        assert!(matches!(
            copy_file_atomic(&FileCopySpec {
                sensitive: false,
                destination: PathBuf::from("../relative.conf"),
                content: Vec::new(),
                mode: None,
                artifact_retention_class: None,
                include_artifact_content: true,
            }),
            Err(PrimitiveError::UnsafePath(_))
        ));
    }

    #[test]
    fn file_copy_maps_missing_parent_directory() {
        let dir = temp_test_dir("copy-missing-parent");
        let destination = dir.join("missing").join("app.conf");

        assert!(matches!(
            copy_file_atomic(&FileCopySpec {
                sensitive: false,
                destination,
                content: b"body".to_vec(),
                mode: None,
                artifact_retention_class: None,
                include_artifact_content: true,
            }),
            Err(PrimitiveError::ParentDirectoryMissing(_))
        ));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn file_copy_maps_permission_denied() {
        let dir = temp_test_dir("copy-permission-denied");
        let destination = dir.join("app.conf");

        let result = copy_file_with_rename(
            &FileCopySpec {
                sensitive: false,
                destination: destination.clone(),
                content: b"body".to_vec(),
                mode: None,
                artifact_retention_class: None,
                include_artifact_content: true,
            },
            |_from, _to| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "denied",
                ))
            },
        );

        assert!(
            matches!(result, Err(PrimitiveError::PermissionDenied(path)) if path == destination.display().to_string())
        );
        assert!(!destination.exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn file_copy_falls_back_when_atomic_rename_is_unavailable() {
        let dir = temp_test_dir("copy-fallback");
        let destination = dir.join("app.conf");

        let result = copy_file_with_rename(
            &FileCopySpec {
                sensitive: false,
                destination: destination.clone(),
                content: b"fallback".to_vec(),
                mode: None,
                artifact_retention_class: None,
                include_artifact_content: true,
            },
            |_from, _to| Err(std::io::Error::other("cross-device link")),
        )
        .unwrap();

        assert!(result.changed);
        assert!(!result.atomic);
        assert!(result.audit_metadata.contains("atomic=false"));
        assert_eq!(fs::read_to_string(&destination).unwrap(), "fallback");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn drift_engine_reports_compliant_when_all_checks_match() {
        let probe = StaticDriftProbe {
            service_running: CheckObservation::Match {
                expected: "service nginx running".to_owned(),
                actual: "active".to_owned(),
            },
            package_present: CheckObservation::Match {
                expected: "package nginx present".to_owned(),
                actual: "present".to_owned(),
            },
            file_sha256: CheckObservation::Match {
                expected: format!("file /etc/nginx/nginx.conf sha256 {}", "a".repeat(64)),
                actual: "a".repeat(64),
            },
        };

        let report = evaluate_policy_drift(&policy_fixture(), &probe);

        assert_eq!(report.status, DriftStatus::Compliant);
        assert!(report.expected.contains("service nginx running"));
        assert!(report.actual.contains("present"));
    }

    #[test]
    fn drift_engine_reports_drifted_for_stopped_service() {
        let probe = StaticDriftProbe {
            service_running: CheckObservation::Mismatch {
                expected: "service nginx running".to_owned(),
                actual: "inactive".to_owned(),
            },
            package_present: CheckObservation::Match {
                expected: "package nginx present".to_owned(),
                actual: "present".to_owned(),
            },
            file_sha256: CheckObservation::Match {
                expected: format!("file /etc/nginx/nginx.conf sha256 {}", "a".repeat(64)),
                actual: "a".repeat(64),
            },
        };

        let report = evaluate_policy_drift(&policy_fixture(), &probe);

        assert_eq!(report.status, DriftStatus::Drifted);
        assert!(report.actual.contains("inactive"));
    }

    #[test]
    fn drift_engine_reports_drifted_for_missing_package() {
        let probe = StaticDriftProbe {
            service_running: CheckObservation::Match {
                expected: "service nginx running".to_owned(),
                actual: "active".to_owned(),
            },
            package_present: CheckObservation::Mismatch {
                expected: "package nginx present".to_owned(),
                actual: "missing".to_owned(),
            },
            file_sha256: CheckObservation::Match {
                expected: format!("file /etc/nginx/nginx.conf sha256 {}", "a".repeat(64)),
                actual: "a".repeat(64),
            },
        };

        let report = evaluate_policy_drift(&policy_fixture(), &probe);

        assert_eq!(report.status, DriftStatus::Drifted);
        assert!(report.actual.contains("missing"));
    }

    #[test]
    fn drift_engine_reports_unknown_separately_from_drifted() {
        let probe = StaticDriftProbe {
            service_running: CheckObservation::Unknown {
                expected: "service nginx running".to_owned(),
                actual: "systemd unavailable".to_owned(),
            },
            package_present: CheckObservation::Match {
                expected: "package nginx present".to_owned(),
                actual: "present".to_owned(),
            },
            file_sha256: CheckObservation::Match {
                expected: format!("file /etc/nginx/nginx.conf sha256 {}", "a".repeat(64)),
                actual: "a".repeat(64),
            },
        };

        let report = evaluate_policy_drift(&policy_fixture(), &probe);

        assert_eq!(report.status, DriftStatus::Unknown);
        assert!(report.actual.contains("systemd unavailable"));
    }

    #[test]
    fn local_file_checksum_probe_detects_mismatch() {
        let dir = temp_test_dir("drift-file-checksum");
        let path = dir.join("config.txt");
        fs::write(&path, "actual").unwrap();

        let observation = LocalDriftProbe.file_sha256(path.to_str().unwrap(), "expected");

        assert!(matches!(observation, CheckObservation::Mismatch { .. }));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_unsigned_envelope() {
        let envelope = TaskEnvelope {
            job_id: JobId::new("j1").unwrap(),
            task_id: TaskId::new("t1").unwrap(),
            target_agent_id: AgentId::new("a1").unwrap(),
            issued_at: SystemTime::UNIX_EPOCH,
            expires_at: TaskExpiry::new(SystemTime::UNIX_EPOCH + Duration::from_secs(60)),
            nonce: TaskNonce::new("n1").unwrap(),
            payload_hash: "h".into(),
            signature: None,
        };
        assert_eq!(
            verify_envelope(
                &envelope,
                &AgentId::new("a1").unwrap(),
                SystemTime::UNIX_EPOCH
            ),
            Err(JobError::UnsignedTask)
        );
    }

    #[test]
    fn accepts_signed_envelope() {
        let envelope = TaskEnvelope {
            job_id: JobId::new("j1").unwrap(),
            task_id: TaskId::new("t1").unwrap(),
            target_agent_id: AgentId::new("a1").unwrap(),
            issued_at: SystemTime::UNIX_EPOCH,
            expires_at: TaskExpiry::new(SystemTime::UNIX_EPOCH + Duration::from_secs(60)),
            nonce: TaskNonce::new("n1").unwrap(),
            payload_hash: "h".into(),
            signature: Some(TaskSignature::new("sig").unwrap()),
        };
        assert!(
            verify_envelope(
                &envelope,
                &AgentId::new("a1").unwrap(),
                SystemTime::UNIX_EPOCH
            )
            .is_ok()
        );
    }

    #[test]
    fn invalid_signature_is_rejected() {
        let verifier = StaticVerifier { valid: false };
        assert_eq!(
            verify_signed_envelope(
                &signed_envelope("n1", SystemTime::UNIX_EPOCH + Duration::from_secs(60)),
                &AgentId::new("a1").unwrap(),
                SystemTime::UNIX_EPOCH,
                &verifier
            ),
            Err(RunnerError::InvalidSignature)
        );
    }

    #[test]
    fn expired_task_is_rejected() {
        let verifier = StaticVerifier { valid: true };
        assert_eq!(
            verify_signed_envelope(
                &signed_envelope("n1", SystemTime::UNIX_EPOCH),
                &AgentId::new("a1").unwrap(),
                SystemTime::UNIX_EPOCH,
                &verifier
            ),
            Err(RunnerError::Job(JobError::ExpiredTask))
        );
    }

    #[test]
    fn target_mismatch_is_rejected() {
        let verifier = StaticVerifier { valid: true };
        assert_eq!(
            verify_signed_envelope(
                &signed_envelope("n1", SystemTime::UNIX_EPOCH + Duration::from_secs(60)),
                &AgentId::new("a2").unwrap(),
                SystemTime::UNIX_EPOCH,
                &verifier
            ),
            Err(RunnerError::Job(JobError::TargetAgentMismatch))
        );
    }

    #[test]
    fn replayed_nonce_is_rejected() {
        let verifier = StaticVerifier { valid: true };
        let mut replay_guard = NonceReplayGuard::default();
        let envelope = signed_envelope("n1", SystemTime::UNIX_EPOCH + Duration::from_secs(60));

        verify_signed_envelope_once(
            &envelope,
            &AgentId::new("a1").unwrap(),
            SystemTime::UNIX_EPOCH,
            &verifier,
            &mut replay_guard,
        )
        .unwrap();

        assert_eq!(
            verify_signed_envelope_once(
                &envelope,
                &AgentId::new("a1").unwrap(),
                SystemTime::UNIX_EPOCH,
                &verifier,
                &mut replay_guard,
            ),
            Err(RunnerError::ReplayedNonce)
        );
    }

    #[test]
    fn controller_trust_bundle_verifies_current_key_signature() {
        let verifier = PublicKeySignatureVerifier;
        let bundle = controller_trust_bundle();
        let envelope = signed_envelope_with_signature(
            "current-nonce",
            at(25),
            at(70),
            "sig:new-controller-public-key:h",
        );

        let verification = verify_signed_envelope_with_controller_trust(
            &envelope,
            &AgentId::new("a1").unwrap(),
            at(30),
            &bundle,
            None,
            &verifier,
        )
        .unwrap();

        assert_eq!(
            verification,
            ControllerSigningTrustVerification::VerifiedCurrent
        );
    }

    #[test]
    fn controller_trust_bundle_verifies_previous_key_within_window() {
        let verifier = PublicKeySignatureVerifier;
        let bundle = controller_trust_bundle();
        let envelope = signed_envelope_with_signature(
            "previous-nonce",
            at(19),
            at(70),
            "sig:old-controller-public-key:h",
        );

        let verification = verify_signed_envelope_with_controller_trust(
            &envelope,
            &AgentId::new("a1").unwrap(),
            at(39),
            &bundle,
            Some(&fingerprint("old-controller-key")),
            &verifier,
        )
        .unwrap();

        assert_eq!(
            verification,
            ControllerSigningTrustVerification::VerifiedPrevious
        );
    }

    #[test]
    fn controller_trust_bundle_rejects_previous_key_after_window() {
        let verifier = PublicKeySignatureVerifier;
        let bundle = controller_trust_bundle();
        let envelope = signed_envelope_with_signature(
            "expired-previous-nonce",
            at(19),
            at(90),
            "sig:old-controller-public-key:h",
        );

        let error = verify_signed_envelope_with_controller_trust(
            &envelope,
            &AgentId::new("a1").unwrap(),
            at(41),
            &bundle,
            Some(&fingerprint("old-controller-key")),
            &verifier,
        )
        .expect_err("previous controller signing key should expire");

        assert_eq!(error, RunnerError::ExpiredControllerSigningTrust);
    }

    #[test]
    fn controller_trust_bundle_rejects_unknown_fingerprint() {
        let verifier = PublicKeySignatureVerifier;
        let bundle = controller_trust_bundle();
        let envelope = signed_envelope_with_signature(
            "unknown-nonce",
            at(25),
            at(70),
            "sig:unknown-controller-public-key:h",
        );

        let error = verify_signed_envelope_with_controller_trust(
            &envelope,
            &AgentId::new("a1").unwrap(),
            at(30),
            &bundle,
            Some(&fingerprint("unknown-controller-key")),
            &verifier,
        )
        .expect_err("unknown controller signing fingerprint should fail");

        assert_eq!(error, RunnerError::UnknownControllerSigningKey);
    }

    #[test]
    fn controller_trust_bundle_preserves_target_and_replay_checks() {
        let verifier = PublicKeySignatureVerifier;
        let bundle = controller_trust_bundle();
        let envelope = signed_envelope_with_signature(
            "replay-nonce",
            at(25),
            at(70),
            "sig:new-controller-public-key:h",
        );
        let mut replay_guard = NonceReplayGuard::default();

        assert_eq!(
            verify_signed_envelope_with_controller_trust(
                &envelope,
                &AgentId::new("a2").unwrap(),
                at(30),
                &bundle,
                Some(&fingerprint("new-controller-key")),
                &verifier,
            ),
            Err(RunnerError::Job(JobError::TargetAgentMismatch))
        );

        verify_signed_envelope_once_with_controller_trust(
            &envelope,
            &AgentId::new("a1").unwrap(),
            at(30),
            &bundle,
            Some(&fingerprint("new-controller-key")),
            &verifier,
            &mut replay_guard,
        )
        .unwrap();

        assert_eq!(
            verify_signed_envelope_once_with_controller_trust(
                &envelope,
                &AgentId::new("a1").unwrap(),
                at(30),
                &bundle,
                Some(&fingerprint("new-controller-key")),
                &verifier,
                &mut replay_guard,
            ),
            Err(RunnerError::ReplayedNonce)
        );
    }

    #[test]
    fn file_backed_nonce_guard_rejects_replay_after_restart() {
        let dir = temp_test_dir("nonce-replay-guard");
        let path = dir.join("task-nonces.log");
        let mut first_guard = NonceReplayGuard::file_backed(&path).unwrap();

        first_guard.accept_once("nonce-1").unwrap();
        let mut restarted_guard = NonceReplayGuard::file_backed(&path).unwrap();

        assert_eq!(
            restarted_guard.accept_once("nonce-1"),
            Err(RunnerError::ReplayedNonce)
        );
        restarted_guard.accept_once("nonce-2").unwrap();
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn file_backed_nonce_guard_fails_closed_on_corrupt_store() {
        let dir = temp_test_dir("nonce-replay-corrupt");
        let path = dir.join("task-nonces.log");
        fs::write(&path, "not-a-valid-record\n").unwrap();

        assert!(matches!(
            NonceReplayGuard::file_backed(&path),
            Err(RunnerError::ReplayStoreUnavailable(_))
        ));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn successful_command_returns_stdout_and_exit_code() {
        let output =
            run_command_with_spec(shell_spec("printf ok", Duration::from_secs(5))).unwrap();

        assert_eq!(output.stdout, "ok");
        assert_eq!(output.stderr, "");
        assert_eq!(output.exit_code, 0);
    }

    #[test]
    fn streaming_command_emits_chunks_before_returning_output() {
        let mut chunks = Vec::new();

        let output = run_command_streaming(
            shell_spec("printf out; printf err >&2", Duration::from_secs(5)),
            |chunk| {
                chunks.push(chunk);
                Ok(())
            },
        )
        .unwrap();

        assert_eq!(output.stdout, "out");
        assert_eq!(output.stderr, "err");
        assert_eq!(output.exit_code, 0);
        assert!(
            chunks
                .iter()
                .any(|chunk| chunk.stream == CommandOutputStream::Stdout && chunk.data == "out")
        );
        assert!(
            chunks
                .iter()
                .any(|chunk| chunk.stream == CommandOutputStream::Stderr && chunk.data == "err")
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn streaming_callback_failure_stops_later_host_effects() {
        let root = temp_test_dir("stream-callback-cleanup");
        let marker = root.join("unexpected-effect");
        let mut spec = shell_spec(
            "printf ready; sleep 0.2; printf survived > \"$FLEET_TEST_EFFECT_PATH\"",
            Duration::from_secs(3),
        );
        spec.env.insert(
            "FLEET_TEST_EFFECT_PATH".to_owned(),
            marker.to_string_lossy().into_owned(),
        );
        let result = run_command_streaming(spec, |_| {
            Err(RunnerError::Stream("journal unavailable".to_owned()))
        });
        std::thread::sleep(Duration::from_millis(400));
        let effect_happened = marker.exists();
        fs::remove_dir_all(root).unwrap();
        assert_eq!(
            result,
            Err(RunnerError::Stream("journal unavailable".to_owned()))
        );
        assert!(!effect_happened, "callback failure left command running");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn streaming_timeout_is_checked_while_descendant_holds_pipes() {
        let started = Instant::now();
        let result = run_command_streaming(
            shell_spec("sleep 2 & exit 0", Duration::from_millis(100)),
            |_| Ok(()),
        );
        assert_eq!(result, Err(RunnerError::Timeout));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn buffered_command_drains_output_before_waiting_for_exit() {
        let result = run_command_with_spec(shell_spec(
            "head -c 131072 /dev/zero",
            Duration::from_millis(500),
        ));
        let output = result.expect("a full pipe must not deadlock a bounded command");
        assert_eq!(output.stdout.len(), 131072);
        assert_eq!(output.exit_code, 0);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn streaming_cancel_is_checked_while_descendant_holds_pipes() {
        let started = Instant::now();
        let mut polls = 0;
        let result = run_command_streaming_with_cancel(
            shell_spec("sleep 2 & exit 0", Duration::from_secs(3)),
            || {
                polls += 1;
                polls >= 5
            },
            |_| Ok(()),
        );
        assert_eq!(result, Err(RunnerError::Canceled));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn output_reader_retries_interrupted_read_before_emitting_chunk() {
        struct InterruptedThenData {
            state: u8,
        }

        impl Read for InterruptedThenData {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                match self.state {
                    0 => {
                        self.state = 1;
                        Err(std::io::Error::from(std::io::ErrorKind::Interrupted))
                    }
                    1 => {
                        self.state = 2;
                        buffer[..2].copy_from_slice(b"ok");
                        Ok(2)
                    }
                    _ => Ok(0),
                }
            }
        }

        let (sender, receiver) = mpsc::channel();
        let reader = spawn_output_reader(
            InterruptedThenData { state: 0 },
            CommandOutputStream::Stdout,
            sender,
        );

        let event = receiver
            .recv_timeout(Duration::from_secs(1))
            .expect("reader should emit a chunk");
        reader.join().expect("reader thread should finish");

        let event = event.expect("interrupted read should not be terminal");
        assert_eq!(event.stream, CommandOutputStream::Stdout);
        assert_eq!(event.bytes, b"ok");
    }

    #[test]
    fn non_zero_exit_code_is_preserved() {
        let output = run_command_with_spec(shell_spec("exit 7", Duration::from_secs(5))).unwrap();

        assert_eq!(output.exit_code, 7);
    }

    #[test]
    fn command_timeout_is_enforced() {
        let result = run_command_with_spec(shell_spec("sleep 1", Duration::from_millis(10)));

        assert_eq!(result, Err(RunnerError::Timeout));
    }

    #[test]
    fn command_cancel_is_enforced() {
        let mut polls = 0;
        let result = run_command_with_cancel(shell_spec("sleep 1", Duration::from_secs(5)), || {
            polls += 1;
            polls >= 1
        });

        assert_eq!(result, Err(RunnerError::Canceled));
    }

    #[test]
    fn output_limit_is_enforced() {
        let mut spec = shell_spec("printf abc", Duration::from_secs(5));
        spec.max_output_bytes = 2;

        assert_eq!(
            run_command_with_spec(spec),
            Err(RunnerError::OutputLimitExceeded)
        );
    }

    #[test]
    fn per_command_env_is_passed_without_global_mutation() {
        let mut spec = shell_spec("printf %s \"$FLEET_TEST_VALUE\"", Duration::from_secs(5));
        spec.env
            .insert("FLEET_TEST_VALUE".to_owned(), "from-command".to_owned());

        let output = run_command_with_spec(spec).unwrap();

        assert_eq!(output.stdout, "from-command");
    }

    #[test]
    fn output_chunks_keep_sequence_order() {
        let output = CommandOutput {
            stdout: "abcd".to_owned(),
            stderr: "ef".to_owned(),
            exit_code: 0,
            truncated: false,
        };

        let chunks = chunk_command_output(&output, 2);

        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0].sequence, 0);
        assert_eq!(chunks[0].stream, CommandOutputStream::Stdout);
        assert_eq!(chunks[0].data, "ab");
        assert_eq!(chunks[1].sequence, 1);
        assert_eq!(chunks[1].data, "cd");
        assert_eq!(chunks[2].sequence, 0);
        assert_eq!(chunks[2].stream, CommandOutputStream::Stderr);
        assert_eq!(chunks[2].data, "ef");
    }

    fn signed_envelope(nonce: &str, expires_at: SystemTime) -> TaskEnvelope {
        signed_envelope_with_signature(nonce, SystemTime::UNIX_EPOCH, expires_at, "sig")
    }

    fn signed_envelope_with_signature(
        nonce: &str,
        issued_at: SystemTime,
        expires_at: SystemTime,
        signature: &str,
    ) -> TaskEnvelope {
        TaskEnvelope {
            job_id: JobId::new("j1").unwrap(),
            task_id: TaskId::new("t1").unwrap(),
            target_agent_id: AgentId::new("a1").unwrap(),
            issued_at,
            expires_at: TaskExpiry::new(expires_at),
            nonce: TaskNonce::new(nonce).unwrap(),
            payload_hash: "h".into(),
            signature: Some(TaskSignature::new(signature).unwrap()),
        }
    }

    fn at(seconds: u64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
    }

    fn fingerprint(value: &str) -> SigningKeyFingerprint {
        SigningKeyFingerprint::new(value).unwrap()
    }

    fn public_key(value: &str) -> ControllerSigningPublicKey {
        ControllerSigningPublicKey::new(value).unwrap()
    }

    fn controller_trust_bundle() -> ControllerSigningTrustBundle {
        ControllerSigningTrustBundle::new(vec![
            ControllerSigningTrustEntry::new(
                ControllerSigningTrustRole::Previous,
                fingerprint("old-controller-key"),
                public_key("old-controller-public-key"),
                at(20),
                Some(at(40)),
            )
            .unwrap(),
            ControllerSigningTrustEntry::new(
                ControllerSigningTrustRole::Current,
                fingerprint("new-controller-key"),
                public_key("new-controller-public-key"),
                at(20),
                None,
            )
            .unwrap(),
        ])
        .unwrap()
    }

    struct StaticVerifier {
        valid: bool,
    }

    impl TaskSignatureVerifier for StaticVerifier {
        fn verify(&self, _payload_hash: &str, _signature: &str) -> bool {
            self.valid
        }
    }

    struct PublicKeySignatureVerifier;

    impl ControllerSigningMaterialVerifier for PublicKeySignatureVerifier {
        fn verify(&self, public_key: &str, payload_hash: &str, signature: &str) -> bool {
            signature == format!("sig:{public_key}:{payload_hash}")
        }
    }

    #[cfg(unix)]
    fn shell_spec(script: &str, timeout: Duration) -> CommandSpec {
        CommandSpec::new("sh", vec!["-c".to_owned(), script.to_owned()], timeout)
    }

    #[cfg(windows)]
    fn shell_spec(script: &str, timeout: Duration) -> CommandSpec {
        CommandSpec::new("cmd", vec!["/C".to_owned(), script.to_owned()], timeout)
    }

    fn temp_test_dir(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "fleet-runner-{name}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&path).unwrap();
        path
    }

    fn policy_fixture() -> Policy {
        Policy {
            id: "nginx-running".to_owned(),
            name: "nginx-running".to_owned(),
            version: 1,
            source: "kind: Policy".to_owned(),
            selector: Selector::parse("role=web").unwrap(),
            checks: vec![
                PolicyCheck::Service {
                    id: "service-nginx".to_owned(),
                    name: "nginx.service".to_owned(),
                    state: ServiceState::Running,
                },
                PolicyCheck::Package {
                    id: "package-nginx".to_owned(),
                    name: "nginx".to_owned(),
                    present: true,
                },
                PolicyCheck::FileChecksum {
                    id: "file-nginx".to_owned(),
                    path: "/etc/nginx/nginx.conf".to_owned(),
                    sha256: "a".repeat(64),
                },
            ],
            remediation: None,
            schedule: None,
        }
    }

    struct StaticDriftProbe {
        service_running: CheckObservation,
        package_present: CheckObservation,
        file_sha256: CheckObservation,
    }

    impl DriftProbe for StaticDriftProbe {
        fn service_running(&self, _name: &str) -> CheckObservation {
            self.service_running.clone()
        }

        fn package_present(&self, _name: &str) -> CheckObservation {
            self.package_present.clone()
        }

        fn file_sha256(&self, _path: &str, _expected_sha256: &str) -> CheckObservation {
            self.file_sha256.clone()
        }
    }
}
