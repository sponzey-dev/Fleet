//! Read-only storage diagnostic command. Authentication uses the existing
//! origin-bound private profile; neither local paths nor execution are selected.

use crate::{
    CliError, ProtectedApiArgs, ProtectedApiClient, parse_controller_url, query_encode,
    render_http_status_error, resolve_protected_api, warn_if_insecure_http_endpoint,
};
use clap::{Args, Subcommand};
use serde_json::{Map, Value, json};
use std::io::Read;

#[derive(Debug, Args)]
pub struct StorageCommand {
    #[command(subcommand)]
    command: StorageSubcommand,
}

#[derive(Debug, Subcommand)]
enum StorageSubcommand {
    #[command(
        about = "Read Controller and optional Agent storage diagnostics",
        long_about = "Read cached storage diagnostics using your personal Controller profile. Shows exact byte counts, observation times and reported state. This command does not refresh filesystem probes, change thresholds or start work."
    )]
    Status {
        #[command(flatten)]
        api: ProtectedApiArgs,
        #[arg(long, help = "Include this Agent's latest storage diagnostic")]
        agent_id: Option<String>,
        #[arg(
            long,
            help = "Print validated diagnostic JSON with exact decimal strings"
        )]
        json: bool,
    },
}

fn invalid() -> CliError {
    CliError::Http("invalid or unsupported storage diagnostic response".into())
}
fn object<'a>(value: &'a Value, keys: &[&str]) -> Result<&'a Map<String, Value>, CliError> {
    let object = value.as_object().ok_or_else(invalid)?;
    if object.len() != keys.len() || keys.iter().any(|key| !object.contains_key(*key)) {
        return Err(invalid());
    }
    Ok(object)
}
fn number(value: &Value) -> Result<u64, CliError> {
    serde_json::from_value::<fleet_protocol::storage::DecimalU64>(value.clone())
        .map(|v| v.value())
        .map_err(|_| invalid())
}
fn optional_number(value: &Value) -> Result<Option<u64>, CliError> {
    if value.is_null() {
        Ok(None)
    } else {
        number(value).map(Some)
    }
}
fn one_of<'a>(value: &'a Value, choices: &[&str]) -> Result<&'a str, CliError> {
    let text = value.as_str().ok_or_else(invalid)?;
    if choices.contains(&text) {
        Ok(text)
    } else {
        Err(invalid())
    }
}
const ISSUES: &[&str] = &[
    "unavailable",
    "permission_denied",
    "missing_path",
    "unsafe_path",
    "unsupported",
    "invalid_capacity",
    "timed_out",
    "budget_exceeded",
    "changed_during_probe",
];
fn optional_issue(value: &Value) -> Result<(), CliError> {
    if !value.is_null() {
        one_of(value, ISSUES)?;
    }
    Ok(())
}
fn state_reason(state: &Value, reason: &Value) -> Result<&'static str, CliError> {
    let state = one_of(state, &["normal", "warning", "blocked", "unknown", "stale"])?;
    match state {
        "normal" | "warning" if reason.is_null() => Ok(if state == "normal" {
            "normal"
        } else {
            "warning"
        }),
        "blocked" if reason == "low_space" => Ok("blocked"),
        "stale" if reason == "stale" => Ok("stale"),
        "unknown" => {
            one_of(
                reason,
                &[
                    "unavailable",
                    "invalid_time",
                    "invalid_observation",
                    "unsupported",
                ],
            )?;
            Ok("unknown")
        }
        _ => Err(invalid()),
    }
}
fn growth(value: &Value) -> Result<(), CliError> {
    let item = object(value, &["state", "reason", "delta_bytes", "elapsed_ms"])?;
    match item["state"].as_str() {
        Some("measured") if item["reason"].is_null() => {
            serde_json::from_value::<fleet_protocol::storage::SignedBytes>(
                item["delta_bytes"].clone(),
            )
            .map_err(|_| invalid())?;
            if number(&item["elapsed_ms"])? == 0 {
                return Err(invalid());
            }
        }
        Some("unknown") if item["delta_bytes"].is_null() && item["elapsed_ms"].is_null() => {
            one_of(
                &item["reason"],
                &[
                    "first_sample",
                    "series_changed",
                    "incomplete",
                    "invalid_time",
                ],
            )?;
        }
        _ => return Err(invalid()),
    }
    Ok(())
}

/// Validates the HTTP diagnostic shape independently of wire metadata decoding.
/// Unknown fields are rejected so JSON output cannot relay unexpected secrets.
fn validate(value: &Value, scope: &str) -> Result<(), CliError> {
    if value.to_string().len() > 16_384 {
        return Err(invalid());
    }
    let item = object(
        value,
        &[
            "profile",
            "scope",
            "sequence",
            "state",
            "reason",
            "completeness",
            "capacity_observed_at_ms",
            "usage_observed_at_ms",
            "capacity_elapsed_ms",
            "usage_elapsed_ms",
            "usage_freshness",
            "policy",
            "volumes",
            "locations",
            "components",
            "logical_journal",
        ],
    )?;
    if item["scope"] != scope {
        return Err(invalid());
    }
    let state = state_reason(&item["state"], &item["reason"])?;
    if item["profile"] != fleet_protocol::FLEET_STORAGE_PROFILE
        && !(scope == "agent" && item["profile"].is_null() && state == "unknown")
    {
        return Err(invalid());
    }
    for key in [
        "sequence",
        "capacity_observed_at_ms",
        "usage_observed_at_ms",
        "capacity_elapsed_ms",
        "usage_elapsed_ms",
    ] {
        optional_number(&item[key])?;
    }
    one_of(&item["completeness"], &["complete", "partial"])?;
    one_of(
        &item["usage_freshness"],
        &["fresh", "stale", "unknown", "invalid_time"],
    )?;
    if item["policy"].is_null() {
        if state != "unknown" {
            return Err(invalid());
        }
    } else {
        let policy = object(
            &item["policy"],
            &[
                "block_bytes",
                "warn_bytes",
                "sample_interval_ms",
                "display_max_age_ms",
                "admission_max_age_ms",
            ],
        )?;
        let block = number(&policy["block_bytes"])?;
        let warn = number(&policy["warn_bytes"])?;
        if block == 0
            || block >= warn
            || number(&policy["sample_interval_ms"])? != 15000
            || number(&policy["display_max_age_ms"])? != 45000
            || number(&policy["admission_max_age_ms"])? != 1000
        {
            return Err(invalid());
        }
    }
    let volumes = item["volumes"].as_array().ok_or_else(invalid)?;
    if volumes.len() > 8 {
        return Err(invalid());
    }
    let mut ids = std::collections::HashSet::new();
    for volume in volumes {
        let volume = object(
            volume,
            &[
                "id",
                "total_bytes",
                "available_bytes",
                "observed_at_ms",
                "state",
                "reason",
            ],
        )?;
        let id = volume["id"].as_str().ok_or_else(invalid)?;
        if !matches!(
            id.as_bytes(),
            [b'v', b'o', b'l', b'u', b'm', b'e', b'-', b'1'..=b'8']
        ) || !ids.insert(id)
            || number(&volume["available_bytes"])? > number(&volume["total_bytes"])?
        {
            return Err(invalid());
        }
        optional_number(&volume["observed_at_ms"])?;
        state_reason(&volume["state"], &volume["reason"])?;
    }
    let location_ids: &[&str] = if scope == "controller" {
        &["controller_database", "controller_artifacts"]
    } else {
        &["agent_journal", "agent_nonce"]
    };
    let locations = item["locations"].as_array().ok_or_else(invalid)?;
    if locations.len() != 2 {
        return Err(invalid());
    }
    let mut seen = std::collections::HashSet::new();
    for location in locations {
        let location = object(location, &["id", "volume_id", "issue"])?;
        let id = one_of(&location["id"], location_ids)?;
        if !seen.insert(id) {
            return Err(invalid());
        }
        optional_issue(&location["issue"])?;
        match location["volume_id"].as_str() {
            Some(id) if ids.contains(id) && location["issue"].is_null() => {}
            None if location["volume_id"].is_null()
                && !location["issue"].is_null()
                && state != "normal"
                && state != "warning" => {}
            _ => return Err(invalid()),
        }
    }
    let component_ids: &[&str] = if scope == "controller" {
        &[
            "controller_database",
            "controller_wal",
            "controller_shm",
            "artifacts",
        ]
    } else {
        &["agent_journal", "agent_rollback_journal", "agent_nonce"]
    };
    let components = item["components"].as_array().ok_or_else(invalid)?;
    if components.len() != component_ids.len() {
        return Err(invalid());
    }
    seen.clear();
    for component in components {
        let component = object(
            component,
            &[
                "id",
                "present",
                "logical_bytes",
                "allocated_bytes",
                "completeness",
                "entries_observed",
                "issue",
                "logical_growth",
                "allocated_growth",
            ],
        )?;
        let id = one_of(&component["id"], component_ids)?;
        if !seen.insert(id)
            || !(component["present"].is_null() || component["present"].is_boolean())
        {
            return Err(invalid());
        }
        optional_number(&component["logical_bytes"])?;
        optional_number(&component["allocated_bytes"])?;
        if optional_number(&component["entries_observed"])?.is_some_and(|value| value > 1024) {
            return Err(invalid());
        }
        let quality = one_of(&component["completeness"], &["complete", "partial"])?;
        if quality == "partial"
            && (!component["logical_bytes"].is_null() || !component["allocated_bytes"].is_null())
        {
            return Err(invalid());
        }
        optional_issue(&component["issue"])?;
        growth(&component["logical_growth"])?;
        growth(&component["allocated_growth"])?;
    }
    if !item["logical_journal"].is_null() {
        if scope != "agent" {
            return Err(invalid());
        }
        let journal = object(
            &item["logical_journal"],
            &[
                "observed_at_ms",
                "used_reports",
                "used_bytes",
                "limit_reports",
                "limit_bytes",
                "final_reserve_reports",
                "final_reserve_bytes",
                "issue",
            ],
        )?;
        optional_number(&journal["observed_at_ms"])?;
        let reports = optional_number(&journal["used_reports"])?;
        let bytes = optional_number(&journal["used_bytes"])?;
        optional_issue(&journal["issue"])?;
        if reports.is_some() != bytes.is_some()
            || reports.is_some() != journal["issue"].is_null()
            || number(&journal["final_reserve_reports"])? > number(&journal["limit_reports"])?
            || number(&journal["final_reserve_bytes"])? > number(&journal["limit_bytes"])?
        {
            return Err(invalid());
        }
    }
    Ok(())
}

fn bounded_get(
    api: &ProtectedApiClient,
    transport: &reqwest::blocking::Client,
    path: &str,
    limit: u64,
) -> Result<String, CliError> {
    let endpoint = parse_controller_url(&api.controller_url)?;
    warn_if_insecure_http_endpoint(&endpoint);
    let response = transport
        .get(endpoint.api_url(path))
        .bearer_auth(&api.admin_token)
        .header("cache-control", "no-store")
        .send()
        .map_err(|_| {
            CliError::Http("storage status request failed; check Controller reachability".into())
        })?;
    if response.status().as_u16() != 200 {
        return Err(CliError::Http(render_http_status_error(
            response.status().as_u16(),
        )));
    }
    let mut body = String::new();
    response
        .take(limit.checked_add(1).ok_or_else(invalid)?)
        .read_to_string(&mut body)
        .map_err(|_| CliError::Http("storage diagnostic response unavailable".into()))?;
    if body.len() as u64 > limit {
        return Err(CliError::Http(
            "storage diagnostic response exceeds limit".into(),
        ));
    }
    Ok(body)
}

fn read_bundle(api: &ProtectedApiClient, agent_id: Option<&str>) -> Result<Value, CliError> {
    if agent_id
        .is_some_and(|id| id.is_empty() || id.len() > 256 || id.chars().any(char::is_control))
    {
        return Err(CliError::Http("invalid Agent ID".into()));
    }
    let transport = api.transport()?;
    let controller: Value =
        serde_json::from_str(&bounded_get(api, &transport, "/api/storage", 16_384)?)
            .map_err(|_| invalid())?;
    validate(&controller, "controller")?;
    let agent = if let Some(id) = agent_id {
        let response: Value = serde_json::from_str(&bounded_get(
            api,
            &transport,
            &format!("/api/agents/{}/metrics/latest", query_encode(id)),
            2 * 1024 * 1024,
        )?)
        .map_err(|_| invalid())?;
        let storage = if response.is_null() {
            Value::Null
        } else {
            if response["agent_id"] != id {
                return Err(invalid());
            }
            let status = response
                .get("body")
                .and_then(|v| v.get("fleet_storage"))
                .ok_or_else(invalid)?
                .clone();
            validate(&status, "agent")?;
            status
        };
        json!({"agent_id":id,"storage":storage})
    } else {
        Value::Null
    };
    Ok(json!({"controller":controller,"agent":agent}))
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("unknown")
}
fn render_one(label: &str, value: &Value, lines: &mut Vec<String>) {
    if value.is_null() {
        lines.push(format!("{label}: unknown (no metrics sample)"));
        return;
    }
    lines.push(format!(
        "{label}: {}{}",
        text(&value["state"]),
        value["reason"]
            .as_str()
            .map(|v| format!(" ({v})"))
            .unwrap_or_default()
    ));
    lines.push(format!(
        "  capacity as of UTC ms: {}",
        text(&value["capacity_observed_at_ms"])
    ));
    lines.push(format!(
        "  usage: {}; freshness: {}; as of UTC ms: {}",
        text(&value["completeness"]),
        text(&value["usage_freshness"]),
        text(&value["usage_observed_at_ms"])
    ));
    if !value["policy"].is_null() {
        lines.push(format!(
            "  new-work thresholds: block <= {} B; warn <= {} B",
            text(&value["policy"]["block_bytes"]),
            text(&value["policy"]["warn_bytes"])
        ));
    }
    if let Some(locations) = value["locations"].as_array() {
        for location in locations {
            if let Some(issue) = location["issue"].as_str() {
                lines.push(format!("  location {}: {issue}", text(&location["id"])));
            }
        }
    }
    if let Some(volumes) = value["volumes"].as_array() {
        for volume in volumes {
            lines.push(format!(
                "  {}: available {} B / total {} B ({})",
                text(&volume["id"]),
                text(&volume["available_bytes"]),
                text(&volume["total_bytes"]),
                text(&volume["state"])
            ));
        }
    }
    if let Some(components) = value["components"].as_array() {
        for component in components {
            lines.push(format!(
                "  {}: length {} B; allocated {} B; {}{}",
                text(&component["id"]),
                text(&component["logical_bytes"]),
                text(&component["allocated_bytes"]),
                text(&component["completeness"]),
                component["issue"]
                    .as_str()
                    .map(|v| format!(" ({v})"))
                    .unwrap_or_default()
            ));
            for key in ["logical_growth", "allocated_growth"] {
                let growth = &component[key];
                if growth["state"] == "measured" {
                    lines.push(format!(
                        "    {key}: {} B / {} ms",
                        text(&growth["delta_bytes"]),
                        text(&growth["elapsed_ms"])
                    ));
                } else {
                    lines.push(format!("    {key}: unknown ({})", text(&growth["reason"])));
                }
            }
        }
    }
    if let Some(journal) = value["logical_journal"].as_object() {
        lines.push(format!(
            "  logical journal: {} / {} reports; {} / {} B; final reserve {} reports / {} B",
            text(&journal["used_reports"]),
            text(&journal["limit_reports"]),
            text(&journal["used_bytes"]),
            text(&journal["limit_bytes"]),
            text(&journal["final_reserve_reports"]),
            text(&journal["final_reserve_bytes"])
        ));
        lines.push(format!(
            "    as of UTC ms: {}; issue: {}",
            text(&journal["observed_at_ms"]),
            journal["issue"].as_str().unwrap_or("none")
        ));
    }
}
fn render(bundle: &Value) -> Vec<String> {
    let mut lines = Vec::new();
    render_one("Controller", &bundle["controller"], &mut lines);
    if !bundle["agent"].is_null() {
        render_one(
            &format!("Agent {}", text(&bundle["agent"]["agent_id"])),
            &bundle["agent"]["storage"],
            &mut lines,
        );
    }
    lines
}

pub(super) fn execute(command: StorageCommand) -> Result<(), CliError> {
    let StorageSubcommand::Status {
        api,
        agent_id,
        json,
    } = command.command;
    let bundle = read_bundle(&resolve_protected_api(&api)?, agent_id.as_deref())?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&bundle).map_err(|_| invalid())?
        );
    } else {
        for line in render(&bundle) {
            println!("{line}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::*;
    use serde_json::{Value, json};

    #[test]
    fn storage_status_parses_existing_auth_selected_agent_and_json_without_debug_secret() {
        let cli = Cli::try_parse_from([
            "fleet",
            "storage",
            "status",
            "--agent-id",
            "agent-1",
            "--json",
            "--controller-url",
            "https://fleet.example.com",
            "--admin-token",
            "synthetic-storage-secret",
        ])
        .unwrap();
        assert!(!format!("{cli:?}").contains("synthetic-storage-secret"));
        assert!(
            Cli::try_parse_from([
                "fleet",
                "storage",
                "status",
                "--path",
                "/private/not-a-target"
            ])
            .is_err()
        );
        let help = Cli::try_parse_from(["fleet", "storage", "status", "--help"])
            .unwrap_err()
            .to_string();
        assert!(
            help.contains("--agent-id")
                && help.contains("--profile-path")
                && help.contains("--json")
        );
        assert!(
            !help.contains("--storage-block-bytes"),
            "diagnostic reads cannot patch bootstrap policy"
        );
    }

    fn fixture(scope: &str) -> Value {
        let mut value: Value = serde_json::from_str(include_str!(
            "../../fleet-protocol/tests/fixtures/storage-agent-v1.json"
        ))
        .unwrap();
        value["scope"] = scope.into();
        value["sequence"] = u64::MAX.to_string().into();
        value["state"] = "stale".into();
        value["reason"] = "stale".into();
        value["usage_freshness"] = "stale".into();
        value["volumes"][0]["state"] = "stale".into();
        value["volumes"][0]["reason"] = "stale".into();
        value["components"][0]["logical_bytes"] = u64::MAX.to_string().into();
        value["components"][0]["logical_growth"] = json!({"state":"measured","reason":null,"delta_bytes":format!("-{}",u64::MAX),"elapsed_ms":"15000"});
        if scope == "controller" {
            value["logical_journal"] = Value::Null;
            value["locations"][0]["id"] = "controller_database".into();
            value["locations"][1]["id"] = "controller_artifacts".into();
            let original = value["components"][0].clone();
            value["components"] = Value::Array(
                [
                    "controller_database",
                    "controller_wal",
                    "controller_shm",
                    "artifacts",
                ]
                .into_iter()
                .map(|id| {
                    let mut item = original.clone();
                    item["id"] = id.into();
                    item
                })
                .collect(),
            );
        }
        value
    }

    #[test]
    fn diagnostic_validation_and_output_preserve_exact_api_state_bytes_and_growth() {
        for scope in ["controller", "agent"] {
            let status = fixture(scope);
            super::validate(&status, scope).unwrap();
            let bundle = if scope == "controller" {
                json!({"controller":status,"agent":null})
            } else {
                json!({"controller":fixture("controller"),"agent":{"agent_id":"agent-1","storage":status}})
            };
            let output = super::render(&bundle).join("\n");
            assert!(output.contains("stale"));
            assert!(output.contains("100000"));
            assert!(output.contains("18446744073709551615 B"));
            assert!(output.contains("-18446744073709551615 B / 15000 ms"));
            assert!(!output.contains("18446744073709552000"));
        }
        let mut unknown = fixture("controller");
        unknown["state"] = "unknown".into();
        unknown["reason"] = "unavailable".into();
        unknown["components"][0]["logical_bytes"] = Value::Null;
        super::validate(&unknown, "controller").unwrap();
        let output = super::render(&json!({"controller":unknown,"agent":null})).join("\n");
        assert!(output.contains("length unknown B"));
        let mut unsupported = fixture("agent");
        unsupported["profile"] = Value::Null;
        unsupported["state"] = "unknown".into();
        unsupported["reason"] = "unsupported".into();
        unsupported["policy"] = Value::Null;
        unsupported["sequence"] = Value::Null;
        unsupported["volumes"] = json!([]);
        unsupported["logical_journal"] = Value::Null;
        for key in [
            "capacity_observed_at_ms",
            "usage_observed_at_ms",
            "capacity_elapsed_ms",
            "usage_elapsed_ms",
        ] {
            unsupported[key] = Value::Null;
        }
        unsupported["usage_freshness"] = "unknown".into();
        unsupported["completeness"] = "partial".into();
        for location in unsupported["locations"].as_array_mut().unwrap() {
            location["volume_id"] = Value::Null;
            location["issue"] = "unavailable".into();
        }
        for component in unsupported["components"].as_array_mut().unwrap() {
            for key in [
                "present",
                "logical_bytes",
                "allocated_bytes",
                "entries_observed",
            ] {
                component[key] = Value::Null;
            }
            component["completeness"] = "partial".into();
            component["issue"] = "unavailable".into();
            for key in ["logical_growth", "allocated_growth"] {
                component[key] = json!({"state":"unknown","reason":"incomplete","delta_bytes":null,"elapsed_ms":null});
            }
        }
        super::validate(&unsupported, "agent").unwrap();
        let output=super::render(&json!({"controller":fixture("controller"),"agent":{"agent_id":"agent-1","storage":unsupported}})).join("\n");
        assert!(output.contains("Agent agent-1: unknown (unsupported)"));
    }

    #[test]
    fn invalid_or_unexpected_http_diagnostic_data_never_leaks_or_becomes_healthy() {
        for change in 0..7 {
            let mut status = fixture("controller");
            match change {
                0 => status["sequence"] = "01".into(),
                1 => status["components"][0]["logical_bytes"] = json!(1),
                2 => status["components"][0]["logical_growth"]["delta_bytes"] = "-0".into(),
                3 => status["private_path"] = "private-marker-token".into(),
                4 => status["locations"][1] = status["locations"][0].clone(),
                5 => status["components"][0]["completeness"] = "partial".into(),
                _ => status["components"][0]["logical_bytes"] = "18446744073709551616".into(),
            }
            let error = super::validate(&status, "controller")
                .unwrap_err()
                .to_string();
            assert!(!error.contains("private-marker-token"));
            assert!(!error.contains("healthy"));
        }
        assert!(super::validate(&fixture("agent"), "controller").is_err());
    }

    struct ServerGuard(Option<thread::JoinHandle<Vec<(String, bool, bool)>>>);
    impl Drop for ServerGuard {
        fn drop(&mut self) {
            if let Some(worker) = self.0.take() {
                let _ = worker.join();
            }
        }
    }
    fn with_http<T>(
        replies: Vec<(u16, String, Option<&'static str>)>,
        run: impl FnOnce(&ProtectedApiClient) -> T,
    ) -> (T, Vec<(String, bool, bool)>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let worker = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut requests = Vec::new();
            while requests.len() < replies.len() && Instant::now() < deadline {
                let (mut socket, _) = match listener.accept() {
                    Ok(value) => value,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(error) => panic!("fixture accept failed: {error}"),
                };
                socket.set_nonblocking(false).unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                socket
                    .set_write_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                let mut header = Vec::new();
                let mut chunk = [0u8; 1024];
                while !header.windows(4).any(|v| v == b"\r\n\r\n") && header.len() < 16_384 {
                    let count = socket.read(&mut chunk).unwrap();
                    if count == 0 {
                        break;
                    }
                    header.extend_from_slice(&chunk[..count]);
                }
                let header = String::from_utf8(header).unwrap();
                let normalized = header.to_ascii_lowercase();
                let reply = &replies[requests.len()];
                requests.push((
                    header.lines().next().unwrap().to_owned(),
                    normalized.contains("authorization: bearer synthetic-storage-token"),
                    normalized.contains("cache-control: no-store"),
                ));
                let location = reply
                    .2
                    .map(|value| format!("Location: {value}\r\n"))
                    .unwrap_or_default();
                let response = format!(
                    "HTTP/1.1 {} Fixture\r\nContent-Length: {}\r\n{location}Connection: close\r\n\r\n{}",
                    reply.0,
                    reply.1.len(),
                    reply.1
                );
                // Error/oversize clients may deliberately stop reading early.
                if let Err(error) = socket.write_all(response.as_bytes()) {
                    assert!(matches!(
                        error.kind(),
                        std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                    ));
                }
            }
            requests
        });
        let mut guard = ServerGuard(Some(worker));
        let client = ProtectedApiClient {
            controller_url: format!("http://{address}"),
            admin_token: "synthetic-storage-token".into(),
            tls_ca_pem: None,
        };
        let result = run(&client);
        let requests = guard.0.take().unwrap().join().unwrap();
        (result, requests)
    }

    #[test]
    fn storage_http_bundle_is_two_read_only_authenticated_uncached_requests_with_exact_ids() {
        let controller = fixture("controller");
        let agent = fixture("agent");
        let (result,requests)=with_http(vec![(200,controller.to_string(),None),(200,json!({"agent_id":"agent/1","body":{"fleet_storage":agent,"private_other_telemetry":"must-not-copy"}}).to_string(),None)],|api|super::read_bundle(api,Some("agent/1")));
        let result = result.unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].0, "GET /api/storage HTTP/1.1");
        assert_eq!(
            requests[1].0,
            "GET /api/agents/agent%2F1/metrics/latest HTTP/1.1"
        );
        assert!(requests.iter().all(|request| request.1 && request.2));
        assert_eq!(result["controller"], controller);
        assert_eq!(result["agent"]["storage"], agent);
        assert!(!result.to_string().contains("must-not-copy"));
    }

    #[test]
    fn storage_http_errors_limits_and_redirects_are_honest_and_never_echo_response_body() {
        for status in [401, 403, 404, 503] {
            let (result, requests) = with_http(
                vec![(status, "private-response-marker".into(), None)],
                |api| super::read_bundle(api, None),
            );
            let error = result.unwrap_err().to_string();
            assert!(!error.contains("private-response-marker"));
            assert!(!error.contains("job failed"));
            assert_eq!(requests.len(), 1);
        }
        let (result, requests) = with_http(
            vec![
                (302, "private-response-marker".into(), Some("/redirect")),
                (200, fixture("controller").to_string(), None),
            ],
            |api| super::read_bundle(api, None),
        );
        assert!(result.unwrap_err().to_string().contains("302"));
        assert_eq!(requests.len(), 1);
        let (result, requests) = with_http(vec![(200, " ".repeat(16_385), None)], |api| {
            super::read_bundle(api, None)
        });
        assert!(result.unwrap_err().to_string().contains("exceeds limit"));
        assert_eq!(requests.len(), 1);
    }

    #[test]
    fn absent_agent_metrics_stay_unknown_and_late_auth_failure_does_not_return_partial_success() {
        let (result, _) = with_http(
            vec![
                (200, fixture("controller").to_string(), None),
                (200, "null".into(), None),
            ],
            |api| super::read_bundle(api, Some("agent-1")),
        );
        let result = result.unwrap();
        assert!(result["agent"]["storage"].is_null());
        assert!(
            super::render(&result)
                .join("\n")
                .contains("Agent agent-1: unknown (no metrics sample)")
        );
        let (result, _) = with_http(
            vec![
                (200, fixture("controller").to_string(), None),
                (401, "private-late-auth-body".into(), None),
            ],
            |api| super::read_bundle(api, Some("agent-1")),
        );
        let error = result.unwrap_err().to_string();
        assert!(error.contains("unauthorized"));
        assert!(!error.contains("private-late-auth-body"));
    }
}
