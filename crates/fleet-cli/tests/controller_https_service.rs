//! Exercise the service installer through the shipped CLI; dry-run never touches systemd.
use std::process::{Command, Output};

fn preview(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_fleet"))
        .args([
            "controller",
            "install-service",
            "--binary",
            "/opt/fleet",
            "--dry-run",
        ])
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn https_service_renders_listener_and_public_url_with_quoted_tls_paths() {
    let output = preview(&[
        "--host",
        "0.0.0.0",
        "--port",
        "9443",
        "--external-url",
        "https://fleet.example.test:9443",
        "--tls-cert",
        "/etc/fleet tls/cert.pem",
        "--tls-key",
        "/etc/fleet tls/key.pem",
    ]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let unit = String::from_utf8(output.stdout).unwrap();
    let exec = unit
        .lines()
        .find(|line| line.starts_with("ExecStart="))
        .unwrap();
    for argument in [
        "--host 0.0.0.0",
        "--port 9443",
        "--external-url",
        "https://fleet.example.test:9443",
        "--tls-cert \"/etc/fleet tls/cert.pem\"",
        "--tls-key \"/etc/fleet tls/key.pem\"",
    ] {
        assert!(exec.contains(argument), "missing {argument}");
    }
}

#[test]
fn installer_preserves_proxy_and_default_modes() {
    assert!(
        preview(&["--external-url", "https://fleet.example.test"])
            .status
            .success()
    );
    let output = preview(&[]);
    assert!(output.status.success());
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .any(|line| line == "ExecStart=/opt/fleet controller start --data-dir /var/lib/fleet")
    );
}

#[test]
fn invalid_https_service_inputs_fail_before_rendering() {
    for args in [
        vec!["--tls-cert", "/tmp/cert"],
        vec!["--tls-key", "/tmp/key"],
        vec!["--tls-cert", "/tmp/cert", "--tls-key", "relative/key"],
        vec![
            "--tls-cert",
            "/tmp/cert",
            "--tls-key",
            "/tmp/key",
            "--external-url",
            "http://localhost",
        ],
        vec!["--external-url", "ftp://example.test"],
        vec!["--external-url", "https://0.0.0.0:9443"],
        vec!["--tls-cert", "/tls/%H.crt", "--tls-key", "/tls/key"],
        vec!["--tls-cert", "/tls/cert", "--tls-key", "/tls/$KEY"],
        vec!["--host", "localhost\nRestart=no"],
    ] {
        let output = preview(&args);
        assert!(!output.status.success(), "{args:?}");
        assert!(output.stdout.is_empty());
    }
}
