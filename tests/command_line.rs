//! What someone sees who runs the program and gets something wrong.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

fn totembench(args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_totembench"));
    command.args(["--world-listen", "127.0.0.1:0"]).args(args);
    command
}

fn script(dir: &Path, text: &str) -> String {
    let path = dir.join("start.sh");
    std::fs::write(&path, format!("#!/bin/sh\n{text}\n")).unwrap();
    std::fs::set_permissions(&path, PermissionsExt::from_mode(0o755)).unwrap();
    path.to_str().unwrap().to_string()
}

fn fails_with(out: &Output, message: &str) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains(message), "{stderr}");
}

#[test]
fn a_gateway_that_fails_to_start_is_reported_at_once() {
    let dir = tempfile::tempdir().unwrap();
    let program = script(dir.path(), "echo no licence; exit 3");
    let started = Instant::now();
    let out = totembench(&["--gateway-cmd", &program]).output().unwrap();
    fails_with(&out, "no licence");
    fails_with(
        &out,
        "the gateway stopped before it answered (exit status: 3)",
    );
    assert!(started.elapsed() < Duration::from_secs(30));
}

#[test]
fn a_port_in_use_is_named() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = taken.local_addr().unwrap().to_string();
    let out = Command::new(env!("CARGO_BIN_EXE_totembench"))
        .args(["--no-gateway", "--world-listen", &address])
        .output()
        .unwrap();
    fails_with(&out, &format!("cannot listen on {address}"));
}

#[test]
fn keys_from_an_earlier_run_are_not_used() {
    let dir = tempfile::tempdir().unwrap();
    let keys = dir.path().join("keys.json");
    std::fs::write(&keys, "{}").unwrap();
    let program = script(dir.path(), "exit 0");
    let args = ["--gateway-cmd", &program, "--keys", keys.to_str().unwrap()];
    fails_with(
        &totembench(&args).output().unwrap(),
        "is left from an earlier run",
    );
}

#[test]
fn ctrl_c_stops_the_gateway_too() {
    let dir = tempfile::tempdir().unwrap();
    let (up, stopped) = (dir.path().join("up"), dir.path().join("stopped"));
    let program = script(
        dir.path(),
        &format!(
            "trap 'touch {}; exit' TERM\ntouch {}\nwhile :; do sleep 0.1; done",
            stopped.display(),
            up.display()
        ),
    );
    let mut run = totembench(&["--gateway-cmd", &program])
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while !up.exists() {
        assert!(Instant::now() < deadline, "the gateway was never started");
        std::thread::sleep(Duration::from_millis(20));
    }
    let pid = run.id().to_string();
    assert!(
        Command::new("kill")
            .args(["-INT", &pid])
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(run.wait().unwrap().code(), Some(1));
    assert!(stopped.exists());
}

#[test]
fn the_report_and_the_json_file_are_written() {
    let dir = tempfile::tempdir().unwrap();
    let json = dir.path().join("out.json");
    let out = totembench(&["--no-gateway", "--json-out", json.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success());
    let published = Path::new(env!("CARGO_MANIFEST_DIR")).join("results/no-gateway");
    let same = |a: &[u8], b: &Path| assert_eq!(a, std::fs::read(b).unwrap(), "{}", b.display());
    same(&out.stdout, &published.with_extension("md"));
    same(
        &std::fs::read(json).unwrap(),
        &published.with_extension("json"),
    );
}
