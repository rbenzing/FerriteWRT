//! The production binary says that it listens where `owr-init` looks for it: a boot counts as
//! running only once `<run dir>/owr-api.pid` names the API's process.

#![cfg(target_os = "linux")]

use std::io::Read as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use owr_common::paths::API_PID;

#[test]
fn the_binary_writes_its_pid_file_into_the_run_directory() {
    let exe = Path::new(env!("CARGO_BIN_EXE_owr-api"));
    let board = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../boards/glinet_gl-mt6000.toml");
    // A cross-built test binary run on another system sees neither; the host run covers it.
    if !(exe.is_file() && board.is_file()) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let run_dir = dir.path().join("run");
    std::fs::create_dir(&run_dir).unwrap();
    let mut child = Command::new(exe)
        .arg("--bind")
        .arg("127.0.0.1:0")
        .arg("--run-dir")
        .arg(&run_dir)
        .arg("--config")
        .arg(dir.path().join("config.toml"))
        .arg("--board")
        .arg(&board)
        .arg("--tls-dir")
        .arg(dir.path().join("tls"))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let pid_file = run_dir.join(API_PID);
    let started = Instant::now();
    let mut written = None;
    while written.is_none()
        && started.elapsed() < Duration::from_secs(60)
        && child.try_wait().unwrap().is_none()
    {
        std::thread::sleep(Duration::from_millis(50));
        written = std::fs::read_to_string(&pid_file).ok();
    }
    // Already gone when it failed to start: nothing to stop then.
    let _ = child.kill();
    child.wait().unwrap();
    let mut said = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut said)
        .unwrap();

    assert_eq!(
        written.as_deref().map(str::trim),
        Some(child.id().to_string().as_str()),
        "owr-api said:\n{said}"
    );
}
