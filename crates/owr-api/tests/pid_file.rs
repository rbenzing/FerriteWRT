//! The production binary says that it listens where `owr-init` looks for it: a boot counts as
//! running only once `<run dir>/api/owr-api.pid` names the API's process.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)] // test helpers: fail loudly

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use owr_common::paths::API_PID;

/// The production binary, started with everything it reads and writes below one directory.
struct Started {
    child: Child,
    pid_file: PathBuf,
    /// What the binary wrote to stderr.
    said: PathBuf,
}

/// The settings `owr-apply boot` writes on a first boot. The API never writes them itself.
fn write_settings(dir: &Path) {
    let board = owr_board::builtin("glinet_gl-mt6000").unwrap();
    owr_config::Store::new(dir.join("config.toml"))
        .save_for(&owr_config::Config::defaults_for(&board), &board)
        .unwrap();
}

/// Start the binary on `bind`, with or without a settings file. `None` where neither the
/// binary nor the board file is visible: a cross-built test binary run on another system;
/// the host run covers it.
fn start(dir: &Path, bind: &str, settings: bool) -> Option<Started> {
    let exe = Path::new(env!("CARGO_BIN_EXE_owr-api"));
    let board = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../boards/glinet_gl-mt6000.toml");
    if !(exe.is_file() && board.is_file()) {
        return None;
    }
    let run_dir = dir.join("run");
    std::fs::create_dir(&run_dir).unwrap();
    if settings {
        write_settings(dir);
    }
    let said = dir.join("stderr");
    let child = Command::new(exe)
        .arg("--bind")
        .arg(bind)
        .arg("--run-dir")
        .arg(&run_dir)
        .arg("--config")
        .arg(dir.join("config.toml"))
        .arg("--board")
        .arg(&board)
        .arg("--tls-dir")
        .arg(dir.join("tls"))
        .stdout(Stdio::null())
        .stderr(File::create(&said).unwrap())
        .spawn()
        .unwrap();
    Some(Started {
        child,
        pid_file: run_dir.join(API_PID),
        said,
    })
}

impl Started {
    fn said(&self) -> String {
        std::fs::read_to_string(&self.said).unwrap_or_default()
    }

    fn runs(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
    }

    /// Wait until `done` holds, the binary has ended, or a minute has passed.
    fn wait_until(&mut self, done: impl Fn(&Self) -> bool) {
        let started = Instant::now();
        while !done(self) && started.elapsed() < Duration::from_secs(60) && self.runs() {
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn stop(&mut self) {
        // Already gone when it failed to start: nothing to stop then.
        let _ = self.child.kill();
        self.child.wait().unwrap();
    }
}

#[test]
fn the_binary_writes_its_pid_file_into_the_run_directory() {
    let dir = tempfile::tempdir().unwrap();
    let Some(mut api) = start(dir.path(), "127.0.0.1:0", true) else {
        return;
    };
    api.wait_until(|api| api.pid_file.is_file());
    let written = std::fs::read_to_string(&api.pid_file).ok();
    api.stop();

    assert_eq!(
        written.as_deref().map(str::trim),
        Some(api.child.id().to_string().as_str()),
        "owr-api said:\n{}",
        api.said()
    );
}

/// On the router the API is started before the LAN has its address. It waits for the address
/// (192.0.2.1 is reserved for documentation: no system has it) and does not say that it
/// listens meanwhile.
#[test]
fn the_binary_waits_for_a_listen_address_that_is_missing() {
    let dir = tempfile::tempdir().unwrap();
    let Some(mut api) = start(dir.path(), "192.0.2.1:0", true) else {
        return;
    };
    api.wait_until(|api| api.said().contains("waiting for it"));
    let waits = api.runs();
    let says_it_listens = api.pid_file.exists();
    api.stop();

    let said = api.said();
    assert!(said.contains("waiting for it"), "owr-api said:\n{said}");
    assert!(waits, "owr-api ended. It said:\n{said}");
    assert!(!says_it_listens, "owr-api said:\n{said}");
}

/// On a first boot the API is started while `owr-apply boot` writes the default settings. It
/// waits for them, writes none itself, and listens once they are there.
#[test]
fn the_binary_waits_for_the_settings_and_never_writes_them() {
    let dir = tempfile::tempdir().unwrap();
    let Some(mut api) = start(dir.path(), "127.0.0.1:0", false) else {
        return;
    };
    api.wait_until(|api| api.said().contains("no settings file yet"));
    let waits = api.runs();
    let wrote_settings = dir.path().join("config.toml").exists();
    let says_it_listens = api.pid_file.exists();

    write_settings(dir.path());
    api.wait_until(|api| api.pid_file.is_file());
    let listens = api.pid_file.is_file();
    api.stop();

    let said = api.said();
    assert!(waits, "owr-api ended. It said:\n{said}");
    assert!(!wrote_settings, "owr-api said:\n{said}");
    assert!(!says_it_listens, "owr-api said:\n{said}");
    assert!(listens, "owr-api said:\n{said}");
}
