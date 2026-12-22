//! `owr-api` binary: HTTPS management API + web UI.
//!
//! Production (no `--dev`, Linux only) serves the real backend over HTTPS on the LAN
//! address. `--dev` serves the in-memory mock backend over plain HTTP.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use owr_api::mock::MockBackend;
use owr_api::tls::{self, CERT_FILE, KEY_FILE};
use owr_api::{ServeError, ServerConfig, TlsConfig, serve_on};
use tokio::net::TcpListener;

const DEV_BIND: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);
const SESSION_TTL: Duration = Duration::from_mins(30);

/// ferritewrt management API and web UI.
#[derive(Debug, Parser)]
#[command(version, about)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct Args {
    /// Listen address [default: 127.0.0.1:8080 with --dev, otherwise the LAN address from the
    /// configuration on the configured API port (443)].
    #[arg(long)]
    bind: Option<SocketAddr>,
    /// Directory holding server.key / server.crt, generated when missing
    /// [default: /etc/ferritewrt/tls]. With --dev, TLS is only used if this is given.
    #[arg(long)]
    tls_dir: Option<PathBuf>,
    /// Serve plain HTTP (only allowed together with --dev).
    #[arg(long)]
    no_tls: bool,
    /// Development mode: in-memory mock backend, plain HTTP, audit log in the temp dir.
    #[arg(long)]
    dev: bool,
    /// Serve the UI from this directory instead of the embedded copy.
    #[arg(long)]
    ui_dir: Option<PathBuf>,
    /// Run directory with daemon configs and sockets [default: /run/ferritewrt].
    #[arg(long)]
    run_dir: Option<PathBuf>,
    /// init control socket [default: <run-dir>/init.sock].
    #[arg(long)]
    init_sock: Option<PathBuf>,
    /// Board descriptor [default: /etc/ferritewrt/board.toml].
    #[arg(long)]
    board: Option<PathBuf>,
    /// Configuration file [default: /etc/ferritewrt/config.toml].
    #[arg(long)]
    config: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let args = Args::parse();

    if args.no_tls && !args.dev {
        eprintln!("--no-tls is only allowed together with --dev");
        return ExitCode::from(2);
    }
    #[cfg(not(target_os = "linux"))]
    if !args.dev {
        eprintln!("production backend requires Linux");
        return ExitCode::from(2);
    }
    tls::install_crypto_provider();
    #[cfg(target_os = "linux")]
    let result = if args.dev {
        run_dev(args).await
    } else {
        run_production(args).await
    };
    #[cfg(not(target_os = "linux"))]
    let result = run_dev(args).await;
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("owr-api: {msg}");
            ExitCode::FAILURE
        }
    }
}

/// Make sure a certificate exists in `dir` (listing `sans`), print its fingerprint and
/// return where the server finds it.
fn tls_config(dir: &Path, sans: &[String]) -> Result<TlsConfig, String> {
    let (cert, _key) = tls::ensure_cert(dir, sans).map_err(|e| e.to_string())?;
    eprintln!(
        "TLS certificate SHA-256 fingerprint: {}",
        tls::fingerprint_sha256(&cert)
    );
    Ok(TlsConfig {
        cert_path: dir.join(CERT_FILE),
        key_path: dir.join(KEY_FILE),
    })
}

/// How long to wait before a listen address that the system does not have yet is tried again.
const ADDRESS_RETRY: Duration = Duration::from_millis(250);

/// Run `bind` until it no longer fails because the system does not have `addr`, `pause`
/// apart. On the router the API is started before `owr-apply boot` has given the LAN its
/// address, so a missing address is waited for; every other error ends the start.
async fn bind_when_present<T, F>(
    addr: SocketAddr,
    pause: Duration,
    mut bind: impl FnMut() -> F,
) -> std::io::Result<T>
where
    F: Future<Output = std::io::Result<T>>,
{
    let mut said = false;
    loop {
        match bind().await {
            Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable => {
                if !said {
                    eprintln!("owr-api: this system does not have {addr} yet; waiting for it");
                    said = true;
                }
                tokio::time::sleep(pause).await;
            }
            done => return done,
        }
    }
}

/// How long a start waits for the settings file to appear.
#[cfg(target_os = "linux")]
const SETTINGS_PATIENCE: Duration = Duration::from_secs(60);

/// Run `load` until it no longer fails because the settings file does not exist, `pause`
/// apart, for at most `patience`. On a first boot the API is started while `owr-apply boot`
/// writes the default settings, and the API, confined, could not write them itself; every
/// other error, and a file that never appears, is the caller's to deal with.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
async fn settings_when_present<T>(
    mut load: impl FnMut() -> Result<T, owr_config::ConfigError>,
    pause: Duration,
    patience: Duration,
) -> Result<T, owr_config::ConfigError> {
    let started = tokio::time::Instant::now();
    let mut said = false;
    loop {
        match load() {
            Err(owr_config::ConfigError::Io { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound
                    && started.elapsed() < patience =>
            {
                if !said {
                    eprintln!("owr-api: no settings file yet; waiting for owr-apply to write it");
                    said = true;
                }
                tokio::time::sleep(pause).await;
            }
            done => return done,
        }
    }
}

/// Create a directory of this process's own (0700) if it is not there. With the sandbox on,
/// owr-init has made it before the start, and this process could not.
#[cfg(target_os = "linux")]
fn own_dir(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::DirBuilderExt as _;

    if dir.is_dir() {
        return Ok(());
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("creating {}: {e}", dir.display()))
}

/// Bind the listen address, waiting for it while the system does not have it. With `pid_file`
/// (production), write this process's id there once the TLS files load and the address is
/// bound: owr-init's health check of the API, and what a boot waits for before it counts as
/// running. A start that ends or still waits before this point leaves no such file.
async fn listen(
    bind: SocketAddr,
    tls: Option<&TlsConfig>,
    pid_file: Option<&Path>,
) -> Result<TcpListener, String> {
    if let Some(tls) = tls {
        // `serve_on` loads them again; checked here so that only a process that can serve
        // says that it listens.
        tls::load_server_config_from(&tls.cert_path, &tls.key_path).map_err(|e| e.to_string())?;
    }
    let listener = bind_when_present(bind, ADDRESS_RETRY, || TcpListener::bind(bind))
        .await
        .map_err(|source| ServeError::Bind { addr: bind, source }.to_string())?;
    if let Some(path) = pid_file {
        let pid = format!("{}\n", std::process::id());
        owr_common::atomic_write(path, pid.as_bytes(), 0o644)
            .map_err(|e| format!("writing {}: {e}", path.display()))?;
    }
    Ok(listener)
}

async fn run_server(config: ServerConfig, pid_file: Option<&Path>) -> Result<(), String> {
    let serve = async {
        let listener = listen(config.bind, config.tls.as_ref(), pid_file).await?;
        let scheme = if config.tls.is_some() {
            "https"
        } else {
            "http"
        };
        let addr = listener.local_addr().unwrap_or(config.bind);
        eprintln!("owr-api: listening on {scheme}://{addr}/");
        serve_on(listener, config).await.map_err(|e| e.to_string())
    };
    // Ctrl-C ends the wait for the address too.
    tokio::select! {
        result = serve => result,
        _ = tokio::signal::ctrl_c() => Ok(()),
    }
}

async fn run_dev(args: Args) -> Result<(), String> {
    let bind = args.bind.unwrap_or(DEV_BIND);
    let tls = match (&args.tls_dir, args.no_tls) {
        (Some(dir), false) => Some(tls_config(dir, &["127.0.0.1".to_owned()])?),
        _ => None,
    };
    let audit_log_path = std::env::temp_dir().join("owr-api-dev-audit.log");
    let upload_dir =
        std::env::temp_dir().join(format!("owr-api-dev-upgrade-{}", std::process::id()));
    eprintln!(
        "owr-api --dev: mock backend on {}://{bind}/ (audit log: {})",
        if tls.is_some() { "https" } else { "http" },
        audit_log_path.display()
    );
    let config = ServerConfig {
        bind,
        tls,
        session_ttl: SESSION_TTL,
        backend: Arc::new(MockBackend::new()),
        ui_enabled: true,
        ui_dir: args.ui_dir,
        audit_log_path,
        upload_dir,
    };
    run_server(config, None).await
}

#[cfg(target_os = "linux")]
async fn run_production(args: Args) -> Result<(), String> {
    use owr_api::real::{RealBackend, RealConfig};
    use owr_common::paths::{API_DIR, API_PID, AUDIT_LOG, TLS_DIR, UPLOAD_DIR};

    let mut real = args
        .run_dir
        .map_or_else(RealConfig::default, RealConfig::with_run_dir);
    if let Some(sock) = args.init_sock {
        real.init_sock = sock;
    }
    if let Some(board) = args.board {
        real.board_path = board;
    }
    if let Some(config) = args.config {
        real.config_path = config;
    }
    // This process's own directory for the pid file, staged settings and uploads.
    own_dir(&real.run_dir.join(API_DIR))?;
    // Uploads live in RAM (tmpfs): drop whatever a previous run of the API left behind,
    // and settings that were staged and never confirmed.
    let upload_dir = real.run_dir.join(UPLOAD_DIR);
    let pid_file = real.run_dir.join(API_PID);
    if let Err(e) = std::fs::remove_file(&real.staged)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(file = %real.staged.display(), error = %e, "removing staged settings failed");
    }
    if let Err(e) = std::fs::remove_dir_all(&upload_dir)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(dir = %upload_dir.display(), error = %e, "removing old upgrade uploads failed");
    }
    let backend = RealBackend::new(real).map_err(|e| format!("loading the board: {e}"))?;
    let info = settings_when_present(|| backend.startup(), ADDRESS_RETRY, SETTINGS_PATIENCE).await;
    let (lan_ip, hostname, port, session_ttl) = match &info {
        Ok(i) => (
            Some(i.lan_ipv4),
            Some(i.hostname.clone()),
            i.api_port,
            i.session_ttl,
        ),
        Err(e) => {
            tracing::warn!(error = %e, "configuration unusable; falling back to 0.0.0.0:443");
            (None, None, 443, SESSION_TTL)
        }
    };
    let bind = args.bind.unwrap_or_else(|| {
        SocketAddr::new(IpAddr::V4(lan_ip.unwrap_or(Ipv4Addr::UNSPECIFIED)), port)
    });
    let tls_dir = args.tls_dir.unwrap_or_else(|| PathBuf::from(TLS_DIR));
    let sans: Vec<String> = lan_ip
        .map(|ip| ip.to_string())
        .into_iter()
        .chain(hostname)
        .collect();
    let tls = tls_config(&tls_dir, &sans)?;
    let config = ServerConfig {
        bind,
        tls: Some(tls),
        session_ttl,
        backend: Arc::new(backend),
        ui_enabled: true,
        ui_dir: args.ui_dir,
        audit_log_path: PathBuf::from(AUDIT_LOG),
        upload_dir,
    };
    run_server(config, Some(&pid_file)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses() {
        let a = Args::try_parse_from([
            "owr-api",
            "--dev",
            "--bind",
            "127.0.0.1:9000",
            "--ui-dir",
            "x",
        ])
        .unwrap();
        assert!(a.dev && a.bind.is_some() && a.ui_dir.is_some());
        assert!(Args::try_parse_from(["owr-api", "--bogus"]).is_err());
    }

    /// The pid file is what owr-init takes for "the API listens": it must name this process,
    /// in the form init reads (a decimal number), and exist only once the address is bound.
    #[tokio::test]
    async fn the_pid_file_is_written_once_the_address_is_bound() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("owr-api.pid");
        let listener = listen("127.0.0.1:0".parse().unwrap(), None, Some(&pid_file))
            .await
            .unwrap();
        let written = std::fs::read_to_string(&pid_file).unwrap();
        assert_eq!(written.trim().parse::<u32>().unwrap(), std::process::id());

        // The address is taken now: a second start fails, and leaves no pid file behind.
        let taken = listener.local_addr().unwrap();
        let second = dir.path().join("second.pid");
        let err = listen(taken, None, Some(&second)).await.unwrap_err();
        assert!(err.starts_with("binding "), "{err}");
        assert!(!second.exists());
    }

    fn missing() -> owr_config::ConfigError {
        owr_config::ConfigError::Io {
            path: PathBuf::from("config.toml"),
            source: std::io::Error::from(std::io::ErrorKind::NotFound),
        }
    }

    /// On a first boot the settings file is written by `owr-apply boot` while the API
    /// starts. The API waits for it and never writes it itself.
    #[tokio::test]
    async fn settings_that_are_not_there_yet_are_waited_for() {
        let mut tries = 0;
        let loaded = settings_when_present(
            || {
                tries += 1;
                if tries < 4 { Err(missing()) } else { Ok(tries) }
            },
            Duration::from_millis(1),
            Duration::from_secs(30),
        )
        .await;
        assert_eq!(loaded.unwrap(), 4);
    }

    /// Settings that never appear, and settings that are there and broken, end the wait:
    /// the caller falls back to listening everywhere so that they can be repaired.
    #[tokio::test]
    async fn the_wait_for_the_settings_ends() {
        let mut tries = 0;
        let never: Result<(), _> = settings_when_present(
            || {
                tries += 1;
                Err(missing())
            },
            Duration::from_millis(5),
            Duration::from_millis(40),
        )
        .await;
        assert!(never.is_err());
        assert!((2..=12).contains(&tries), "{tries}");

        let mut tries = 0;
        let broken: Result<(), _> = settings_when_present(
            || {
                tries += 1;
                Err(owr_config::ConfigError::Invalid(Vec::new()))
            },
            Duration::from_millis(1),
            Duration::from_secs(30),
        )
        .await;
        assert!(matches!(broken, Err(owr_config::ConfigError::Invalid(_))));
        assert_eq!(tries, 1);
    }

    /// 192.0.2.1 is reserved for documentation: no system has it.
    const MISSING: &str = "192.0.2.1:0";

    /// On the router the API is started before the LAN has its address. That is no error: the
    /// start goes on (without a pid file) for as long as the address is missing.
    #[tokio::test]
    async fn a_listen_address_that_is_missing_is_waited_for() {
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("owr-api.pid");
        let start = listen(MISSING.parse().unwrap(), None, Some(&pid_file));
        let ended = tokio::time::timeout(Duration::from_millis(600), start).await;
        assert!(ended.is_err(), "the start ended: {ended:?}");
        assert!(!pid_file.exists());
    }

    #[tokio::test]
    async fn the_address_is_bound_as_soon_as_it_exists() {
        let mut tries = 0;
        let bound = bind_when_present(MISSING.parse().unwrap(), Duration::from_millis(1), || {
            tries += 1;
            std::future::ready(if tries < 4 {
                Err(std::io::Error::from(std::io::ErrorKind::AddrNotAvailable))
            } else {
                Ok(tries)
            })
        })
        .await;
        assert_eq!(bound.unwrap(), 4);
    }

    /// Only a missing address is waited for. An address that is taken, or a port this process
    /// may not use, does not get better by waiting.
    #[tokio::test]
    async fn any_other_bind_error_ends_the_start_at_once() {
        let mut tries = 0;
        let bound: std::io::Result<()> =
            bind_when_present(MISSING.parse().unwrap(), Duration::from_millis(1), || {
                tries += 1;
                std::future::ready(Err(std::io::Error::from(std::io::ErrorKind::AddrInUse)))
            })
            .await;
        assert_eq!(bound.unwrap_err().kind(), std::io::ErrorKind::AddrInUse);
        assert_eq!(tries, 1);
    }

    /// An API that cannot serve must not say that it listens: with TLS files that do not
    /// load, the start ends without a pid file.
    #[tokio::test]
    async fn no_pid_file_without_usable_tls_files() {
        let dir = tempfile::tempdir().unwrap();
        let tls = TlsConfig {
            cert_path: dir.path().join(CERT_FILE),
            key_path: dir.path().join(KEY_FILE),
        };
        std::fs::write(&tls.cert_path, "not a certificate").unwrap();
        std::fs::write(&tls.key_path, "not a key").unwrap();
        let pid_file = dir.path().join("owr-api.pid");
        let started = listen("127.0.0.1:0".parse().unwrap(), Some(&tls), Some(&pid_file)).await;
        assert!(started.is_err());
        assert!(!pid_file.exists());
    }

    #[test]
    fn production_overrides_parse() {
        let a = Args::try_parse_from([
            "owr-api",
            "--run-dir",
            "/tmp/r",
            "--init-sock",
            "/tmp/r/i.sock",
            "--tls-dir",
            "/tmp/tls",
        ])
        .unwrap();
        assert!(!a.dev);
        assert_eq!(a.run_dir.as_deref(), Some(Path::new("/tmp/r")));
        assert_eq!(a.init_sock.as_deref(), Some(Path::new("/tmp/r/i.sock")));
    }
}
