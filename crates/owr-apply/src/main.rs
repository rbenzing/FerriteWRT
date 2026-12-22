//! `owr-apply`: apply the configuration to the running system, or render what would be
//! applied. `render` and `check` are pure and work on any OS; `boot`, `apply`, `serve` and
//! `netd` need Linux.

#![forbid(unsafe_code)]

use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use owr_board::Board;
use owr_common::paths::{AUDIT_LOG, AUDIT_LOG_V0_3, BOARD_FILE, CONFIG_FILE};
use owr_config::{Config, ConfigError, Store};

#[derive(Debug, Parser)]
#[command(
    name = "owr-apply",
    version,
    about = "Apply or render the ferritewrt configuration"
)]
struct Cli {
    /// Log verbosity (error, warn, info, debug, trace)
    #[arg(long, default_value = "warn", global = true)]
    log: String,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// First boot: load the board, load or create the config, apply everything (Linux)
    Boot(Sources),
    /// Apply the existing config; never creates defaults (Linux)
    Apply(Sources),
    /// Print a rendered plan or daemon config without touching the system
    Render {
        #[arg(long, value_enum)]
        what: What,
        #[command(flatten)]
        sources: Sources,
    },
    /// Validate the config against the board and the mapping to plans
    Check(Sources),
    /// Run the applier until SIGTERM: the one process that installs staged settings and
    /// applies them and the network daemon's leases while the router runs (Linux)
    Serve(Sources),
    /// Run the network daemon (WAN DHCP client, IPv6 router advertisements) until
    /// SIGTERM. It runs the plan the applier wrote and never reads the settings (Linux)
    Netd {
        /// The plan to run (default: netd.json in the run directory)
        #[arg(long)]
        plan: Option<PathBuf>,
    },
}

#[derive(Debug, Args)]
struct Sources {
    /// Board descriptor (default: the installed one)
    #[arg(long)]
    board: Option<PathBuf>,
    /// Config file (default: the installed one; `render` and `check` fall back to the
    /// board defaults when it does not exist)
    #[arg(long)]
    config: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum What {
    /// Network plan as JSON
    Net,
    /// nftables script
    Fw,
    /// Radio plans as JSON, passphrases redacted
    Wifi,
    /// dnsmasq.conf
    Dnsmasq,
    /// Network daemon plan as JSON (DHCP client, router advertisements)
    Netd,
    /// pppd options of a `PPPoE` WAN, password redacted
    Pppoe,
}

#[derive(Debug, thiserror::Error)]
enum CliError {
    #[error(transparent)]
    Board(#[from] owr_board::BoardError),
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("configuration does not match the board:\n{}", .0.join("\n"))]
    Invalid(Vec<String>),
    #[error(transparent)]
    Map(#[from] owr_apply::MapError),
    #[error(transparent)]
    Render(#[from] owr_fw::RenderError),
    #[error("serializing output: {0}")]
    Json(#[from] serde_json::Error),
    #[cfg(target_os = "linux")]
    #[error("starting the async runtime: {0}")]
    Runtime(std::io::Error),
    #[cfg(target_os = "linux")]
    #[error(transparent)]
    Apply(#[from] owr_apply::run::ApplyError),
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    #[error(
        "boot, apply, serve and netd need Linux (netlink, nftables); use `render` or `check` on this host"
    )]
    NotLinux,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    init_tracing(&cli.log);
    match run(cli.command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            if matches!(err, CliError::NotLinux) {
                ExitCode::from(2)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}

fn init_tracing(level: &str) {
    let filter = tracing_subscriber::EnvFilter::try_new(level)
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}

fn run(command: Command) -> Result<(), CliError> {
    match command {
        Command::Boot(src) => {
            ensure_linux()?;
            let board = load_board(&src)?;
            // First, so that the log moves whatever the settings are like, and before any
            // interface has an address (the apply below sets them): nobody has reached the
            // management API yet, so it has not started a log at the new place.
            match move_audit_log(Path::new(AUDIT_LOG_V0_3), Path::new(AUDIT_LOG)) {
                Ok(true) => tracing::info!("moved the audit log to {AUDIT_LOG}"),
                Ok(false) => {}
                Err(e) => tracing::warn!(error = %e, "moving the audit log to {AUDIT_LOG} failed"),
            }
            let store = Store::new(src.config.unwrap_or_else(|| PathBuf::from(CONFIG_FILE)));
            let (cfg, created) = store.load_or_default(&board)?;
            if created {
                tracing::info!(path = %store.path().display(), "first boot: wrote default config");
            }
            apply_on_system(&board, &cfg)
        }
        Command::Apply(src) => {
            ensure_linux()?;
            let (board, cfg) = load_for_apply(&src)?;
            apply_on_system(&board, &cfg)
        }
        Command::Serve(src) => {
            ensure_linux()?;
            let board = load_board(&src)?;
            let store = Store::new(src.config.unwrap_or_else(|| PathBuf::from(CONFIG_FILE)));
            run_serve(board, store)
        }
        Command::Netd { plan } => {
            ensure_linux()?;
            run_netd(plan)
        }
        Command::Render { what, sources } => {
            let (board, cfg) = load_readonly(sources)?;
            render(what, &board, &cfg)
        }
        Command::Check(sources) => {
            let (board, cfg) = load_readonly(sources)?;
            let plans = owr_apply::build_plans(&board, &cfg)?;
            for warning in &plans.warnings {
                eprintln!("warning: {warning}");
            }
            println!("ok");
            Ok(())
        }
    }
}

fn load_board(src: &Sources) -> Result<Board, CliError> {
    let path = src
        .board
        .clone()
        .unwrap_or_else(|| PathBuf::from(BOARD_FILE));
    Ok(Board::load(&path)?)
}

/// A real config is a few KiB; refuse to read anything larger into memory (same cap as
/// `owr_config::Store`).
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// Read, migrate in memory and validate a config file without touching it. `Store::load`
/// would tighten permissions and write migrated configs back, which `render` and `check`
/// must never do (they run as any user, on a read-only rootfs or on someone else's file).
fn read_config_readonly(path: &Path) -> Result<Config, ConfigError> {
    let io_err = |source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    };
    let mut text = String::new();
    std::fs::File::open(path)
        .map_err(io_err)?
        .take(MAX_CONFIG_BYTES.saturating_add(1))
        .read_to_string(&mut text)
        .map_err(io_err)?;
    if u64::try_from(text.len()).map_or(true, |len| len > MAX_CONFIG_BYTES) {
        return Err(io_err(std::io::Error::new(
            ErrorKind::InvalidData,
            "config file is larger than 1 MiB",
        )));
    }
    Config::from_toml_str(&text)
}

/// Up to v0.3.0 the audit log was a file in the settings directory. It is rotated by rename,
/// and the management API's sandbox lets it create files only in directories of its own, so
/// the log has one now: move the old log and its rotated predecessor there. `true` when
/// something was moved. A log that is already at the new place is never replaced.
fn move_audit_log(old: &Path, new: &Path) -> std::io::Result<bool> {
    let rotated = |p: &Path| {
        let mut name = p.as_os_str().to_owned();
        name.push(".1");
        PathBuf::from(name)
    };
    let mut moved = false;
    for (from, to) in [
        (rotated(old), rotated(new)),
        (old.to_path_buf(), new.to_path_buf()),
    ] {
        if !from.exists() || to.exists() {
            continue;
        }
        if let Some(dir) = to.parent() {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                builder.mode(0o700);
            }
            builder.create(dir)?;
        }
        std::fs::rename(&from, &to)?;
        moved = true;
    }
    Ok(moved)
}

/// Board and config for changing the system. Board-aware validation: a config that names
/// ports or radios the board does not have must not be applied.
fn load_for_apply(src: &Sources) -> Result<(Board, Config), CliError> {
    let board = load_board(src)?;
    let path = src
        .config
        .clone()
        .unwrap_or_else(|| PathBuf::from(CONFIG_FILE));
    let cfg = Store::new(path).load_for(&board)?;
    Ok((board, cfg))
}

/// Board and config for the pure subcommands, validated against the board and never
/// written back. Without `--config` and without an installed config file the board
/// defaults are used.
fn load_readonly(src: Sources) -> Result<(Board, Config), CliError> {
    let board = load_board(&src)?;
    let cfg = match src.config {
        Some(path) => read_config_readonly(&path)?,
        None => match read_config_readonly(Path::new(CONFIG_FILE)) {
            Err(ConfigError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => {
                Config::defaults_for(&board)
            }
            other => other?,
        },
    };
    cfg.validate_against(&board)
        .map_err(|issues| CliError::Invalid(issues.iter().map(ToString::to_string).collect()))?;
    Ok((board, cfg))
}

fn render(what: What, board: &Board, cfg: &Config) -> Result<(), CliError> {
    let plans = owr_apply::build_plans(board, cfg)?;
    match what {
        What::Net => println!("{}", serde_json::to_string_pretty(&plans.net)?),
        What::Fw => print!("{}", owr_fw::render(&plans.fw)?),
        What::Wifi => {
            let radios = owr_apply::redact_radios(&plans.radios);
            println!("{}", serde_json::to_string_pretty(&radios)?);
        }
        What::Dnsmasq => print!("{}", plans.dnsmasq_conf),
        What::Netd => println!("{}", serde_json::to_string_pretty(&plans.netd)?),
        What::Pppoe => match &plans.pppoe {
            Some(p) => print!("{}", owr_apply::pppoe::render_pppoe(p, false)),
            None => println!("# the WAN is not PPPoE: pppd does not run"),
        },
    }
    Ok(())
}

/// `boot`, `apply`, `serve` and `netd` need netlink and nftables. (`cfg!` instead of two cfg'd functions: a
/// function that always returns `Ok` on Linux trips `clippy::unnecessary_wraps`.)
fn ensure_linux() -> Result<(), CliError> {
    if cfg!(target_os = "linux") {
        Ok(())
    } else {
        Err(CliError::NotLinux)
    }
}

#[cfg(target_os = "linux")]
fn apply_on_system(board: &Board, cfg: &Config) -> Result<(), CliError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(CliError::Runtime)?;
    let paths = owr_apply::run::Paths::default();
    // Warnings go to stderr and do not change the exit code; the JSON outcome (also of a
    // failed apply, when it got that far) goes to stdout so the supervisor can still restart
    // the daemons whose files changed.
    match runtime.block_on(owr_apply::run::apply_all(board, cfg, &paths)) {
        Ok(outcome) => {
            print_outcome(&outcome)?;
            Ok(())
        }
        Err(err) => {
            if let Some(outcome) = err.partial_outcome() {
                print_outcome(outcome)?;
            }
            Err(err.into())
        }
    }
}

#[cfg(target_os = "linux")]
fn print_outcome(outcome: &owr_apply::run::ApplyOutcome) -> Result<(), CliError> {
    for warning in &outcome.warnings {
        eprintln!("warning: {warning}");
    }
    println!("{}", serde_json::to_string_pretty(outcome)?);
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn apply_on_system(_board: &Board, _cfg: &Config) -> Result<(), CliError> {
    Err(CliError::NotLinux)
}

#[cfg(target_os = "linux")]
fn run_serve(board: Board, store: Store) -> Result<(), CliError> {
    use owr_common::paths::{APPLY_SOCK, INIT_SOCK, RUN_DIR, STAGED_CONFIG};

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(CliError::Runtime)?;
    let run_dir = Path::new(RUN_DIR);
    let ctx = owr_apply::applier::Ctx {
        board,
        store,
        staged: run_dir.join(STAGED_CONFIG),
    };
    let system = owr_apply::serve::RealSystem {
        paths: owr_apply::run::Paths::default(),
        init_sock: run_dir.join(INIT_SOCK),
    };
    Ok(runtime.block_on(owr_apply::serve::run(
        ctx,
        system,
        &run_dir.join(APPLY_SOCK),
    ))?)
}

#[cfg(not(target_os = "linux"))]
fn run_serve(_board: Board, _store: Store) -> Result<(), CliError> {
    Err(CliError::NotLinux)
}

#[cfg(target_os = "linux")]
fn run_netd(plan: Option<PathBuf>) -> Result<(), CliError> {
    use owr_apply::files::{NETD_PLAN, read_netd_plan};
    use owr_apply::ipc::{ASK_PAUSE, ASK_TRIES, ClientError, Request, ask_again, request};
    use owr_apply::run::ApplyError;
    use owr_common::paths::{APPLY_SOCK, LEASE_DIR, RUN_DIR};

    let run_dir = Path::new(RUN_DIR);
    let path = plan.unwrap_or_else(|| run_dir.join(NETD_PLAN));
    let plan = read_netd_plan(&path).map_err(|source| ApplyError::NetdPlan { path, source })?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(CliError::Runtime)?;
    let sock = run_dir.join(APPLY_SOCK);
    let ask = || {
        let sock = sock.clone();
        async move {
            tokio::task::spawn_blocking(move || request(&sock, Request::Leases))
                .await
                .map_err(|e| ClientError::Io(std::io::Error::other(e)))?
        }
    };
    let notify = || async {
        ask_again(ASK_TRIES, ASK_PAUSE, ask)
            .await
            .map_err(|e| e.to_string())?
            .into_leases()
    };
    Ok(runtime.block_on(owr_apply::daemon::run(
        plan,
        &run_dir.join(LEASE_DIR),
        notify,
    ))?)
}

#[cfg(not(target_os = "linux"))]
fn run_netd(_plan: Option<PathBuf>) -> Result<(), CliError> {
    Err(CliError::NotLinux)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn defaults() -> Config {
        Config::defaults_for(&owr_board::builtin("glinet_gl-mt6000").unwrap())
    }

    #[test]
    fn readonly_load_parses_and_never_writes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let text = defaults().to_toml_string().unwrap();
        std::fs::write(&path, &text).unwrap();
        let before = std::fs::metadata(&path).unwrap().modified().unwrap();
        assert_eq!(read_config_readonly(&path).unwrap(), defaults());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        assert_eq!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            before
        );
        // No temp or backup files appear next to it either.
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    /// A router that ran v0.3.0 keeps its audit history: the log and its rotated
    /// predecessor move into the log's own directory, once, and never over a newer log.
    #[test]
    fn the_audit_log_of_v0_3_moves_into_its_own_directory() {
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join("audit.log");
        let new = dir.path().join("audit").join("audit.log");
        assert!(!move_audit_log(&old, &new).unwrap(), "nothing to move");
        assert!(!new.parent().unwrap().exists());

        std::fs::write(&old, "current\n").unwrap();
        std::fs::write(dir.path().join("audit.log.1"), "rotated\n").unwrap();
        assert!(move_audit_log(&old, &new).unwrap());
        assert_eq!(std::fs::read_to_string(&new).unwrap(), "current\n");
        assert_eq!(
            std::fs::read_to_string(dir.path().join("audit").join("audit.log.1")).unwrap(),
            "rotated\n"
        );
        assert!(!old.exists() && !dir.path().join("audit.log.1").exists());
        assert!(!move_audit_log(&old, &new).unwrap(), "moved once");

        // An old log that turns up later does not replace the one in use.
        std::fs::write(&old, "stale\n").unwrap();
        assert!(!move_audit_log(&old, &new).unwrap());
        assert_eq!(std::fs::read_to_string(&new).unwrap(), "current\n");
    }

    #[test]
    fn readonly_load_reports_missing_files_as_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let err = read_config_readonly(&dir.path().join("absent.toml")).unwrap_err();
        assert!(
            matches!(err, ConfigError::Io { source, .. } if source.kind() == ErrorKind::NotFound)
        );
    }

    #[test]
    fn readonly_load_refuses_oversized_and_invalid_files() {
        let dir = tempfile::tempdir().unwrap();
        let big = dir.path().join("big.toml");
        std::fs::write(
            &big,
            vec![b'#'; usize::try_from(MAX_CONFIG_BYTES).unwrap() + 1],
        )
        .unwrap();
        assert!(matches!(
            read_config_readonly(&big),
            Err(ConfigError::Io { source, .. }) if source.kind() == ErrorKind::InvalidData
        ));
        let junk = dir.path().join("junk.toml");
        std::fs::write(&junk, "this is not = [valid").unwrap();
        assert!(read_config_readonly(&junk).is_err());
    }
}
