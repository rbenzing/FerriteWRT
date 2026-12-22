//! What the applier does with a request ([`crate::ipc`]), free of sockets and of the system
//! it changes, so that every decision is tested on any host. [`crate::serve`] (Linux) puts
//! it behind the socket and gives it the real [`System`].
//!
//! The applier is the only process that writes the settings file while the router runs. The
//! management API, confined, writes what it wants installed into its own directory
//! ([`owr_common::paths::STAGED_CONFIG`]) and asks for a commit; [`install`] reads that file
//! once, checks what it read exactly as if nobody had checked it before (parse, the board,
//! an administrator, the mapping to plans) and writes the settings file itself. Nothing the
//! API holds on to (an open file, a link) reaches the installed file, and a staged file that
//! fails a check changes nothing.

use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};

use owr_board::Board;
use owr_common::Outcome;
use owr_config::{Config, ConfigError, Store};
use owr_init::services::{NETD_SERVICE, PPPOE_SERVICE};
use zeroize::Zeroizing;

use crate::MapError;
use crate::ipc::{Reply, Request};
use crate::outcome::{ApplyOutcome, LeaseOutcome};
use crate::untrusted::{ReadError, read_bounded};

/// A real configuration is a few KiB; nothing larger is read into memory (the same cap as
/// `owr_config::Store`).
pub const MAX_STAGED_BYTES: u64 = 1024 * 1024;

/// Why staged settings were not installed. In every case the settings file is untouched.
#[derive(Debug, thiserror::Error)]
pub enum CommitError {
    #[error("no settings are staged")]
    NothingStaged,
    #[error("the staged settings are not a regular file")]
    NotAFile,
    #[error("reading the staged settings: {0}")]
    Read(#[source] io::Error),
    #[error("the staged settings are larger than {MAX_STAGED_BYTES} bytes")]
    TooLarge,
    #[error("the staged settings are not usable: {0}")]
    Invalid(#[source] ConfigError),
    #[error("the staged settings leave the router without an enabled administrator")]
    NoAdmin,
    #[error("the staged settings cannot be applied: {0}")]
    Unappliable(#[source] MapError),
    #[error("saving the settings: {0}")]
    Save(#[source] ConfigError),
}

/// What the applier works on.
#[derive(Debug, Clone)]
pub struct Ctx {
    /// The installed board descriptor, loaded once at start.
    pub board: Board,
    /// The settings file.
    pub store: Store,
    /// Where the management API stages settings.
    pub staged: PathBuf,
}

/// The staged text, read once ([`read_bounded`]: no waiting, no link followed). Anything but
/// a regular file of at most [`MAX_STAGED_BYTES`] of UTF-8 is refused.
fn read_staged(path: &Path) -> Result<Zeroizing<String>, CommitError> {
    let mut bytes = Zeroizing::new(Vec::new());
    read_bounded(path, MAX_STAGED_BYTES, &mut bytes).map_err(|e| match e {
        ReadError::Missing => CommitError::NothingStaged,
        ReadError::NotAFile => CommitError::NotAFile,
        ReadError::TooLarge(_) => CommitError::TooLarge,
        ReadError::Io(e) => CommitError::Read(e),
    })?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|e| CommitError::Read(io::Error::new(io::ErrorKind::InvalidData, e)))?;
    Ok(Zeroizing::new(text.to_owned()))
}

/// Every check a configuration must pass before it becomes the stored one. The management
/// API runs the same checks before it stages anything; they are repeated here because the
/// applier must not depend on that.
pub fn check(text: &str, board: &Board) -> Result<Config, CommitError> {
    let cfg = Config::from_toml_str(text).map_err(CommitError::Invalid)?;
    cfg.validate_against(board)
        .map_err(|issues| CommitError::Invalid(ConfigError::Invalid(issues)))?;
    // `validate` lets a configuration without any user pass: the state before the first
    // setup. Nobody can ask for that state: who commits is logged in, or is setting up the
    // first administrator.
    if !cfg.has_enabled_admin() {
        return Err(CommitError::NoAdmin);
    }
    crate::build_plans(board, &cfg).map_err(CommitError::Unappliable)?;
    Ok(cfg)
}

/// Make the staged settings the stored ones. Returns them, and whether the settings file was
/// replaced (`false`: it held them already). On any error the settings file is untouched.
pub fn install(ctx: &Ctx) -> Result<(Config, bool), CommitError> {
    let text = read_staged(&ctx.staged)?;
    let cfg = check(&text, &ctx.board)?;
    let outcome = ctx
        .store
        .save_for(&cfg, &ctx.board)
        .map_err(CommitError::Save)?;
    Ok((cfg, outcome == Outcome::Written))
}

/// What applying a configuration came to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Applied {
    /// What changed; with `error`, what had changed when the apply stopped (`None`: it did
    /// not get as far as changing anything).
    pub outcome: Option<ApplyOutcome>,
    pub error: Option<String>,
}

/// The system the applier changes. [`crate::serve::RealSystem`] is the router; tests record.
pub trait System {
    /// Apply `cfg` (`run::apply_all`).
    fn apply(&self, board: &Board, cfg: &Config) -> impl Future<Output = Applied>;
    /// Converge the network with the network daemon's leases (`run::apply_leases`).
    fn leases(
        &self,
        board: &Board,
        cfg: &Config,
    ) -> impl Future<Output = Result<LeaseOutcome, String>>;
    /// Ask init to restart these services; what went wrong, as warnings.
    fn restart(&self, services: &[String]) -> impl Future<Output = Vec<String>>;
}

/// init's service names for the daemons whose files changed (`hostapd-<phy>` per radio, as
/// in `owr_init::services`).
pub fn daemons_to_restart(outcome: &ApplyOutcome) -> Vec<String> {
    let mut names: Vec<String> = outcome
        .hostapd_changed
        .iter()
        .filter(|(_, changed)| *changed)
        .map(|(phy, _)| format!("hostapd-{phy}"))
        .collect();
    if outcome.dnsmasq_changed {
        names.push("dnsmasq".to_owned());
    }
    if outcome.netd_changed {
        names.push(NETD_SERVICE.to_owned());
    }
    if outcome.pppoe_changed {
        names.push(PPPOE_SERVICE.to_owned());
    }
    names
}

/// Answer one request.
///
/// `commit` installs, applies and restarts the daemons whose files changed, also after an
/// apply that stopped half way (their files are written; they should run with them). The
/// applier restarts them itself: whoever sent the request may not be there for the reply.
pub async fn handle<S: System>(req: Request, ctx: &Ctx, system: &S) -> Reply {
    match req {
        Request::Commit | Request::Store => {
            let (cfg, written) = match install(ctx) {
                Ok(installed) => installed,
                Err(e) => {
                    tracing::warn!(error = %e, "staged settings refused");
                    return Reply::refused(e.to_string());
                }
            };
            tracing::info!(
                written,
                apply = req == Request::Commit,
                "settings installed"
            );
            let mut reply = Reply {
                installed: true,
                written,
                ..Reply::default()
            };
            if req == Request::Commit {
                let applied = system.apply(&ctx.board, &cfg).await;
                if let Some(outcome) = &applied.outcome {
                    let names = daemons_to_restart(outcome);
                    if !names.is_empty() {
                        reply.warnings = system.restart(&names).await;
                    }
                }
                reply.outcome = applied.outcome;
                reply.error = applied.error;
            }
            reply
        }
        Request::Leases => {
            let cfg = match ctx.store.load_for(&ctx.board) {
                Ok(cfg) => cfg,
                Err(e) => return Reply::refused(format!("the stored settings are unusable: {e}")),
            };
            match system.leases(&ctx.board, &cfg).await {
                Ok(outcome) => Reply {
                    leases: Some(outcome),
                    ..Reply::default()
                },
                Err(e) => Reply::refused(e),
            }
        }
    }
}

#[cfg(test)]
mod tests;
