//! Linux orchestration: drive the appliers with the plans from [`build_plans_with`].
//!
//! Order of [`apply_all`] (the pure list is [`crate::steps::apply_steps`]): hostname, a
//! bootstrap firewall (the full ruleset without the flowtable), network converge, the final
//! firewall, forwarding sysctls, daemon configs. Forwarding is only switched on after a
//! ruleset with `policy drop` on forward is loaded; if a firewall step fails, forwarding is
//! switched off again and the error is returned. The outcome says which pieces changed so
//! that the supervisor (`owr-init`) restarts only the affected daemons; on failure the
//! error still carries the outcome built so far ([`ApplyError::Partial`]).
//!
//! [`apply_all`] is idempotent: the leases the network daemon ([`crate::daemon`]) keeps in
//! its own directory are merged back into the plan, so a second run keeps a lease's address
//! and routes and changes nothing. When a lease changes, the daemon asks for
//! [`apply_leases`].
//!
//! Only one process runs these at a time: `owr-apply boot` at boot, then the applier
//! (`owr-apply serve`, [`crate::serve`]), which answers one request after the other.

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use owr_board::Board;
use owr_common::paths::{LEASE_DIR, NFT_BIN, RUN_DIR};
use owr_config::{Config, LanIpv6};
use owr_net::NetPlan;
use tracing::{Instrument, error, info, info_span, warn};

use crate::files::{DaemonFiles, FilesError, write_daemon_files_partial};
use crate::lease::{
    load_valid_lease, load_valid_lease6, publish_dns, with_persisted_lease, with_persisted_lease6,
};
pub use crate::outcome::{ApplyOutcome, LeaseOutcome};
use crate::steps::{
    Step, apply_steps, critical_links, forwarding_off, is_critical, split_forwarding,
};
use crate::ula::{self, UlaError};
use crate::{Inputs, MapError, Plans, build_plans_with};

/// Root of the sysctl tree.
const PROC_SYS: &str = "/proc/sys";
/// Run-directory subdirectory of the bootstrap firewall (its own script and marker, so the
/// bootstrap and final rulesets do not invalidate each other's "already loaded" check).
const FW_BOOTSTRAP_DIR: &str = "fw-bootstrap";

/// Where the appliers read and write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    /// Rendered daemon configs (tmpfs).
    pub run_dir: PathBuf,
    /// The network daemon's directory with the leases it obtained (tmpfs); only read here.
    pub lease_dir: PathBuf,
    /// The `nft` binary used to load the firewall.
    pub nft_bin: PathBuf,
    /// Written with the hostname; `/proc/sys/kernel/hostname` on a real system.
    pub hostname_file: PathBuf,
    /// Persistent ULA prefix (`/etc/ferritewrt/ula-prefix`), used when `lan.ipv6 = ula`.
    pub ula_file: PathBuf,
}

impl Default for Paths {
    fn default() -> Self {
        Self {
            run_dir: PathBuf::from(RUN_DIR),
            lease_dir: Path::new(RUN_DIR).join(LEASE_DIR),
            nft_bin: PathBuf::from(NFT_BIN),
            hostname_file: PathBuf::from("/proc/sys/kernel/hostname"),
            ula_file: ula::default_path(),
        }
    }
}

/// Failure of [`apply_all`] or [`apply_leases`].
#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    #[error(transparent)]
    Map(#[from] MapError),
    #[error("opening netlink socket: {0}")]
    Netlink(#[source] io::Error),
    #[error("network: {0}")]
    Net(#[from] owr_net::linux::NetError),
    /// Security-relevant sysctls or WAN/LAN link/address actions failed (reasons included).
    #[error("critical network actions failed: {}", .0.join("; "))]
    CriticalNet(Vec<String>),
    #[error("firewall: {0}")]
    Fw(#[from] owr_fw::apply::ApplyError),
    #[error("daemon configs: {0}")]
    Files(#[from] FilesError),
    #[error("ULA prefix: {0}")]
    Ula(#[from] UlaError),
    #[error("writing sysctl {key}: {source}")]
    Sysctl {
        key: String,
        #[source]
        source: io::Error,
    },
    #[error("installing signal handlers: {0}")]
    Signal(#[source] io::Error),
    #[error("binding {path}: {source}")]
    Socket {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("the network daemon's plan {path}: {source}")]
    NetdPlan {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    /// `source` stopped [`apply_all`] after `outcome` had been reached: the daemons whose
    /// files changed in `outcome` should still be restarted.
    #[error("{source}")]
    Partial {
        outcome: Box<ApplyOutcome>,
        source: Box<ApplyError>,
    },
}

impl ApplyError {
    /// What had been changed when the apply stopped, if anything was.
    pub fn partial_outcome(&self) -> Option<&ApplyOutcome> {
        match self {
            Self::Partial { outcome, .. } => Some(outcome),
            _ => None,
        }
    }
}

/// Whether the running kernel exposes this sysctl. Unknown keys are kept so that the
/// applier reports them, except global keys that are absent from the kernel (YAMA not
/// built in, no IPv6): those could never converge. Per-interface keys are always kept:
/// their interface may not exist yet and appears during the converge.
fn sysctl_present(key: &str) -> bool {
    match owr_net::model::sysctl_path(key) {
        Ok(path) => {
            owr_net::model::sysctl_iface(&path).is_some() || Path::new(PROC_SYS).join(path).exists()
        }
        Err(_) => true,
    }
}

/// Drop the global sysctls this kernel does not have, with a warning for each.
fn retain_present(sysctls: &mut Vec<(String, String)>, warnings: &mut Vec<String>) {
    sysctls.retain(|(key, _)| {
        let present = sysctl_present(key);
        if !present {
            warn!(key, "sysctl not available in this kernel, skipping");
            warnings.push(format!("sysctl {key} not available, skipped"));
        }
        present
    });
}

/// Converge links, addresses, routes and sysctls. Sysctls the kernel does not have (for
/// example YAMA not built in) are skipped with a warning: the applier could neither write
/// nor verify them, and the plan would never converge.
///
/// A failed action is fatal ([`ApplyError::CriticalNet`]) when it is on a security-relevant
/// sysctl or on a `critical` link (see [`is_critical`]); any other failure is a warning.
async fn converge_net(
    plan: &NetPlan,
    critical: &BTreeSet<String>,
) -> Result<(usize, Vec<String>), ApplyError> {
    let mut plan = plan.clone();
    let mut warnings = Vec::new();
    retain_present(&mut plan.sysctls, &mut warnings);

    let (conn, handle, _) = rtnetlink::new_connection().map_err(ApplyError::Netlink)?;
    let task = tokio::spawn(conn);
    let result = owr_net::linux::converge(&handle, &plan).await;
    drop(handle);
    task.abort();

    let (actions, failed) = match result {
        Ok(converged) => {
            info!(
                actions = converged.actions.len(),
                applied = converged.report.applied,
                "network converged"
            );
            (converged.actions.len(), converged.report.failed)
        }
        // The applier ran but the plan is not empty afterwards: those actions failed.
        Err(owr_net::linux::NetError::NotConverged(remaining)) => {
            let failed = remaining
                .into_iter()
                .map(|action| (action, "still pending after apply".to_owned()))
                .collect::<Vec<_>>();
            (failed.len(), failed)
        }
        Err(e) => return Err(e.into()),
    };

    let mut fatal = Vec::new();
    for (action, reason) in &failed {
        let text = format!("{action:?}: {reason}");
        if is_critical(action, critical) {
            error!(?action, reason, "critical network action failed");
            fatal.push(text);
        } else {
            warn!(?action, reason, "network action failed");
            warnings.push(text);
        }
    }
    if fatal.is_empty() {
        Ok((actions, warnings))
    } else {
        Err(ApplyError::CriticalNet(fatal))
    }
}

async fn set_hostname(name: &str, file: &Path) -> io::Result<()> {
    if let Ok(current) = tokio::fs::read_to_string(file).await
        && current.trim() == name
    {
        return Ok(());
    }
    tokio::fs::write(file, name).await
}

/// Write sysctls straight to `/proc/sys` (used for forwarding only; everything else goes
/// through the `owr-net` converge).
async fn write_sysctls(sysctls: &[(String, String)]) -> Result<(), ApplyError> {
    for (key, value) in sysctls {
        let path = owr_net::model::sysctl_path(key).map_err(|e| ApplyError::Sysctl {
            key: key.clone(),
            source: io::Error::new(io::ErrorKind::InvalidInput, e.to_string()),
        })?;
        tokio::fs::write(Path::new(PROC_SYS).join(path), format!("{value}\n"))
            .await
            .map_err(|source| ApplyError::Sysctl {
                key: key.clone(),
                source,
            })?;
    }
    Ok(())
}

/// Safety fallback after a failed firewall step: switch forwarding off. The loaded ruleset
/// stays as it is.
async fn fail_closed(warnings: &mut Vec<String>) {
    error!("firewall step failed: disabling forwarding, keeping the loaded ruleset");
    if let Err(e) = write_sysctls(&forwarding_off()).await {
        error!(error = %e, "could not disable forwarding");
        warnings.push(format!("could not disable forwarding: {e}"));
    }
}

fn io_context(context: String) -> impl FnOnce(io::Error) -> FilesError {
    move |source| FilesError::Io { context, source }
}

/// Load a ruleset; on failure switch forwarding off and return the error.
async fn load_firewall(
    rs: &owr_fw::Ruleset,
    dir: &Path,
    paths: &Paths,
    warnings: &mut Vec<String>,
) -> Result<owr_fw::apply::Applied, ApplyError> {
    std::fs::create_dir_all(dir).map_err(io_context(format!("creating {}", dir.display())))?;
    match owr_fw::apply::apply(rs, &paths.nft_bin, dir).await {
        Ok(applied) => Ok(applied),
        Err(e) => {
            fail_closed(warnings).await;
            Err(e.into())
        }
    }
}

/// Run `steps` in order, recording progress in `out`.
async fn execute(
    steps: Vec<Step>,
    plans: &Plans,
    cfg: &Config,
    paths: &Paths,
    out: &mut ApplyOutcome,
) -> Result<(), ApplyError> {
    let critical = critical_links(plans);
    for step in steps {
        match step {
            Step::Hostname => {
                async {
                    if let Err(e) = set_hostname(&plans.hostname, &paths.hostname_file).await {
                        warn!(error = %e, "setting hostname failed");
                        out.warnings.push(format!("setting hostname: {e}"));
                    }
                }
                .instrument(info_span!("hostname"))
                .await;
            }
            Step::FirewallBootstrap(rs) => {
                let dir = paths.run_dir.join(FW_BOOTSTRAP_DIR);
                load_firewall(&rs, &dir, paths, &mut out.warnings)
                    .instrument(info_span!("firewall_bootstrap"))
                    .await?;
            }
            Step::ConvergeNet(plan) => {
                let (net_actions, warnings) = converge_net(&plan, &critical)
                    .instrument(info_span!("network"))
                    .await?;
                out.net_actions = net_actions;
                out.warnings.extend(warnings);
            }
            Step::FirewallFinal(rs) => {
                let applied = load_firewall(&rs, &paths.run_dir, paths, &mut out.warnings)
                    .instrument(info_span!("firewall"))
                    .await?;
                out.fw_changed = applied.changed;
            }
            Step::EnableForwarding(mut sysctls) => {
                retain_present(&mut sysctls, &mut out.warnings);
                write_sysctls(&sysctls)
                    .instrument(info_span!("forwarding"))
                    .await?;
            }
            Step::DaemonFiles => {
                let mut files = DaemonFiles::default();
                let result = info_span!("daemon_configs").in_scope(|| {
                    write_daemon_files_partial(plans, cfg, &paths.run_dir, &mut files)
                });
                out.hostapd_changed = files.hostapd_changed;
                out.dnsmasq_changed = files.dnsmasq_changed;
                out.netd_changed = files.netd_changed;
                out.pppoe_changed = files.pppoe_changed;
                result?;
            }
        }
    }
    Ok(())
}

/// The plans for `(board, cfg)`, with the persistent ULA prefix loaded (or created) when the
/// config asks for ULA addressing.
pub(crate) fn plans_for(board: &Board, cfg: &Config, paths: &Paths) -> Result<Plans, ApplyError> {
    let ula_prefix = if cfg.network.lan.ipv6 == LanIpv6::Ula {
        let (prefix, _created) = ula::load_or_create(&paths.ula_file, ula::os_random)?;
        Some(prefix)
    } else {
        None
    };
    let inputs = Inputs {
        ula_prefix,
        run_dir: Some(paths.run_dir.clone()),
    };
    Ok(build_plans_with(board, cfg, &inputs)?)
}

/// Build the plans from `(board, cfg)` and apply all of them. Idempotent: a second call
/// with the same input changes nothing and reports `false` / `0` everywhere (the persisted
/// DHCP lease is merged back into the plan, see the module documentation).
///
/// An error that happens while applying is wrapped in [`ApplyError::Partial`] together with
/// the outcome reached so far.
pub async fn apply_all(
    board: &Board,
    cfg: &Config,
    paths: &Paths,
) -> Result<ApplyOutcome, ApplyError> {
    let mut plans = plans_for(board, cfg, paths)?;
    plans.net = net_with_leases(&plans, paths);
    let mut out = ApplyOutcome {
        warnings: plans.warnings.clone(),
        ..ApplyOutcome::default()
    };
    std::fs::create_dir_all(&paths.run_dir)
        .map_err(io_context(format!("creating {}", paths.run_dir.display())))?;

    match execute(apply_steps(&plans), &plans, cfg, paths, &mut out).await {
        Ok(()) => Ok(out),
        Err(source) => Err(ApplyError::Partial {
            outcome: Box::new(out),
            source: Box::new(source),
        }),
    }
}

/// The network plan with both persisted leases (`DHCPv4` address and routes, the delegated
/// prefix's addresses) merged in, so that a converge for one of them keeps what the other
/// one set.
fn net_with_leases(plans: &Plans, paths: &Paths) -> NetPlan {
    let now = SystemTime::now();
    let with_v4 = with_persisted_lease(&plans.net, &paths.lease_dir, now);
    with_persisted_lease6(
        &with_v4,
        plans.netd.dhcp6.as_ref(),
        &plans.netd.pd_links,
        &paths.lease_dir,
        now,
    )
}

/// The network daemon's leases changed (one was obtained, renewed or lost): converge the
/// network with the leases that are valid now, which sets the address and routes of a new
/// lease and removes those of a lost one, and publish their usable DNS servers to dnsmasq.
/// Without a valid lease, and with leases that carry no usable server, the previous
/// `resolv.conf.auto` stays: nothing reaches those servers without an address anyway.
///
/// The leases are the files in [`Paths::lease_dir`], which only the network daemon writes;
/// what is in them is all this trusts the daemon with.
pub async fn apply_leases(
    board: &Board,
    cfg: &Config,
    paths: &Paths,
) -> Result<LeaseOutcome, ApplyError> {
    let plans = plans_for(board, cfg, paths)?;
    // Forwarding is owned by apply_all (it may have been switched off on purpose).
    let (net, _) = split_forwarding(&net_with_leases(&plans, paths));
    let (net_actions, mut warnings) = converge_net(&net, &critical_links(&plans))
        .instrument(info_span!("network_leases"))
        .await?;
    let now = SystemTime::now();
    let v4 = plans
        .net
        .dhcp_clients
        .first()
        .and_then(|c| load_valid_lease(&paths.lease_dir, &c.link, now));
    let v6 = plans
        .netd
        .dhcp6
        .as_ref()
        .and_then(|c| load_valid_lease6(&paths.lease_dir, &c.link, now));
    let resolv_changed = if v4.is_none() && v6.is_none() {
        false
    } else {
        let (changed, warning) = publish_dns(&paths.run_dir, v4.as_ref(), v6.as_ref())?;
        warnings.extend(warning);
        changed
    };
    Ok(LeaseOutcome {
        net_actions,
        resolv_changed,
        warnings,
    })
}
