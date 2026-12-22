//! `owr-apply netd`: the long-running network daemon (service `owr-netd`).
//!
//! Runs what [`crate::NetdPlan`] lists: the WAN `DHCPv4` client, the `DHCPv6`
//! prefix-delegation client, and one router advertisement sender per LAN-side link. It is
//! the process that parses what the ISP's servers and the LAN's hosts send, so it is confined
//! (`owr_init::sandbox`) and does nothing to the system itself:
//!
//! * its work is the plan the applier wrote to `netd.json`; it never reads the settings.
//!   When the plan changes, the file changes and the supervisor restarts the daemon;
//! * a lease it obtains is written to its own directory ([`owr_common::paths::LEASE_DIR`]),
//!   a lease it loses is removed there, and then the applier is asked to look
//!   ([`crate::ipc::Request::Leases`]). Addresses, routes and the DNS list are the applier's
//!   to set. A lease that could not be reported stays in the directory, and the applier
//!   converges with it when it starts.
//!
//! SIGTERM or SIGINT stops it; SIGHUP (init's `reload`) stops it cleanly too, and the
//! supervisor starts it again with the current plan.
//!
//! The delegated prefix reaches the hosts through the advertisements: every sender has a
//! channel carrying its link's share (`pd::ra_dynamic`), a lost delegation is announced once
//! with lifetimes of zero (`pd::ra_withdrawn`), and a persisted lease seeds the channels at
//! start so that a restart of the daemon does not briefly withdraw the router.

use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, SystemTime};

use owr_net::dhcp6::{Dhcp6Event, Lease6};
use owr_net::linux::dhcp::{DhcpClient, DhcpEvent};
use owr_net::linux::dhcp6::Dhcp6Client;
use owr_net::ra::RaDynamic;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tracing::{error, info, warn};

use crate::NetdPlan;
use crate::files::FilesError;
use crate::lease::{forget_lease, forget_lease6, load_valid_lease6, save_lease, save_lease6};
use crate::outcome::LeaseOutcome;
use crate::pd::{PdAssignment, PdLink, assign, needs_advertising, ra_dynamic, ra_withdrawn};
use crate::run::ApplyError;

/// How long the tasks get to stop after a signal.
const STOP_GRACE: Duration = Duration::from_secs(3);
/// Lease events waiting to be applied; the client blocks beyond this.
const EVENT_QUEUE: usize = 8;

/// The advertisement senders' channels and what they were last told.
struct Advertisements {
    senders: HashMap<String, watch::Sender<RaDynamic>>,
    /// The shares of the delegation the senders advertise now.
    assigned: Vec<PdAssignment>,
    pd_links: Vec<PdLink>,
}

impl Advertisements {
    /// Tell every sender its share of `lease`. A change of what hosts should hear wakes the
    /// sender; a renewal only refreshes the lifetimes it counts down from.
    fn delegated(&mut self, lease: &Lease6) {
        self.assigned = assign(lease, &self.pd_links);
        let elapsed = SystemTime::now()
            .duration_since(lease.obtained_at)
            .unwrap_or_default();
        for (link, tx) in &self.senders {
            let new = ra_dynamic(link, &self.assigned, elapsed);
            tx.send_if_modified(|cur| {
                let notify = needs_advertising(cur, &new);
                *cur = new;
                notify
            });
        }
    }

    /// The delegation is gone: announce its prefixes once more with lifetimes of zero.
    fn withdrawn(&mut self) {
        if self.assigned.is_empty() {
            return;
        }
        for (link, tx) in &self.senders {
            let new = ra_withdrawn(link, &self.assigned);
            tx.send_if_modified(|cur| {
                let notify = needs_advertising(cur, &new);
                *cur = new;
                notify
            });
        }
        self.assigned.clear();
    }
}

/// Run `netd` until SIGTERM, SIGINT or SIGHUP. Leases are kept in `lease_dir`; `notify` asks
/// the applier to converge with them and gives its answer.
pub async fn run<N, F>(netd: NetdPlan, lease_dir: &Path, notify: N) -> Result<(), ApplyError>
where
    N: Fn() -> F,
    F: Future<Output = Result<LeaseOutcome, String>>,
{
    let mut terminate = signal(SignalKind::terminate()).map_err(ApplyError::Signal)?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(ApplyError::Signal)?;
    let mut hangup = signal(SignalKind::hangup()).map_err(ApplyError::Signal)?;

    let (stop, shutdown) = watch::channel(false);
    let (events_tx, mut events) = mpsc::channel(EVENT_QUEUE);
    let (events6_tx, mut events6) = mpsc::channel(EVENT_QUEUE);
    let mut tasks = JoinSet::new();

    // A delegation that outlived the previous daemon (it is on tmpfs, so it did not outlive
    // a reboot) keeps being advertised until the client reports on it.
    let restored = netd
        .dhcp6
        .as_ref()
        .and_then(|c| load_valid_lease6(lease_dir, &c.link, SystemTime::now()));
    let mut ads = Advertisements {
        senders: HashMap::new(),
        assigned: Vec::new(),
        pd_links: netd.pd_links.clone(),
    };
    if let Some(lease) = &restored {
        ads.assigned = assign(lease, &ads.pd_links);
    }
    let elapsed = restored
        .as_ref()
        .and_then(|l| SystemTime::now().duration_since(l.obtained_at).ok())
        .unwrap_or_default();
    for spec in netd.ra {
        let initial = ra_dynamic(&spec.link, &ads.assigned, elapsed);
        let (tx, rx) = watch::channel(initial);
        ads.senders.insert(spec.link.clone(), tx);
        tasks.spawn(owr_net::linux::ra::run_dynamic(spec, rx, shutdown.clone()));
    }
    // The links the leases belong to: the names of their files.
    let link4 = netd.dhcp.as_ref().map(|c| c.link.clone());
    let link6 = netd.dhcp6.as_ref().map(|c| c.link.clone());
    if let Some(spec) = netd.dhcp {
        tasks.spawn(DhcpClient::run(spec, events_tx, shutdown.clone()));
    } else {
        drop(events_tx);
    }
    if let Some(spec) = netd.dhcp6 {
        tasks.spawn(Dhcp6Client::run(spec, events6_tx, shutdown.clone()));
    } else {
        drop(events6_tx);
    }
    if tasks.is_empty() {
        info!("no DHCP client and no router advertisements configured; idle");
    }

    loop {
        tokio::select! {
            _ = terminate.recv() => break,
            _ = interrupt.recv() => break,
            _ = hangup.recv() => {
                info!("reload requested");
                break;
            }
            Some(event) = events.recv() => {
                if let Some(link) = &link4 {
                    on_event(event, lease_dir, link, &notify).await;
                }
            }
            Some(event) = events6.recv() => {
                if let Some(link) = &link6 {
                    on_event6(event, lease_dir, link, &notify, &mut ads).await;
                }
            }
        }
    }
    info!("stopping");
    let _ = stop.send(true);
    let drained = tokio::time::timeout(STOP_GRACE, async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    if drained.is_err() {
        warn!("tasks did not stop in time");
    }
    Ok(())
}

/// Tell the applier that the lease files changed; `true` when it converged with them. A
/// lease that could not be written is not reported: the applier would converge without it.
async fn report<N, F>(what: &str, written: Result<bool, FilesError>, notify: &N) -> bool
where
    N: Fn() -> F,
    F: Future<Output = Result<LeaseOutcome, String>>,
{
    if let Err(e) = written {
        error!(error = %e, "keeping the {what} failed");
        return false;
    }
    match notify().await {
        Ok(outcome) => {
            info!(
                net_actions = outcome.net_actions,
                resolv_changed = outcome.resolv_changed,
                "{what} applied"
            );
            for warning in &outcome.warnings {
                warn!(%warning, "{what} applied with a warning");
            }
            true
        }
        Err(e) => {
            error!(error = %e, "the applier did not apply the {what}");
            false
        }
    }
}

async fn on_event<N, F>(event: DhcpEvent, lease_dir: &Path, link: &str, notify: &N)
where
    N: Fn() -> F,
    F: Future<Output = Result<LeaseOutcome, String>>,
{
    match event {
        DhcpEvent::Bound(lease) | DhcpEvent::Renewed(lease) => {
            info!(addr = %lease.addr, lease_secs = lease.lease_secs, "DHCP lease");
            report("lease", save_lease(lease_dir, link, &lease), notify).await;
        }
        DhcpEvent::Lost => {
            warn!("DHCP lease lost");
            report("lease loss", forget_lease(lease_dir, link), notify).await;
        }
    }
}

async fn on_event6<N, F>(
    event: Dhcp6Event,
    lease_dir: &Path,
    link: &str,
    notify: &N,
    ads: &mut Advertisements,
) where
    N: Fn() -> F,
    F: Future<Output = Result<LeaseOutcome, String>>,
{
    match event {
        Dhcp6Event::Bound(lease) | Dhcp6Event::Renewed(lease) => {
            info!(prefixes = ?lease.nets(), "delegated prefix");
            // The hosts are told once the router has the addresses.
            let saved = save_lease6(lease_dir, link, &lease);
            if report("prefix lease", saved, notify).await {
                ads.delegated(&lease);
            }
        }
        Dhcp6Event::Lost => {
            warn!("delegated prefix lost");
            report("prefix loss", forget_lease6(lease_dir, link), notify).await;
            ads.withdrawn();
        }
    }
}

#[cfg(test)]
mod tests {
    use owr_net::dhcp6::DelegatedPrefix;
    use tokio::time::Instant;

    use super::*;

    fn lease(prefix: &str, valid: u32, obtained_at: SystemTime) -> Lease6 {
        Lease6 {
            prefixes: vec![DelegatedPrefix {
                prefix: prefix.parse().unwrap(),
                preferred_secs: valid / 2,
                valid_secs: valid,
            }],
            dns: Vec::new(),
            t1: valid / 2,
            t2: valid,
            server_id: vec![1],
            obtained_at,
        }
    }

    fn ads() -> (Advertisements, watch::Receiver<RaDynamic>) {
        let (tx, rx) = watch::channel(RaDynamic::none());
        let ads = Advertisements {
            senders: HashMap::from([("br-lan".to_owned(), tx)]),
            assigned: Vec::new(),
            pd_links: vec![PdLink {
                link: "br-lan".to_owned(),
                subnet: 0,
            }],
        };
        (ads, rx)
    }

    #[tokio::test]
    async fn a_new_delegation_wakes_the_sender_and_a_renewal_only_refreshes_the_lifetimes() {
        let (mut ads, mut rx) = ads();
        let now = SystemTime::now();
        ads.delegated(&lease("2001:db8:1::/56", 1000, now));
        assert!(rx.has_changed().unwrap(), "a new prefix is news");
        let first = rx.borrow_and_update().clone();
        assert_eq!(first.prefixes.len(), 1);
        assert_eq!(
            first.dns,
            vec!["2001:db8:1::1".parse::<std::net::Ipv6Addr>().unwrap()]
        );

        // the same prefix again, renewed later: stored, but nobody is woken
        tokio::time::sleep(Duration::from_millis(20)).await;
        ads.delegated(&lease("2001:db8:1::/56", 1000, SystemTime::now()));
        assert!(!rx.has_changed().unwrap(), "a renewal is not news");
        assert!(
            rx.borrow().as_of > first.as_of,
            "but the lifetimes start over"
        );

        // a different prefix is news again
        ads.delegated(&lease("2001:db8:7::/56", 1000, SystemTime::now()));
        assert!(rx.has_changed().unwrap());
    }

    #[tokio::test]
    async fn a_lost_delegation_is_announced_with_lifetimes_of_zero_once() {
        let (mut ads, mut rx) = ads();
        ads.delegated(&lease("2001:db8:1::/56", 1000, SystemTime::now()));
        rx.borrow_and_update();
        ads.withdrawn();
        assert!(rx.has_changed().unwrap());
        {
            let gone = rx.borrow_and_update();
            assert_eq!(gone.prefixes.len(), 1);
            assert!(gone.prefixes[0].valid.is_zero() && gone.prefixes[0].preferred.is_zero());
            assert_eq!(gone.dns.len(), 0);
        }
        assert_eq!(ads.assigned.len(), 0);
        // losing it again says nothing new
        ads.withdrawn();
        assert!(!rx.has_changed().unwrap());
    }

    #[tokio::test]
    async fn an_old_lease_is_advertised_with_the_time_already_gone() {
        let (mut ads, rx) = ads();
        let granted = SystemTime::now()
            .checked_sub(Duration::from_secs(400))
            .unwrap();
        ads.delegated(&lease("2001:db8:1::/56", 1000, granted));
        let d = rx.borrow().clone();
        let elapsed = Instant::now().duration_since(d.as_of);
        assert!(
            (Duration::from_secs(399)..Duration::from_secs(405)).contains(&elapsed),
            "{elapsed:?}"
        );
    }
}
