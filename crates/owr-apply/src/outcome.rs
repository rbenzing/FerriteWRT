//! What an apply changed. Plain data: the applier ([`crate::run`], Linux) produces it, and it
//! travels to the management API in the applier's reply ([`crate::ipc`]).

use serde::{Deserialize, Serialize};

/// What `run::apply_all` changed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "independent per-daemon \"files changed\" flags, not a state"
)]
pub struct ApplyOutcome {
    /// Network actions the planner asked for (0 when already converged).
    pub net_actions: usize,
    pub fw_changed: bool,
    /// `(phy, changed)` per radio with a hostapd config.
    pub hostapd_changed: Vec<(String, bool)>,
    pub dnsmasq_changed: bool,
    pub netd_changed: bool,
    /// pppd's options changed or were removed (restart `pppoe-wan`).
    pub pppoe_changed: bool,
    /// Non-fatal problems (hostname, absent sysctls, failed-but-tolerated actions).
    pub warnings: Vec<String>,
}

/// What `run::apply_leases` changed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseOutcome {
    pub net_actions: usize,
    /// `resolv.conf.auto` changed; dnsmasq re-reads it on its own, no restart needed.
    pub resolv_changed: bool,
    pub warnings: Vec<String>,
}
