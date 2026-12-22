//! The network daemon stops on SIGTERM even while its tasks are still waiting for links.
//!
//! Its own test binary: the daemon installs process-wide signal handlers.

#![cfg(target_os = "linux")]

use std::process::Command;
use std::time::Duration;

use owr_apply::outcome::LeaseOutcome;
use owr_config::{Config, LanIpv6};

#[tokio::test]
async fn stops_on_sigterm_while_waiting_for_its_links() {
    let board = owr_board::builtin("glinet_gl-mt6000").unwrap();
    let mut cfg = Config::defaults_for(&board);
    // A DHCP WAN on eth1 and router advertisements on br-lan: neither link exists here, so
    // both tasks are in their retry loops when the signal arrives.
    cfg.network.lan.ipv6 = LanIpv6::Ula;
    let inputs = owr_apply::Inputs {
        ula_prefix: Some("fd12:3456:789a::/48".parse().unwrap()),
        run_dir: None,
    };
    let plan = owr_apply::build_plans_with(&board, &cfg, &inputs)
        .unwrap()
        .netd;
    assert!(plan.dhcp.is_some() && !plan.ra.is_empty(), "{plan:?}");
    // The daemon runs the plan as it reads it from netd.json.
    let text = owr_apply::files::netd_json(&plan).unwrap();
    let plan = owr_apply::files::parse_netd_plan(&text).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let lease_dir = dir.path().join("netd");

    let daemon = tokio::spawn(async move {
        let notify = || async { Ok(LeaseOutcome::default()) };
        owr_apply::daemon::run(plan, &lease_dir, notify).await
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!daemon.is_finished(), "the daemon runs until stopped");
    assert!(
        std::fs::read_dir(dir.path()).unwrap().next().is_none(),
        "the daemon writes nothing but leases"
    );

    let pid = std::process::id().to_string();
    assert!(
        Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .unwrap()
            .success()
    );
    let stopped = tokio::time::timeout(Duration::from_secs(5), daemon)
        .await
        .expect("stopped within the grace period")
        .unwrap();
    assert!(stopped.is_ok(), "{stopped:?}");
}
