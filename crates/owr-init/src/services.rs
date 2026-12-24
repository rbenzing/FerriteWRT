//! The set of services init supervises, built from the board and a few filesystem facts.
//!
//! The builder is pure: the runtime gathers the facts (is `owr-apply` installed, does
//! `ssh.enabled` exist, which radios does the board have) and gets a list of
//! [`ServiceSpec`]s back. Binaries need not exist on the host running the tests.

use std::time::Duration;

use owr_common::paths::{API_PID, CONFIG_DIR, NETD_PLAN, PPPOE_CONF, RUN_DIR};
use serde::Deserialize;

use crate::sandbox::profile_for;
use crate::service::{HealthCheck, RestartPolicy, ServiceSpec};

/// Environment given to every child: only `PATH`, everything else is cleared.
pub const CHILD_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
/// Applies the persisted config (network, firewall, wifi, daemon configs) at boot.
pub const APPLY_BIN: &str = "/sbin/owr-apply";
/// The management API and web UI. Every binary of this project is installed to `/sbin` by
/// `build/build-image.sh`.
pub const API_BIN: &str = "/sbin/owr-api";
/// Service of the management API and web UI. Confined ([`crate::sandbox`]).
pub const API_SERVICE: &str = "owr-api";
/// Service of the applier (`owr-apply serve`): the one process that installs settings and
/// applies them and the network daemon's leases while the router runs. Not confined: it
/// converges the network, loads the firewall and writes sysctls.
pub const APPLIER_SERVICE: &str = "owr-applyd";
/// Service of the network daemon (`owr-apply netd`: WAN DHCP client, IPv6 router
/// advertisements). Confined ([`crate::sandbox`]): it hands its leases to the applier.
pub const NETD_SERVICE: &str = "owr-netd";
/// Service of pppd on a `PPPoE` WAN; started only while its options file exists.
pub const PPPOE_SERVICE: &str = "pppoe-wan";
/// pppd from the image's ppp package, with the `pppoe.so` plugin.
pub const PPPD_BIN: &str = "/usr/sbin/pppd";
/// Longest `owr-apply boot` may run before it is terminated.
pub const APPLY_TIMEOUT: Duration = Duration::from_secs(120);
/// Kernel module loader, executed directly (no shell).
pub const KMODLOADER_BIN: &str = "/sbin/kmodloader";
/// The shell of the rescue console (busybox).
pub const SHELL_BIN: &str = "/bin/sh";
/// The SSH server of the optional `dropbear` service. No image contains it yet
/// (`build/openwrt/common.diffconfig`), so the service fails where it is turned on.
pub const SSH_SERVER_BIN: &str = "/usr/sbin/dropbear";
/// busybox `setsid`: gives a console program its own session and controlling terminal. std has
/// no safe `setsid` for children (`pre_exec` is unsafe, which this crate forbids). busybox
/// installs it to `/usr/bin`; up to v0.3.1-rc.1 this named `/bin/setsid`, which no image has,
/// so the console shell ran without its own session.
pub const SETSID_BIN: &str = "/usr/bin/setsid";

/// argv for a program attached to the console. With `setsid` available the program becomes the
/// leader of a new session and takes the console as its controlling terminal (`setsid -c`), so
/// Ctrl-C / hangups on the console reach it and not init; without it the program is run as is.
pub fn console_argv(exec: &[String], setsid_present: bool) -> Vec<String> {
    if !setsid_present {
        return exec.to_vec();
    }
    [SETSID_BIN.to_owned(), "-c".to_owned()]
        .into_iter()
        .chain(exec.iter().cloned())
        .collect()
}

/// Existence of this file turns the SSH server on.
pub fn ssh_enabled_marker() -> String {
    format!("{CONFIG_DIR}/ssh.enabled")
}

/// Facts that decide which services run. Independent yes/no facts gathered from the file
/// system, hence the bools.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct ServiceContext {
    pub failsafe: bool,
    /// `/sbin/owr-apply` is installed.
    pub apply_present: bool,
    pub ssh_enabled: bool,
    /// `phy_index` of every board radio; one hostapd instance each.
    pub radio_phys: Vec<u8>,
    /// Confine the network daemons ([`crate::sandbox`]); off when
    /// `/etc/ferritewrt/sandbox.off` exists.
    pub sandbox: bool,
}

/// Loads kernel modules (`/sbin/kmodloader`, from ubox, kept in the image). Bounded to 60 s;
/// failure is logged but never blocks boot.
pub fn kmodloader() -> ServiceSpec {
    let mut s = ServiceSpec::new("kmodloader", &[KMODLOADER_BIN]);
    s.oneshot = true;
    s.timeout = Some(Duration::from_secs(60));
    s.ignore_failure = true;
    s
}

/// Interactive shell on the console, restarted forever.
pub fn rescue_shell() -> ServiceSpec {
    let mut s = ServiceSpec::new("rescue-shell", &[SHELL_BIN]);
    s.restart = RestartPolicy::Always;
    s.console = true;
    s
}

/// A daemon that is restarted for ever. It is `optional`: the router can be managed, and so
/// repaired, without it, and a reset would not bring it back.
fn daemon(name: &str, exec: &[&str]) -> ServiceSpec {
    let mut s = ServiceSpec::new(name, exec);
    s.restart = RestartPolicy::Always;
    s.depends_on = vec!["owr-apply".to_owned()];
    s.optional = true;
    s
}

/// Build the service list for this boot.
pub fn build_services(ctx: &ServiceContext) -> Vec<ServiceSpec> {
    if ctx.failsafe || !ctx.apply_present {
        return vec![kmodloader(), rescue_shell()];
    }
    // A failing or hanging apply must not take the management UI down with it: it is bounded,
    // its failure is logged at error level and shown in status (failures > 0), and nothing that
    // needs the UI waits for it.
    let mut apply = ServiceSpec::new("owr-apply", &[APPLY_BIN, "boot"]);
    apply.oneshot = true;
    apply.restart = RestartPolicy::OnFailure;
    apply.timeout = Some(APPLY_TIMEOUT);
    apply.ignore_failure = true;
    apply.depends_on = vec!["kmodloader".to_owned()];

    let dnsmasq_conf = format!("{RUN_DIR}/dnsmasq.conf");
    let mut dnsmasq = daemon(
        "dnsmasq",
        &[
            "/usr/sbin/dnsmasq",
            "--keep-in-foreground",
            &format!("--conf-file={dnsmasq_conf}"),
        ],
    );
    dnsmasq.condition_path_exists = Some(dnsmasq_conf.into());

    // The management UI is how a broken config gets fixed: it needs the drivers (network
    // devices), not the applied config. It is the one daemon the boot fails without, and it
    // counts as up once it listens (it writes its pid file then), not once it was started.
    let mut api = daemon(API_SERVICE, &[API_BIN]);
    api.depends_on = vec!["kmodloader".to_owned()];
    api.optional = false;
    api.health = Some(HealthCheck::PidFile(format!("{RUN_DIR}/{API_PID}").into()));

    // pppd for a PPPoE WAN: owr-apply writes its options only when the WAN is PPPoE.
    let pppoe_conf = format!("{RUN_DIR}/{PPPOE_CONF}");
    let mut pppoe = daemon(PPPOE_SERVICE, &[PPPD_BIN, "file", &pppoe_conf]);
    pppoe.condition_path_exists = Some(pppoe_conf.into());

    // The applier takes over from `owr-apply boot`: it starts once that has ended, so the
    // two never change the system at the same time.
    let applier = daemon(APPLIER_SERVICE, &[APPLY_BIN, "--log", "info", "serve"]);

    // The network daemon runs the plan the apply wrote, and nothing without one.
    let netd_plan = format!("{RUN_DIR}/{NETD_PLAN}");
    let mut netd = daemon(NETD_SERVICE, &[APPLY_BIN, "--log", "info", "netd"]);
    netd.condition_path_exists = Some(netd_plan.into());

    let mut out = vec![kmodloader(), apply, applier, dnsmasq, netd, pppoe, api];
    for phy in &ctx.radio_phys {
        let conf = format!("{RUN_DIR}/hostapd-phy{phy}.conf");
        let mut hostapd = daemon(&format!("hostapd-phy{phy}"), &["/usr/sbin/hostapd", &conf]);
        hostapd.condition_path_exists = Some(conf.into());
        out.push(hostapd);
    }
    if ctx.sandbox {
        for spec in &mut out {
            if profile_for(&spec.name).is_some() {
                spec.sandbox = Some(spec.name.clone());
            }
        }
    }
    if ctx.ssh_enabled {
        let mut ssh = ServiceSpec::new("dropbear", &[SSH_SERVER_BIN, "-F", "-R"]);
        ssh.restart = RestartPolicy::Always;
        ssh.optional = true;
        out.push(ssh);
    }
    out
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServicesFile {
    #[serde(default)]
    service: Vec<ServiceSpec>,
}

/// Parse the `--test-mode` services file (`[[service]]` tables).
pub fn parse_services_toml(text: &str) -> Result<Vec<ServiceSpec>, toml::de::Error> {
    toml::from_str::<ServicesFile>(text).map(|f| f.service)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::manager::Manager;

    fn ctx() -> ServiceContext {
        ServiceContext {
            failsafe: false,
            apply_present: true,
            ssh_enabled: false,
            radio_phys: vec![0, 1],
            sandbox: true,
        }
    }

    fn names(specs: &[ServiceSpec]) -> Vec<&str> {
        specs.iter().map(|s| s.name.as_str()).collect()
    }

    /// `build/build-image.sh`, or `None` when the repository is not visible (a cross-built
    /// test binary on another OS); the host run covers those tests.
    fn image_build_script() -> Option<String> {
        let script =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../build/build-image.sh");
        std::fs::read_to_string(script).ok()
    }

    /// pppd's fixed DNS path is linked by the image build to the file dnsmasq reads and the
    /// pppd sandbox may write.
    #[test]
    fn the_image_links_pppds_dns_file_into_the_run_directory() {
        let Some(script) = image_build_script() else {
            return;
        };
        let target = script
            .lines()
            .find_map(|l| l.strip_prefix("PPP_RESOLV_TARGET="))
            .unwrap();
        assert_eq!(
            target,
            format!("{RUN_DIR}/{}", owr_common::paths::PPP_RESOLV)
        );
    }

    /// Every program of this project that init starts (directly or through the sandbox launcher) is
    /// one the image build installs to `/sbin` (`REQUIRED_BINS` in `build/build-image.sh`).
    #[test]
    fn every_program_init_starts_is_installed_by_the_image_build() {
        let Some(script) = image_build_script() else {
            return;
        };
        let installed: Vec<String> = script
            .lines()
            .find_map(|l| l.strip_prefix("REQUIRED_BINS=("))
            .and_then(|l| l.split(')').next())
            .unwrap()
            .split_whitespace()
            .map(|b| format!("/sbin/{b}"))
            .collect();
        let mut with_ssh = ctx();
        with_ssh.ssh_enabled = true;
        let mut programs = vec![crate::sandbox::LAUNCHER.to_owned()];
        programs.extend(
            build_services(&with_ssh)
                .into_iter()
                .map(|s| s.exec[0].clone()),
        );
        let ours: Vec<&String> = programs
            .iter()
            .filter(|p| p.rsplit('/').next().is_some_and(|n| n.starts_with("owr")))
            .collect();
        assert!(ours.len() >= 4, "{ours:?}");
        for program in ours {
            assert!(
                installed.contains(program),
                "{program} not in {installed:?}"
            );
        }
    }

    /// The programs from the pinned tree that this project executes are exactly the ones the
    /// image build requires in the image (`IMAGE_PROGRAMS` in `build/build-image.sh`), so a
    /// path that is wrong here, or a program dropped from the image, fails the build and not
    /// the first boot. The SSH server is the exception: no image has one yet.
    #[test]
    fn every_program_from_the_tree_is_required_in_the_image() {
        let Some(script) = image_build_script() else {
            return;
        };
        let mut required: Vec<&str> = script
            .lines()
            .find_map(|l| l.strip_prefix("IMAGE_PROGRAMS=("))
            .and_then(|l| l.split(')').next())
            .unwrap()
            .split_whitespace()
            .collect();
        required.sort_unstable();

        let mut with_ssh = ctx();
        with_ssh.ssh_enabled = true;
        let mut failsafe = ctx();
        failsafe.failsafe = true;
        let mut executed: Vec<String> = [&with_ssh, &failsafe]
            .into_iter()
            .flat_map(build_services)
            .map(|s| s.exec[0].clone())
            .filter(|p| !p.rsplit('/').next().is_some_and(|n| n.starts_with("owr")))
            .filter(|p| p != SSH_SERVER_BIN)
            .collect();
        executed.extend(
            [
                SETSID_BIN,
                crate::mounts::MKFS_EXT4_BIN,
                crate::mounts::MKFS_F2FS_BIN,
                owr_common::paths::NFT_BIN,
            ]
            .map(str::to_owned),
        );
        executed.sort_unstable();
        executed.dedup();
        assert_eq!(executed, required);
    }

    #[test]
    fn network_daemons_are_confined_unless_disabled() {
        let confined = |c: &ServiceContext| -> Vec<String> {
            build_services(c)
                .into_iter()
                .filter_map(|s| s.sandbox)
                .collect()
        };
        assert_eq!(
            confined(&ctx()),
            [
                "dnsmasq",
                "owr-netd",
                "pppoe-wan",
                "owr-api",
                "hostapd-phy0",
                "hostapd-phy1"
            ]
        );
        let off = ServiceContext {
            sandbox: false,
            ..ctx()
        };
        assert!(
            confined(&off).is_empty(),
            "sandbox.off disables every profile"
        );
        let mut ssh = ctx();
        ssh.ssh_enabled = true;
        assert!(
            build_services(&ssh)
                .iter()
                .any(|s| s.name == "dropbear" && s.sandbox.is_none()),
            "no profile for dropbear"
        );
    }

    #[test]
    fn normal_set_for_two_radio_board() {
        let specs = build_services(&ctx());
        assert_eq!(
            names(&specs),
            [
                "kmodloader",
                "owr-apply",
                "owr-applyd",
                "dnsmasq",
                "owr-netd",
                "pppoe-wan",
                "owr-api",
                "hostapd-phy0",
                "hostapd-phy1"
            ]
        );
        let kmod = &specs[0];
        assert!(kmod.oneshot && kmod.ignore_failure);
        assert_eq!(kmod.exec, ["/sbin/kmodloader"]);
        assert_eq!(kmod.timeout, Some(Duration::from_secs(60)));
        let apply = &specs[1];
        assert_eq!(apply.depends_on, ["kmodloader"]);
        assert!(apply.oneshot);
        assert_eq!(apply.exec, ["/sbin/owr-apply", "boot"]);
        assert_eq!(apply.timeout, Some(Duration::from_secs(120)));
        assert!(apply.ignore_failure, "a failing apply must not block boot");
        let netd = specs.iter().find(|s| s.name == NETD_SERVICE).unwrap();
        assert_eq!(netd.exec, ["/sbin/owr-apply", "--log", "info", "netd"]);
        assert!(!netd.oneshot, "the network daemon runs until stopped");
        assert_eq!(
            netd.condition_path_exists
                .as_deref()
                .and_then(|p| p.to_str()),
            Some("/run/ferritewrt/netd.json"),
            "the network daemon runs the plan the apply wrote"
        );
        let applier = specs.iter().find(|s| s.name == APPLIER_SERVICE).unwrap();
        assert_eq!(applier.exec, ["/sbin/owr-apply", "--log", "info", "serve"]);
        assert_eq!(
            applier.depends_on,
            ["owr-apply"],
            "the applier starts once the boot's apply has ended"
        );
        assert!(applier.optional && applier.sandbox.is_none());
        let api = specs.iter().find(|s| s.name == "owr-api").unwrap();
        assert_eq!(api.exec, ["/sbin/owr-api"]);
        // The boot waits for what the management UI needs, and fails without it. Every
        // other daemon is optional: the watchdog must never reset the board because of it.
        let mut with_ssh = ctx();
        with_ssh.ssh_enabled = true;
        let required: Vec<String> = build_services(&with_ssh)
            .into_iter()
            .filter(|s| !s.optional)
            .map(|s| s.name)
            .collect();
        assert_eq!(required, ["kmodloader", "owr-apply", "owr-api"]);
        let ppp = specs.iter().find(|s| s.name == PPPOE_SERVICE).unwrap();
        assert_eq!(
            ppp.exec,
            ["/usr/sbin/pppd", "file", "/run/ferritewrt/pppoe-wan.conf"]
        );
        assert_eq!(
            ppp.condition_path_exists
                .as_deref()
                .and_then(|p| p.to_str()),
            Some("/run/ferritewrt/pppoe-wan.conf"),
            "pppd runs only on a PPPoE WAN"
        );
        for s in &specs[2..] {
            assert_eq!(s.restart, RestartPolicy::Always, "{}", s.name);
            let dep = if s.name == "owr-api" {
                "kmodloader"
            } else {
                "owr-apply"
            };
            assert_eq!(s.depends_on, [dep], "{}", s.name);
        }
        let h = specs.iter().find(|s| s.name == "hostapd-phy1").unwrap();
        assert_eq!(
            h.exec,
            ["/usr/sbin/hostapd", "/run/ferritewrt/hostapd-phy1.conf"]
        );
        assert_eq!(
            h.condition_path_exists.as_deref().and_then(|p| p.to_str()),
            Some("/run/ferritewrt/hostapd-phy1.conf")
        );
        let d = specs.iter().find(|s| s.name == "dnsmasq").unwrap();
        assert!(d.exec.contains(&"--keep-in-foreground".to_owned()));
        assert!(
            d.exec
                .contains(&"--conf-file=/run/ferritewrt/dnsmasq.conf".to_owned())
        );
    }

    /// "Running" means the router can be managed: the boot waits until the API says that it
    /// listens (the pid file it writes then), not merely until it was started.
    #[test]
    fn the_boot_waits_until_the_management_api_listens() {
        let specs = build_services(&ctx());
        let checked: Vec<(&str, &HealthCheck)> = specs
            .iter()
            .filter_map(|s| s.health.as_ref().map(|h| (s.name.as_str(), h)))
            .collect();
        assert_eq!(
            checked,
            [(
                "owr-api",
                &HealthCheck::PidFile("/run/ferritewrt/api/owr-api.pid".into())
            )]
        );
    }

    /// `owr-api` is started together with `owr-apply boot` and waits for the LAN address
    /// that apply sets. Whatever ends it meanwhile, it must not be given up on (the 10th
    /// failure) while apply may still run.
    #[test]
    fn the_management_api_is_retried_for_as_long_as_apply_may_run() {
        use crate::service::FAILURE_LIMIT;

        let specs = build_services(&ctx());
        let api = specs.iter().find(|s| s.name == "owr-api").unwrap();
        let apply = specs.iter().find(|s| s.name == "owr-apply").unwrap();
        assert_eq!(api.depends_on, apply.depends_on, "started together");
        let pauses: Duration = (1..FAILURE_LIMIT).map(|n| api.backoff.delay(n)).sum();
        assert!(pauses >= APPLY_TIMEOUT, "{pauses:?}");
    }

    /// Every step the boot waits for has a time limit, and the boot is overdue only after
    /// all of them had their whole time and the API had its time to start listening.
    #[test]
    fn the_boot_deadline_leaves_room_for_every_step_with_a_time_limit() {
        use crate::boot::RUNNING_DEADLINE;
        use crate::service::HEALTH_START_GRACE;

        let specs = build_services(&ctx());
        let steps: Vec<&ServiceSpec> = specs.iter().filter(|s| s.oneshot).collect();
        let step_names: Vec<&str> = steps.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(step_names, ["kmodloader", "owr-apply"]);
        let longest: Duration = steps
            .iter()
            .map(|s| s.timeout.unwrap().saturating_add(s.stop_timeout))
            .sum();
        let needed = longest.saturating_add(HEALTH_START_GRACE);
        assert!(
            RUNNING_DEADLINE >= needed,
            "{RUNNING_DEADLINE:?} < {needed:?}"
        );
    }

    #[test]
    fn graph_is_valid() {
        assert!(Manager::new(build_services(&ctx())).is_ok());
        let mut c = ctx();
        c.ssh_enabled = true;
        assert!(Manager::new(build_services(&c)).is_ok());
        assert!(
            Manager::new(build_services(&ServiceContext {
                failsafe: true,
                ..ctx()
            }))
            .is_ok()
        );
    }

    #[test]
    fn dropbear_only_when_enabled() {
        assert!(!names(&build_services(&ctx())).contains(&"dropbear"));
        let mut c = ctx();
        c.ssh_enabled = true;
        let specs = build_services(&c);
        let d = specs.iter().find(|s| s.name == "dropbear").unwrap();
        assert_eq!(d.exec, ["/usr/sbin/dropbear", "-F", "-R"]);
        assert_eq!(d.restart, RestartPolicy::Always);
    }

    #[test]
    fn failsafe_and_missing_apply_give_rescue_shell_only() {
        for c in [
            ServiceContext {
                failsafe: true,
                ..ctx()
            },
            ServiceContext {
                apply_present: false,
                ..ctx()
            },
        ] {
            let specs = build_services(&c);
            assert_eq!(names(&specs), ["kmodloader", "rescue-shell"]);
            assert!(specs[1].console);
            assert_eq!(specs[1].restart, RestartPolicy::Always);
            assert_eq!(specs[1].exec, ["/bin/sh"]);
        }
    }

    #[test]
    fn api_is_reachable_when_apply_fails_or_times_out() {
        use crate::service::{Event, ExitStatus, State};
        use std::path::Path;
        use std::time::Instant;

        let t0 = Instant::now();
        let mut m = Manager::new(build_services(&ctx())).unwrap();
        let yes = |_: &Path| true;
        m.start_all();
        m.poll(t0, &yes);
        m.deliver("kmodloader", Event::Spawned { pid: 1 }, t0);
        m.on_exit(1, ExitStatus::Code(0), t0);
        let ds = m.poll(t0, &yes);
        let started = |ds: &[crate::manager::Directive], n: &str| {
            ds.iter()
                .any(|d| d.service == n && matches!(d.command, crate::service::Command::Spawn(_)))
        };
        assert!(started(&ds, "owr-apply"));
        assert!(started(&ds, "owr-api"), "api must not wait for owr-apply");
        assert!(!started(&ds, "dnsmasq"));
        // apply hangs: after its timeout it is terminated, then dependents proceed.
        m.deliver("owr-apply", Event::Spawned { pid: 2 }, t0);
        let at = t0 + APPLY_TIMEOUT;
        m.poll(at, &yes);
        assert!(matches!(
            m.get("owr-apply").unwrap().state(),
            State::Stopping { .. }
        ));
        m.on_exit(2, ExitStatus::Signal(15), at);
        let ds = m.poll(at, &yes);
        assert!(m.get("owr-apply").unwrap().is_ready());
        assert!(started(&ds, "dnsmasq"));
        assert_eq!(m.get("owr-apply").unwrap().status(at, 0).failures, 1);
    }

    #[test]
    fn console_programs_get_their_own_session_when_setsid_exists() {
        let exec = vec!["/bin/sh".to_owned()];
        // busybox installs setsid to /usr/bin (seen in the v0.3.1-rc.1 image).
        assert_eq!(
            console_argv(&exec, true),
            ["/usr/bin/setsid", "-c", "/bin/sh"]
        );
        assert_eq!(console_argv(&exec, false), ["/bin/sh"]);
        let two = vec!["/bin/sh".to_owned(), "-l".to_owned()];
        assert_eq!(console_argv(&two, true).len(), 4);
    }

    #[test]
    fn parses_services_toml_and_rejects_unknown_keys() {
        let specs = parse_services_toml(
            "[[service]]\nname = \"s\"\nexec = [\"/bin/sleep\", \"1\"]\nrestart = \"always\"\n",
        )
        .unwrap();
        assert_eq!(specs[0].restart, RestartPolicy::Always);
        assert!(
            !specs[0].optional,
            "the boot waits for a service unless told otherwise"
        );
        let optional = "[[service]]\nname = \"s\"\nexec = [\"/x\"]\noptional = true\n";
        assert!(parse_services_toml(optional).unwrap()[0].optional);
        assert!(
            parse_services_toml("[[service]]\nname = \"s\"\nexec = [\"/x\"]\nbogus = 1\n").is_err()
        );
        assert_eq!(parse_services_toml("").unwrap(), Vec::new());
    }
}
