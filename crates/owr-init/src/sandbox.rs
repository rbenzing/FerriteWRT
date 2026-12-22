//! Confinement profiles for the daemons that parse untrusted network input: dnsmasq, hostapd
//! and pppd (C), the network daemon `owr-netd` (DHCP replies from the WAN, router
//! solicitations from the LAN) and the management API `owr-api` (HTTPS from the LAN). Pure
//! data; the Linux launcher (`owr-init --sandbox <profile> -- argv`) enforces it and then
//! `exec`s the daemon, which inherits every restriction:
//!
//! * capability bounding set reduced to [`Profile::keep_caps`] (the daemon still starts as
//!   uid 0, but root without `SYS_ADMIN`, `SYS_MODULE`, `SYS_RAWIO`, `DAC_*`, ... cannot load
//!   modules, remount, read raw flash or bypass file permissions);
//! * `no_new_privs`;
//! * Landlock: the file system is read-only and limited to the system directories plus the
//!   files the profile names; `/etc/ferritewrt` (passwords, keys, the full config), the data
//!   partition and block devices are out of reach. The one exception is the management API,
//!   which reads the settings it shows and edits, and writes none of them (see below);
//! * Landlock again, for signals (Linux 6.12 and later): the daemon signals only processes
//!   inside its own sandbox, that is itself and what it starts. As root it could otherwise
//!   stop any process, or send init a signal that means reboot or power-off;
//! * seccomp: syscalls no network daemon needs (module loading, mounts, kexec, reboot,
//!   ptrace, bpf, `io_uring`, keyrings, ...) fail with `EPERM`.
//!
//! Paths a profile writes are created by the supervisor before the start, so the daemon never
//! needs the right to create files where it must not ([`Profile::prepare`]).
//!
//! A grant on a file belongs to that file, not to its name: when the file is replaced by
//! rename (`owr_common::atomic_write`), a running daemon has no access to the new one. A
//! file that is replaced while its reader runs is therefore granted through a directory
//! ([`Profile::read_dirs`]).
//!
//! # Who may change what
//!
//! Every confined daemon runs as root, and Landlock cannot keep one of them from connecting
//! to a socket. What a profile lets its daemon *read and write* is therefore what decides
//! who can change the router:
//!
//! * init serves a request on its control socket (restart, reboot, upgrade, the journal) only
//!   when it starts with the token init writes into the run directory at each boot
//!   (`crate::control`). The management API reads the run directory and so the token; no
//!   other profile covers that file, so no other confined daemon can ask init for anything
//!   there. The signals init acts on are kept from it by the signal scope;
//! * the settings and everything rendered from them belong to the applier
//!   (`owr-apply serve`, unconfined). No profile grants writing in `/etc/ferritewrt` or in
//!   the run directory itself, so no confined daemon can replace the settings, the board
//!   file or a daemon's config, drop `sandbox.off`, or bind a socket where init's or the
//!   applier's is;
//! * the management API owns four directories: its TLS files, the audit log, the hostapd
//!   client sockets, and its own corner of the run directory. The staged settings live in
//!   that corner, and the applier installs only what it reads there: being able to write
//!   that directory is what makes a change of the settings the API's;
//! * the network daemon owns the directory with the WAN leases, and the applier converges
//!   only with the leases it reads there.
//!
//! The profiles are written from the daemons' documented behaviour and our rendered configs,
//! not from a trace on the router. `/etc/ferritewrt/sandbox.off` turns them off (reboot or
//! restart the service), which is the way out if one turns out too tight.

use owr_common::paths::{
    API_DIR, AUDIT_DIR, CONFIG_DIR, DNS_DIR, HOSTAPD_CLI_DIR, LEASE_DIR, NETD_PLAN, PPP_RESOLV,
    PPPOE_CONF, RUN_DIR, TLS_DIR,
};

use crate::services::{API_SERVICE, NETD_SERVICE, PPPOE_SERVICE};

/// The launcher: `owr-init` itself.
pub const LAUNCHER: &str = "/sbin/owr-init";
/// Launcher flag: `owr-init --sandbox <profile> -- <argv>`.
pub const SANDBOX_FLAG: &str = "--sandbox";
/// File name in [`CONFIG_DIR`] that disables every profile.
pub const DISABLE_MARKER: &str = "sandbox.off";

/// `/etc/ferritewrt/sandbox.off`.
pub fn disable_marker() -> String {
    format!("{CONFIG_DIR}/{DISABLE_MARKER}")
}

/// Capabilities a profile may keep (everything else leaves the bounding set).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cap {
    NetAdmin,
    NetRaw,
    NetBindService,
    /// dnsmasq drops to its own user after binding its sockets.
    SetUid,
    SetGid,
}

/// Directories every profile may read and execute from (programs, libraries, the loader).
pub const EXEC_TREES: &[&str] = &["/bin", "/sbin", "/usr", "/lib"];
/// Trees every profile may read.
pub const READ_TREES: &[&str] = &["/proc", "/sys"];
/// Read: every entry of `/etc` except these (decided when the sandbox is applied).
pub const ETC: &str = "/etc";
pub const ETC_HIDDEN: &[&str] = &["ferritewrt"];
/// Device nodes every profile may read; only `/dev/null` is writable.
pub const DEV_READ: &[&str] = &["/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"];
pub const DEV_WRITE: &[&str] = &["/dev/null"];

/// What one confined service may do beyond the common rules above.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    pub name: String,
    pub keep_caps: Vec<Cap>,
    /// Files it reads (its rendered config). Only for files that are never replaced by
    /// rename while the service runs: the grant stays with the file that was there at the
    /// start. Anything that is replaced goes into [`Profile::read_dirs`].
    pub read_files: Vec<String>,
    /// Directories it reads, with whatever is in them now or later; created before the
    /// start.
    pub read_dirs: Vec<String>,
    /// Existing files it rewrites (leases, pid file); created empty before the start.
    pub write_files: Vec<String>,
    /// Trees in which it may write existing files but create nothing (`/proc/sys/net`).
    pub write_trees: Vec<String>,
    /// Directories it owns: create, remove and use files, sockets and directories in them
    /// (hostapd's control sockets); created before the start.
    pub own_dirs: Vec<String>,
    /// Device nodes it reads and writes besides `/dev/null`.
    pub devices: Vec<String>,
}

impl Profile {
    /// Files and directories the supervisor creates before starting the service (the
    /// directories it only reads are created too, see [`Profile::read_dirs`]).
    pub fn prepare(&self) -> (Vec<&str>, Vec<&str>) {
        (
            self.write_files.iter().map(String::as_str).collect(),
            self.own_dirs.iter().map(String::as_str).collect(),
        )
    }
}

/// Where the settings and the run-time state are. The router has one answer
/// ([`Roots::default`]); a test that enforces a profile has another, in a directory of its
/// own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Roots {
    /// [`CONFIG_DIR`] on the router.
    pub config_dir: String,
    /// [`RUN_DIR`] on the router.
    pub run_dir: String,
}

impl Default for Roots {
    fn default() -> Self {
        Self {
            config_dir: CONFIG_DIR.to_owned(),
            run_dir: RUN_DIR.to_owned(),
        }
    }
}

impl Roots {
    /// `name` inside the run directory.
    pub fn run(&self, name: &str) -> String {
        format!("{}/{name}", self.run_dir)
    }

    /// A path of the settings directory (`path` as on the router, like [`TLS_DIR`]) below
    /// this root.
    pub fn config(&self, path: &str) -> String {
        let rest = path.strip_prefix(CONFIG_DIR).unwrap_or(path);
        format!("{}{rest}", self.config_dir)
    }
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

/// The profile for a service name on the router, `None` if the service runs unconfined.
pub fn profile_for(service: &str) -> Option<Profile> {
    profile_in(service, &Roots::default())
}

/// [`profile_for`] with the settings and the run directory at `roots`.
pub fn profile_in(service: &str, roots: &Roots) -> Option<Profile> {
    let run = |name: &str| roots.run(name);
    let none = Vec::new;
    match service {
        "dnsmasq" => {
            return Some(Profile {
                name: service.to_owned(),
                keep_caps: vec![
                    Cap::NetBindService,
                    Cap::NetAdmin,
                    Cap::NetRaw,
                    Cap::SetUid,
                    Cap::SetGid,
                ],
                // resolv.conf.ppp: the ISP's DNS servers on a PPPoE WAN (owr-apply creates
                // it before dnsmasq starts, so the rule has a file to attach to; pppd
                // overwrites it in place). The list of any other WAN is replaced by rename,
                // hence its directory.
                read_files: vec![run("dnsmasq.conf"), run(PPP_RESOLV)],
                read_dirs: vec![run(DNS_DIR)],
                write_files: vec![run("dhcp.leases"), run("dnsmasq.pid")],
                write_trees: none(),
                own_dirs: none(),
                devices: none(),
            });
        }
        // pppd speaks LCP, PAP/CHAP and IPCP with the ISP, so it is confined like the
        // other C daemons. It reads its options and /etc/ppp, drives /dev/ppp through
        // ioctls, sets its address and default route (NET_ADMIN) and opens the PPPoE
        // socket (NET_RAW); the only file it writes is the ISP's DNS list.
        PPPOE_SERVICE => {
            return Some(Profile {
                name: service.to_owned(),
                keep_caps: vec![Cap::NetAdmin, Cap::NetRaw],
                read_files: vec![run(PPPOE_CONF)],
                read_dirs: none(),
                write_files: vec![run(PPP_RESOLV)],
                write_trees: none(),
                own_dirs: none(),
                devices: strings(&["/dev/ppp"]),
            });
        }
        // The network daemon parses what the ISP's DHCP servers and the LAN's hosts send.
        // It needs its sockets (raw ICMPv6, UDP on ports 68 and 546 bound to a device) and
        // nothing of the system: no NET_ADMIN, since the applier sets addresses and routes
        // from the leases it finds in the daemon's directory, and no settings, since its
        // plan is a file the applier renders. The plan is read once at the start and the
        // daemon is restarted when it changes, so a grant on the file is enough.
        NETD_SERVICE => {
            return Some(Profile {
                name: service.to_owned(),
                keep_caps: vec![Cap::NetRaw, Cap::NetBindService],
                read_files: vec![run(NETD_PLAN)],
                read_dirs: none(),
                write_files: none(),
                write_trees: none(),
                own_dirs: vec![run(LEASE_DIR)],
                devices: none(),
            });
        }
        // The management API serves HTTPS on the LAN. Of root's powers it keeps the right
        // to listen on port 443. It reads the settings and the run directory (both through
        // their directories: the files in them are replaced by rename while it runs) and
        // writes in four directories of its own; what it wants changed it stages there and
        // asks the applier for. See "Who may change what" in the module documentation.
        API_SERVICE => {
            return Some(Profile {
                name: service.to_owned(),
                keep_caps: vec![Cap::NetBindService],
                read_files: none(),
                read_dirs: vec![roots.config_dir.clone(), roots.run_dir.clone()],
                write_files: none(),
                write_trees: none(),
                own_dirs: vec![
                    roots.config(TLS_DIR),
                    roots.config(AUDIT_DIR),
                    run(API_DIR),
                    run(HOSTAPD_CLI_DIR),
                ],
                devices: none(),
            });
        }
        _ => {}
    }
    let phy = service.strip_prefix("hostapd-phy")?;
    if phy.is_empty() || !phy.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(Profile {
        name: service.to_owned(),
        keep_caps: vec![Cap::NetAdmin, Cap::NetRaw],
        read_files: vec![run(&format!("hostapd-phy{phy}.conf"))],
        read_dirs: none(),
        write_files: none(),
        write_trees: strings(&["/proc/sys/net"]),
        own_dirs: vec![run("hostapd")],
        devices: strings(&["/dev/rfkill"]),
    })
}

/// The argv that starts `exec` under `profile` through the launcher.
pub fn launcher_argv(profile: &str, exec: &[String]) -> Vec<String> {
    let mut argv = vec![
        LAUNCHER.to_owned(),
        SANDBOX_FLAG.to_owned(),
        profile.to_owned(),
        "--".to_owned(),
    ];
    argv.extend(exec.iter().cloned());
    argv
}

#[cfg(test)]
mod tests {
    use owr_common::paths::RESOLV_AUTO;

    use super::*;

    fn run(name: &str) -> String {
        Roots::default().run(name)
    }

    /// One service of every profile there is.
    const CONFINED: [&str; 5] = [
        "dnsmasq",
        PPPOE_SERVICE,
        "hostapd-phy0",
        NETD_SERVICE,
        API_SERVICE,
    ];

    /// Everything the profile lets its service write (and create, for the directories).
    fn writable(p: &Profile) -> Vec<&String> {
        p.write_files
            .iter()
            .chain(&p.write_trees)
            .chain(&p.own_dirs)
            .chain(&p.devices)
            .collect()
    }

    /// Whether `path` is `dir` or below it.
    fn within(path: &str, dir: &str) -> bool {
        path == dir || path.starts_with(&format!("{dir}/"))
    }

    #[test]
    fn confined_services_and_their_files() {
        let d = profile_for("dnsmasq").unwrap();
        assert!(
            d.keep_caps.contains(&Cap::SetUid),
            "dnsmasq drops to its own user"
        );
        assert_eq!(
            d.prepare().0,
            ["/run/ferritewrt/dhcp.leases", "/run/ferritewrt/dnsmasq.pid"]
        );
        let h = profile_for("hostapd-phy1").unwrap();
        assert_eq!(h.read_files, ["/run/ferritewrt/hostapd-phy1.conf"]);
        assert_eq!(h.own_dirs, ["/run/ferritewrt/hostapd"]);
        assert!(!h.keep_caps.contains(&Cap::NetBindService));
        for confined in CONFINED {
            assert!(profile_for(confined).is_some(), "{confined}");
        }
        // The applier and the boot's apply change the system and are not confined.
        for unconfined in [
            "owr-apply",
            "owr-applyd",
            "kmodloader",
            "hostapd-phy",
            "hostapd-phyx",
        ] {
            assert_eq!(profile_for(unconfined), None, "{unconfined}");
        }
    }

    #[test]
    fn only_the_management_api_reaches_the_settings_directory() {
        for name in CONFINED {
            let p = profile_for(name).unwrap();
            let paths = p
                .read_files
                .iter()
                .chain(&p.read_dirs)
                .chain(&p.write_files)
                .chain(&p.write_trees)
                .chain(&p.own_dirs)
                .chain(&p.devices);
            for path in paths {
                assert!(!path.starts_with("/overlay"), "{name}: {path}");
                if name != API_SERVICE {
                    assert!(!path.starts_with(CONFIG_DIR), "{name}: {path}");
                }
            }
        }
        assert_eq!(ETC_HIDDEN, ["ferritewrt"]);
    }

    /// No confined daemon can write the settings directory or the run directory themselves:
    /// that is where the settings, the board file, `sandbox.off`, the rendered daemon
    /// configs and the control sockets are. What a profile owns is strictly below them.
    #[test]
    fn nobody_confined_can_create_or_replace_a_file_of_the_applier() {
        use owr_common::paths::{APPLY_SOCK, BOARD_FILE, CONFIG_FILE, INIT_SOCK, INIT_TOKEN};

        let protected = [
            CONFIG_FILE.to_owned(),
            BOARD_FILE.to_owned(),
            disable_marker(),
            crate::services::ssh_enabled_marker(),
            run(INIT_SOCK),
            run(INIT_TOKEN),
            run(APPLY_SOCK),
            run(NETD_PLAN),
            run("dnsmasq.conf"),
            run("hostapd-phy0.conf"),
            run(PPPOE_CONF),
            run(RESOLV_AUTO),
        ];
        for name in CONFINED {
            let p = profile_for(name).unwrap();
            for dir in p.own_dirs.iter().chain(&p.write_trees) {
                for file in &protected {
                    assert!(!within(file, dir), "{name} owns {dir}, which holds {file}");
                }
                assert!(dir != CONFIG_DIR && dir != RUN_DIR, "{name}: {dir}");
            }
            for file in &p.write_files {
                // pppd writes the ISP's DNS list; nothing else is anybody's to rewrite.
                let allowed = [run("dhcp.leases"), run("dnsmasq.pid"), run(PPP_RESOLV)];
                assert!(allowed.contains(file), "{name}: {file}");
            }
        }
    }

    /// init does what a request on its control socket asks only when the request starts with
    /// the token, so whoever can read the token file can reboot, restart and upgrade. Of the
    /// confined daemons that is the management API and nobody else: not through a grant of
    /// its own, and not through what every profile may read.
    #[test]
    fn of_the_confined_daemons_only_the_management_api_can_read_inits_token() {
        use owr_common::paths::INIT_TOKEN;

        let token = run(INIT_TOKEN);
        let readers: Vec<&str> = CONFINED
            .into_iter()
            .filter(|name| {
                let p = profile_for(name).unwrap();
                p.read_files
                    .iter()
                    .chain(&p.read_dirs)
                    .chain(writable(&p))
                    .any(|granted| within(&token, granted))
            })
            .collect();
        assert_eq!(readers, [API_SERVICE]);
        let common = EXEC_TREES
            .iter()
            .chain(READ_TREES)
            .chain(DEV_READ)
            .chain(DEV_WRITE)
            .chain([&ETC]);
        for tree in common {
            assert!(!within(&token, tree), "{tree} holds {token}");
        }
    }

    /// The management API keeps one of root's powers, reads the settings it serves, and
    /// writes only in its own directories.
    #[test]
    fn the_management_api_binds_its_port_and_writes_only_its_own_directories() {
        use owr_common::paths::{API_PID, AUDIT_LOG, STAGED_CONFIG, TLS_KEY_FILE, UPLOAD_DIR};

        let p = profile_for(API_SERVICE).unwrap();
        assert_eq!(p.keep_caps, [Cap::NetBindService]);
        assert_eq!(p.read_dirs, [CONFIG_DIR, RUN_DIR]);
        assert!(p.read_files.is_empty(), "read through the directories");
        assert!(p.write_files.is_empty() && p.write_trees.is_empty() && p.devices.is_empty());
        assert_eq!(
            p.own_dirs,
            [
                "/etc/ferritewrt/tls",
                "/etc/ferritewrt/audit",
                "/run/ferritewrt/api",
                "/run/ferritewrt/hostapd-cli",
            ]
        );
        // Everything the API writes is in one of them.
        for written in [
            format!("{TLS_DIR}/{TLS_KEY_FILE}"),
            AUDIT_LOG.to_owned(),
            run(API_PID),
            run(STAGED_CONFIG),
            run(UPLOAD_DIR),
        ] {
            assert!(
                p.own_dirs.iter().any(|dir| within(&written, dir)),
                "{written}"
            );
        }
    }

    /// The network daemon keeps its sockets and nothing of the system: it cannot set an
    /// address or a route, and it reads none of the settings.
    #[test]
    fn the_network_daemon_has_its_sockets_its_plan_and_its_leases() {
        let p = profile_for(NETD_SERVICE).unwrap();
        assert_eq!(p.keep_caps, [Cap::NetRaw, Cap::NetBindService]);
        assert!(!p.keep_caps.contains(&Cap::NetAdmin));
        assert_eq!(p.read_files, ["/run/ferritewrt/netd.json"]);
        assert_eq!(p.read_dirs, Vec::<String>::new());
        assert_eq!(writable(&p), ["/run/ferritewrt/netd"]);
    }

    /// The applier installs what it reads in the staging directory and converges with the
    /// leases it reads in the lease directory. Being able to write there is the only
    /// authorization there is, so exactly one profile has it for each.
    #[test]
    fn staging_and_leases_are_writable_by_one_profile_each() {
        use owr_common::paths::STAGED_CONFIG;

        let writers = |path: &str| -> Vec<&str> {
            CONFINED
                .into_iter()
                .filter(|name| {
                    let p = profile_for(name).unwrap();
                    writable(&p).iter().any(|w| within(path, w))
                })
                .collect()
        };
        assert_eq!(writers(&run(STAGED_CONFIG)), [API_SERVICE]);
        assert_eq!(writers(&run(LEASE_DIR)), [NETD_SERVICE]);
        assert_eq!(
            writers(&format!("{}/lease-eth1.json", run(LEASE_DIR))),
            [NETD_SERVICE]
        );
    }

    /// A test enforces a profile in a directory of its own: same shape, other roots.
    #[test]
    fn a_profile_follows_its_roots() {
        let roots = Roots {
            config_dir: "/tmp/x/etc".to_owned(),
            run_dir: "/tmp/x/run".to_owned(),
        };
        let p = profile_in(API_SERVICE, &roots).unwrap();
        assert_eq!(p.read_dirs, ["/tmp/x/etc", "/tmp/x/run"]);
        assert_eq!(
            p.own_dirs,
            [
                "/tmp/x/etc/tls",
                "/tmp/x/etc/audit",
                "/tmp/x/run/api",
                "/tmp/x/run/hostapd-cli"
            ]
        );
        for path in [TLS_DIR, AUDIT_DIR] {
            assert!(within(path, CONFIG_DIR) && path != CONFIG_DIR, "{path}");
        }
        assert_eq!(
            profile_in(NETD_SERVICE, &roots).unwrap().own_dirs,
            ["/tmp/x/run/netd"]
        );
        assert_eq!(
            profile_in("dnsmasq", &Roots::default()),
            profile_for("dnsmasq")
        );
    }

    /// owr-apply replaces the DNS server list by rename each time a lease brings new
    /// servers, and dnsmasq reads it again while it runs. A grant on the file would stay
    /// with the file dnsmasq started with, so the grant is on the directory.
    #[test]
    fn the_dns_server_list_is_granted_through_its_directory() {
        let d = profile_for("dnsmasq").unwrap();
        let list = run(RESOLV_AUTO);
        assert!(!d.read_files.contains(&list), "{:?}", d.read_files);
        assert_eq!(d.read_dirs, [run(DNS_DIR)]);
        assert!(list.starts_with(&format!("{}/", run(DNS_DIR))), "{list}");
    }

    #[test]
    fn launcher_argv_wraps_the_command() {
        let exec = vec!["/usr/sbin/dnsmasq".to_owned()];
        assert_eq!(
            launcher_argv("dnsmasq", &exec),
            [
                "/sbin/owr-init",
                "--sandbox",
                "dnsmasq",
                "--",
                "/usr/sbin/dnsmasq"
            ]
        );
    }
}
