//! `owr-init --sandbox <profile> -- <argv>`: confine this process with a
//! [`crate::sandbox`] profile, then `exec` the daemon, which inherits every restriction.
//!
//! Fails closed: if any step cannot be applied the daemon is not started (exit 126) and the
//! reason goes to the service's journal. The one exception is a kernel without Landlock,
//! which is reported and tolerated (the reference kernel has it; development hosts may not).

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use landlock::{
    ABI, Access, AccessFs, BitFlags, LandlockStatus, PathBeneath, PathFd, Ruleset, RulesetAttr,
    RulesetCreatedAttr, RulesetStatus, Scope,
};
use rustix::io::Errno;
use rustix::thread::{
    CapabilitySet, clear_ambient_capability_set, remove_capability_from_bounding_set,
    set_no_new_privs,
};
use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, TargetArch, apply_filter};

use super::console_log;
use crate::sandbox::{
    Cap, DEV_READ, DEV_WRITE, ETC, ETC_HIDDEN, EXEC_TREES, Profile, READ_TREES, profile_for,
};

/// Landlock ABI whose rights are handled (Linux 6.10+; older kernels get best effort).
const LANDLOCK_ABI: ABI = ABI::V5;
/// Landlock ABI from which signals can be kept inside the sandbox (Linux 6.12+).
const SIGNAL_SCOPE_ABI: ABI = ABI::V6;

/// What Landlock enforces on this kernel after [`landlock`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Enforced {
    /// The file system rules. `false` on a kernel without Landlock.
    files: bool,
    /// Signals reach only processes inside the same sandbox. `false` before Linux 6.12.
    signals: bool,
}

/// `libc` lacks this number for aarch64 musl; 294 is its asm-generic number, which aarch64 uses.
#[cfg(target_arch = "aarch64")]
const SYS_KEXEC_FILE_LOAD: libc::c_long = 294;
#[cfg(not(target_arch = "aarch64"))]
const SYS_KEXEC_FILE_LOAD: libc::c_long = libc::SYS_kexec_file_load;

/// Syscalls no confined daemon may make; they fail with `EPERM`. A deny list rather than an
/// allow list: an allow list for three C daemons nobody has traced on the router would break
/// them in ways that only show on hardware.
const DENIED_SYSCALLS: &[(&str, libc::c_long)] = &[
    // kernel modules, kexec, reboot, swap, accounting
    ("init_module", libc::SYS_init_module),
    ("finit_module", libc::SYS_finit_module),
    ("delete_module", libc::SYS_delete_module),
    ("kexec_load", libc::SYS_kexec_load),
    ("kexec_file_load", SYS_KEXEC_FILE_LOAD),
    ("reboot", libc::SYS_reboot),
    ("swapon", libc::SYS_swapon),
    ("swapoff", libc::SYS_swapoff),
    ("acct", libc::SYS_acct),
    // mounts and namespaces
    ("mount", libc::SYS_mount),
    ("umount2", libc::SYS_umount2),
    ("pivot_root", libc::SYS_pivot_root),
    ("chroot", libc::SYS_chroot),
    ("fsopen", libc::SYS_fsopen),
    ("fsconfig", libc::SYS_fsconfig),
    ("fsmount", libc::SYS_fsmount),
    ("fspick", libc::SYS_fspick),
    ("move_mount", libc::SYS_move_mount),
    ("open_tree", libc::SYS_open_tree),
    ("mount_setattr", libc::SYS_mount_setattr),
    ("unshare", libc::SYS_unshare),
    ("setns", libc::SYS_setns),
    // other processes, kernel attack surface
    ("ptrace", libc::SYS_ptrace),
    ("process_vm_readv", libc::SYS_process_vm_readv),
    ("process_vm_writev", libc::SYS_process_vm_writev),
    ("kcmp", libc::SYS_kcmp),
    ("bpf", libc::SYS_bpf),
    ("perf_event_open", libc::SYS_perf_event_open),
    ("userfaultfd", libc::SYS_userfaultfd),
    ("io_uring_setup", libc::SYS_io_uring_setup),
    ("io_uring_enter", libc::SYS_io_uring_enter),
    ("io_uring_register", libc::SYS_io_uring_register),
    ("keyctl", libc::SYS_keyctl),
    ("add_key", libc::SYS_add_key),
    ("request_key", libc::SYS_request_key),
    ("open_by_handle_at", libc::SYS_open_by_handle_at),
    ("name_to_handle_at", libc::SYS_name_to_handle_at),
    ("quotactl", libc::SYS_quotactl),
    ("syslog", libc::SYS_syslog),
    ("vhangup", libc::SYS_vhangup),
    // clock and identity
    ("settimeofday", libc::SYS_settimeofday),
    ("clock_settime", libc::SYS_clock_settime),
    ("clock_adjtime", libc::SYS_clock_adjtime),
    ("adjtimex", libc::SYS_adjtimex),
    ("sethostname", libc::SYS_sethostname),
    ("setdomainname", libc::SYS_setdomainname),
];

/// Entry point of the launcher. Only returns on failure.
pub(super) fn run(profile: &str, argv: &[String]) -> ExitCode {
    let Some(p) = profile_for(profile) else {
        console_log(format_args!("sandbox: unknown profile {profile:?}"));
        return ExitCode::from(2);
    };
    if let Err(e) = confine(&p) {
        console_log(format_args!(
            "sandbox {profile}: {e}; not starting (create /etc/ferritewrt/sandbox.off to run \
             unconfined)"
        ));
        return ExitCode::from(126);
    }
    let Some((program, rest)) = argv.split_first() else {
        return ExitCode::from(2);
    };
    let err = Command::new(program).args(rest).exec();
    console_log(format_args!("sandbox {profile}: exec {program}: {err}"));
    ExitCode::from(127)
}

/// Apply every restriction of `p` to this process, strongest last (seccomp also blocks
/// syscalls the earlier steps no longer need).
pub(super) fn confine(p: &Profile) -> Result<(), String> {
    drop_capabilities(&p.keep_caps)?;
    set_no_new_privs(true).map_err(|e| format!("no_new_privs: {e}"))?;
    landlock(p)?;
    seccomp()
}

/// Restrict what the calling thread, and every thread and process it starts from now on,
/// can reach in the file system to what `p` allows: what the supervisor creates for `p`
/// before a start (its files and directories), then the Landlock part of [`confine`], with
/// the capabilities and the syscall filter left alone. Needs no root. `false` when this
/// kernel has no Landlock and nothing was restricted.
///
/// This is how a test runs a daemon's own code against its profile (with
/// `crate::sandbox::profile_in` and roots in a temporary directory); it cannot be undone.
pub fn restrict_files(p: &Profile) -> Result<bool, String> {
    super::spawn::prepare(p).map_err(|e| format!("preparing {}: {e}", p.name))?;
    set_no_new_privs(true).map_err(|e| format!("no_new_privs: {e}"))?;
    landlock(p).map(|enforced| enforced.files)
}

fn capability(c: Cap) -> CapabilitySet {
    match c {
        Cap::NetAdmin => CapabilitySet::NET_ADMIN,
        Cap::NetRaw => CapabilitySet::NET_RAW,
        Cap::NetBindService => CapabilitySet::NET_BIND_SERVICE,
        Cap::SetUid => CapabilitySet::SETUID,
        Cap::SetGid => CapabilitySet::SETGID,
    }
}

/// Remove everything but `keep` from the bounding set: after `exec` even uid 0 holds no
/// other capability. Clears the ambient set too.
fn drop_capabilities(keep: &[Cap]) -> Result<(), String> {
    let keep = keep
        .iter()
        .fold(CapabilitySet::empty(), |acc, c| acc | capability(*c));
    for cap in CapabilitySet::all().iter() {
        if keep.contains(cap) {
            continue;
        }
        match remove_capability_from_bounding_set(cap) {
            // EINVAL: a capability this kernel does not know.
            Ok(()) | Err(Errno::INVAL) => {}
            Err(e) => return Err(format!("dropping {cap:?} from the bounding set: {e}")),
        }
    }
    match clear_ambient_capability_set() {
        Ok(()) | Err(Errno::INVAL) => Ok(()),
        Err(e) => Err(format!("clearing ambient capabilities: {e}")),
    }
}

/// Paths and the access each gets. Missing paths are left out (and reported when the
/// profile names them).
fn landlock_rules(p: &Profile) -> Vec<(PathBuf, BitFlags<AccessFs>)> {
    let abi = LANDLOCK_ABI;
    let read_exec = AccessFs::from_read(abi);
    let read = AccessFs::ReadFile | AccessFs::ReadDir;
    let file_rw = AccessFs::ReadFile | AccessFs::WriteFile | AccessFs::Truncate;
    // A device a profile names is used through ioctls too (pppd and /dev/ppp); every
    // other device stays without them (`IoctlDev` is a handled right from ABI 5).
    let device = file_rw | AccessFs::IoctlDev;
    let tree_write = read | AccessFs::WriteFile | AccessFs::Truncate;
    let own = read
        | AccessFs::WriteFile
        | AccessFs::Truncate
        | AccessFs::MakeReg
        | AccessFs::MakeSock
        | AccessFs::MakeDir
        | AccessFs::RemoveFile
        | AccessFs::RemoveDir;

    let read_only = BitFlags::from(AccessFs::ReadFile);
    let owned = |paths: &[String]| -> Vec<String> { paths.to_vec() };
    let fixed = |paths: &[&str]| -> Vec<String> { paths.iter().map(|s| (*s).to_owned()).collect() };
    let groups = [
        (fixed(EXEC_TREES), read_exec),
        (fixed(READ_TREES), read),
        (fixed(DEV_READ), read_only),
        (fixed(DEV_WRITE), file_rw),
        (owned(&p.read_files), read_only),
        (owned(&p.read_dirs), read),
        (owned(&p.write_files), file_rw),
        (owned(&p.write_trees), tree_write),
        (owned(&p.own_dirs), own),
        (owned(&p.devices), device),
    ];
    let mut rules: Vec<(PathBuf, BitFlags<AccessFs>)> = groups
        .into_iter()
        .flat_map(|(paths, access)| paths.into_iter().map(move |p| (PathBuf::from(p), access)))
        .collect();
    // /etc entry by entry, so the settings directory stays out of reach.
    if let Ok(entries) = fs::read_dir(ETC) {
        for entry in entries.filter_map(Result::ok) {
            if ETC_HIDDEN.iter().any(|h| entry.file_name() == **h) {
                continue;
            }
            rules.push((entry.path(), read));
        }
    }
    rules
}

/// Restrict the calling thread: the file system to the rules of `p`, and signals to the
/// processes inside this sandbox (the daemon and what it starts). Every confined daemon runs
/// as root, and root may signal any process: without the scope a daemon could stop another
/// one, or send init the signal that means reboot or power-off.
fn landlock(p: &Profile) -> Result<Enforced, String> {
    let err = |what: &str, e: &dyn std::fmt::Display| format!("landlock {what}: {e}");
    let mut ruleset = Ruleset::default()
        .handle_access(AccessFs::from_all(LANDLOCK_ABI))
        .map_err(|e| err("ruleset", &e))?
        .scope(Scope::Signal)
        .map_err(|e| err("signal scope", &e))?
        .create()
        .map_err(|e| err("create", &e))?;
    let named = |path: &Path| {
        let s = path.to_string_lossy();
        p.read_files
            .iter()
            .chain(&p.read_dirs)
            .chain(&p.write_files)
            .chain(&p.write_trees)
            .chain(&p.own_dirs)
            .chain(&p.devices)
            .any(|n| *n == s)
    };
    for (path, access) in landlock_rules(p) {
        let Ok(md) = fs::metadata(&path) else {
            if named(&path) {
                console_log(format_args!(
                    "sandbox {}: {} missing, no access to it",
                    p.name,
                    path.display()
                ));
            }
            continue;
        };
        // Directory-only rights are invalid on a file.
        let access = if md.is_dir() {
            access
        } else {
            access & AccessFs::from_file(LANDLOCK_ABI)
        };
        let fd = PathFd::new(&path).map_err(|e| err(&path.display().to_string(), &e))?;
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, access))
            .map_err(|e| err(&path.display().to_string(), &e))?;
    }
    let status = ruleset.restrict_self().map_err(|e| err("restrict", &e))?;
    if status.ruleset == RulesetStatus::NotEnforced {
        console_log(format_args!(
            "sandbox {}: this kernel has no Landlock; file system access is not restricted",
            p.name
        ));
        return Ok(Enforced {
            files: false,
            signals: false,
        });
    }
    let signals = matches!(
        status.landlock,
        LandlockStatus::Available { effective_abi, .. } if effective_abi >= SIGNAL_SCOPE_ABI
    );
    if !signals {
        console_log(format_args!(
            "sandbox {}: this kernel's Landlock does not scope signals (Linux 6.12 does); the \
             service can signal any process, init included",
            p.name
        ));
    }
    Ok(Enforced {
        files: true,
        signals,
    })
}

fn seccomp() -> Result<(), String> {
    let arch = TargetArch::try_from(std::env::consts::ARCH)
        .map_err(|e| format!("seccomp: unsupported architecture: {e}"))?;
    let rules: BTreeMap<i64, Vec<seccompiler::SeccompRule>> = DENIED_SYSCALLS
        .iter()
        .map(|&(_, nr)| (nr, Vec::new()))
        .collect();
    let eperm = u32::try_from(libc::EPERM).unwrap_or(1);
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(eperm),
        arch,
    )
    .map_err(|e| format!("seccomp filter: {e}"))?;
    let program: BpfProgram = filter
        .try_into()
        .map_err(|e: seccompiler::BackendError| format!("seccomp compile: {e}"))?;
    apply_filter(&program).map_err(|e| format!("seccomp install: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_list_has_no_duplicates() {
        let mut nrs: Vec<_> = DENIED_SYSCALLS.iter().map(|&(_, nr)| nr).collect();
        nrs.sort_unstable();
        nrs.dedup();
        assert_eq!(nrs.len(), DENIED_SYSCALLS.len());
    }

    #[test]
    fn settings_directory_gets_no_rule() {
        let p = profile_for("dnsmasq").unwrap();
        let rules = landlock_rules(&p);
        assert!(
            rules
                .iter()
                .all(|(path, _)| !path.starts_with("/etc/ferritewrt")),
            "{rules:?}"
        );
        assert!(rules.iter().any(|(path, _)| path == Path::new("/usr")));
    }

    /// With this set, a kernel without Landlock fails the tests that need it (CI sets it, so
    /// a passing run there is a run in which Landlock was enforced).
    const REQUIRE_LANDLOCK_ENV: &str = "OWR_REQUIRE_LANDLOCK";

    fn replace(path: &Path, content: &str) {
        owr_common::atomic_write(path, content.as_bytes(), 0o644).unwrap();
    }

    fn denied(read: &std::io::Result<String>) -> bool {
        matches!(read, Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied)
    }

    /// Why the DNS server list is granted through its directory: a grant on a file stays
    /// with that file. After `atomic_write` put a new file in its place, a confined reader is
    /// refused the new one, while a file in a granted directory stays readable.
    ///
    /// Landlock confines the calling thread, so only the reader thread is restricted and the
    /// test thread keeps the right to replace the files. Needs no root.
    #[test]
    fn a_replaced_file_is_reachable_through_its_directory_only() {
        let root = tempfile::tempdir().unwrap();
        let by_dir = root.path().join("dir/list");
        let by_file = root.path().join("file/list");
        let outside = root.path().join("outside");
        for file in [&by_dir, &by_file] {
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            replace(file, "old");
        }
        fs::write(&outside, "x").unwrap();
        let text = |p: &Path| p.to_string_lossy().into_owned();
        let profile = Profile {
            name: "replace-probe".to_owned(),
            keep_caps: Vec::new(),
            read_files: vec![text(&by_file)],
            read_dirs: vec![text(by_dir.parent().unwrap())],
            write_files: Vec::new(),
            write_trees: Vec::new(),
            own_dirs: Vec::new(),
            devices: Vec::new(),
        };

        let (confined_tx, confined_rx) = std::sync::mpsc::channel();
        let (replaced_tx, replaced_rx) = std::sync::mpsc::channel::<()>();
        let reader = std::thread::spawn({
            let (by_dir, by_file, outside) = (by_dir.clone(), by_file.clone(), outside.clone());
            move || {
                set_no_new_privs(true).unwrap();
                landlock(&profile).unwrap();
                let before = (fs::read_to_string(&by_dir), fs::read_to_string(&by_file));
                confined_tx.send(before).unwrap();
                replaced_rx.recv().unwrap();
                (
                    fs::read_to_string(&by_dir),
                    fs::read_to_string(&by_file),
                    fs::read_to_string(&outside),
                )
            }
        });
        let before = confined_rx.recv().unwrap();
        replace(&by_dir, "new");
        replace(&by_file, "new");
        replaced_tx.send(()).unwrap();
        let (dir_after, file_after, outside_after) = reader.join().unwrap();

        if outside_after.is_ok() {
            // A kernel without Landlock restricts nothing; there is nothing to show.
            assert!(
                std::env::var_os(REQUIRE_LANDLOCK_ENV).is_none(),
                "Landlock is not enforced on this kernel"
            );
            return;
        }
        assert!(denied(&outside_after), "{outside_after:?}");
        assert_eq!(before.0.unwrap(), "old", "granted through the directory");
        assert_eq!(before.1.unwrap(), "old", "granted as a file");
        assert_eq!(
            dir_after.unwrap(),
            "new",
            "the directory grant covers the new file"
        );
        assert!(
            denied(&file_after),
            "the file grant stayed with the replaced file: {file_after:?}"
        );
    }

    /// A confined daemon is root, and root may signal every process: init, for which four
    /// signals mean reboot or power-off, and every other daemon. The signal scope keeps a
    /// daemon's signals inside its own sandbox, where the processes it starts itself are.
    ///
    /// Signal 0 asks the kernel whether a signal would be allowed and sends none. Landlock
    /// confines the calling thread, so only the thread that asks is restricted. Needs no
    /// root.
    #[test]
    fn a_confined_process_can_signal_what_it_started_and_nothing_else() {
        use rustix::process::{Pid, test_kill_process};

        let sleeper = || Command::new("/bin/sleep").arg("60").spawn().unwrap();
        let allowed = |child: &std::process::Child| {
            test_kill_process(Pid::from_child(child)).map_err(Errno::kind)
        };
        let profile = Profile {
            name: "signal-probe".to_owned(),
            keep_caps: Vec::new(),
            read_files: Vec::new(),
            read_dirs: Vec::new(),
            write_files: Vec::new(),
            write_trees: Vec::new(),
            own_dirs: Vec::new(),
            devices: Vec::new(),
        };

        let mut outside = sleeper();
        assert_eq!(allowed(&outside), Ok(()), "unconfined, as root may");
        let (enforced, to_outside, to_own) = std::thread::scope(|s| {
            s.spawn(|| {
                set_no_new_privs(true).unwrap();
                let enforced = landlock(&profile).unwrap();
                let to_outside = allowed(&outside);
                // Started from inside the sandbox, like a helper of dnsmasq or pppd.
                let mut own = sleeper();
                let to_own = allowed(&own);
                own.kill().unwrap();
                own.wait().unwrap();
                (enforced, to_outside, to_own)
            })
            .join()
            .unwrap()
        });
        outside.kill().unwrap();
        outside.wait().unwrap();

        if !enforced.signals {
            // Before Linux 6.12 nothing keeps the signal in; there is nothing to show.
            assert!(
                std::env::var_os(REQUIRE_LANDLOCK_ENV).is_none(),
                "this kernel's Landlock does not scope signals: {enforced:?}"
            );
            assert_eq!(to_outside, Ok(()));
            return;
        }
        assert_eq!(
            to_outside,
            Err(std::io::ErrorKind::PermissionDenied),
            "a process outside the sandbox"
        );
        assert_eq!(to_own, Ok(()), "a process the sandbox started");
    }

    /// Set in the child run of [`confined_process_is_restricted`].
    const PROBE_ENV: &str = "OWR_SANDBOX_PROBE";

    fn status_field(status: &str, key: &str) -> String {
        status
            .lines()
            .find_map(|l| l.strip_prefix(key))
            .unwrap_or_default()
            .trim()
            .to_owned()
    }

    /// The child half: confine this thread with the dnsmasq profile, then report what is
    /// still possible. Does nothing unless started by the parent test.
    #[test]
    #[allow(
        clippy::print_stdout,
        reason = "the child reports to the parent on stdout"
    )]
    fn sandbox_probe_child() {
        if std::env::var_os(PROBE_ENV).is_none() {
            return;
        }
        confine(&profile_for("dnsmasq").unwrap()).unwrap();
        let status = fs::read_to_string("/proc/thread-self/status").unwrap();
        println!("PROBE capbnd={}", status_field(&status, "CapBnd:"));
        println!("PROBE nnp={}", status_field(&status, "NoNewPrivs:"));
        println!("PROBE seccomp={}", status_field(&status, "Seccomp:"));
        let write = fs::write("/tmp/owr-sandbox-probe", b"x");
        println!("PROBE tmp_write={}", write.is_ok());
        let _ = fs::remove_file("/tmp/owr-sandbox-probe");
        println!("PROBE usr_read={}", fs::read_dir("/usr").is_ok());
        let mount = rustix::mount::mount(
            "none",
            "/mnt",
            "tmpfs",
            rustix::mount::MountFlags::empty(),
            None,
        );
        println!("PROBE mount={mount:?}");
    }

    /// Run [`sandbox_probe_child`] in a child process (restrictions cannot be undone, so
    /// never in this one) and check the report. Needs root (dropping capabilities); skipped
    /// otherwise.
    #[test]
    fn confined_process_is_restricted() {
        if !rustix::process::geteuid().is_root() {
            // Dropping capabilities needs root (CI runs these tests unprivileged).
            return;
        }
        let out = Command::new(std::env::current_exe().unwrap())
            .args([
                "linux::sandbox::tests::sandbox_probe_child",
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(PROBE_ENV, "1")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success(),
            "{text}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let probe = |key: &str| {
            text.lines()
                // libtest may print the first probe after its own "test ... " prefix.
                .find_map(|l| l.split_once(&format!("PROBE {key}=")).map(|(_, v)| v))
                .unwrap_or_default()
                .to_owned()
        };
        assert!(!probe("capbnd").is_empty(), "no probe report in {text}");
        // dnsmasq keeps SETGID(6), SETUID(7), NET_BIND_SERVICE(10), NET_ADMIN(12) and
        // NET_RAW(13), nothing else.
        let kept = u64::from_str_radix(&probe("capbnd"), 16).unwrap();
        let expected = (1u64 << 6) | (1 << 7) | (1 << 10) | (1 << 12) | (1 << 13);
        assert_eq!(kept, expected, "bounding set {kept:#x}");
        assert_eq!(probe("nnp"), "1");
        assert_eq!(probe("seccomp"), "2", "filter mode");
        assert!(
            probe("mount").contains("code: 1,"),
            "EPERM: {}",
            probe("mount")
        );
        assert_eq!(probe("usr_read"), "true");
        // A kernel without Landlock leaves the file system unrestricted and `confine` says so
        // on stderr; everywhere else the write outside the profile must fail.
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !stderr.contains("has no Landlock") {
            assert_eq!(probe("tmp_write"), "false", "/tmp is not in the profile");
        }
    }
}
