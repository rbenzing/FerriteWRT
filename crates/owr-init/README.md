# owr-init

PID 1 for FerriteWRT routers. Replaces procd, logd, fstools `mount_root` and the gpio-button
hotplug handler. Pure state machines live in the library (host-tested); the Linux glue is in
`src/linux/`. Panics are forbidden: every error is logged and boot continues or falls back to a
rescue shell (a panic in PID 1 is a kernel panic). That includes `print!`/`eprintln!` (they panic
on EIO): use `linux::console_log`; clippy denies `print_stderr`/`print_stdout`.

## Boot sequence
1. Mount proc (`hidepid=2`), sysfs, devtmpfs, devpts (`gid=5,mode=620,ptmxmode=666`), `/run` and
   `/tmp` (tmpfs, `noexec,nosuid,nodev`), cgroup2, securityfs (no debugfs).
2. `/dev/console` becomes stdio; journal + tracing start; `/dev/watchdog` is opened and petted.
3. Load `/etc/ferritewrt/board.toml`; mount the data partition (`PARTLABEL=rootfs_data`, resolved via
   `/sys/class/block/*/uevent`, restricted to the board's storage device, ambiguous labels are an
   error) at `/overlay`. The partition is the firmware's own. `mkfs.f2fs` runs unless it holds the
   expected filesystem: when its first 64 KiB are all `0x00` or all `0xFF` (blank), and when it
   holds anything else (another filesystem, or content that is not recognised, such as an old
   filesystem whose first sectors a wipe zeroed, or a damaged one); the log names what was found.
   f2fs is recognised by either of its two superblock copies, so one that lost its first block and
   that the kernel still mounts is kept. A read error is never a reason to format (failsafe boot).
   Once mounted, a partition without this firmware's settings directory (`upper/etc/ferritewrt`,
   which every normal boot creates; a symlink anywhere on that path does not count) is new or
   holds the overlay of other firmware: everything on it is removed (except the `lost+found` of an
   ext4 filesystem), so that foreign files never become part of the root. Limits: when the check
   or the removal fails (an I/O error, a filesystem mounted read-only after errors, a file that
   cannot be deleted), the partition is not used and every boot is a failsafe boot until it is
   formatted by hand; a filesystem so damaged that the settings directory is no longer found,
   without any read error, counts as not ours and is erased; and changing a board's `overlay_fs`
   formats the partition at the next boot, settings included.
4. Failsafe decision (below); overlay `lowerdir=/ upperdir=/overlay/upper` on `/mnt`, move the
   pseudo filesystems in, `pivot_root` (old root at `/rom`). The image must ship `/mnt /overlay /rom`.
5. Hostname from `config.toml` `[system] hostname` (default `ferritewrt`), then the event loop:
   `kmodloader` (oneshot, 60 s limit, failure ignored) -> uevent coldplug -> `owr-apply boot`
   (oneshot, 120 s limit, failure logged at error level and visible as `failures` in `status`, but
   never blocking) -> the applier `owr-applyd` (`owr-apply serve`: installs settings and applies
   them and the network daemon's leases), dnsmasq, `owr-netd` (`owr-apply netd`: WAN DHCP client,
   IPv6 router advertisements; only while `/run/ferritewrt/netd.json` exists), `pppoe-wan` (pppd, only while `/run/ferritewrt/pppoe-wan.conf` exists),
   hostapd per radio (`dropbear -F -R` if
   `/etc/ferritewrt/ssh.enabled` exists). `owr-api` depends on `kmodloader` only, so an apply that
   fails or hangs does not hold the management UI back. The UI listens on the LAN address, though,
   which `owr-apply boot` sets in its network step: started before that, `owr-api` waits for the
   address, so a normal boot starts it once. While it waits it is not healthy, and like every
   service that is not healthy 30 s after its start it is restarted (about every 36 s). When
   apply never gets that far, the boot is overdue at the deadline (see Failsafe). Services whose
   rendered config is missing are skipped.

Booted from an initramfs (`/` in `/proc/self/mountinfo` is tmpfs, ramfs or rootfs, or cannot be
determined): the data partition is never touched (no probe, mkfs, overlay or pivot); init runs on
the RAM root, persistence is off. The kernel command line is not used for this: the GL-MT6000 DTS
appends `root=PARTLABEL=rootfs` to the initramfs boot too.

## Failsafe
Entered (first match) when: the reset button is pressed within 2 s of the `gpio-keys` device being
opened (LED fast-blinks as prompt; a key already held at power-on is not detectable without an
ioctl); cmdline has `owr.failsafe=1`; `/etc/ferritewrt/failsafe` exists (one-shot, consumed); 3
consecutive boots did not reach "running" within 240 s (`/etc/ferritewrt/bootcount`, reset to 0 once
running); or the data partition failed. A boot is running when every service that is not
`optional` is up: `kmodloader` and `owr-apply boot` have finished and `owr-api` listens. "Listens"
is the API's health check: `/run/ferritewrt/api/owr-api.pid`, which `owr-api` writes once its TLS files
load and its address is bound, names a live process. Having been started is not enough. The 240 s are more than the
time limits of the two steps together (60 s + 120 s; a test holds them together), so a slow
boot is not taken for a failed one. An API that listened and fails later does not undo
"running". Failsafe skips the persistent overlay (tmpfs upper layer;
config untouched) and runs only `kmodloader` plus a console `/bin/sh` (also used if
`/sbin/owr-apply` is missing). Console programs run under `setsid -c` (busybox
`/usr/bin/setsid`; the image build fails without it) so Ctrl-C reaches the program and not init;
without it they share init's session and have no controlling terminal. Up to v0.3.1-rc.1 the
path was `/bin/setsid`, which no image has, so those images run the console shell without it.
Long-press reset = factory reset: marker `/overlay/.factory-reset`, wiped at next boot. Refused with
an error in the journal during failsafe (the overlay there is a tmpfs) and without a data partition.

## Watchdog
Dedicated thread writes `\0` every 10 s. It stops (hardware reset) if the main loop is silent for
90 s, or, **only while the boot has not yet reached running and a boot counter exists**
(`watchdog::should_inhibit`), a service that is not `optional` is `failed` (10 failures within
5 min) or the boot is overdue (240 s). That is the only case where the reset provably ends in
failsafe after 3 boots. Every daemon but `owr-api` is `optional` (`owr-applyd`, dnsmasq, `owr-netd`, pppd,
hostapd, dropbear): the router can be managed without it and a reset would not bring it back, so
one that crashes or cannot be started never resets the board and never delays "running".
Once running (counter back at 0) a failed service is only logged at error level and drives the
failsafe LED pattern; without a boot counter (initramfs, no data partition) health never resets the
board. None of this applies in failsafe. Clean shutdown writes `V` (magic close) first.

## Supervision
Restart `never|on-failure|always`, backoff 500 ms x2 up to 30 s, SIGTERM then SIGKILL after
the stop timeout (5 s; `stop_timeout_ms` in a service file), then SIGKILL to the service's whole process group; crash loop (10
failures in 5 min) -> `failed`, never a reboot. A `restart = always` service that exits 0 within
10 s of its start counts as a failure; a spawn failure of a `restart = never` service leaves it
stopped. Children get `PATH=/usr/sbin:/usr/bin:/sbin:/bin` only, their own process group,
stdout/stderr into the journal.
Kernel: keep `CONFIG_FW_LOADER_USER_HELPER` off (firmware is loaded from `/lib/firmware` directly).

Shutdown stops services in dependency waves (nothing-depends-on-it first, wait, then its
dependencies), then SIGTERMs every remaining process, SIGKILLs after 2 s, syncs and unmounts.
A reboot/poweroff request waits (max 1 s) until its reply is written.

## Control socket (`/run/ferritewrt/init.sock`, 0600)
Every request starts with the token and a space. The token is 32 random bytes as 64 hex
digits, drawn from the kernel when init opens the socket (it waits for the random number
generator to be seeded) and written to `/run/ferritewrt/init.token` (0600, whole before the
socket exists). A line that does not start with it is answered
`{"ok":false,"error":"not authorized"}` before anything else about it is looked at (also a
line that is too long, or none at all), and logged with the peer's process id: the first
at once, later ones at most once a minute, as a count on the next line that is logged. If the token cannot
be drawn or written there is no control socket. `owr_init::control`: `Token`, `authorize`,
`token_path` (the token is the file `init.token` next to the socket).

After the token, one request line (max 256 bytes) per connection, max 64 connections:
`status` (JSON), `restart <name>`, `reload <name>` (SIGHUP), `journal <since_seq> <limit>`
(NDJSON, limit <= 1000, reply capped at 1 MiB, streamed entry by entry, max 4 concurrent journal
requests), `reboot`, `poweroff`, `upgrade <dir> [downgrade] [wipe]`. Replies are `{"ok":true}` or `{"ok":false,"error":"..."}`.
`status` services carry `name, state, pid, since_unix, restarts` (the `owr-api` DTO) plus
`failures, oneshot, healthy`; journal entries are `{seq, ts_ms, prio, source, msg}` with `source`
one of `"kernel"`, `"init"`, `"service:<name>"`. Journal: 1 MiB / 8192 entries in RAM; persisted to
`/etc/ferritewrt/journal/journal.{0,1}` (512 KiB each) every 5 min, on failure and at shutdown.
`upgrade` (absolute path of `[A-Za-z0-9._/-]`, no `..`) copies the bundle into `/run/ferritewrt/upgrade` (0700), verifies it against `/usr/share/ferritewrt/release.pub` and plans the writes (`owr-upgrade`) before answering; it is refused in failsafe and without the data partition. The reply may take up to 60 s. On `ok` the runtime stops like a reboot; `shutdown::finish`, after the process sweep, prunes the overlay to `/etc/ferritewrt`, writes the factory-reset marker if `wipe`, removes the HTTPS key and certificate from the kept settings when the installed version is v0.3.0-rc.2 or older (`owr_upgrade::apply::remove_tls_pair`; a failure there aborts with nothing written), locks init in memory (`mlockall`), writes kernel and rootfs with read-back and reboots. Nothing is written if a preparation step fails; a failed write is reported on the console (bootloader recovery).
Client: `owr_init::client` (pure std, sync; `InitClient` is unix-only, the framing and reply parsers build on every host)
is what `owr-api`, the applier and `owr status` use: one connection per call, 2 s timeouts, replies capped at 1 MiB, service names
validated with the same rule as init (`ClientError::{BadName, UnknownService, Refused, ..}`). It reads the token
from its file for every call; a client that cannot read the file sends nothing and reports the file.

## Sandboxed daemons
dnsmasq, `pppoe-wan` (pppd), `hostapd-phy<N>`, `owr-netd` and `owr-api` carry
`ServiceSpec::sandbox` (profiles in `src/sandbox.rs`). The supervisor creates the files a profile
writes (empty, 0644) and the directories it owns (0700), then starts `owr-init --sandbox <profile> -- <exec>`. The launcher
(`src/linux/sandbox.rs`) drops every capability outside the profile from the bounding set,
clears the ambient set, sets `no_new_privs`, applies a Landlock ruleset (ABI v5: read and
execute `/bin /sbin /usr /lib`, read `/proc /sys`, every `/etc` entry except `ferritewrt`, a few
`/dev` nodes, plus the profile's own files) and a seccomp filter returning `EPERM` for
module, mount, namespace, kexec, reboot, ptrace, bpf, `io_uring`, keyring and clock syscalls,
then execs the daemon. The ruleset also scopes signals (Landlock ABI v6, Linux 6.12): the
daemon can signal itself and what it starts, and no process outside, so not init (for which
`SIGTERM`, `SIGINT`, `SIGUSR1` and `SIGUSR2` mean reboot or power-off) and not another
daemon; on an older kernel the launcher reports that signals are not scoped and goes on. It fails closed (exit 126, reason in the service's journal); a kernel
without Landlock is reported and tolerated. Profile paths that do not exist are reported and
get no rule. `/etc/ferritewrt/sandbox.off` turns confinement off at the next service start.
A service whose files or directories the supervisor cannot create is not started (a failed
start, which its restart policy handles). For `owr-api` that is two directories in the settings
directory: with that file system full or read-only on the first boot of this version, there is
no management API until it is writable again.

A grant on a file belongs to that file, not to its name. A file that is replaced by rename
while its reader runs (the DNS server list, written with `atomic_write`) is therefore granted
through its directory (`Profile::read_dirs`, created 0755 before the start): dnsmasq reads
`/run/ferritewrt/dns/`. `read_files` is only for files that stay the same file for as long
as the service runs (a rendered config read at the start, a file its writer overwrites in
place).
The profiles come from the daemons' documentation and our rendered configs, not a trace on
the router: first hardware boots should watch these services' journals.

Who may change what (the table and the reasons are in the module documentation of
`src/sandbox.rs`): the settings directory `/etc/ferritewrt` is reachable by `owr-api` only, which
reads it and writes two directories in it (`tls`, `audit`); the run directory's files belong to
the applier, and each confined service writes only what is its own there (`owr-api`: `api/` and
`hostapd-cli/`; `owr-netd`: `netd/`). `owr-api` keeps one capability (`NET_BIND_SERVICE`),
`owr-netd` two (`NET_RAW`, `NET_BIND_SERVICE`). The applier `owr-applyd` and `owr-apply boot`
have no profile. Tests of the profiles as data hold these lines: only the API reaches the
settings directory, no profile can create or replace a file of the applier, and the staging
directory and the lease directory are each writable by exactly one profile. A profile is built
for a pair of roots (`profile_in`, `Roots`), so that a test can enforce the real profile on
directories of its own: `owr_init::linux::restrict_files` prepares and applies the Landlock part
to the calling thread, which is how `owr-api` and `owr-apply` run their own code under their
profiles without root.

Every confined service is still uid 0 and can connect to init's control socket. What it
cannot do, except for `owr-api`, is read the token a request must start with: the API's
profile covers the run directory, no other profile covers `init.token`
(`of_the_confined_daemons_only_the_management_api_can_read_inits_token`). Linux tests in
`linux::control_sock` (no root needed) run init's real socket:
`a_request_without_the_token_reaches_nothing`, and
`of_the_confined_daemons_only_the_management_api_is_served`, in which a thread per daemon
takes on the daemon's real profile, connects, and is refused the token by its name and
through `/proc/self/root`, while the thread confined as the API is served.
`linux::sandbox::tests::a_confined_process_can_signal_what_it_started_and_nothing_else`
asks the kernel (signal 0) from a confined thread: a process started outside is refused, one
started inside is not; with `OWR_REQUIRE_LANDLOCK` set a kernel that does not scope signals
fails it. Limits in `SECURITY.md`.

Linux test `linux::sandbox::tests::confined_process_is_restricted` (root only) re-runs the
test binary as a confined child and checks its bounding set, `no_new_privs`, seccomp mode, a
refused `mount` and a refused write outside the profile.
`a_replaced_file_is_reachable_through_its_directory_only` (no root needed) shows the rule
above: after `atomic_write` replaced two files, the confined thread reads the one in a granted
directory and is refused the one granted as a file. With `OWR_REQUIRE_LANDLOCK` set (CI) a
kernel without Landlock fails it instead of skipping.

## Adding a service
Add a `ServiceSpec` in `src/services.rs::build_services` (absolute `exec`, `restart`,
`depends_on`, optional `condition_path_exists`, `health`) and a test next to the others. A
service with `health` is probed every 2 s while it runs: nothing that depends on it starts
before the first good probe, and 3 failed probes in a row restart it (counted as a failure).
Failed probes do not count during the first 30 s after a start, as long as no probe has
succeeded yet: the service is still starting. Set
`optional` unless the router cannot be managed without the service (`services::daemon` sets it):
the boot waits for every other service, and the watchdog resets the board when one fails. A
service that parses untrusted input gets a profile in `src/sandbox.rs`.

## Test mode (Linux dev box, no root needed)
```
owr-init --test-mode /tmp/owr [--services services.toml]
```
No mounts, watchdog, kmsg or uevent; run dir, `init.sock`, `init.token` and `journal/` live in the directory.
`services.toml` uses `[[service]]` tables with the `ServiceSpec` keys (`restart = "on-failure"`,
`health = { tcp-port = 80 }`, `[service.backoff]`). SIGTERM stops services and exits 0.
```
[[service]]
name = "sleeper"
exec = ["/bin/sleep", "1000"]
restart = "always"
```
