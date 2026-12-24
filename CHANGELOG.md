# Changelog

All notable changes to FerriteWRT are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project follows
[Semantic Versioning](https://semver.org). See `docs/VERSIONING.md`.

## [Unreleased]

## [0.3.1-rc.2] - 2026-12-24

### Added
- **A weekly check for known CVEs in the C parts of the image** (the `cve` workflow,
  `scripts/cve-check.mjs`). `cargo deny` covered the Rust code only; nothing said when a
  version the pinned tree builds had a published CVE. The check reads from the expanded
  config which packages the image contains, with the version and CPE id the tree records,
  and looks each one up in the NVD: by exact version, or for a git snapshot such as hostapd
  by what was published since its date. A CVE fails the check until the pin moves past it
  or it is recorded in `build/openwrt/cve-review.json` with the reason. The kernel is
  counted and not gated. It also runs on pull requests that move the pin or change a
  config, and on no others (`docs/BUILD.md`, "Known CVEs in the C components", with the
  limits).
- First result, for the reference board with the versions the pin of v0.3.1-rc.1 builds
  (16 components looked up): the NVD has no CVE for dnsmasq 2.93, pppd 2.5.5, nftables
  1.1.7, musl 1.2.6, libnftnl, libmnl, json-c, e2fsprogs, f2fs-tools, util-linux, mtd-utils
  and iw, and none published since their snapshots for hostapd and trusted-firmware-a. Four
  are recorded as not reachable in this image: three in busybox 1.38.0 (awk and the ash
  shell, which read no network input here) and one in mbedtls 3.6.8 (needs an LLVM
  compiler; the image is built with GCC). The kernel's version matches 142 records.
- What the check cannot look up, because the tree gives it no CPE id: 47 packages, named
  in every report. The one that matters is the Wi-Fi driver stack (cfg80211, mac80211,
  mt76), which is kernel code built from separate sources; the rest is OpenWrt's own
  programs, firmware files and the bootloader (`docs/BUILD.md`, the limits).

- **The image build fails when a program the Rust code runs is not in the image.**
  `build/build-image.sh` lists them (`IMAGE_PROGRAMS`: `kmodloader`, the shell, `setsid`,
  both `mkfs`, `dnsmasq`, `hostapd`, `pppd`, `nft`) and checks each in the root filesystem
  the images are cut from; a test fails when the code names a program that is not on the
  list, or the list one the code does not run. Until now a wrong path showed on a router.

### Fixed
- **No image could boot: the root file system had no `/run`.** `owr-init` mounts a tmpfs on
  `/run` as the first required step after `/proc`, `/sys` and `/dev`, while the root is
  still read-only, and the image did not contain that directory: neither the tree's base
  files nor `build/rootfs-overlay` ship it. The mount fails, and the boot ends in the rescue
  shell with "base mounts failed", from flash and from the initramfs image alike. This is
  so in every version from v0.2.0 to v0.3.1-rc.1 (the source of each tag mounts `/run` and
  ships no such directory; the file list of the v0.3.1-rc.1 image shows it missing). Found
  by listing that image; no image has been booted on a router yet. The overlay now ships
  `/run`, the image build fails when a directory `owr-init` mounts on is missing from the
  root file system (`IMAGE_DIRS` in `build/build-image.sh`), and tests tie that list to
  the mount plans and to the overlay.
- **The console shell had no session of its own.** `owr-init` looked for `setsid` at
  `/bin/setsid`; busybox installs it to `/usr/bin/setsid`, so the wrapper was skipped in
  every image so far: the rescue shell shared init's session, had no controlling terminal
  and Ctrl-C did not reach the program running in it. Found by listing the root filesystem
  inside the published v0.3.1-rc.1 sysupgrade image, the first time an image was unpacked.

### Changed
- The CI config job's board loop moved into `scripts/ci-configs.sh`, which the `cve`
  workflow shares.
- The pinned OpenWrt commit moved from `c6e8112eb4` to `fe23acf365` (Dependabot): 78
  commits. The kernel stays 6.18.68. For the reference board the change is three files
  among the generic kernel backports; nothing in the MediaTek target, the Wi-Fi driver
  stack or a package of the image. The CVE check ran on the pull request with the result
  above. No image had been built from this pin before this release candidate.
- Dependency updates merged from Dependabot: `tokio` 1.55.0 (with `mio` 1.2.6) and `libc`
  0.2.192.

## [0.3.1-rc.1] - 2026-12-22

### Security
- **Init serves its control socket only to who holds its token.** Every confined daemon runs
  as root and can connect to `/run/ferritewrt/init.sock`; until now init did what any of
  them asked, so a taken-over dnsmasq, hostapd or pppd could read the journal, restart a
  service, reboot or power off the router, or have it install a genuine older release with
  the settings wiped (v0.3.0 has this). Init now draws 32 random bytes at each boot and
  writes them to `/run/ferritewrt/init.token` (0600). A request must start with that token
  and is refused before it is looked at otherwise; the refusal is logged with the process id
  of who asked, at most once a minute. Of the confined daemons only the management API can
  read the file, through its sandbox profile; the applier and the `owr` command are not
  confined and read it as root. Limits (`SECURITY.md`): with `sandbox.off` or without
  Landlock every root daemon reads the token; a confined daemon can still occupy the
  socket's connections. Untested on hardware.
  - **Confined daemons can no longer signal processes outside their sandbox.** Init also
    reboots or powers off on a signal, and a confined daemon is root, which may signal any
    process: a taken-over hostapd, pppd or `owr-netd` could reboot the router that way, or
    stop the management API (v0.3.0 has this). Every profile now carries Landlock's signal
    scope (Linux 6.12 and later, which the image has): a confined daemon signals only what
    it started itself. On an older kernel the launcher says in the journal that signals are
    not scoped.
  - Tests: no line of generated bytes gets past the check unless it starts with the token;
    on Linux, init's real socket refuses every request without the token and nothing of it
    reaches the event loop, and threads confined by the real profiles of dnsmasq, hostapd,
    pppd and `owr-netd` (Landlock) can connect but cannot read the token, by its name or
    through `/proc`, while the one confined as the management API is served; a confined
    thread may signal a process it started and is refused one started outside (CI fails
    this test on a kernel that does not scope signals).
- **Privilege separation: the management API and the network daemon are confined.** The two
  processes that read what the network sends (HTTPS requests; DHCP replies and router
  solicitations) no longer hold the rights to change the router. A new service, the applier
  (`owr-applyd`, `owr-apply serve`), is the one process that writes the settings and changes
  the system while the router runs.
  - `owr-api` starts through `owr-init --sandbox owr-api`: it keeps one capability (binding
    its port), reads the settings and the run directory, and writes only four directories of
    its own (TLS files, audit log, `/run/ferritewrt/api`, its hostapd client sockets). It no
    longer runs `nft`, netlink changes or sysctls and cannot write `config.toml`,
    `board.toml`, `sandbox.off`, `ssh.enabled` or a daemon's configuration. To change the
    settings it validates them, stages them in `/run/ferritewrt/api/staged-config.toml` and
    asks the applier.
  - `owr-netd` starts through `owr-init --sandbox owr-netd`: raw sockets and low ports, no
    network administration. It reads its plan (`netd.json`), never the settings, writes its
    leases to `/run/ferritewrt/netd/` and asks the applier to converge the network with them.
  - The applier's socket (`/run/ferritewrt/apply.sock`) takes one of three words (`commit`,
    `store`, `leases`) and nothing else: a request cannot carry settings. Which settings are
    installed is decided by who can write the staging directory (the API only), which leases
    by who can write the lease directory (the network daemon only). The applier reads the
    staged file once (never following a link, never waiting on a FIFO, at most 1 MiB),
    checks it again from the text (board, validation, an enabled administrator, whether it
    can be rendered), writes `config.toml` itself, applies, and has `owr-init` restart the
    daemons whose files changed. A refusal changes nothing. Lease files are read the same
    guarded way, at most 64 KiB (they were read whole, whatever their size).
  - Not confined: the applier itself and `owr-apply boot`. They need rights that cannot be
    narrowed safely without a router to try it on (ROADMAP, phase 2).
  - Untested on hardware, like the rest of the sandbox. `/etc/ferritewrt/sandbox.off`
    switches it off for every service. A profile that is too tight keeps `owr-api` from
    starting; the boot then counts as failed and the third one enters failsafe.
  - Tests: generated histories of staging and asking show that the stored settings change
    only by a commit of staged settings that pass every check, and stay loadable whatever is
    staged (damaged text, random bytes, another board, no administrator, a file that is too
    large); the applier runs behind its real socket in the tests of `owr-apply` and
    `owr-api`; on Linux the API's and the network daemon's own code run under their real
    profiles (Landlock) and are refused every write outside their directories.

### Changed
- One process converges the network. `owr-api` and `owr-netd` each applied changes from
  their own process, with nothing between them: a save in the UI and a DHCP lease could
  converge at the same moment from two views of the settings. The applier answers one
  request at a time. At its start it binds its socket first and then converges with the
  leases that are present, so a lease obtained while it was not listening is not lost; the
  network daemon asks again (5 times, 2 s apart) while nothing listens on the socket.
- On a first boot the default settings are written by `owr-apply boot` only. `owr-api` used
  to write them as well when it started first; it now waits up to a minute for the file,
  then listens on `0.0.0.0:443` as it does for settings it cannot use.
- Moved files (nothing to do on an upgrade; the first boot moves the audit log):
  the audit log `/etc/ferritewrt/audit.log` to `/etc/ferritewrt/audit/audit.log`; the API's
  pid file to `/run/ferritewrt/api/owr-api.pid` and its uploads to
  `/run/ferritewrt/api/upgrade-upload`; the WAN leases to `/run/ferritewrt/netd/`.
- `owr-apply netd` takes `--plan` (default `/run/ferritewrt/netd.json`) instead of
  `--board` and `--config`, and is started only once that file exists. `owr-api` lost
  `--nft`.
- The OpenWrt commit the images are built from is pinned as the submodule pointer
  `upstream/openwrt` (it was a value in `build/build-image.sh`, repeated in a comment and in
  `docs/BUILD.md`). Dependabot proposes a newer commit every week, which is how kernel point
  releases reach the firmware; on such a pull request CI reports the kernel change as a notice
  (for example `kernel 6.18.60 -> 6.18.68`). `scripts/openwrt-pin.sh` prints the pinned commit,
  the tree's URL and the kernel version a checkout builds. A build from a source archive (no
  git history) now needs `--openwrt-rev`. `docs/BUILD.md`, "The pinned OpenWrt tree".
- Kernel 6.18.68 (was 6.18.60). The pinned OpenWrt commit moved from `c1bd42c934` to
  `c6e8112eb4`, the first update merged from Dependabot: 1541 commits, among them changes to
  the Wi-Fi driver stack (the `mac80211` patches) and to the MediaTek boot loader packages.
  No image has been built from this pin yet (CI checks the board configs only).
- Dependency updates merged from Dependabot: `tracing` 0.1.45 with `tracing-attributes`
  0.1.32, `tracing-subscriber` 0.3.24 and `x509-cert` 0.3.2; in the release workflow,
  `softprops/action-gh-release` 3.1.0 (pinned by commit).
- One MAC address type. `owr_common::mac::MacAddr` replaces the three definitions that
  `owr-config`, `owr-net` and `owr-wifi` each had; they re-export it, so an address from the
  settings goes into the network and Wi-Fi plans without a conversion. `owr-net` depends on
  `owr-common` for it. A refused address in the settings is now reported as
  `invalid MAC address "…": expected aa:bb:cc:dd:ee:ff`.
- Saving the configuration (`PUT /api/v1/config`) validates the document once. The route used
  to have it validated and then saved, and the save validates on its own, against the settings
  stored at that moment. A refused document is answered as before (422 with the fields that
  are wrong). When the stored settings cannot be read, the save reports that, also for a
  document that is itself invalid. The save no longer copies the configuration and the apply
  result on its way.
- `owr-init` holds the times of a service as durations: the stop timeout, the run-time limit
  of a oneshot, the restart backoff, the limit of `owr-apply boot` (`APPLY_TIMEOUT`) and the
  failsafe button window (`BUTTON_WINDOW`). The keys of a service file are unchanged
  (`stop_timeout_ms`, `timeout_ms`, `initial_ms`, `max_ms`: whole milliseconds). Starting a
  service no longer copies its definition.
- `atomic_write` removes its temporary file through a guard, so no way out of it leaves the
  file behind; the two error paths that exist were already covered.
- More generated-input tests of what the network can send. `owr-net`: the DHCPv6 codec and
  reply analysis (garbage, garbage inside the delegation, damaged replies whose accepted
  leases must keep every promise of the lease type) and the router solicitation check.
  `owr-api` (`tests/fuzz.rs`): generated requests over every route, with arbitrary
  parameters, headers and bodies, for a client without a session, a viewer, an administrator
  session without the CSRF token and an administrator: nothing changes that may not, no
  answer is a server error, no answer carries a password hash.

### Removed
- `odhcp6c` is no longer in the image. Nothing started it: the DHCPv6 client is
  `owr-apply netd`.

### Fixed
- **DNS on a DHCP or static WAN with the dnsmasq sandbox (in v0.3.0).** dnsmasq was granted
  reading `/run/ferritewrt/resolv.conf.auto` as a file. Such a grant belongs to the file that
  is there when dnsmasq starts, and the list is replaced by rename when a lease brings the
  ISP's DNS servers, so dnsmasq was refused the new list and kept the one it started with (an
  empty one on a DHCP WAN). Found by reading the code, not on a router. The list now lives in
  `/run/ferritewrt/dns/`, and the profile grants that directory. A Linux test shows both
  halves on a kernel with Landlock: a replaced file is refused through a grant on the file and
  readable through a grant on its directory. CI now fails that test, instead of skipping it,
  on a kernel without Landlock.
- **A DHCP server could keep the router busy.** The DHCPv4 client took a lease of a second,
  or renewal times of a second, at face value, and the DHCPv6 client's floor of 30 s for T1
  did not hold when T2 or the lifetimes were smaller. The client then renewed, and the
  network daemon converged the network, as fast as the server answered. A DHCPv4 lease
  shorter than 60 s now counts as 60 s, DHCPv4 renewal times below 30 s are ignored (the
  defaults of half and 7/8 of the lease apply), and DHCPv6 T1 and T2 are at least 30 s.
  Property tests pin this for any times a server sends.
- `owr-net` read a MAC address with a sign in one part (`+a:bb:cc:dd:ee:ff`) as valid, which
  the settings and the Wi-Fi plan refused. In the firmware that parser only reads the addresses
  the kernel reports (sysfs), so no input from the settings reached it.

## [0.3.0] - 2026-12-22

### Added
- Position-independent router binaries: the aarch64 Rust binaries are static-PIE (ASLR for the
  executable itself, still no dynamic dependencies). rustc links this target as a fixed-address
  executable, so CI and the image build link through `build/pie/rust-lld`, which gives `rust-lld`
  the static-PIE line the x86_64 target uses. `scripts/check-binaries.sh` checks every build (ELF
  type and program headers, no needed libraries, RELRO, `now`, no executable stack) and starts each
  binary under `qemu-aarch64`, which runs the self-relocating start-up for real; the image build
  runs it again on the binaries inside the rootfs. The CI job is renamed "router binaries
  (aarch64 musl, static-PIE)". Not run on the router yet.
- Downgrade guard for the HTTPS certificate. Builds up to v0.3.0-rc.2 can only load a P-256
  key, and their management API does not start with any other. When the upgrade path installs
  one of them it now removes `server.key` and `server.crt` from the settings it keeps, and the
  older build generates its own pair on first start (the browser shows its new-certificate
  warning once). If the write then fails or is aborted after the pair was removed, the router
  stays on its current build, which generates a new pair at its next start, so the browser
  shows its new-certificate warning once. Any later version keeps the pair. Flashing an older
  image another way (the bootloader's recovery) does not pass through this: reset the settings
  then. Not run on a router yet.
- The `ferrite-forge` skill for Codex and Gemini CLI. The procedure moved to
  `.agents/skills/ferrite-forge/SKILL.md`; `.agents/skills/` is the folder both tools read.
  The Claude Code skill now reads that file, so `/ferrite-forge <router>` works as before
  and all three follow one procedure. A repository test keeps the two files' name and
  description identical. Run with Claude Code; not run with Codex or Gemini CLI yet.

### Changed
- The image build now fails if anything selects `uhttpd`, `uhttpd-mod-ubus` or `rpcd`
  (`build/openwrt/common.diffconfig`). They were never part of an image: `owr-api` is the web
  server, and nothing selects them at the pinned OpenWrt commit. The rule keeps a later board
  file or dependency from adding them unnoticed. FerriteWRT is therefore not affected by
  GHSA-788h-w5m4-j5xv (memory corruption in `uhttpd-mod-ubus`, reachable before login). The image
  contents do not change.
- First boot over other firmware (`owr-init`). The data partition (`rootfs_data`) is treated as
  the firmware's own. Before, a partition that held anything but a blank or the expected
  filesystem was refused, which left a router flashed over other firmware in failsafe at every
  boot with only the serial console; and a partition that held the expected filesystem was used
  as it was, so the overlay of the previous firmware became part of the root. Now the partition
  is formatted unless it holds the expected filesystem (the log names what was found; a read
  error still never leads to a format), and a mounted partition without FerriteWRT's settings
  directory is emptied before it is used. A router that already runs FerriteWRT, v0.3.0-rc.2
  included, keeps its settings. A data partition whose filesystem is damaged beyond recognition
  is now formatted too (the router comes up with factory settings) where it used to boot
  failsafe with the data left in place; an f2fs that only lost its first superblock copy is
  still recognised and kept. A board whose `overlay_fs` changes between two releases loses its
  settings at the upgrade for the same reason (no board does). The initramfs image still never touches the eMMC. Not
  run on a router yet.
- `humantime` is replaced by `owr_common::time` (RUSTSEC-2026-0542 marked it unmaintained):
  durations in the config and RFC 3339 times in `owr release`. Written text is byte for byte what
  `humantime` wrote (`1h 30m`, `1day 1h`, `1month`), and everything it read in practice still
  reads (`90s`, `1h30m`, `2weeks`, `1.5h`, a bare `0`), checked against vectors taken from the
  old crate and by round-trip property tests. Slightly stricter, on purpose: `23:59:60` is no
  timestamp. The `deny.toml` exception is gone.
- Dependencies: `ed25519-dalek` 2 to 3.0 (with `curve25519-dalek` 5.1), `serde_json` 1.0.157 and
  newer lockfile entries for `serde` and `pin-project-lite`. This clears four advisories that
  `cargo deny` began to report after rc.2 (RUSTSEC-2026-0620 in `curve25519-dalek`, an x86-only
  AVX-512 bug that never applied to the router's aarch64 build; RUSTSEC-2026-0649, -0650 and
  -0659 in `serde_json`) and four yanked versions. No source change was needed. The upgrade
  verifier built with the new crate was run against the published v0.3.0-rc.2 files: the release
  is accepted and an image with one changed byte is refused.
- HTTPS policy of the management API (`owr-api`): the server offers AES-256-GCM only
  (`TLS_AES_256_GCM_SHA384` on TLS 1.3, `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` on TLS 1.2;
  before, the client's order decided and browsers took AES-128), so a client that offers no
  AES-256-GCM suite (AES-128-GCM or ChaCha20-Poly1305 only) is now refused; no current browser
  is in that class. The key exchange groups the server accepts are listed in `tls.rs` instead
  of inherited from the provider: the hybrid post-quantum `X25519MLKEM768` and, for clients
  without it, X25519, P-384 and P-256. Of the groups a client offers, the server picks by
  rustls' ranking (rustls 0.23.49; with earlier versions the client's order decided): the
  hybrid for every client that offers it, wherever the client ranks it, then P-384, then
  X25519 and P-256, between which the client's order decides. A classical TLS 1.3 client that
  offers P-384 but sent a key share for another group is asked for a P-384 one
  (HelloRetryRequest, one more round trip). Handshake tests on real sockets pin this, so a
  provider or rustls update cannot change it unnoticed: the rustls 0.23.49 update did, and the
  tests reported it. TLS 1.2 stays for clients and scripts without TLS 1.3. Measured with the
  production configuration before rustls 0.23.49: Chrome 158, Edge 158 and Firefox 161
  (hybrid, AES-256); Windows curl (Schannel) and OpenSSL 3.2 (classical key exchange,
  AES-256). Measured with rustls 0.23.49: OpenSSL 4.1 (the hybrid by default and when it
  ranks X25519 first; P-384 after a HelloRetryRequest when it offers classical groups with
  P-384; P-384 on TLS 1.2) and Windows curl (Schannel, connects). Not tested: browsers with
  rustls 0.23.49, phone browsers, the router's CPU.
- Release workflow: every action is pinned to a commit (the tag is kept as a comment and
  Dependabot moves both), and the job that holds the signing key no longer restores a build
  cache, so the tool that signs is built from the tagged source only. Not run yet: the next
  release or a manual dry run of the workflow is its first run.
- New self-signed HTTPS certificates use a P-384 key and are signed with ECDSA and SHA-384
  (before: P-256 and SHA-256). A certificate that already exists is never replaced: one
  generated by an earlier build keeps working (P-256 and P-384 keys are loaded as PKCS#8;
  a P-256 pair is tested through TLS 1.3 and TLS 1.2 handshakes), so no browser shows a new
  warning after an upgrade. A factory reset generates a P-384 one. Builds up to v0.3.0-rc.2
  cannot read a P-384 key; the upgrade path removes the pair when it installs one of them (see
  Added). `p256` is now a test-only dependency of `owr-api`.

### Fixed
- `owr-api` waits for its listen address instead of exiting when the system does not have it
  yet. On the router it is started before `owr-apply boot` has given the LAN its address, so
  in every boot it failed to bind, exited and was started again a few times, and those
  failures stayed counted for 5 minutes (ten are the end of a service). Now a normal boot
  starts it once. It tries the bind again every 250 ms and says once what it waits for; any
  other bind error still ends the start. Consequence: a boot in which `owr-apply boot` fails
  before its network step is reset at the boot deadline (240 s) instead of after about 2
  minutes, because the API now waits where it used to fail; the third such boot is still a
  failsafe boot. Not run on a router yet.
- A boot counts as running only once the management API listens (`owr-init`, `owr-api`).
  Before, it counted as soon as `owr-api` had been started: an API that crashed before it
  listened, never listened, or could not get its address because `owr-apply boot` had failed
  before its network step still made the boot "running", which reset the boot counter, so
  the router never reached failsafe and could not be managed. `owr-api` now writes
  `/run/ferritewrt/owr-api.pid` once its TLS files load and its address is bound, and `owr-init` uses that file as the
  API's health check. Such a boot is now reset by the watchdog, and the third one is a
  failsafe boot. A service with a health check gets 30 s after its start before failed probes
  count (a slow start is not a failure).
- A slow boot is no longer taken for a failed one (`owr-init`). The boot was overdue after
  120 s, but loading the kernel modules and `owr-apply boot` may take 60 s and 120 s before
  they are stopped: a boot in which they used that time had the watchdog stopped although
  nothing had failed. The boot is now overdue after 240 s, and a test keeps that longer than
  the time limits of the steps the boot waits for.
- A daemon that could not be started no longer resets the router (`owr-init`). The boot
  counted as running only when every service was up, so one that could never be started
  (its program missing with the sandbox off, or the system out of memory or processes) kept
  the boot from ever counting as running: after 120 s the watchdog reset the board, and the
  third such boot was a failsafe boot, at every power-on. The boot now waits only for what
  the management UI needs (`kmodloader`, `owr-apply boot`, `owr-api`); dnsmasq, `owr-netd`,
  pppd, hostapd and dropbear are optional: their failure is logged, shown in the status and
  on the LED, and never resets the board. A daemon that started and then crashed did not
  reset the board before either, but it could delay "running" by its restart delay.
- The release manifest and `build-info.txt` said `"kernel": "unknown"` (v0.3.0-rc.1 and -rc.2):
  the image build looked for a `CONFIG_LINUX_*` symbol that OpenWrt does not set for a target's
  default kernel. It now reads the version from the kernel build tree (`linux-6.18.60`). The
  release workflow rewrites the manifest before it signs and did not pass the kernel version
  on; it now takes it from `build-info.txt`.
- When the management API cannot read a private key from its TLS key file (no `PRIVATE KEY`
  block), the start-up error now names the file.

## [0.3.0-rc.2] - 2026-11-23

### Added
- WAN IPv6 (`network.wan.ipv6 = dhcpv6`, which used to be ignored), end to end in Rust:
  - `owr-net` has a `DHCPv6` prefix-delegation client (`dhcp6`, socket in `linux::dhcp6`):
    Solicit, Request, Renew, Rebind with RFC 8415 timing, replies validated (status codes,
    prefix scope and length, lifetimes), delegated prefixes split into /64s. Tested on virtual
    time against an in-memory server and over a veth pair.
  - The router advertisements take delegated prefixes at runtime (`RaDynamic`,
    `run_dynamic`): they are advertised next to the ULA prefix with lifetimes counted down from
    the lease, the router becomes the default router while one is valid, and a withdrawn prefix
    goes out with lifetimes of zero. Tested over a veth pair.
  - In `owr-apply` the network daemon runs the client; the delegation is split into /64s
    (`br-lan` is subnet 0, a VLAN bridge the subnet of its VLAN id) whose `::1` addresses are
    converged together with the `DHCPv4` lease and advertised to the hosts, which then use the
    router as IPv6 default gateway; a lost delegation is deprecated on the links. The kernel
    takes the WAN address and default route from the ISP's advertisements (`accept_ra = 2` on
    the WAN; on `PPPoE` a default of 2 with the LAN bridges set to 0, and `+ipv6` for pppd).
    Both leases' DNS servers reach `resolv.conf.auto`.
  - The firewall already covers it (DHCPv6 replies and the ISP's router advertisements in, LAN
    to WAN forwarding for both families, no inbound IPv6 unless a rule asks for it, no IPv6
    NAT); a test now pins that. Nothing has run against an ISP.
- `.github/dependabot.yml`: weekly update PRs for the Cargo graph (minor/patch grouped), the
  GitHub Actions in the workflows, and the build image's base (`build/Dockerfile`).
- CI loads every rendered firewall ruleset into a real kernel (`scripts/check-nft.sh`, job
  "firewall rulesets load in a real kernel"): the board defaults and the fixtures in
  `build/nft-check/` are loaded with `nft -f` in a throw-away network namespace, the board's
  ports as dummy links for the flowtable. A negative control must be rejected first, since
  `nft -c` alone accepts rulesets the kernel refuses at commit. All rulesets load.
- PPPoE WAN (`network.wan.proto.type = "pppoe"`), which the web UI already offered but
  apply refused. `owr-apply` writes pppd's options to `/run/ferritewrt/pppoe-wan.conf`
  (0600) and removes them when the WAN is no longer PPPoE; owr-init runs pppd (service
  `pppoe-wan`) while that file exists, confined like dnsmasq and hostapd (`NET_ADMIN`,
  `NET_RAW`, `/dev/ppp`). The firewall's WAN zone covers `pppoe-wan` (NAT, MSS clamp, port
  forwards); the ISP's DNS servers reach dnsmasq through `/etc/ppp/resolv.conf`, which the
  image links into the run directory. `wan.mtu` is pppd's (default 1492); above 1492 the
  WAN port grows to carry it (RFC 4638). `owr-apply render --what pppoe` /
  `owr render pppoe` show the options with the password hidden. IPv6 over PPPoE comes with
  WAN IPv6 above.

### Fixed
- CodeQL stays on GitHub's default setup. An advanced-setup workflow added for a while could not
  upload its results ("advanced configurations cannot be processed when the default setup is
  enabled") and is gone again. The 46 "hard-coded cryptographic value" alerts were test
  fixtures, not production code (dismiss them as "used in tests"); the PPPoE unit tests moved to
  `crates/owr-apply/src/pppoe_tests.rs`.
- The changelog of the earlier releases had a stray entry added to each of their "Added"
  sections by mistake; it is removed and they read as released.
- `cargo deny` failed on RUSTSEC-2026-0542 (`humantime` declared unmaintained, a notice with no
  fix, used for config duration strings and RFC 3339 times). `deny.toml` carries the one
  documented exception; replacing the crate is queued (STATUS, "Follow-ups queued").
- CI was red on every push since Rust 1.100.0 (2026-11-09; CI tracks `stable`): its clippy flags
  `Option::map(..).unwrap_or_default()` (`map_unwrap_or`), which `-D warnings` makes an error in
  the host, aarch64 and test jobs. Fixed at every site with `map_or_else` (not `map_or_default`,
  which would raise the MSRV past 1.99). The workspace manifest no longer lists dependencies no
  crate uses, and `tracing` is a Linux-only dependency of `owr-fw`, the only place it is used.
- Dependency updates merged from Dependabot: `toml` 1.2, `tower-http` 0.7, `rtnetlink` 0.24
  with `netlink-packet-route` 0.34, and `argon2` 0.6 with `password-hash` 0.6 (the salt is now
  drawn by the library from the OS RNG; hash parameters and the PHC policy are unchanged, and the
  salt-length check now counts decoded bytes). The Ubuntu 26.04 build-image bump is deferred
  and ignored by Dependabot until proven on an `-rc` tag.
- Build broken by the merged Dependabot bumps: `rand` 0.10 moved `random_range`/`fill` to
  `RngExt`, `OsRng` to `SysRng` (release key generation) and `from_os_rng` to `from_rng`;
  `netlink-packet-route` is pinned back to 0.33, the version `rtnetlink` 0.23 is built on
  (0.34 alone put two incompatible copies of the message types in the graph). Dependabot now
  groups `rtnetlink` and `netlink-*` so they move together.
- `restart` of a service whose config file was removed (a radio or PPPoE switched off)
  started it anyway, and it failed in a loop; init now only stops it and starts it again
  once the file exists.
- The daemon sandbox never allowed `ioctl` on the devices a profile names (Landlock
  handles device ioctls from ABI 5); they are allowed now, which pppd's `/dev/ppp` needs.

## [0.3.0-rc.1] - 2026-11-04

### Added
- Firmware upgrades from a running router (`crates/owr-upgrade`). A bundle is the release's
  `-sysupgrade.bin`, `SHA256SUMS` and `SHA256SUMS.sig`; it is verified against the release
  key the image ships (`/usr/share/ferritewrt/release.pub`), then the image's hash, its
  `BOARD=` and its version (no downgrade unless asked). `owr-init` stages and verifies the
  bundle before answering, then, with every other process stopped, keeps only
  `/etc/ferritewrt` in the overlay, locks itself in memory and writes kernel and rootfs in
  OpenWrt's order with read-back before rebooting. Single slot: recovery from a failed
  write is the bootloader's.
- `owr upgrade <dir> [--downgrade] [--wipe-settings]`, and `owr upgrade --check <dir>` to
  run the same verification anywhere.
- Control socket request `upgrade <dir> [downgrade] [wipe]`.
- Web UI and API: System -> Firmware upgrade (admin only). The three release files are
  streamed to the router (`PUT /api/v1/system/upgrade/files/{name}`, release names only,
  images up to 128 MiB), checked (`POST /api/v1/system/upgrade/check`: version, board,
  signature) and installed (`POST /api/v1/system/upgrade`) after an inline confirmation;
  "Reset all settings" is off by default, a downgrade must be ticked explicitly.
- Confined network daemons: dnsmasq, odhcpd and hostapd start through
  `owr-init --sandbox <profile>`, which reduces the capability bounding set to what each
  needs, sets `no_new_privs`, limits the file system with Landlock (no `/etc/ferritewrt`, no
  data partition, no block devices, writes only to its own state files) and denies module,
  mount, namespace, kexec, reboot, ptrace, bpf, `io_uring`, keyring and clock syscalls with
  seccomp, then execs the daemon. Fails closed; `/etc/ferritewrt/sandbox.off` turns it off.
  New dependencies: `landlock`, `seccompiler`, `libc` (pure Rust).
- Network daemon `owr-apply netd` (service `owr-netd`): runs the WAN DHCPv4 client and
  applies its leases, and sends IPv6 router advertisements (`owr-net` `ra`: SLAAC prefix and
  RDNSS, RFC 4861 timing, answers router solicitations) on every LAN-side bridge with a ULA
  /64. Router lifetime 0: LAN hosts get IPv6 addresses and the router as DNS server, not an
  IPv6 default route (no WAN IPv6 yet). `owr-apply render --what netd` / `owr render netd`
  print its plan; `<run_dir>/netd.json` changing restarts it; SIGHUP restarts it cleanly.

### Fixed
- The WAN DHCPv4 client was never started by any process, so a router on the default
  (DHCP) WAN would not have obtained a WAN address.
- `scripts/linux-tests.sh` reported success when a Linux test failed (the exit status of a
  `tail` pipe was checked) and ran crate binaries as if they were tests.
- owr-init started the management API from `/usr/bin/owr-api`, but the image installs it as
  `/sbin/owr-api`, so the web UI would not have started on the router. A test now checks
  that every program init starts is one the image build installs.
- The image build treated `owr-apply` as optional; it is required now (without it the
  router boots to the rescue console with no network configuration), and the finished
  rootfs is checked for every FerriteWRT binary.
- Documentation brought up to date with 0.3.0 (README, architecture, status, roadmap,
  crate READMEs); `keys/README.md` described the key as compiled in and the effect of
  losing the seed wrongly.

### Removed
- odhcpd: not built into the image, no service, no sandbox profile. It needed ubus and UCI,
  so IPv6 on the LAN never worked with it.

### Changed
- The release signature contract (`SHA256SUMS`, `SHA256SUMS.sig`) lives in `owr-upgrade`
  and is shared by `owr release` and the router; release versions now follow semver
  pre-release rules strictly (no empty identifiers such as `1.2.3-a..b`).
- The image build installs `keys/release.pub` and checks it in the rootfs.

## [0.2.1] - 2026-11-04

### Security
- `owr-init` no longer treats the initramfs test boot as a flash boot on the GL-MT6000.
  It decided from the absence of `root=` on the kernel command line, but the board's DTS
  appends `root=PARTLABEL=rootfs` to every boot, so the v0.2.0 initramfs image would have
  mounted and overlaid the router's existing `rootfs_data` partition. It now decides from
  the filesystem mounted at `/` (RAM-backed: tmpfs, ramfs, rootfs) and leaves storage
  untouched when that cannot be read. Do not boot the v0.2.0 initramfs image.

### Changed
- `docs/STATUS.md` and `docs/ROADMAP.md` describe the current state (image build and
  releases working, first hardware session checklist); docs no longer call the router
  binaries PIE: rustc links them as fixed-address static executables for this target.

## [0.2.0] - 2026-11-03

### Added
- Router porting: `docs/PORTING.md` (procedure, support limits, where every board field
  comes from in OpenWrt), `scripts/openwrt-device-facts.sh` (support verdict and every
  hardware fact for one OpenWrt device, plus `--search`), and the `/ferrite-forge` Claude
  Code skill that drives the same workflow.
- Repository tests (`crates/owr-board/tests/repo_boards.rs`): every board file is
  registered, its diffconfig selects the device, module lists match the diffconfig, and
  nothing repeats the shared config.
- CI checks the OpenWrt config of every board, not only the reference board.

### Changed
- OpenWrt config split into `build/openwrt/common.diffconfig` (shared policy) and a short
  per-board diffconfig; kernel options of one OpenWrt target moved to
  `kernel-<target>.fragment` (`kernel-mediatek.fragment` holds the MediaTek watchdog).
- `build-image.sh` derives the Rust target from the board's `[soc] arch` and refuses
  unsupported architectures with a pointer to the porting guide.
- `ARCHITECTURE.md` moved to `docs/ARCHITECTURE.md`; README and docs describe FerriteWRT
  as firmware for OpenWrt-supported routers, with the Flint 2 as reference board.

### Fixed
- `boards/glinet_gl-mt6000.toml` listed `kmod-fs-f2fs`, which the build never selected
  (f2fs is built into the kernel).
- Kernel fragment: `INIT_STACK_ALL_ZERO` now takes effect (OpenWrt's generic config chose
  `INIT_STACK_NONE` in the same choice, which won); `ARM64_BTI_KERNEL` is dropped because
  Linux 6.18 makes it unavailable with GCC. The 0.1.2 firmware build stopped on both.
- Release workflow saves the OpenWrt build cache even when the build fails, so a later
  attempt does not rebuild the toolchain.

## [0.1.2] - 2026-11-03

Not published: the firmware build failed at the kernel config check fixed in 0.2.0.

### Fixed
- OpenWrt diffconfig: select `input-support`, which gates `kmod-input-evdev` in the
  pinned tree; `make defconfig` silently dropped the module before.
- CI verifies the diffconfig on every push and names any setting that did not take
  effect; the firmware job frees runner disk space before building.

## [0.1.1] - 2026-11-03

Not published: the firmware build failed on the diffconfig problem fixed in 0.1.2.
The `v0.1.0` tag never produced a release either (workflow failed before signing).

### Fixed
- Release workflow: the publish job runs in the `Release` environment, one run per tag,
  and the firmware build writes its log tail to the job summary when it fails.
- Shell scripts carry the executable bit (version compliance could not run on Linux).
- Audit rate-limit integration test no longer depends on argon2 finishing four
  verifications within a second.
- CI test jobs report failing tests as annotations.

## [0.1.0] - 2026-11-03

First tagged release. Nothing in it has run on hardware yet; the images are for the
initramfs TFTP test boot described in `docs/STATUS.md`.

### Added
- Phase-1 scaffold for the GL.iNet Flint 2 (GL-MT6000): board descriptor, typed
  configuration, network planner with DHCPv4 client, nftables renderer, hostapd
  renderer and control client, PID 1 supervisor, HTTPS management API with embedded
  web UI, apply orchestration, `owr` CLI, and the OpenWrt-based image build.
- FerriteWRT branding: brand assets in `assets/brand/` (Fe tile lockup, mark, favicon),
  UI header and page titles, `ferritewrt` identifiers for runtime paths, artifact
  names, the release manifest `project` field and the signature header.
- Release tooling: `owr release {keygen,sums,manifest,sign,verify,show}`, signed
  `SHA256SUMS`, `manifest.json`, versioned artifact names, release workflow with
  build-provenance attestations, and `scripts/check-version.sh` compliance check.
- GitHub Actions CI: fmt, clippy, host and Linux tests, dependency policy, UI checks,
  static aarch64 build.

### Security
- Pure-Rust dependency graph enforced by `cargo deny`; hardened kernel fragment;
  default-deny WAN firewall; LAN-only HTTPS management with argon2id, CSRF and RBAC.
