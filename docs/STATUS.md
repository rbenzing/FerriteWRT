# Project status (2026-12-24)

Where FerriteWRT stands and what the next hardware session must do. Read this before
touching a router.

## Resume here
- **No image before v0.3.1-rc.2 can boot (found 2026-12-24).** Every version from v0.2.0 to
  v0.3.1-rc.1 mounts a tmpfs on `/run` as a required step while the root is read-only, and
  the image has no `/run` directory: the boot ends in the rescue shell with "base mounts
  failed", from flash and from the initramfs image. Established by listing the root file
  system of the v0.3.1-rc.1 sysupgrade image and by reading the source of each tag; not
  observed, since no image has run on a router. Fixed in v0.3.1-rc.2 (the overlay ships
  `/run` and the image build checks it). **Use no earlier image for the first hardware
  session.**
- **Released:** **v0.3.0** (tagged and published 2026-12-22 by the release workflow): signed upgrades, confined daemons, the Rust network daemon, PPPoE, WAN IPv6 with
  DHCPv6 prefix delegation, and what is listed under "since rc.2" below. It was tagged
  without a boot on a router: no v0.3.0 build, the release candidates included, has run on
  hardware. Its downloads were checked with `owr release verify` and `owr upgrade --check`
  (the signature, every hash, and "FerriteWRT 0.3.0 for glinet_gl-mt6000"), as those of rc.2
  were. v0.2.1 is the stable release before it. v0.3.0-rc.1 and -rc.2 are the pre-releases.
  **Known defect in v0.3.0 (and both release candidates), found by reading the code:** on a
  DHCP or static WAN the confined dnsmasq is refused the ISP's DNS server list once it is
  replaced, so hosts on the LAN would get no name resolution. `touch
  /etc/ferritewrt/sandbox.off` and a reboot avoid it; the fix is in v0.3.1-rc.1 (CHANGELOG
  `[0.3.1-rc.1]`, "Fixed").
- **Release candidate:** **v0.3.1-rc.2** (tagged 2026-12-24, published by the release
  workflow as a GitHub pre-release), the image for the first hardware boot. Its console
  shell finds `setsid`, and it is the first image whose build checks that the programs the
  code runs and the directories `owr-init` mounts on are in the root file system: the
  release run, which fails when one is missing, succeeded (the image build took about 80
  minutes). Its downloads were checked with `owr release verify` and `owr upgrade --check`
  (the signature, every hash, and "FerriteWRT 0.3.1-rc.2 for glinet_gl-mt6000"), and its
  manifest names kernel 6.18.68 and the pinned OpenWrt commit. Both root file systems were
  listed (869 entries each). The one in the sysupgrade image has `/run`, and its file list
  differs from v0.3.1-rc.1's by that directory only. The one in the initramfs image has it
  too, and its start script copies every top-level directory to a tmpfs and starts
  `/sbin/init`, which is `owr-init`. Not checked yet: a boot. v0.3.1 follows once it boots;
  anything that fails is fixed and shipped as the next `-rc.N`.
- **Release candidate before it:** **v0.3.1-rc.1** (tagged 2026-12-22, published by the
  release workflow as a GitHub pre-release). It is the first
  image built from the moved OpenWrt pin and the first without `odhcp6c`; the build took
  about an hour. Its downloads were checked with `owr release verify` and
  `owr upgrade --check` (the signature, every hash, and "FerriteWRT 0.3.1-rc.1 for
  glinet_gl-mt6000"), and its manifest names kernel 6.18.68 and the pinned OpenWrt commit.
  The root filesystem inside its sysupgrade image was listed (868 entries): `/sbin/init` is
  `owr-init`, and `kmodloader`, `dnsmasq`, `hostapd`, `pppd` with `pppoe.so`, `nft`, both
  `mkfs` and the shell are where the code runs them; dropbear, uhttpd, rpcd, odhcpd,
  odhcp6c, logd and apk are absent.
  **Known defect in v0.3.1-rc.1 (and every image before it), found in that list:** the
  console shell runs without `setsid` (the code named `/bin/setsid`, the image has
  `/usr/bin/setsid`), so it has no controlling terminal and Ctrl-C is expected not to stop
  a command: on these images run nothing in the rescue shell that does not end by itself
  (`ping -c 3`, not `ping`). Fixed in v0.3.1-rc.2.
  It cannot boot (first point above); v0.3.1-rc.2 replaces it.
- **In v0.3.0 since rc.2** (see `CHANGELOG.md` `[0.3.0]`): the router binaries are
  static-PIE, checked in CI by starting each under qemu-user; `humantime` is replaced by
  `owr_common::time` (no `deny.toml` exception left); the kernel version is read from the
  kernel build tree, so a manifest no longer says `"kernel": "unknown"` (rc.2's does); the
  dependency advisories reported since rc.2 (RUSTSEC-2026-0620, -0649, -0650, -0659) are
  cleared by `ed25519-dalek` 3.0 and a lockfile update; the HTTPS server offers AES-256-GCM
  only, pins with handshake tests what is negotiated (the hybrid post-quantum key exchange for
  every client that offers it, then P-384) and generates P-384 certificates (existing
  certificates are kept; the upgrade path removes them when it installs v0.3.0-rc.2 or older,
  which cannot read a P-384 key); the `ferrite-forge` skill is also offered to Codex and
  Gemini CLI from `.agents/skills/` (one procedure, which the Claude Code skill reads); the
  release workflow pins its actions to commits, builds the signing tool without a restored
  cache and keeps the kernel version in the published manifest (not run yet); `owr-init`
  takes the data partition over on the first boot from flash (formats it unless it holds the
  expected filesystem, empties it when it holds no FerriteWRT settings) where it used to refuse
  or to reuse what other firmware left; a daemon that cannot be started (hostapd, dnsmasq,
  pppd, `owr-netd`, dropbear) no longer makes the watchdog reset the board; a boot counts as
  running only once the management API listens, and is overdue after 240 s instead of 120 s;
  `owr-api` waits for the LAN address instead of exiting when it is started before the
  network is configured.
- **In v0.3.1-rc.1 since v0.3.0** (see `CHANGELOG.md` `[0.3.1-rc.1]`): no new function. One MAC
  address type in `owr-common` for the settings and both plans (`owr-net` no longer reads a
  signed part such as `+a` as valid); a configuration save validates the document once;
  `owr-init` holds service times as durations (service file keys unchanged). The OpenWrt
  commit is pinned as the submodule pointer `upstream/openwrt`, which Dependabot proposes to
  move every week (`docs/BUILD.md`, "The pinned OpenWrt tree"). Its first pull request is
  merged: the pin moved from `c1bd42c934` to `c6e8112eb4`, which is kernel 6.18.60 to
  6.18.68 (CI named that change as a notice on the pull request) and 1541 OpenWrt commits in
  all, among them changes to the Wi-Fi driver stack (the `mac80211` patches) and to the
  MediaTek boot loader packages. **No image had been built from the new pin** before this
  release candidate: CI proved only that the board's config survives it, so the release run
  of the rc was the first build (it succeeded), and a boot on a router comes before v0.3.1
  (`docs/BUILD.md`). Fixed since v0.3.0: the dnsmasq sandbox
  defect above (the DNS list moved to `/run/ferritewrt/dns/`, which the profile grants as a
  directory), and both DHCP clients no longer follow a server into renewing every second
  (floors of 30 s). `odhcp6c` left the image. More generated-input tests (`owr-net`,
  `owr-api`). **Privilege separation**: `owr-api` and `owr-netd` are confined and change
  nothing themselves; the new applier service `owr-applyd` (`owr-apply serve`) installs the
  settings the API staged and converges the network with the daemon's leases, one request
  at a time (`docs/ARCHITECTURE.md`, "Who changes what"; limits in `SECURITY.md`). The
  Linux tests of all this (the applier behind its socket, the API and the network daemon
  under their Landlock profiles, the Landlock rule of the DNS list) ran in CI and pass; no
  other machine has run them. **Init's control socket takes a token**: a request counts
  only when it starts with the 32 random bytes init writes to `/run/ferritewrt/init.token`
  at each boot, which of the confined daemons only the management API can read, and the
  sandbox keeps a daemon's signals from every process it did not start (init reboots on a
  signal too), so a taken-over dnsmasq, hostapd, pppd or `owr-netd` can no longer have init
  reboot or upgrade the router. Not seen yet: any of this on a router.
- **In v0.3.1-rc.2 since v0.3.1-rc.1** (CHANGELOG `[0.3.1-rc.2]`): the weekly check for known
  CVEs in the C components (the `cve` workflow; it ran on the reference board's config and
  on a pin update); the root file system has `/run`; the console shell's `setsid` path is
  fixed; the image build fails when a program the Rust code runs, or a directory `owr-init`
  mounts on, is missing from the root filesystem (`IMAGE_PROGRAMS` and `IMAGE_DIRS` in
  `build/build-image.sh`, tied to the code by tests). Those build checks ran for the first
  time in the release run of this rc, and passed. The pinned OpenWrt commit moved from
  `c6e8112eb4` to `fe23acf365` (78 commits, kernel still 6.18.68, nothing in the MediaTek
  target or the Wi-Fi driver stack), and `tokio` and `libc` were updated. Also seen in the
  image list and not changed:
  the optional SSH service runs `/usr/sbin/dropbear`, which no image contains, so turning
  SSH on in the settings gives a failing service and no SSH.
- **Waiting on the owner:** boot the v0.3.1-rc.2 initramfs image on the Flint 2 with the
  checklist below (no earlier image: none can boot). If it works, release v0.3.1
  (`docs/VERSIONING.md`); anything that fails is fixed and shipped as the next `-rc.N`.
- **Next work without hardware**: little is left that can be proven without a router. Of
  the privilege separation, separate users for the confined daemons and routing the `owr`
  command through the applier can be built here; confining the applier itself cannot
  (ROADMAP, phase 2). The rest of the open list is
  large (a Rust DHCP/DNS server) or hardware-bound; the image-build items left (busybox trim,
  no procd/ubus) were audited and wait for a router (ROADMAP).
- **Housekeeping:** delete the dead tags `v0.1.0`/`v0.1.1` (no release behind them); add
  a "do not boot the initramfs image" note to the v0.2.0 release; the follow-ups below.

## What exists and is verified

| Area | Verified how |
|---|---|
| Board descriptor (`boards/glinet_gl-mt6000.toml`) | Parsed + cross-validated by `owr-board` tests; values traced to the OpenWrt DTS and image recipe |
| Typed config (`owr-config`) | Unit tests incl. proptests; secrets never echoed in parse errors; argon2 params bounded |
| Firewall renderer (`owr-fw`) | Snapshot tests of the nft ruleset; every CI run loads the rendered rulesets (board defaults plus `build/nft-check/*.toml`: VLANs, port forwards, every custom-rule kind, static WAN, offload on and off) into a real kernel with `nft -f` in a throw-away network namespace (`scripts/check-nft.sh`), after a negative control proves the kernel rejects a bad ruleset; Linux applier tested with a fake `nft`; name allow-list prevents comment injection |
| Wi-Fi renderer + hostapd control client (`owr-wifi`) | Snapshot tests of hostapd.conf; control-socket client tested on Linux against a fake hostapd |
| Network planner + DHCP clients (`owr-net`) | Planner proven idempotent by an in-memory kernel simulator and proptest; DHCPv4 and DHCPv6 codecs, the DHCPv6 reply analysis and the router solicitation check fed generated input (proptest); property tests pin that no server-sent times make a client renew sooner than 30 s; state machines tested with fake transport |
| PID 1 (`owr-init`) | Host tests on the pure state machines; supervisor smoke-tested in `--test-mode` on Linux (WSL) |
| Init's control socket and its token (`owr-init`) | Host tests: no line of generated bytes passes the check unless it starts with the token (proptest), the token file parses back and nothing else does, the profiles as data let only the management API read it. Written for Linux and first run by CI: init's real socket refuses every request without the token and none reaches the event loop; threads under the real Landlock profiles of dnsmasq, hostapd, pppd and `owr-netd` connect but cannot read the token (by name or through `/proc/self/root`), the thread under the API's profile is served; a confined thread is refused a signal to a process started outside its sandbox and allowed one to a process it started (CI fails this on a kernel without signal scoping). Not run on a router |
| Daemon sandbox (`owr-init --sandbox`) | Launcher run as root under WSL: capability bounding set, `no_new_privs`, seccomp filter mode and a denied `mount` checked from inside the confined process; Landlock refuses writes outside the profile. A Linux test (no root; CI requires Landlock for it) shows that a file replaced by rename is refused through a grant on the file and readable through a grant on its directory |
| Upgrades (`owr-upgrade`, `owr upgrade`, UI) | Signature, hash, board, version and image-reader checks unit-tested, including tampered and malformed bundles; the write plan executed against files with read-back; API upload, check and install tested against the mock and the real backend |
| HTTPS API (`owr-api`) | Tests incl. real TLS 1.2/1.3 handshakes that pin the cipher and key exchange policy (AES-256-GCM, hybrid `X25519MLKEM768` with classical fallback) and show that a P-256 certificate built the way earlier builds did still serves; CSRF/RBAC/rate-limit/audit behaviour; generated requests over every route (`tests/fuzz.rs`) for a client without a session, a viewer, an administrator session without the CSRF token and an administrator |
| Web UI | Driven in Chromium via Playwright against the mock backend: setup wizard, dashboard, network, wireless pages |
| Mapping + apply orchestration (`owr-apply`) | Snapshot tests for nft/hostapd/dnsmasq output; apply step order host-tested |
| Applier (`owr-apply serve`) and privilege separation | Host tests: every refusal leaves the settings file as it was (missing, oversized, damaged, wrong board, no enabled administrator, not renderable); generated histories of staging and asking (proptest) show the stored settings change only by a commit of staged settings that pass every check and stay loadable; the wire format survives any bytes; a lease file past 64 KiB is ignored; the network daemon's plan reads back as it was written. The sandbox profiles are checked as data: only the API reaches the settings directory, nobody confined can create or replace a file of the applier, staging and leases are each writable by one profile. Written for Linux and **first run by CI**: the applier behind its real socket (settings cannot come over it, silent clients hold nobody up, two requests never run at once), the API's and the network daemon's own code under their profiles with Landlock enforced, the staged file being a link, a directory or a FIFO |
| Network daemon (`owr-apply netd`) | Router advertisements checked byte for byte over a veth pair on Linux (WSL), including the rate-limited answer to a solicitation; shutdown on SIGTERM tested; the DHCP lease hand-off reuses the apply path |
| Cross-compilation | Every binary builds as a static-PIE executable for `aarch64-unknown-linux-musl` with no C toolchain; CI checks the ELF and starts each one under qemu-user (see "Binary hardening") |
| OpenWrt image build | Runs in the release workflow (Docker); kernel and package config checked line by line; every board's config checked on each push |
| Releases | v0.2.0, v0.2.1, v0.3.0 and the pre-releases v0.3.0-rc.1 and v0.3.0-rc.2 published by the release workflow: factory, sysupgrade and initramfs images, `SHA256SUMS` signed with the release key, provenance attestations. The v0.3.0 run was the first of the workflow with pinned actions and an uncached signing tool, and its downloads pass `owr release verify`. v0.3.0 is published without a hardware boot. v0.3.1-rc.1 and v0.3.1-rc.2 are published as pre-releases and their downloads pass the same checks. No image before v0.3.1-rc.2 can boot ("Resume here", first point) |
| Dependency policy | `cargo deny check` clean: no C/asm crates, permissive licenses, no advisories |
| Known CVEs in the C components | `scripts/cve-check.mjs`: its logic is unit-tested (`node --test scripts/*.test.mjs`), and the `cve` workflow ran it in CI on the reference board's expanded config (PR #35): 16 components looked up, four CVEs, each reviewed in `build/openwrt/cve-review.json`; the kernel matches 142 records (counted, not gated). Not looked up: 47 packages without a CPE id, among them the Wi-Fi drivers (cfg80211, mac80211, mt76). The scheduled Monday run has not fired yet |

Linux-only code paths are exercised by `scripts/linux-tests.sh` (builds the test
binaries for x86_64 musl and runs them as root inside the WSL `docker-desktop` distro;
a failing test fails the script).

## What is NOT verified yet

- **Nothing has booted on a Flint 2.** The netlink appliers, the nft loader, mounts,
  pivot_root, the watchdog thread, uevent/evdev readers and LED writes are
  compile-checked and reviewed but have never run against a real kernel.
- Taking over the data partition on the first boot from flash has not run on a router: what
  the stock firmware and its recovery leave on `rootfs_data` is not known, and `mkfs.f2fs` over
  old content and the removal of a foreign overlay have only run as unit tests of the decisions
  (the probe, and the removal in a temporary directory). That the kernel mounts an f2fs from
  its second superblock copy is taken from the kernel source, not tried. A foreign partition
  whose files cannot be removed still means failsafe at every boot (`owr-init` README).
- Boot health (which services the boot waits for, when the watchdog stops being petted) is
  verified by a simulation of whole boots on the real service set and state machines
  (`crates/owr-init/tests/boot_health.rs`), not on a router. The simulation assumes what the
  code says about `owr-api`: it listens on the LAN address, which exists once `owr-apply boot`
  has configured the network, and waits for that address when started before that (tested on
  the binary: unit tests on every host, and a Linux test that starts it on an address the
  system does not have). So a normal boot is expected to start `owr-api` once, with
  `restarts` and `failures` at 0 in the status. Only when the LAN gets its address more than
  about 30 s after the API's start does `owr-init` restart the waiting API (it is not healthy
  yet), about every 36 s: up to 3 times while `owr-apply boot` uses its whole time limit, and
  each counts as a failure for 5 minutes (10 are the end of a service). None of this has been
  watched on a router, and neither has how long `owr-api` needs from its start until it
  listens (it gets 30 s before failed health probes count). Limits: a boot counts as running
  once the API listens, so one that listens and fails later (at the first request, say) is not
  answered with a reset or failsafe; and when `owr-apply boot` fails before its network step,
  the LAN has no address, the API cannot listen, and after 3 such boots the router is in
  failsafe (console only) instead of running without a way to manage it. Each of those boots
  is reset at the deadline (240 s): the API waits, it does not fail.
- hostapd.conf has not been checked with a real hostapd (it has no dry-run mode). The nft
  rulesets load in CI, but with Ubuntu's older nft 1.0.x rather than the router's 1.1.7,
  and without `flags offload` (hardware flowtable offload needs the MT7986).
- The network daemon (`owr-netd`) has not run on the router: the WAN DHCP lease, the
  router advertisements on `br-lan` and clients taking a ULA address from them. IPv6 on
  the LAN is ULA only (`network.lan.ipv6 = ula`): hosts get an address and the router as
  DNS server but no IPv6 default route, because there is no WAN IPv6 yet (DHCPv6-PD,
  phase 2).
- PPPoE WAN has not run against an ISP: pppd with the options `owr-apply` renders, its
  sandbox profile, the ISP's DNS servers reaching dnsmasq. IPv6 over PPPoE is not set up.
- The HTTPS policy (AES-256-GCM only, hybrid `X25519MLKEM768` key exchange) has not been
  checked against phone browsers (Android Chrome, Samsung Internet, iOS Safari); it was
  measured with desktop Chrome, Edge and Firefox and with Schannel and OpenSSL clients only.
  The browsers were measured before rustls 0.23.49 made the server rank the key exchange
  groups; with it only OpenSSL 4.1 and Schannel were measured.
- The downgrade guard (removing the HTTPS certificate when installing v0.3.0-rc.2 or older)
  is host-tested only: it has not run in init's shutdown on a router.
- The `ferrite-forge` skill has not been run with Codex or Gemini CLI. It sits in the folder
  their documentation names and has been run with Claude Code only.

## Do not boot the v0.2.0 initramfs image

`owr-init` in v0.2.0 decided "initramfs boot" from the absence of `root=` on the kernel
command line. The GL-MT6000 DTS appends `root=PARTLABEL=rootfs rootwait` to every boot,
the initramfs one included, so v0.2.0 would have mounted the router's existing
`rootfs_data` partition and overlaid it. v0.2.1 decides from the filesystem at `/`
(tmpfs after OpenWrt's initramfs `/init`, squashfs on a flash boot) and leaves storage
alone when in doubt. In v0.2.1 owr-init starts the management API from `/usr/bin/owr-api`,
which the image does not contain. None of this matters in practice: no image up to
v0.3.1-rc.1 gets past its first mounts ("Resume here"). For the first hardware session use
v0.3.1-rc.2.

## First hardware session (initramfs, nothing is written to flash)

Procedure details (U-Boot variables, addresses) are in [BUILD.md](BUILD.md).

1. Download the release, check it: `owr release verify . --pubkey keys/release.pub`
   (or `sha256sum -c SHA256SUMS`).
2. Serial console on the UART header, 115200 8N1. PC at `192.168.1.254` serving
   `ferritewrt-glinet_gl-mt6000-vX.Y.Z-initramfs-kernel.bin` over TFTP, cable in a LAN port.
3. Stop U-Boot, `tftpboot 0x46000000 <file>`, `bootm 0x46000000`.
4. On the console, confirm before anything else:
   - `root filesystem: tmpfs` and `initramfs boot (root filesystem in RAM): data partition
     untouched` in the owr-init log;
   - `grep -E 'f2fs|overlay|mmcblk' /proc/mounts` prints nothing.
   If either is wrong, power off: the next boot returns to whatever is on the eMMC.
5. Then, from the rescue shell: `owr status`, `owr check`,
   `nft -c -f /run/ferritewrt/firewall.nft`, `hostapd -t` style checks of
   `/run/ferritewrt/*.conf`, a LAN client getting a DHCP lease, NAT to the WAN, both
   radios beaconing, the UI at https://192.168.8.1. Open the UI from a phone as well and note
   the browser and whether it loads.
   From v0.3.0 the WAN lease comes from `owr-netd`: `owr status` lists it running,
   `/run/ferritewrt/netd/lease-eth1.json` holds the lease (`/run/ferritewrt/lease-eth1.json`
   in v0.3.0), and `/run/ferritewrt/netd.json` shows what it runs.
   From v0.3.1-rc.1, `owr-api` and `owr-netd` are confined and `owr status` lists the
   applier `owr-applyd`. Check: the UI loads and a saved change takes effect (the journal of
   `owr-applyd` says `settings installed`); the WAN gets its address after a lease (the
   journal of `owr-netd` says `lease applied`); the journal has no
   `sandbox owr-api:` or `sandbox owr-netd:` line naming a missing path, and no
   `Permission denied` from either. If the UI does not come up, create
   `/etc/ferritewrt/sandbox.off` from the rescue shell, reboot, and report the journal.
   Init's control socket takes a token on these builds: `ls -l /run/ferritewrt/init.token`
   shows a 65-byte file with mode 0600; `owr status` works from the rescue shell; a reboot
   from the UI works (the API read the token under its profile); the journal has no
   `control request without the token refused` line and no `does not scope signals` line,
   and init's line `control socket open, token drawn (N ms)` says how long that took, which
   is mostly the wait for the kernel's random number generator (assumed short, not yet
   seen). With `network.lan.ipv6 = ula`, a LAN client should get an `fd..`
   address and the router's `fd..::1` as DNS server.
   With `network.wan.ipv6 = dhcpv6` on a line that delegates a prefix: `/run/ferritewrt/
   netd/lease6-eth1.json` (`lease6-pppoe-wan.json` on PPPoE) holds the delegation, `br-lan` has
   `<prefix>::1/64`, `ip -6 route` has a default route from the ISP's advertisement, a LAN client
   gets a global address and the router as default gateway, and `ping -6` out works. The
   journal of `owr-netd` names the first thing that is missing (no Advertise, no
   advertisement from the ISP, a refused address).
   On builds after v0.3.0-rc.2, `owr status` shows `owr-api` as healthy once it listens. Note
   its `restarts` and `failures` (0 expected: it waits for the LAN address) and, from the
   journal, the time from `boot reached running`: these are assumed, not yet seen.
   From v0.3.0 dnsmasq and hostapd (and pppd on a PPPoE WAN) run confined
   (`owr-init --sandbox`). If one of
   them keeps restarting, its journal (`owr` UI logs, or the console) names the refused
   step or file; `touch /etc/ferritewrt/sandbox.off` and restart it to confirm the sandbox
   is the cause, and report the message so the profile can be fixed.
6. Only after all of step 5 works, flash `factory.bin` (BUILD.md, "Flashing"). The first boot
   from flash erases the data partition; note what the console says it found there
   (`... holds ...: formatting` or `data partition held data of other firmware`).

Record what failed (console log, `owr status` output) in an issue; each failure is a
patch release.

## Follow-ups queued

- The phase 2 list in [ROADMAP.md](ROADMAP.md).
- First upgrade on hardware: from a flashed v0.3.0 or later, upgrade to the next release
  through the UI and through `owr upgrade`; watch the console for the prune, the three
  writes and the reboot, and check that settings survived. Untested so far: the partition
  writes on the eMMC, `mlockall` under the running rootfs, and the GL.iNet U-Boot accepting
  the kernel written this way.

## Binary hardening

The router binaries are **static-PIE** musl executables: no dynamic dependencies, position
independent (ASLR for the executable itself), RELRO, immediate binding and a non-executable
stack. rustc's target spec for `aarch64-unknown-linux-musl` does not enable
`static-position-independent-executables` (the x86_64 musl target does), so a plain build links
a fixed-address `ET_EXEC`. The CI "router binaries" job and `build/build-image.sh` link through
`build/pie/rust-lld`, a wrapper that gives `rust-lld` the line the x86_64 target uses
(`rcrt1.o`, `crtbeginS.o`, `-static -pie --no-dynamic-linker`; it passes through unchanged if
rustc ever does this itself). Every such build runs `scripts/check-binaries.sh`: the ELF type
and program headers, no needed libraries, RELRO and `now`, and each binary started with `--help`
under `qemu-aarch64` (the static-PIE start-up relocates the binary itself, so a wrongly linked
one dies there). The image build runs it again on the binaries inside the finished rootfs. A
plain local `cargo xbuild` is still a fixed-address executable. Not run on the router yet.
