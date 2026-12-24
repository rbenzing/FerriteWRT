# Roadmap

Current state and the next hardware step are in [STATUS.md](STATUS.md).

## Phase 1: Rust control plane, OpenWrt kernel
- Done: board descriptor + validation, typed config, planners/renderers for network,
  firewall and Wi-Fi, PID 1 supervisor, HTTPS API + UI, OpenWrt image build.
- Done: tag-driven releases (CI-built images, `SHA256SUMS` signed with ed25519, build
  provenance attestations); published v0.2.0 and v0.2.1 (v0.2.1 makes the initramfs test
  image safe, see STATUS.md).
- Done: porting path for other OpenWrt routers (`docs/PORTING.md`,
  `scripts/openwrt-device-facts.sh`, the `ferrite-forge` skill for Claude Code, Codex and
  Gemini CLI (run with Claude Code only), per-board CI config check).
- Kept C daemons: hostapd, nft, dnsmasq, ppp, busybox (rescue),
  e2fsprogs/f2fs-tools, uboot-envtools, fitblk.
- **Open exit criteria:** initramfs image boots on a Flint 2 via U-Boot TFTP, LAN bridge +
  DHCP + NAT + both radios work, UI reachable at https://192.168.8.1.

## Phase 2: shrink the C surface, finish upgrade path

Done in v0.3.0-rc.1 (pre-release), untested on hardware:
- `owr-upgrade` verifies the signed release bundle, init writes kernel and rootfs with
  read-back and keeps `/etc/ferritewrt`; `owr upgrade` and the web UI start it. Single
  slot: the reference board has one kernel and one rootfs partition, so recovery from a
  failed write is the bootloader's. A/B with a U-Boot boot counter needs a repartitioned
  layout and is not planned for the Flint 2.
- Landlock + seccomp + capability bounding for dnsmasq and hostapd, applied by
  `owr-init --sandbox`.
- odhcpd replaced by the network daemon `owr-apply netd` (service `owr-netd`): router
  advertisements in `owr-net` (SLAAC prefix + RDNSS on every LAN-side bridge with a ULA
  /64) and the WAN DHCPv4 client, which until then no process started. No DHCPv6 server:
  RDNSS covers DNS for current Windows, macOS, iOS, Android and Linux clients.

Done in v0.3.0-rc.2 (pre-release), untested on hardware:
- PPPoE WAN: `owr-apply` renders pppd's options (0600) and the firewall's WAN zone covers
  `pppoe-wan`; owr-init runs pppd confined (`pppoe-wan`), the ISP's DNS servers reach
  dnsmasq through `/etc/ppp/resolv.conf`. IPv6 over it is WAN IPv6 below.

Done in v0.3.0 since v0.3.0-rc.2, untested on hardware:
- Position-independent Rust binaries: static-PIE through `build/pie/rust-lld` in the CI cross
  job and the image build, checked by `scripts/check-binaries.sh` (ELF, no needed libraries,
  hardening) and started under qemu-user. Not run on the router yet.
- HTTPS policy of the management API: AES-256-GCM only, the hybrid `X25519MLKEM768` key
  exchange for every client that offers it, whatever the client's order (the server's choice
  since rustls 0.23.49), pinned by handshake tests, and P-384 certificates for new installs.
- First boot over other firmware: `owr-init` formats the data partition unless it holds the
  expected filesystem and empties one without FerriteWRT settings, where it used to refuse
  (failsafe at every boot) or to reuse a foreign overlay. Not run on the router yet.
- Boot health: only `kmodloader`, `owr-apply boot` and `owr-api` decide whether a boot is
  running; a daemon that cannot be started never makes the watchdog reset the board. The API
  counts once it listens (health check), and the boot deadline (240 s) is longer than the
  time limits of the steps the boot waits for. Started before the LAN has its address, the
  API waits for it.

Open:
- WAN IPv6 (done, untested on hardware): the DHCPv6 prefix-delegation client (`owr-net`,
  replaces `odhcp6c`, which is no longer in the image), advertisements that carry the delegated prefix, the
  `owr-apply` integration (a /64 per bridge, `accept_ra`, `+ipv6`, persisted lease, DNS) and
  the firewall, which already served IPv6 (a test pins it). Left: an rc to try it on hardware,
  and `IA_NA` for an ISP that insists on a DHCPv6 address (the WAN address is SLAAC today).
- Confine `owr-api`, `owr-apply` and `owr-netd`. **Done in v0.3.1-rc.1, not yet on hardware**:
  privilege separation. `owr-api` and `owr-netd` run under sandbox profiles and change
  nothing themselves; the applier service `owr-applyd` (`owr-apply serve`) installs the
  settings the API staged and converges the network with the daemon's leases, one request
  at a time, over a socket that takes three words and no content. Left:
  - A boot on the router with both profiles on (the release candidate after v0.3.1-rc.1 is the one for it: a profile
    that is too tight keeps the API from starting, and `sandbox.off` is the only way around
    it).
  - Confine the applier and `owr-apply boot`. Their capability set has to be found on the
    router: the sysctls alone span `NET_ADMIN`, `SYS_ADMIN` and `SYS_PTRACE`
    (`kernel.yama.ptrace_scope`), and a set that is one short makes the boot apply stop at
    a sysctl it treats as critical, before the firewall and the daemon files.
  - Init knows who asks on its control socket. **Done in v0.3.1-rc.1, not yet on hardware**: a
    request counts only when it starts with the token init writes to
    `/run/ferritewrt/init.token` at each boot, and of the confined daemons only the
    management API can read that file; and every profile scopes signals (Landlock, Linux
    6.12), so a confined daemon cannot send init the signals that mean reboot or power-off
    either. Before, every confined daemon could ask init for what the API can: a reboot,
    and an upgrade to a genuine older release with the settings wiped. Left: separate users
    for the daemons would hold without Landlock too, and would let init refuse a connection
    instead of a request (`SECURITY.md`).
  - Route the `owr` command's changes through the applier too.
- Replace dnsmasq with a Rust DHCPv4 server + forwarding resolver (`owr-dns`, hickory-based).
- Drop busybox from the production image (rescue shell only in initramfs image). Audited, not
  done: the Rust code runs only `nft`, `mkfs.f2fs`/`mkfs.ext4`, `kmodloader` and the rescue
  `/bin/sh`, and OpenWrt's initramfs `/init` needs ash, `mount`, `cp`, `mkdir` and `switch_root`,
  so the keep-list is short. But the trim is a long list of applets to switch off in the
  diffconfig and a wrong entry is a boot failure that no build can catch; do it with a router
  at hand (with `setsid`, which the rescue console wrapper uses, kept).
- Post-quantum release signatures: sign `SHA512SUMS` with ML-DSA-87 next to Ed25519 and make
  the upgrade path require both, so a flaw in either scheme alone forges nothing. Evaluated,
  not built: `ml-dsa` 0.1.2 (pure Rust) agrees with all 45 NIST ACVP ML-DSA-87 verification
  vectors, adds about 17 KiB to an aarch64 binary and verifies in under 96 KiB of stack; the
  v0.3.0-rc.2 verifier accepts a release that carries the extra files, so `SHA256SUMS` and its
  Ed25519 signature stay published for routers on older firmware. The new signature needs its
  own file (the rc.2 verifier refuses a `SHA256SUMS.sig` over 4 KiB), a second release key and
  a workflow secret.
- Optional SSH via `russh`, key-only.
- Patch OpenWrt `base-files` so procd/ubus/uci are not installed at all. Audited, not done:
  `base-files` hard-depends on `netifd`, `jsonfilter`, `procd`, `ucode`, `fstools` and `fwtool`;
  `dnsmasq` is compiled with `-DHAVE_UBUS` (+libubus) and `hostapd`/`wpad` are built against
  `ucode` and `ucode-mod-ubus/nl80211/rtnl/uloop` (+libubus, +libblobmsg-json). Dropping them
  means patching those three Makefiles and the hostapd/dnsmasq build options, and `ubox` must
  stay for `kmodloader`. The packages are inert (owr-init is PID 1, nothing starts procd), so the
  gain is files not running code; the check that proves it is a full image build, and that the
  daemons still start is hardware.

## Phase 3: nf_tables over netlink, more boards
- Pure-Rust nf_tables netlink applier (remove the `nft` binary).
- nl80211 client for radio status/survey (remove dependence on hostapd ctrl for RF info).
- Lift the porting limits in `docs/PORTING.md`: NAND/UBI storage, 32-bit ARM, non-`.bin`
  images; a release matrix that builds every board in `boards/`.
- Second board in the tree to prove the porting path on hardware.
