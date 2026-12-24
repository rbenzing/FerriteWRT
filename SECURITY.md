# Security model

## Threat model

Assets: the LAN behind the router, the router's configuration (contains Wi-Fi
passphrases and password hashes), and the integrity of the firmware itself.

Adversaries, strongest first:

1. **WAN attacker**: arbitrary packets to the WAN port. Must not reach any listening
   service, must not be able to crash the control plane, must not forward into the LAN.
2. **LAN/Wi-Fi guest**: a device on a guest VLAN or an isolated AP. Must not reach the
   management API, other clients, or the main LAN.
3. **LAN user without credentials**: can reach the management API over TLS. Must not
   be able to enumerate users, brute-force passwords, or trigger state changes
   (CSRF/XSS) through a logged-in admin's browser.
4. **Viewer-role account**: read-only. Must not be able to change anything or read
   secrets.
5. **Malicious firmware image**: must not be accepted by the upgrader without a valid
   signature (`owr-upgrade`; the stock bootloader is out of scope).
6. **Compromised network daemon**: a memory-safety bug in dnsmasq, hostapd or pppd
   (C, parsing LAN and Wi-Fi traffic). Must not reach the settings, the flash, kernel
   modules or other processes.

Out of scope: physical access (UART, eMMC), supply-chain compromise of the Linux
kernel or the kept C daemons, and side channels on the SoC.

## Defaults that enforce the model

- **No inbound WAN**: the firewall's `wan` zone policy is `drop` for input and
  forward; only DHCP client replies, essential ICMPv6 and rate-limited echo are
  accepted. `ct state invalid` is dropped. Port forwards are explicit per-rule.
- **Management plane is LAN-only, HTTPS-only**: the API binds to the LAN bridge
  address, serves TLS 1.2/1.3 with AES-256-GCM only, with the hybrid post-quantum key
  exchange `X25519MLKEM768` for every client that offers it (current Chrome, Edge and
  Firefox do) and a classical fallback, using a locally generated P-384 certificate (P-256
  on a router set up with an earlier build) whose SHA-256 fingerprint is shown in the UI
  for pinning. No plaintext HTTP in production.
- **Authentication**: argon2id password hashes (OWASP parameters), no default
  password (first boot forces setup with a 12+ character minimum), constant-time
  verification path for unknown users, per-user and per-IP rate limits, sessions in
  `Secure; HttpOnly; SameSite=Strict` cookies with idle and absolute TTLs, CSRF
  double-submit token on every mutating request, `Origin`/`Sec-Fetch-Site` checked.
- **Browser hardening**: strict Content Security Policy (`'self'` only, no inline
  scripts or styles), `frame-ancestors 'none'`, `nosniff`, no referrer, HSTS.
- **Least privilege in the UI**: `viewer` role is read-only and secrets are redacted
  from every API response.
- **Auditability**: every mutating request appends `{time, actor, ip, method, path,
  outcome}` to an append-only audit log. Bodies and secrets are never logged.
- **Memory safety**: all first-party code is `#![forbid(unsafe_code)]`; the dependency
  graph contains no C or assembly (enforced by `deny.toml`); release builds keep
  integer overflow checks and abort on panic; input sizes are bounded everywhere
  (HTTP bodies, netlink dumps, journal, hostapd replies).
- **Known vulnerabilities**: `cargo deny` checks every Rust dependency against RustSec on
  each pull request. The C programs in the image (dnsmasq, hostapd, pppd, busybox, mbedtls,
  nftables, musl and the rest that the pinned tree builds in) are looked up in the NVD by
  version every week; a CVE fails that check until the pin moves past it or it is recorded
  with the reason it does not apply (`build/openwrt/cve-review.json`). The kernel is
  counted, not gated: it follows the weekly pin update. Not covered: packages the tree
  gives no CPE id, which includes the Wi-Fi drivers (cfg80211, mac80211, mt76); they too
  follow the pin update. All limits in `docs/BUILD.md`, "Known CVEs in the C components".
- **Kernel hardening** (see `build/openwrt/kernel-config.fragment`): stack protector
  strong, ARM64 pointer authentication and userspace BTI, zeroed stack variables,
  init-on-alloc, seccomp, Landlock +
  Yama, hardened usercopy/freelists, KASLR, no `/dev/mem`, no `/proc/kcore`, no kexec.
- **Confined network daemons** (`crates/owr-init/src/sandbox.rs`): dnsmasq, pppd (PPPoE WAN),
  hostapd, the management API `owr-api` and the network daemon `owr-netd` start through
  `owr-init --sandbox`, which before `exec` reduces the capability
  bounding set to what each needs (network administration, raw sockets, low ports;
  dnsmasq also its user switch), sets `no_new_privs`, restricts the file system with
  Landlock to the system directories, its rendered config and its own state files
  (`/etc/ferritewrt`, the data partition and block devices are unreachable; dnsmasq reads
  the directory with the upstream DNS list, which is replaced while it runs), and denies
  module loading, mounts, kexec, reboot, ptrace, bpf, `io_uring`, keyrings and clock
  changes with seccomp. Landlock also keeps a daemon's signals inside its own sandbox
  (Linux 6.12 and later, which the image has): as root it could otherwise stop any other
  process, or send init one of the signals that mean reboot or power-off. Untested on
  hardware; `/etc/ferritewrt/sandbox.off` disables it.
- **Privilege separation**: the processes that read what the network sends cannot change
  the router. `owr-api` (HTTPS requests) keeps one capability, binding its port; it reads
  the settings and writes only its TLS files, its audit log and its directory in
  `/run/ferritewrt`. `owr-netd` (DHCP replies from the WAN, router solicitations from the
  LAN) has raw sockets but no network administration, reads its plan and never the
  settings, and writes only its leases. Settings and the system are changed by one other
  process, the applier (`owr-applyd`), which takes three words over a socket and no
  content: it installs what the API staged in the API's own directory after checking it
  again itself, and converges the network with the leases in the network daemon's
  directory. Taking over `owr-api` therefore yields what an administrator of the UI can do
  (settings that pass validation, a signed upgrade, a reboot), and not a root shell's reach:
  no firewall ruleset of its choosing, no write to `config.toml` behind the checks, no
  `sandbox.off`, no `ssh.enabled`. Limits of this, all open:
  - The applier and `owr-apply boot` are not confined (`docs/ROADMAP.md`, phase 2).
  - **Who may ask init.** Every confined daemon runs as uid 0, and nothing keeps one from
    connecting to a control socket. Init therefore serves a request (the journal, a
    restart, a reboot, a power-off, an upgrade) only when it starts with a token: 32 random
    bytes it draws at each boot and writes to `/run/ferritewrt/init.token`, readable by
    root only. Of the confined daemons only the management API has a sandbox profile that
    covers that file; a taken-over dnsmasq, hostapd, pppd or `owr-netd` is refused before
    its request is looked at, and the refusal is logged with its process id. Init also
    takes signals (reboot, power-off), and those the signal scope above keeps from it. What
    is left:
    - This rests on Landlock like the rest of the sandbox. With `sandbox.off`, or on a
      kernel without Landlock, every daemon that runs as root reads the token and can
      signal init, and init is as open to them as it is in v0.3.0, where any of dnsmasq,
      hostapd and pppd can ask for a reboot, or for an upgrade to a genuine older release
      with the settings wiped. On a kernel older than 6.12 the token holds and the signals
      do not; the launcher says so in the journal at each start.
    - A confined daemon can still connect, and by holding connections open (64 at a time,
      5 s each) keep the management API from reaching init for as long as it goes on.
    - The applier's socket (`apply.sock`) has no such check. A confined daemon can ask the
      applier to apply again; it cannot make it install settings, which need a file in the
      API's directory.
  - `owr-netd` decides which lease the router believes: taken over, it can give the WAN an
    address, routes and DNS servers of its choosing, as a hostile DHCP server on the WAN
    already can.
  - The `owr` command of the rescue shell writes the settings directly: a root shell is
    outside this model.
- **No shell in the control plane**: nothing in FerriteWRT spawns a shell or interprets
  strings as commands; daemons are exec'd directly with cleared environments.
- **No package manager**: the image is immutable; updates are whole signed images.

## Post-quantum status

- **Key exchange (HTTPS)**: the management API accepts the hybrid `X25519MLKEM768` (ML-KEM-768
  with X25519), and the server picks it for every client that offers it, wherever the client
  ranks it; current Chrome, Edge and Firefox offer it, so their sessions recorded today cannot
  be decrypted later with a quantum computer. The hybrid is not required: a client without it
  uses P-384 if it offers that, otherwise X25519 or P-256, and such a session has no
  post-quantum protection.
- **Authentication is classical**: the HTTPS certificate is ECDSA (P-384; P-256 on a router
  set up with an earlier build) and releases are signed with Ed25519. Recorded traffic does
  not put either at risk; a large quantum computer could forge both. A second, post-quantum
  release signature (ML-DSA-87, required together with Ed25519) is planned, see
  `docs/ROADMAP.md`.
- **No CNSA 2.0 claim**: FerriteWRT follows that suite where clients allow it (AES-256,
  SHA-384 in TLS), but browsers offer ML-KEM-768 rather than ML-KEM-1024, not every browser
  accepts an ML-DSA certificate, Wi-Fi has no post-quantum mode, and the cryptographic code is
  not a validated module.

## Reporting

Open an issue marked `security` or contact the maintainers privately. Please include
the firmware version from the About page.
