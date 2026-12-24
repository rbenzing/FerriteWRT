<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/brand/lockup-dark.svg">
  <img src="assets/brand/lockup-light.svg" alt="FerriteWRT" width="420">
</picture>

<br>

[![Rust](https://img.shields.io/badge/Rust-000000?style=for-the-badge&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Linux](https://img.shields.io/badge/Linux-FCC624?style=for-the-badge&logo=linux&logoColor=black)](https://kernel.org/)
[![Hardware](https://img.shields.io/badge/Hardware-aarch64%20routers-2F6FEF?style=for-the-badge)](#-supported-hardware)
[![CI](https://img.shields.io/github/actions/workflow/status/rbenzing/FerriteWRT/ci.yml?branch=main&style=for-the-badge&label=CI)](https://github.com/rbenzing/FerriteWRT/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/rbenzing/FerriteWRT?style=for-the-badge)](https://github.com/rbenzing/FerriteWRT/releases/latest)
[![License: GPL-2.0](https://img.shields.io/badge/License-GPL--2.0-blue.svg?style=for-the-badge)](./LICENSE)
[![Buy Me A Coffee](https://img.shields.io/badge/Buy%20Me%20A%20Coffee-FFDD00?style=for-the-badge&logo=buymeacoffee&logoColor=black)](https://buymeacoffee.com/russellbenzing)

**Router firmware with a memory-safe userspace, written in Rust**

🔒 **Secure by default** • 🦀 **Rust, no unsafe** • 📦 **Signed, hash-verified releases** • 🧭 **One config file**

[Features](#-features) • [Supported hardware](#-supported-hardware) • [Add your router](#-add-your-router) • [Architecture](#-architecture) • [Releases](#-releases) • [Developing](#-developing) • [Status](#-status)

</div>

---

**FerriteWRT** is router firmware whose entire control plane is Rust: init and service
supervision, configuration, networking, firewall, Wi-Fi configuration, the management API
and the web UI, on a hardened Linux kernel. Each router is a small hardware description plus
a build config; everything above the kernel is the same Rust code on every device.

> Ferrite: the iron ceramic that keeps noise off a cable. The name is the job.

Design goals, in priority order: **security**, **hardware compatibility**, **memory
integrity and performance**, then ease of use.

---

## ✨ Features

- **🔒 Default-deny firewall** — nftables ruleset rendered from a typed model and loaded before forwarding is enabled
- **🦀 Memory-safe control plane** — every daemon in Rust with `#![forbid(unsafe_code)]`; `cargo deny` enforces a pure-Rust dependency graph (rustls, no OpenSSL, no C crypto)
- **🧭 One configuration file** — typed, versioned TOML; unknown keys are rejected, writes are atomic
- **♻️ Idempotent apply** — observe, plan, apply, verify; re-running an apply never flaps a working link
- **🌐 Management over HTTPS only** — argon2id passwords, post-quantum hybrid key exchange, CSRF, admin and viewer roles, audit log, strict CSP
- **📦 Signed releases and upgrades** — every firmware release ships `SHA256SUMS`, an ed25519 signature and GitHub build-provenance attestations; a running router installs a release only after checking that signature, the board and the version
- **🧱 Confined network daemons** — the C daemons that parse network traffic (dnsmasq, hostapd, and pppd on a PPPoE line) start under Landlock, seccomp and a reduced capability set, with no access to settings, keys or flash
- **🌐 IPv6** — Rust router advertisements give every LAN and VLAN bridge a ULA prefix and the router as IPv6 DNS server; with `wan.ipv6 = "dhcpv6"` a Rust DHCPv6 client takes a delegated prefix from the ISP (also over PPPoE), splits it into a /64 per bridge and makes the router the IPv6 gateway (built and tested, not yet run against an ISP)
- **🖥️ Web UI without a framework** — vanilla ES modules, no inline code, verified in Chromium
- **🔧 Data-driven hardware** — ports, radios, LEDs and buttons come from one `boards/<router>.toml` per device

---

## 🧩 Supported hardware

FerriteWRT's hardware support comes from [OpenWrt](https://openwrt.org/): the kernel,
drivers, bootloader handling and image packaging for each router are built from OpenWrt's
device support, so a router OpenWrt supports is a candidate. Two limits apply today: the
router needs a **64-bit ARM (aarch64) SoC** and **eMMC or SD storage with a GPT partition table**,
which many current Wi-Fi 6 and Wi-Fi 7 routers have (for example eMMC models on MediaTek
Filogic). 32-bit ARM and NAND-only routers are planned; MIPS routers cannot run the Rust
userspace. The facts script below gives a verdict for any OpenWrt device.

| Router | OpenWrt profile | SoC | Status |
|---|---|---|---|
| GL.iNet Flint 2 (GL-MT6000) | `glinet_gl-mt6000` | MediaTek MT7986A | reference board; not yet flashed |

Not on the list? Check your router in a minute:

```bash
scripts/openwrt-device-facts.sh --search <model>      # find its OpenWrt profile
scripts/openwrt-device-facts.sh <profile>             # support verdict + every hardware fact
```

---

## 🔌 Add your router

Adding a router means describing it, not writing code: a `boards/<profile>.toml` hardware
file, a short `build/openwrt/<profile>.diffconfig`, and one registration line. The facts
script gathers everything OpenWrt knows about the device, and the repository tests tell you
when something is inconsistent.

- **Step by step:** [docs/PORTING.md](docs/PORTING.md), with a table of where every value comes from.
- **With a coding agent:** the `ferrite-forge` skill in this repository walks the same steps.
  It checks whether the router can be supported, writes the files, marks anything it had to
  infer, and runs the checks. Start it with `/ferrite-forge <your router>` in Claude Code,
  with `$ferrite-forge <your router>` or `/skills` in Codex, or by asking Gemini CLI to add
  your router and allowing the skill. Run with Claude Code; not run with Codex or Gemini CLI
  yet.

New boards are welcome as pull requests even before they are tested on hardware; say how
far you got.

---

## 🏗️ Architecture

| Layer | FerriteWRT |
|---|---|
| Init, service supervision, sandboxing, logging, mounts, watchdog | `owr-init` |
| Configuration | `owr-config` |
| Networking, DHCP client, IPv6 router advertisements | `owr-net` |
| Applying the config, network daemon | `owr-apply` |
| Firewall | `owr-fw` (nftables) |
| Wi-Fi configuration | `owr-wifi` (drives hostapd) |
| Firmware upgrades | `owr-upgrade` |
| Management API, web UI | `owr-api` |
| Command line | `owr` |
| Kernel, drivers, bootloader, image packaging | Linux, built per router (see [Supported hardware](#-supported-hardware)) |

```
boards/            one TOML hardware description per supported router
assets/brand/      logo, lockup and favicon sources
crates/owr-common  atomic writes, well-known paths
crates/owr-board   board descriptor schema + validation
crates/owr-config  typed, versioned configuration
crates/owr-net     declarative network plan + rtnetlink + DHCPv4 client + router advertisements
crates/owr-fw      firewall model -> nftables ruleset
crates/owr-wifi    Wi-Fi model -> hostapd.conf, hostapd control client
crates/owr-init    PID 1 supervisor, daemon sandbox, journal, mounts, watchdog
crates/owr-apply   apply orchestration + the network daemon (owr-netd)
crates/owr-upgrade signed release bundle verification + firmware write plan
crates/owr-api     HTTPS API + embedded web UI
crates/owr-cli     the owr command-line tool and release tooling
build/             image build: shared + per-router configs, kernel fragments, Dockerfile
scripts/           device facts for porting, version checks, test helpers
docs/              architecture, porting, build, versioning, status, roadmap
```

The scope boundary, crate map and the non-negotiable engineering rules are in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md); the threat model and hardening defaults in
[SECURITY.md](SECURITY.md).

---

## 📦 Releases

Every tag `vX.Y.Z` runs the `release` workflow: it enforces version compliance, runs the
full test and dependency-policy gate, builds the firmware in the pinned Docker image, and
publishes `ferritewrt-<router>-vX.Y.Z-{factory,sysupgrade,initramfs-kernel}.bin` together
with `manifest.json`, `SHA256SUMS`, an ed25519 `SHA256SUMS.sig` and build-provenance
attestations. Verify a download before flashing:

```bash
owr release verify <download-dir> --pubkey keys/release.pub
# or, with coreutils only:
sha256sum -c SHA256SUMS
```

From v0.3.0, a running router upgrades itself from the same three files (the `-sysupgrade.bin`,
`SHA256SUMS`, `SHA256SUMS.sig`): upload them under **System** in the web UI, or copy them
over and run `owr upgrade <dir>`. The router checks the signature against the key it was
built with, the board and the version before anything is written, and keeps your settings.

How versions, signatures and hashes fit together is in [docs/VERSIONING.md](docs/VERSIONING.md).

---

## 🛠️ Developing

```bash
# Windows (Git Bash): put cargo + mingw on PATH for host builds
source scripts/env.sh

cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
cargo build --release --target aarch64-unknown-linux-musl --workspace   # router binaries

# Try the UI against a mock backend
cargo run -p owr-api -- --dev        # https://127.0.0.1:8080
```

Linux-only test paths run through `scripts/linux-tests.sh`. Firmware images are built in
Docker; see [docs/BUILD.md](docs/BUILD.md).

---

## 🚦 Status

The phase 1 control plane is complete, and from phase 2 the firmware upgrades, the daemon
sandboxes, PPPoE, and the Rust network daemon (WAN DHCP and DHCPv6 prefix-delegation clients,
IPv6 router advertisements) are done. Every crate compiles for the router target
(`aarch64-unknown-linux-musl`, static, no C toolchain required), the pure logic is
unit-tested on the host, the Linux paths run as root under WSL, every rendered firewall
ruleset loads into a real kernel in CI, and the UI is verified in a browser. The latest
stable release is v0.3.0; on a DHCP or static WAN its confined dnsmasq loses the ISP's DNS
servers (workaround in the status document below). v0.3.1-rc.1 is the pre-release that fixes
it and confines the management API and the network daemon. **No image published so far can
boot**: the root file system lacks `/run`, which `owr-init` mounts on first (found by
unpacking the v0.3.1-rc.1 image; fixed on `main`, the next release candidate carries it).
v0.3.1 follows once that one boots on a router. **Not yet flashed to hardware.** Still
open: confining the applier, a Rust DHCP/DNS server in place of dnsmasq. The hand-off state
and the next hardware session are in
[docs/STATUS.md](docs/STATUS.md); what comes after in [docs/ROADMAP.md](docs/ROADMAP.md).

---

## 📄 License

GPL-2.0-only. See [LICENSE](LICENSE). Firmware images also contain the Linux kernel,
drivers and the few C tools listed in [docs/BUILD.md](docs/BUILD.md), under their own
licenses.

---

## 👤 Author

FerriteWRT is built by **[Russell Benzing](https://github.com/rbenzing)**.

It is developed with heavy use of AI coding assistants, for architecture, implementation,
tests and this documentation. That is a deliberate choice and worth stating plainly: the
project moves quickly, and every change still has to pass formatting, clippy at pedantic,
the dependency policy, the test suite on two platforms and a cross build before it lands.
The history is public; judge the code, not the tooling.

---

## ❤️ Support

Found a bug or have a feature request? Open an
[issue](https://github.com/rbenzing/FerriteWRT/issues). For anything security related,
follow [SECURITY.md](SECURITY.md) rather than filing a public issue.

If FerriteWRT is useful to you, you can support the work:

<div align="center">

[![Buy Me A Coffee](https://img.shields.io/badge/Buy%20Me%20A%20Coffee-FFDD00?style=for-the-badge&logo=buymeacoffee&logoColor=black)](https://buymeacoffee.com/russellbenzing)

</div>

---

<div align="center">

**🔒 Secure by default • 🦀 Memory-safe • 📦 Verifiable releases**

*For people who want to read, audit and own the firmware on their router.*

</div>
