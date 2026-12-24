# Building FerriteWRT images

Everything is built in a Linux container; the Windows host only needs Docker. Nothing here
has run on hardware yet: the flashing sections are procedures to confirm, not verified ones.

## Prerequisites

* Docker Desktop (WSL2 backend on Windows) with at least 8 GB RAM (16 GB is comfortable),
  60 GB free disk and network access. The first build compiles OpenWrt's toolchain and
  kernel from source (hours); later builds reuse the volumes and are incremental.
* Git Bash on Windows (not WSL bash: the script relies on Git Bash path handling) or a Linux shell.

## One command

```
build/run-in-docker.sh                # = --board glinet_gl-mt6000
build/run-in-docker.sh --board glinet_gl-mt6000 --jobs 8 --skip-rust --version 0.1.0
build/run-in-docker.sh --shell        # interactive shell in the build image
```

`run-in-docker.sh` builds `ferritewrt-build:1` if missing (`--rebuild-image` forces it) and
mounts this checkout plus named volumes `ferritewrt-openwrt` (OpenWrt tree, `dl/`, build
dirs), `ferritewrt-cargo` and `ferritewrt-target`. The OpenWrt revision is pinned (see "The
pinned OpenWrt tree" below); override with `--openwrt-rev`/`--openwrt-repo`. `docker volume
rm` the three volumes to start clean.

`build/build-image.sh` then: checks out OpenWrt at the pin; cross-builds the Rust workspace
(aarch64-unknown-linux-musl, static-PIE through `build/pie/rust-lld`, checked by `scripts/check-binaries.sh` incl. a start under qemu-user: see `STATUS.md`); stages `build/rootfs-overlay/` +
binaries + `sbin/init -> owr-init` + `boards/<board>.toml`; expands
`build/openwrt/common.diffconfig` followed by `build/openwrt/<board>.diffconfig` and **fails
if any line did not stick**; installs the kernel fragments (`kernel-config.fragment`, then
`kernel-<target>.fragment` if present); builds; then verifies the kernel `.config`, that
the rootfs `/sbin/init` is `owr-init`, and that every program the Rust code executes from
the tree's packages is an executable in the rootfs at the path the code uses
(`IMAGE_PROGRAMS` in the script), and that every directory `owr-init` mounts on while the
root is read-only exists there (`IMAGE_DIRS`). Tests in `owr-init` fail when the code and
those lists differ. No feeds are used. `--config-only` stops after the
config checks (CI runs that for every board on every push).

## Outputs (`build/out/`)

Version `V` is `--version` (default: `[workspace.package] version` of `Cargo.toml`, form
`MAJOR.MINOR.PATCH[-pre]`, no leading `v`) and `B` the board id. The script also exports
`OWR_VERSION=V` and `OWR_BUILD=<short FerriteWRT sha>[-dirty]` to cargo, so `owr-api` reports
the build it came from.

| Path | Content |
|---|---|
| `images/ferritewrt-B-vV-factory.bin` | full image for U-Boot recovery / TFTP flashing (OpenWrt's `*-squashfs-factory.bin`) |
| `images/ferritewrt-B-vV-sysupgrade.bin` | upgrade image (OpenWrt's `*-squashfs-sysupgrade.bin`), installed on a running router by `owr upgrade` or the web UI (`crates/owr-upgrade`) |
| `images/ferritewrt-B-vV-initramfs-kernel.bin` | RAM-only image for the safe first boot |
| `images/ferritewrt-B-vV-binaries.tar.gz` | the static aarch64 Rust binaries (`owr`, `owr-api`, `owr-apply`, `owr-init`); reproducible tar (`--sort=name --mtime=@0 --owner=0 --group=0`, `gzip -n`) |
| `images/build-info.txt` | version, OpenWrt/repo revisions, kernel, rustc, UTC time, and OpenWrt's original file names (`image:` lines) |
| `images/manifest.json` | schema 1: version, board, git revisions, kernel, build time, every other file with kind, size, sha256 |
| `images/SHA256SUMS` | `sha256sum` lines for every file above except itself; covers `manifest.json` |
| `bin/`, `bin-host/owr` | target binaries staged into the rootfs; host `owr` used for `owr release manifest` and `sums` |
| `build.log`, `resolved.diffconfig` | full `make V=s` log; what OpenWrt really selected |

The build does **not** sign. The release workflow (CI, which holds `OWR_RELEASE_KEY`) runs
`owr release sign` to create `SHA256SUMS.sig`; the script prints the commands. Anyone can check
a download with `owr release verify <dir> --pubkey keys/release.pub`; the formats are in
`crates/owr-cli/README.md` ("Release signing"). `--skip-rust` reuses `bin/` and `bin-host/` and
fails if either is missing.

## Flashing

BL2 and the FIP (U-Boot) are never touched. The build also produces `preloader.bin` and
`bl31-uboot.fip` (ARTIFACTS in `filogic.mk`); they stay in the OpenWrt volume and are not
collected.

**Stock GL.iNet U-Boot recovery (factory.bin).** This is the vendor's procedure and is not
described in the OpenWrt tree; check GL.iNet's current instructions for the exact LED
behaviour. Power off, hold Reset while powering on until the LED pattern GL.iNet documents,
give the PC a static IP in `192.168.1.0/24` (e.g. `192.168.1.2`), open `http://192.168.1.1`
and upload `ferritewrt-*-factory.bin`. Whether the stock page accepts our image is unconfirmed.

**OpenWrt U-Boot (only if you flashed OpenWrt's FIP).** `package/boot/uboot-mediatek/patches/
436-add-glinet-mt6000.patch` (`defenvs/glinet_gl-mt6000_env`) sets `ipaddr=192.168.1.1`,
`serverip=192.168.1.254`, `loadaddr=0x46000000` and
`bootfile_firmware=openwrt-mediatek-filogic-glinet_gl-mt6000-squashfs-factory.bin`. Boot menu
entry 1, "Load Firmware via TFTP then write to eMMC", serves `factory.bin` that way (serve our
`ferritewrt-*-factory.bin` under that file name, or change `bootfile_firmware`). The patch
does not describe a web recovery; that belongs to the stock U-Boot.

**The first boot from flash erases the data partition.** `rootfs_data` belongs to the firmware.
If it holds anything but FerriteWRT's own settings (the overlay of the stock firmware or of
OpenWrt, another filesystem, leftovers of a wipe), `owr-init` formats or empties it on the first
boot and logs what it found; settings of the previous firmware are gone. A router that already
runs FerriteWRT keeps its settings. Not run on a router yet.

## Safe first test: initramfs over TFTP (nothing is written)

1. Serial console on the UART header, 115200 8N1 (`stdout-path` in the DTS). Stop U-Boot.
2. PC at `192.168.1.254`, TFTP server serving `ferritewrt-*-initramfs-kernel.bin`, LAN cable in a LAN port.
3. At the prompt (variable names from the patch env above; set `serverip`/`ipaddr` first if
   your U-Boot differs):
   `tftpboot 0x46000000 <initramfs-kernel.bin>` then `bootm 0x46000000`.
4. A power cycle returns to whatever is on the eMMC.

`owr-init` does not mount, format or write `rootfs_data` when `/` is RAM-backed (OpenWrt's
initramfs `/init` switches to a tmpfs and runs `/sbin/init`); it logs `root filesystem: tmpfs`
and `data partition untouched`. Check both lines on the console, and that
`grep -E 'f2fs|overlay|mmcblk' /proc/mounts` prints nothing, before testing anything else.
v0.2.0 did not have this check right; boot v0.2.1 or later (see `STATUS.md`).

## C components in the image

| Component | Why it stays |
|---|---|
| Linux 6.18 + kmods (mt7915e, mt7986 firmware, safexcel, nft-*, usb3, leds-gpio) | not portable; drivers |
| kernel gpio-keys + evdev (built in) | reset/mode buttons read by `owr-init` from `/dev/input` |
| wpad-basic-mbedtls (hostapd) | WPA2/WPA3 AP; owr-wifi renders `hostapd.conf` |
| nftables-nojson (`nft`) | loads the ruleset owr-fw renders |
| dnsmasq | DHCPv4 server/DNS (a Rust replacement is phase 2) |
| ppp, ppp-mod-pppoe | PPPoE WAN |
| busybox (custom, lightly trimmed) | rescue console; the initramfs `/init` needs ash, mount, cp, switch_root |
| e2fsprogs, f2fsck, mkf2fs | overlay creation/repair; kmod f2fs is built in |
| uboot-envtools, fitblk | bootloader env access; fitblk is inert on this board (phase 2 removal candidate) |

**Present but inert** (`package/base-files/Makefile:45-50` hard-depends on `+netifd +fstools
+fwtool +procd +jsonfilter +ucode`; netifd pulls `ubus`/`ubusd`): procd, netifd, ubus, ubusd,
ubox, fstools, uci libs, ucode, libubox/libubus. The kept daemons also link
`libubus`/`libubox`/`libuci` (dnsmasq, hostapd). They do nothing because
`owr-init` is the kernel's default init and `/sbin/init`. `owr-init` must still run
`/sbin/kmodloader` (from ubox) to load the kmods. Removed outright: dropbear, logd, urngd,
urandom-seed, uci CLI, uclient-fetch, libustream, ca-bundle, mtd, firewall4, procd-ujail, apk,
odhcpd and odhcp6c (router advertisements and the DHCPv6 client are `owr-apply netd`).
Also selected through dependencies, as the inventory of the CVE check shows, and started by
nothing: `iw`, `wifi-scripts`, `ubi-utils`, `ustp`, `usign`, `fit-check-sign`. Never built,
and the build fails if something selects them: uhttpd, uhttpd-mod-ubus, rpcd (`owr-api`
replaces them).

**Phase 2 removals:** patch base-files so procd/netifd/ubus/ubox/ucode are not installed and
build the daemons without ubus; trim busybox to the rescue set; drop fitblk; signed kernel
modules (or all drivers built in and `MODULES=n`; see `kernel-config.fragment`).

## Hardening switches

Userspace: stack protector strong, `_FORTIFY_SOURCE=2` (little effect on musl), full RELRO,
PIE for all packages. Kernel: see `build/openwrt/kernel-config.fragment` (one comment per
option, `[perf]` marks costly ones), `kernel-<target>.fragment` for options of one OpenWrt
target, and the `CONFIG_KERNEL_*` lines of `common.diffconfig`. The fragments are merged
through `<openwrt>/env/kernel-config` (`include/target.mk:178`), after the generic and target
configs; there is no `FILES=` make variable, so the overlay is synced into `<openwrt>/files`
instead. Pointer authentication (kernel and user) and userspace BTI are enabled, but the
reference board's Cortex-A53 has neither; kernel BTI is impossible with GCC in Linux 6.18.

## The pinned OpenWrt tree

The kernel, its drivers and the C programs in the image are built from one commit of the
OpenWrt source tree. That commit is the submodule pointer `upstream/openwrt`; `.gitmodules`
holds the URL and the branch the pointer follows. The submodule is never checked out here:
`build-image.sh` clones the tree into its own directory and asks `scripts/openwrt-pin.sh`
which commit to use.

```bash
scripts/openwrt-pin.sh                                          # the pinned commit
scripts/openwrt-pin.sh --kernel <openwrt-dir> mediatek/filogic  # kernel that checkout builds
```

**Updates.** Dependabot proposes a newer commit of that branch every week
(`.github/dependabot.yml`). This is how kernel point releases and fixes to the C programs
reach the firmware. On such a pull request the CI config job checks every board's config
against the new tree and reports what happens to the kernel as a notice on the check run
(`mediatek/filogic: kernel 6.18.60 -> 6.18.68`). It does not build an image, so a merged
update is proven in three more steps before it is released:

1. start the release workflow by hand (a dry run: it builds and verifies everything and
   publishes nothing) or push an `-rc` tag;
2. boot that image on a router (`STATUS.md`, the hardware checklist);
3. release (`VERSIONING.md`).

To move the pin by hand, stage the new commit and commit the change:
`git update-index --cacheinfo 160000,<full commit id>,upstream/openwrt`. A build from
sources without git history (a source archive) cannot read the pointer: pass
`--openwrt-rev <commit>`.

## Known CVEs in the C components

`cargo deny` covers the Rust code. What comes from the pinned tree is covered by
`scripts/cve-check.mjs`, run by the `cve` workflow (`.github/workflows/cve.yml`):

1. **Inventory.** After a board's config is expanded, the script reads which packages the
   config builds into the image (`CONFIG_PACKAGE_<name>=y`) and, from the tree's package
   list, the version and the CPE id of each. Nothing is listed by hand, so a package that
   enters the image is checked from then on.
2. **Lookup.** Every component is looked up in the [NVD](https://nvd.nist.gov). A package
   with a release number (dnsmasq, pppd, busybox, mbedtls, nftables, musl) is asked for by
   its exact version, and the NVD evaluates the version ranges of its records. A git
   snapshot (hostapd) has no release number: it is asked for by product, and every CVE
   published since the snapshot's date counts.
3. **Review.** A CVE fails the check until the pin moves to a version that has the fix or
   until it is recorded in `build/openwrt/cve-review.json` with the reason it does not
   apply to the image or is accepted. An entry that no longer matches anything is reported
   as stale. This is the counterpart of the advisory list in `deny.toml`.

It runs every Monday, on a pull request that changes what the image contains (the pin, a
config, a board) or the check itself, and by hand (Actions, `cve`, "Run workflow"). It does
not run on other pull requests: a newly published CVE or an unreachable NVD must not turn
unrelated work red. The result is on the check run as annotations: what was looked up,
each unreviewed CVE with its rating and link, stale entries. When the NVD cannot be asked
the run fails and says so; it is never counted as clean. GitHub mails a failed scheduled
run to whoever last changed the schedule, and stops scheduled runs in a repository without
activity for 60 days.

When it fails: read the CVE; if the pinned version is affected, wait for (or bring forward)
the pin update that fixes it; if the image is not affected, add an entry with the reason.

Limits:
- **The kernel is counted, not gated.** Its version matches well over a hundred records,
  most for code the image does not build. The remedy is the weekly pin update, and the
  count is in the report.
- The NVD lists a CVE for a product only once it has analysed it, which can take weeks.
- A fix that the tree backports as a patch without raising the version still matches by
  version; it is then a review entry that names the patch.
- A snapshot is judged by date: a CVE published before the snapshot but fixed upstream only
  after it is missed.
- Packages without a CPE id cannot be looked up and are named in the report: 47 of the
  reference board's, against 16 components that are looked up. They are:
  - **the Wi-Fi drivers** (`kmod-cfg80211`, `kmod-mac80211`, `kmod-mt76-*`, `kmod-mt7915e`).
    This is kernel code that the tree builds from its own sources (a backports release and
    an mt76 snapshot), not from the kernel's. Its CVEs are filed under the Linux kernel
    with the kernel's version ranges, so neither a lookup nor the kernel count describes
    it. It is the part of the image that parses radio frames, and it follows the weekly
    pin update like the kernel;
  - the OpenWrt-own programs and libraries (`netifd`, `procd`, `ubus`, `ubox`, `libubox`,
    `uci`, `ucode`, `fstools`, `wifi-scripts`, `ustp`): inert here, except `kmodloader`
    and the libraries dnsmasq and hostapd link ("C components in the image");
  - firmware files, the regulatory database, the bootloader packages the target builds,
    and `libgcc`.
- nftables and the C library have no CPE id in the tree either; the script supplies
  theirs. The package list holds a placeholder for the C library's version, so that one is
  read from `toolchain/musl/common.mk`; a config that does not use musl leaves the C
  library named as unchecked.
- "In the image" means selected by the expanded config (`=y`). That includes packages
  the target builds next to the image, such as the bootloader and its firmware
  (`trusted-firmware-a-*`, which has a CPE id and is looked up).
- It checks the tree `main` is pinned to, not the images of earlier releases.

Run it locally with `node --test scripts/*.test.mjs` (its tests) and, given an expanded tree,
the two commands at the head of the script.

## Adding another board

See [PORTING.md](PORTING.md). In short: `boards/<profile>.toml`,
`build/openwrt/<profile>.diffconfig`, a `kernel-<target>.fragment` for a new OpenWrt target,
and one line in `crates/owr-board/src/lib.rs`; `scripts/openwrt-device-facts.sh <profile>`
collects the facts, and `build/run-in-docker.sh --board <profile>` builds the image. The
build refuses a board whose diffconfig does not select its device or whose architecture is
not supported.
