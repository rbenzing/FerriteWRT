//! Well-known filesystem locations. Keep every path authoritative here.

/// Directory holding all ferritewrt configuration.
pub const CONFIG_DIR: &str = "/etc/ferritewrt";
/// Installed board descriptor (copy of `boards/<id>.toml`).
pub const BOARD_FILE: &str = "/etc/ferritewrt/board.toml";
/// Release signing public key (`keys/release.pub`), installed by the image build. Image
/// content, deliberately outside [`CONFIG_DIR`]: settings survive an upgrade, the key must
/// come from the new image.
pub const RELEASE_KEY_FILE: &str = "/usr/share/ferritewrt/release.pub";
/// `nft` from the image's nftables package: loads the firewall ruleset.
pub const NFT_BIN: &str = "/usr/sbin/nft";
/// Persistent, user-editable system configuration.
pub const CONFIG_FILE: &str = "/etc/ferritewrt/config.toml";
/// Runtime state (tmpfs): rendered daemon configs, sockets, pid files.
pub const RUN_DIR: &str = "/run/ferritewrt";
/// init's control socket, inside [`RUN_DIR`].
pub const INIT_SOCK: &str = "init.sock";
/// The secret every request on [`INIT_SOCK`] starts with, inside [`RUN_DIR`] (0600). init
/// makes a new one at each boot. Being able to read this file is what authorizes a request:
/// root outside a sandbox can, and of the confined daemons only the management API.
pub const INIT_TOKEN: &str = "init.token";
/// pppd options of a `PPPoE` WAN, inside [`RUN_DIR`] (0600: it holds the password). Written
/// by owr-apply; its presence is what makes owr-init start pppd.
pub const PPPOE_CONF: &str = "pppoe-wan.conf";
/// The ISP's DNS servers as pppd writes them, inside [`RUN_DIR`]. pppd's path is fixed at
/// `/etc/ppp/resolv.conf`; the image build makes that a symlink to this file.
pub const PPP_RESOLV: &str = "resolv.conf.ppp";
/// Directory inside [`RUN_DIR`] that holds [`RESOLV_AUTO`]. A directory of its own because
/// the list is replaced by rename and dnsmasq re-reads it while confined: its sandbox grants
/// reading this directory, since a grant on the file would stay with the file it replaced.
pub const DNS_DIR: &str = "dns";
/// The upstream DNS servers of a static or DHCP WAN (dnsmasq's `resolv-file`), inside
/// [`RUN_DIR`].
pub const RESOLV_AUTO: &str = "dns/resolv.conf.auto";
/// Directory inside [`RUN_DIR`] that belongs to the management API: the only place in the
/// run directory where its sandbox lets it create files.
pub const API_DIR: &str = "api";
/// The management API's pid file, inside [`RUN_DIR`]. owr-api writes it once it listens;
/// owr-init reads it as the API's health check, and a boot counts as running only then.
pub const API_PID: &str = "api/owr-api.pid";
/// Settings the management API wants installed, inside [`RUN_DIR`]. The API writes the
/// file and asks the applier ([`APPLY_SOCK`]) to commit it; the applier reads it, checks it
/// and writes [`CONFIG_FILE`] itself. Being able to write here is what authorizes a change
/// of the settings: the request on the socket carries no content.
pub const STAGED_CONFIG: &str = "api/staged-config.toml";
/// Firmware uploads of the management API, inside [`RUN_DIR`] (tmpfs).
pub const UPLOAD_DIR: &str = "api/upgrade-upload";
/// Directory inside [`RUN_DIR`] that belongs to the network daemon: the WAN leases it
/// obtained ([`LEASE_DIR`]). The applier reads them from here when the daemon tells it that
/// they changed; being able to write here is what makes a lease the network daemon's.
pub const LEASE_DIR: &str = "netd";
/// The network daemon's plan, inside [`RUN_DIR`]: written by the applier with the other
/// daemon files, and all the network daemon reads of the settings.
pub const NETD_PLAN: &str = "netd.json";
/// Directory inside [`RUN_DIR`] with the sockets the management API binds to talk to hostapd
/// (hostapd answers to a bound peer).
pub const HOSTAPD_CLI_DIR: &str = "hostapd-cli";
/// The applier's socket, inside [`RUN_DIR`] (`owr-apply serve`).
pub const APPLY_SOCK: &str = "apply.sock";
/// Persistent TLS material for the management API.
pub const TLS_DIR: &str = "/etc/ferritewrt/tls";
/// File name of the management API's PEM private key, inside [`TLS_DIR`].
pub const TLS_KEY_FILE: &str = "server.key";
/// File name of the management API's PEM certificate, inside [`TLS_DIR`].
pub const TLS_CERT_FILE: &str = "server.crt";
/// Directory of the audit log. A directory of its own because the log is rotated by rename,
/// which needs the right to create files next to it: the API's sandbox grants that here and
/// not in [`CONFIG_DIR`].
pub const AUDIT_DIR: &str = "/etc/ferritewrt/audit";
/// Append-only audit log of mutating management actions.
pub const AUDIT_LOG: &str = "/etc/ferritewrt/audit/audit.log";
/// Where the audit log was up to v0.3.0; `owr-apply boot` moves it to [`AUDIT_LOG`].
pub const AUDIT_LOG_V0_3: &str = "/etc/ferritewrt/audit.log";
