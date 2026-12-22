# owr-net

Declarative network configuration for FerriteWRT (replaces netifd). Pure planner on
any host; rtnetlink applier, `DHCPv4` and `DHCPv6` prefix-delegation clients and IPv6 router
advertisements on Linux only. `owr-apply netd` runs the clients and the advertisements.

## Model

- `NetPlan` (desired): `links` (`Bridge`, `Vlan`, `Physical`), `addresses`, `routes`,
  `dhcp_clients`, `sysctls`. `NetPlan::validate()` checks names, bridge/vlan rules,
  port uniqueness, address/route/dhcp references and sysctl keys.
- `Observed` (kernel): links, permanent addresses, main-table unicast routes, and the
  current value of each desired sysctl.
- `plan(&desired, &observed) -> Vec<Action>` is pure and deterministic.
- `owr-net` does not depend on `owr-config`; `owr-apply` maps config into `NetPlan`.

## Planner guarantees

- **Idempotent**: applying the actions and planning again yields `[]` (property-tested
  with an in-memory kernel simulator, including arbitrary plan-to-plan transitions).
- **Never deletes** physical links, foreign bridges / VLANs (a docker `br-<hex>` or a
  dotted VLAN made by someone else), kernel-protocol routes, IPv6 link-local
  addresses, routes of other protocols (e.g. RA), or anything on unmanaged links.
  Only bridges / VLANs carrying the interface alias `owr` (`IFLA_IFALIAS`, set by
  `Action::SetAlias` right after the planner creates a link, and on adoption of an
  existing link named in the plan) that are absent from the plan are deleted.
- Order: global sysctls (`conf/all` before anything per-interface), VLAN re-creation,
  bridges (+ alias), VLANs (+ alias), masters, MTU/MAC (link down for MAC; routes of a
  link set down count as flushed and are re-added), up/down, per-interface sysctls
  (`conf/<if>/...` need the link), addresses (delete then add), routes (delete then
  add), link deletion. A per-interface sysctl for a link that is being deleted is not
  an action.
- A missing physical link or bridge port is `PlanError::MissingLink`, not a guess; a
  port / VLAN parent that the plan deletes is `PlanError::ReferencesObsolete`.
- Route destinations must be network addresses (no host bits). MTU / MAC are not set
  on links that report none (MTU 0, no hardware address).
- Sysctl keys are allow-listed: `net/`, `vm/`, and a few kernel / fs hardening keys.
- `linux::apply` re-checks that a link is a bridge or VLAN right before deleting it,
  and reports `EEXIST` on a route add as a failure (never as success).

## DHCP client (`dhcp`, `wire`; socket in `linux::dhcp`)

```text
 INIT --DISCOVER (bcast, backoff 4..64s)--> SELECTING --OFFER--> REQUESTING
  ^                                                                 | ACK
  |  NAK / timeout                                                  v
  +-----------------------------------------------------------------+--> BOUND
  |  (emit Lost on NAK / expiry)        T1: unicast REQUEST to server  |
  +<---- REBINDING <--T2, no reply-- RENEWING <------------------------+
          (bcast, until expiry)         ACK -> BOUND, emit Renewed
```

`wire` is a hand-written, bounds-checked codec (messages up to 1500 bytes, repeated
options concatenated per RFC 3396, option 121 supported, fuzzed with proptest). `dhcp::run_with` is generic over `Transport`, so the
state machine is tested with a fake network and paused tokio time.
A server cannot make the client renew at once: a lease shorter than 60 s counts as 60 s, and
T1/T2 are taken from the server only when T1 is at least 30 s (otherwise half and 7/8 of the
lease), so the first renewal is never sooner than 30 s after the lease (property-tested).
Replies are accepted only for our xid / MAC; in REQUESTING and RENEWING also only from
the selected server (REBINDING: any server, but a server id is required), an ACK must
confirm the requested address, and a NAK needs a server id. Leases with a prefix
outside /8../30 or an unusable address are rejected; an unusable router is dropped.
Events are never dropped: the client waits for the consumer (or shutdown).

`dhcp::dhcp_link_sysctls(link)` returns `net/ipv4/conf/<link>/rp_filter = 2`: before
the lease the link has no address, and strict reverse-path filtering can drop the
server's reply to the broadcast DISCOVER. The owner (owr-apply) adds it to
`NetPlan::sysctls` for every DHCP link.

## DHCPv6 prefix delegation (`dhcp6`; socket in `linux::dhcp6`)

The WAN IPv6 client (RFC 8415). It asks for one `IA_PD` and the DNS servers and nothing
else: the WAN address and default route come from the ISP's router advertisements, which
the kernel processes (`owr-apply` sets `accept_ra = 2` on the WAN), and the LAN addresses are
carved out of the delegated prefix. `Dhcp6ClientSpec { link, identity_link, prefix_len_hint }`:
`identity_link` is the interface whose hardware address makes the DUID-LL and the IAID, the
WAN port itself or, under a `PPPoE` interface (which has no address), the physical port.

- **Exchanges**: Solicit, then the Advertise with the highest preference within the first
  retransmission window (255 wins at once), Request, Reply; Renew at T1, Rebind (no server
  identifier) at T2, and [`Dhcp6Event::Lost`] when the shortest valid lifetime runs out or the
  server answers `NoBinding`; then a fresh Solicit. Retransmission follows RFC 8415 section 15
  (doubling, +-10% jitter; Solicit capped at 120 s instead of an hour so a router without a
  prefix keeps asking). Events are `Bound` (also for a changed prefix), `Renewed`, `Lost`.
- **No Release** on shutdown: a reload of the network daemon would hand the prefix back and
  risk a different one.
- **Replies are checked** (`analyse`): the transaction id, our DUID, a server identifier, the
  status codes (message and IA level), our IAID. A prefix is skipped, not fatal, when it is
  longer than /64 (cannot be split into /64s), link-local, multicast, unspecified, withdrawn
  (valid 0) or has preferred above valid; host bits are cleared. Without a usable prefix the
  reply fails. T1/T2 of 0 or T1 above T2 are replaced by 0.5 and 0.8 of the shortest preferred
  lifetime; both are at least 30 s, whatever the server sends, so that a server cannot make
  the client renew as fast as it answers (a delegation valid for less is over before its
  renewal, and the client starts again with a Solicit). DNS servers: at most 3, global or
  unique-local unicast. Packets are bounded (4 KiB, 64 options). Property tests feed
  `Message::parse` and `analyse` garbage and damaged replies: no panic, and an accepted
  lease keeps every promise of `Lease6`.
- `split_into_64s(prefixes, n)` returns the first `n` /64 subnets in order, for the owner to
  assign to the LAN-side bridges.

`linux::dhcp6::Dhcp6Client::run` binds `[::]:546` to the interface (`SO_BINDTODEVICE`), sends
to `ff02::1:2` with the interface as the multicast interface, and retries every 5 s while the
interface or socket is not available (a PPP interface appears only once its session is up).
Tested over a veth pair as root: the multicast Solicit, the unicast Advertise and Reply to the
client's link-local address, the Bound event. The state machine runs on virtual time against an
in-memory server.

## Router advertisements (`ra`; socket in `linux::ra`)

`RaSpec { link, prefix, dns }` advertises one /64 on one link (RFC 4861): prefix
information with on-link and autonomous flags (valid 24 h, preferred 4 h) and RDNSS
(RFC 8106, lifetime 20 min, at most 3 servers). On its own that is router lifetime 0 and
M = O = 0: hosts configure a SLAAC address and learn the DNS server, but the router is not
their IPv6 default gateway and there is no `DHCPv6` server.

At runtime a sender also takes [`RaDynamic`]: the delegated /64s of its link from the `DHCPv6`
client (`RaPrefix { prefix, valid, preferred }`, at most 4, each a global /64, else skipped
with a warning). While one is valid they are advertised next to the ULA prefix with their
remaining lifetimes (counted down from when the delegation held, so a host never keeps an
address longer than the router), and the router lifetime is 30 min: the router is the default
gateway. When the delegation goes, the prefix is advertised once more with lifetimes 0 and the
router lifetime drops to 0 (hosts deprecate the address; RFC 4862 lets them ignore a *valid*
lifetime cut below 2 h, which is why preferred 0 matters). Every change restarts the short
initial schedule (`Pacer::updated`, still 3 s apart at the least). `Pacer` follows the
RFC 4861 timing: the first three advertisements at most 16 s apart, then every 200-600 s
at random; a Router Solicitation brings the next one forward by up to 500 ms, never
sooner than 3 s after the previous one. Everything is multicast to `ff02::1`.

`linux::ra::run` uses a raw ICMPv6 socket bound to the link (hop limit 255, member of
`ff02::2`). The kernel fills in and checks the checksum; the hop limit of a received
solicitation cannot be read through this socket, which is harmless: a forged one can only
trigger one more multicast advertisement, rate-limited as above. `run_dynamic` takes the
`watch` channel of `RaDynamic` (`run` is the static form). Tested end to end over veth pairs
(root, Linux): the static advertisement and the solicitation rate limit, and a prefix handed
to a running sender appearing on the wire, then deprecated.

## Single-writer rule

Only `linux::apply` / `linux::converge` mutate links, addresses, routes and sysctls.
The DHCP client never touches the interface: it emits `DhcpEvent::{Bound, Renewed,
Lost}`. The owner merges the lease (`dhcp::merge_lease`, which adds the address and
`proto dhcp` routes to a copy of the plan) and calls `converge`, which is
observe, plan, apply, observe, verify-empty (`NetError::NotConverged` otherwise).
`plan` accepts such merged plans; only the user-intent `validate()` rejects a static
IPv4 address on a DHCP link.

## Limits

Every netlink request, dump and procfs access has a 5s timeout; dumps stop at 4096
entries. Gateways outside the leased subnet (needs `onlink`) and DHCP option overload
are not supported. No ARP probe is done before binding.
