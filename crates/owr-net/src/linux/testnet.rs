//! Test support: a veth pair for the tests that need both ends of a real link.

use std::process::Command;
use std::time::Duration;

use rtnetlink::{LinkUnspec, LinkVeth};

/// A veth pair whose ends are both up with a usable link-local address. Dropping it deletes
/// the pair (both ends), also when the test fails.
pub(super) struct Veth(&'static str);

impl Veth {
    /// Create the pair `a` / `b`. `None` when the test cannot run (not root, no `ip`).
    pub(super) async fn pair(a: &'static str, b: &'static str) -> Option<Self> {
        if !rustix::process::geteuid().is_root() || !ip(&["link", "show", "lo"]) {
            return None;
        }
        let _ = ip(&["link", "del", a]);
        // rtnetlink rather than `ip`: BusyBox `ip` ignores the peer name.
        let (conn, handle, _) = rtnetlink::new_connection().unwrap();
        tokio::spawn(conn);
        handle
            .link()
            .add(LinkVeth::new(a, b).build())
            .execute()
            .await
            .unwrap();
        let veth = Self(a);
        for link in [a, b] {
            conf(link, "accept_dad", "0");
            // No kernel solicitations: the only ones on the link are the test's.
            conf(link, "router_solicitations", "0");
            let up = LinkUnspec::new_with_name(link).up().build();
            handle.link().set(up).execute().await.unwrap();
        }
        for _ in 0..100 {
            if has_link_local(a) && has_link_local(b) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(has_link_local(a) && has_link_local(b));
        Some(veth)
    }
}

impl Drop for Veth {
    fn drop(&mut self) {
        let _ = ip(&["link", "del", self.0]);
    }
}

fn ip(args: &[&str]) -> bool {
    Command::new("ip")
        .args(args)
        .status()
        .is_ok_and(|s| s.success())
}

fn conf(link: &str, key: &str, value: &str) {
    std::fs::write(format!("/proc/sys/net/ipv6/conf/{link}/{key}"), value).unwrap();
}

/// Whether `link` has a usable (non-tentative) link-local address.
#[allow(clippy::indexing_slicing)] // the length is checked first
fn has_link_local(link: &str) -> bool {
    std::fs::read_to_string("/proc/net/if_inet6")
        .unwrap_or_default()
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .any(|f| {
            f.len() == 6
                && f[5] == link
                && f[0].starts_with("fe80")
                && u8::from_str_radix(f[4], 16).is_ok_and(|flags| flags & 0x40 == 0)
        })
}
