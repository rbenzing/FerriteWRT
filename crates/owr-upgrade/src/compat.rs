//! What an older release cannot read from the settings a newer one leaves behind.

use crate::Version;

/// The last release whose management API loads only a P-256 HTTPS key. Given any other key
/// it does not start, and it has no other way in, so the upgrade path must not hand it one.
pub const LAST_P256_ONLY_RELEASE: &str = "0.3.0-rc.2";

/// Whether installing `target` must remove the HTTPS key and certificate from the settings
/// that are kept: true for [`LAST_P256_ONLY_RELEASE`] and everything older.
pub fn drops_tls_pair(target: &Version) -> bool {
    Version::parse(LAST_P256_ONLY_RELEASE).is_some_and(|last| *target <= last)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    #[test]
    fn the_last_p256_only_release_is_a_version() {
        assert!(Version::parse(LAST_P256_ONLY_RELEASE).is_some());
    }

    #[test]
    fn drops_the_tls_pair_up_to_the_last_p256_only_release() {
        for older in ["0.2.1", "0.3.0-rc.1", "0.3.0-rc.2"] {
            assert!(drops_tls_pair(&v(older)), "{older} cannot read a P-384 key");
        }
        for newer in ["0.3.0-rc.3", "0.3.0", "0.3.1", "1.0.0"] {
            assert!(!drops_tls_pair(&v(newer)), "{newer} keeps the pair");
        }
    }
}
