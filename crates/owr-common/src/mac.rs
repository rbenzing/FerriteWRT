//! The Ethernet hardware (MAC) address.
//!
//! One type for the settings, the network plan and the Wi-Fi plan: an address read from the
//! settings is the same value in every plan built from it, and there is one parser.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A 48-bit Ethernet hardware address, written `aa:bb:cc:dd:ee:ff` (lowercase on output).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MacAddr(pub [u8; 6]);

/// The text is not a [`MacAddr`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid MAC address {0:?}: expected aa:bb:cc:dd:ee:ff")]
pub struct MacParseError(String);

impl MacAddr {
    /// The raw octets.
    pub fn octets(self) -> [u8; 6] {
        self.0
    }

    /// Group (multicast/broadcast) bit set: not the address of one device.
    pub fn is_multicast(self) -> bool {
        self.0.first().is_some_and(|b| b & 1 != 0)
    }

    /// All-zero address.
    pub fn is_zero(self) -> bool {
        self.0 == [0; 6]
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, byte) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(":")?;
            }
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl FromStr for MacAddr {
    type Err = MacParseError;

    /// Six parts of exactly two hex digits (either case), separated by `:`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = || MacParseError(s.to_owned());
        let mut out = [0u8; 6];
        let mut parts = s.split(':');
        for slot in &mut out {
            let part = parts.next().ok_or_else(err)?;
            // from_str_radix would accept a leading '+', so check the digits explicitly.
            if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(err());
            }
            *slot = u8::from_str_radix(part, 16).map_err(|_| err())?;
        }
        if parts.next().is_some() {
            return Err(err());
        }
        Ok(Self(out))
    }
}

impl Serialize for MacAddr {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for MacAddr {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn either_case_is_read_and_lowercase_is_written() {
        let mac: MacAddr = "AA:bb:0c:dd:ee:0F".parse().unwrap();
        assert_eq!(mac, MacAddr([0xaa, 0xbb, 0x0c, 0xdd, 0xee, 0x0f]));
        assert_eq!(mac.octets(), [0xaa, 0xbb, 0x0c, 0xdd, 0xee, 0x0f]);
        assert_eq!(mac.to_string(), "aa:bb:0c:dd:ee:0f");
        assert_eq!(mac.to_string().parse::<MacAddr>().unwrap(), mac);
    }

    #[test]
    fn anything_but_six_parts_of_two_hex_digits_is_refused() {
        for bad in [
            "",
            "aa:bb:cc:dd:ee",
            "aa:bb:cc:dd:ee:ff:00",
            "aa-bb-cc-dd-ee-ff",
            "aa:bb:cc:dd:ee:f",
            "aa:bb:cc:dd:ee:fg",
            "gg:bb:cc:dd:ee:ff",
            "+a:bb:cc:dd:ee:ff",
            "a:bb:cc:dd:ee:ff",
            "aaa:bb:cc:dd:ee:ff",
            " aa:bb:cc:dd:ee:ff",
        ] {
            let err = bad.parse::<MacAddr>().unwrap_err();
            assert!(err.to_string().contains(&format!("{bad:?}")), "{err}");
        }
    }

    #[test]
    fn the_group_bit_and_the_zero_address_are_told_apart() {
        let unicast = MacAddr([0x02, 0, 0, 0, 0, 1]);
        assert!(!unicast.is_multicast() && !unicast.is_zero());
        assert!(MacAddr([0x01, 0, 0x5e, 0, 0, 1]).is_multicast());
        assert!(MacAddr([0xff; 6]).is_multicast());
        let zero = MacAddr([0; 6]);
        assert!(zero.is_zero() && !zero.is_multicast());
    }

    #[test]
    fn addresses_sort_by_their_octets() {
        assert!(MacAddr([2, 0, 0, 0, 0, 1]) < MacAddr([2, 0, 0, 0, 0, 2]));
        assert!(MacAddr([2, 0, 0, 0, 0, 9]) < MacAddr([3, 0, 0, 0, 0, 0]));
    }

    #[test]
    fn the_text_form_is_what_is_stored() {
        let mac = MacAddr([0xe4, 0x5f, 0x01, 0xaa, 0xbb, 0xcc]);
        let json = serde_json::to_string(&mac).unwrap();
        assert_eq!(json, "\"e4:5f:01:aa:bb:cc\"");
        assert_eq!(serde_json::from_str::<MacAddr>(&json).unwrap(), mac);
        let err = serde_json::from_str::<MacAddr>("\"+4:5f:01:aa:bb:cc\"").unwrap_err();
        assert!(err.to_string().contains("invalid MAC address"), "{err}");
        assert!(serde_json::from_str::<MacAddr>("17").is_err());
    }
}
