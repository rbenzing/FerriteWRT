//! Shared primitives for ferritewrt.
//!
//! Deliberately tiny: atomic file persistence, well-known filesystem paths, the text forms of
//! durations and timestamps, and the MAC address type that the settings and the plans share.
//! Anything domain-specific belongs in a domain crate.

#![forbid(unsafe_code)]

pub mod atomic;
pub mod mac;
pub mod paths;
pub mod time;

pub use atomic::{AtomicWriteError, Outcome, atomic_write};
pub use mac::{MacAddr, MacParseError};
