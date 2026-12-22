//! The applier's socket protocol (`<RUN_DIR>/apply.sock`, served by [`crate::serve`]).
//!
//! One request per connection: the client sends one line with one word, the applier answers
//! with one line of JSON ([`Reply`]) and closes.
//!
//! | request | what the applier does |
//! |---|---|
//! | `commit` | installs the staged settings, applies them, restarts the daemons whose files changed |
//! | `store` | installs the staged settings without applying them (a change of the users) |
//! | `leases` | converges the network with the network daemon's leases as they are now |
//!
//! A request carries no content on purpose. Every process on the router runs as root, and
//! the sandbox ([`owr_init::sandbox`]) cannot keep a confined daemon from connecting to a
//! socket, so whatever came over the socket could come from any of them. What gets installed
//! or converged is read from files instead: the settings from the file only the management
//! API can write ([`owr_common::paths::STAGED_CONFIG`]), the leases from the directory only
//! the network daemon can write ([`owr_common::paths::LEASE_DIR`]). The most a process
//! without those rights can do with the socket is make the applier look again.
//!
//! The framing is pure and tested on every host; only [`request`], which owns the socket,
//! needs unix.

use std::io::{self, Read};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::outcome::{ApplyOutcome, LeaseOutcome};

/// Longest request line accepted, the newline included.
pub const MAX_REQUEST: usize = 32;
/// Largest reply accepted. A reply is an outcome with its warnings: a few KiB at most.
pub const MAX_REPLY_BYTES: usize = 256 * 1024;
/// How long a client waits for the reply to `commit`: applying may take as long as the
/// boot's apply is given, and requests are answered one after the other.
pub const COMMIT_TIMEOUT: Duration = Duration::from_secs(180);
/// How long a client waits for the reply to `store` or `leases`.
pub const SHORT_TIMEOUT: Duration = Duration::from_secs(60);
/// How often the network daemon asks an applier that does not listen, and how long apart.
pub const ASK_TRIES: u32 = 5;
pub const ASK_PAUSE: Duration = Duration::from_secs(2);

/// What a client asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Request {
    Commit,
    Store,
    Leases,
}

impl Request {
    pub const ALL: [Self; 3] = [Self::Commit, Self::Store, Self::Leases];

    /// The request on the wire.
    pub const fn line(self) -> &'static str {
        match self {
            Self::Commit => "commit\n",
            Self::Store => "store\n",
            Self::Leases => "leases\n",
        }
    }

    /// How long a client waits for the reply.
    pub const fn timeout(self) -> Duration {
        match self {
            Self::Commit => COMMIT_TIMEOUT,
            Self::Store | Self::Leases => SHORT_TIMEOUT,
        }
    }
}

/// Why a request line was not understood.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RequestError {
    #[error("request line is longer than {MAX_REQUEST} bytes")]
    TooLong,
    #[error("unknown request")]
    Unknown,
}

/// Parse one request line (with or without its newline). Exactly the three words: no
/// arguments, no other spelling.
pub fn parse_request(line: &[u8]) -> Result<Request, RequestError> {
    if line.len() > MAX_REQUEST {
        return Err(RequestError::TooLong);
    }
    let word = line.strip_suffix(b"\n").unwrap_or(line);
    Request::ALL
        .into_iter()
        .find(|r| r.line().trim_end().as_bytes() == word)
        .ok_or(RequestError::Unknown)
}

/// The applier's answer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reply {
    /// `commit` / `store`: the stored settings now are the staged ones.
    #[serde(default)]
    pub installed: bool,
    /// ... and the settings file was replaced to make them so (`false`: it held them
    /// already).
    #[serde(default)]
    pub written: bool,
    /// `commit`: what applying changed; together with `error`, what it changed before it
    /// stopped.
    #[serde(default)]
    pub outcome: Option<ApplyOutcome>,
    /// `leases`: what the converge changed.
    #[serde(default)]
    pub leases: Option<LeaseOutcome>,
    /// `commit`: problems restarting the daemons whose files changed.
    #[serde(default)]
    pub warnings: Vec<String>,
    /// Why the request did not do everything it asks for. `None` means it did.
    #[serde(default)]
    pub error: Option<String>,
}

impl Reply {
    /// A reply that only says why nothing was done.
    pub fn refused(error: impl Into<String>) -> Self {
        Self {
            error: Some(error.into()),
            ..Self::default()
        }
    }

    /// The answer to `leases` as the network daemon takes it.
    pub fn into_leases(self) -> Result<LeaseOutcome, String> {
        match (self.error, self.leases) {
            (Some(error), _) => Err(error),
            (None, Some(outcome)) => Ok(outcome),
            (None, None) => Err("the applier's reply names no outcome".to_owned()),
        }
    }

    /// The reply on the wire: one line of JSON.
    pub fn line(&self) -> String {
        // A struct of bools, strings and numbers always serializes.
        let mut line = serde_json::to_string(self)
            .unwrap_or_else(|_| r#"{"error":"the applier could not render its reply"}"#.to_owned());
        line.push('\n');
        line
    }
}

/// Failure talking to the applier.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("applier socket: {0}")]
    Io(#[from] io::Error),
    #[error("the applier's reply is larger than {MAX_REPLY_BYTES} bytes")]
    TooLarge,
    #[error("malformed reply from the applier: {0}")]
    Malformed(String),
}

/// Read a whole reply, failing with [`ClientError::TooLarge`] past [`MAX_REPLY_BYTES`].
pub fn read_reply(reader: impl Read) -> Result<Vec<u8>, ClientError> {
    let cap = u64::try_from(MAX_REPLY_BYTES).unwrap_or(u64::MAX);
    let mut bytes = Vec::new();
    reader.take(cap.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_REPLY_BYTES {
        return Err(ClientError::TooLarge);
    }
    Ok(bytes)
}

/// Parse a reply. An empty one means the applier closed without answering.
pub fn parse_reply(bytes: &[u8]) -> Result<Reply, ClientError> {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Err(ClientError::Malformed("empty reply".to_owned()));
    }
    serde_json::from_slice(bytes).map_err(|e| ClientError::Malformed(e.to_string()))
}

/// Nothing listens on the applier's socket: it is not there yet, or it is being restarted.
/// The one failure that asking again can change.
pub fn not_listening(e: &ClientError) -> bool {
    matches!(e, ClientError::Io(e)
        if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused))
}

/// `ask` until the applier listens: at most `tries` times, `pause` apart, and only while the
/// failure is [`not_listening`]. The network daemon asks this way. An applier that starts
/// converges with the leases that are there, so the lease is applied either way; what the
/// daemon needs is the answer, because its advertisements of a delegated prefix wait for it.
pub async fn ask_again<T, N, F>(tries: u32, pause: Duration, ask: N) -> Result<T, ClientError>
where
    N: FnMut() -> F,
    F: Future<Output = Result<T, ClientError>>,
{
    let mut ask = ask;
    let mut asked = 0u32;
    loop {
        asked = asked.saturating_add(1);
        match ask().await {
            Err(e) if asked < tries && not_listening(&e) => {
                tracing::warn!(error = %e, asked, "the applier does not listen; asking again");
                tokio::time::sleep(pause).await;
            }
            answer => return answer,
        }
    }
}

/// Send `req` to the applier at `sock` and wait for its reply (blocking; callers on an async
/// runtime use `spawn_blocking`).
#[cfg(unix)]
pub fn request(sock: &std::path::Path, req: Request) -> Result<Reply, ClientError> {
    use std::io::Write as _;
    use std::os::unix::net::UnixStream;

    let mut stream = UnixStream::connect(sock)?;
    stream.set_write_timeout(Some(SHORT_TIMEOUT))?;
    stream.set_read_timeout(Some(req.timeout()))?;
    stream.write_all(req.line().as_bytes())?;
    parse_reply(&read_reply(&mut stream)?)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn refused() -> ClientError {
        ClientError::Io(io::Error::from(io::ErrorKind::ConnectionRefused))
    }

    /// The network daemon's lease is in its file, and the applier may be starting just
    /// then: the daemon asks again until the applier listens.
    #[tokio::test(start_paused = true)]
    async fn an_applier_that_does_not_listen_yet_is_asked_again() {
        let asked = std::cell::Cell::new(0u32);
        let started = tokio::time::Instant::now();
        let answer = ask_again(5, Duration::from_secs(2), || {
            asked.set(asked.get().saturating_add(1));
            std::future::ready(if asked.get() < 3 {
                Err(refused())
            } else {
                Ok("converged")
            })
        })
        .await;
        assert_eq!(answer.unwrap(), "converged");
        assert_eq!(asked.get(), 3);
        assert_eq!(started.elapsed(), Duration::from_secs(4));
    }

    /// Asking again ends: after the last try the failure is the answer. A failure that
    /// asking again cannot change (the applier answered, or went silent) is not repeated.
    #[tokio::test(start_paused = true)]
    async fn asking_again_ends_and_only_repeats_what_can_change() {
        let asked = std::cell::Cell::new(0u32);
        let started = tokio::time::Instant::now();
        let answer: Result<(), _> = ask_again(5, Duration::from_secs(2), || {
            asked.set(asked.get().saturating_add(1));
            std::future::ready(Err(refused()))
        })
        .await;
        assert!(not_listening(&answer.unwrap_err()));
        assert_eq!(asked.get(), 5);
        assert_eq!(started.elapsed(), Duration::from_secs(8));

        for final_error in [
            ClientError::Malformed("empty reply".to_owned()),
            ClientError::TooLarge,
            ClientError::Io(io::Error::from(io::ErrorKind::TimedOut)),
            ClientError::Io(io::Error::from(io::ErrorKind::PermissionDenied)),
        ] {
            assert!(!not_listening(&final_error), "{final_error}");
            let asked = std::cell::Cell::new(0u32);
            let mut errors = vec![final_error];
            let answer: Result<(), _> = ask_again(5, Duration::from_secs(2), || {
                asked.set(asked.get().saturating_add(1));
                std::future::ready(Err(errors.pop().unwrap()))
            })
            .await;
            assert!(answer.is_err());
            assert_eq!(asked.get(), 1);
        }
        for kind in [io::ErrorKind::NotFound, io::ErrorKind::ConnectionRefused] {
            assert!(not_listening(&ClientError::Io(io::Error::from(kind))));
        }
    }

    #[test]
    fn the_three_requests_and_nothing_else() {
        for req in Request::ALL {
            assert_eq!(parse_request(req.line().as_bytes()), Ok(req));
            assert_eq!(parse_request(req.line().trim_end().as_bytes()), Ok(req));
        }
        for bad in [
            "",
            "\n",
            "commit now\n",
            "commit\n\n",
            " commit\n",
            "COMMIT\n",
            "commit\r\n",
            "commit\0\n",
            "restart dnsmasq\n",
        ] {
            assert_eq!(
                parse_request(bad.as_bytes()),
                Err(RequestError::Unknown),
                "{bad:?}"
            );
        }
        assert_eq!(
            parse_request(&[b'a'; MAX_REQUEST + 1]),
            Err(RequestError::TooLong)
        );
        assert!(Request::ALL.iter().all(|r| r.line().len() <= MAX_REQUEST));
    }

    #[test]
    fn a_reply_is_one_line_and_reads_back() {
        let reply = Reply {
            installed: true,
            written: true,
            outcome: Some(ApplyOutcome {
                net_actions: 2,
                hostapd_changed: vec![("phy0".to_owned(), true)],
                warnings: vec!["line one\nline two".to_owned()],
                ..ApplyOutcome::default()
            }),
            leases: None,
            warnings: vec!["restarting dnsmasq failed".to_owned()],
            error: None,
        };
        let line = reply.line();
        assert_eq!(line.matches('\n').count(), 1, "{line}");
        assert!(line.ends_with('\n'));
        assert_eq!(parse_reply(line.as_bytes()).unwrap(), reply);
    }

    #[test]
    fn a_reply_that_is_empty_or_too_large_is_an_error() {
        assert!(matches!(parse_reply(b""), Err(ClientError::Malformed(_))));
        assert!(matches!(parse_reply(b"\n"), Err(ClientError::Malformed(_))));
        assert!(matches!(
            parse_reply(b"{\"installed\":1}"),
            Err(ClientError::Malformed(_))
        ));
        let big = vec![b' '; MAX_REPLY_BYTES + 1];
        assert!(matches!(read_reply(&big[..]), Err(ClientError::TooLarge)));
        assert_eq!(
            read_reply(&big[..MAX_REPLY_BYTES]).unwrap().len(),
            MAX_REPLY_BYTES
        );
        // An applier that answers with an error and nothing else is understood.
        let refused = parse_reply(Reply::refused("nothing is staged").line().as_bytes()).unwrap();
        assert_eq!(refused.error.as_deref(), Some("nothing is staged"));
        assert!(!refused.installed && refused.outcome.is_none());
    }

    #[test]
    fn the_answer_to_leases_is_an_outcome_or_the_reason_there_is_none() {
        let outcome = LeaseOutcome {
            net_actions: 3,
            ..LeaseOutcome::default()
        };
        let ok = Reply {
            leases: Some(outcome.clone()),
            ..Reply::default()
        };
        assert_eq!(ok.into_leases(), Ok(outcome.clone()));
        let failed = Reply {
            leases: Some(outcome),
            error: Some("network: no such device".to_owned()),
            ..Reply::default()
        };
        assert_eq!(
            failed.into_leases(),
            Err("network: no such device".to_owned())
        );
        assert!(Reply::default().into_leases().is_err());
    }

    fn outcome() -> impl Strategy<Value = ApplyOutcome> {
        (
            any::<usize>(),
            any::<[bool; 4]>(),
            proptest::collection::vec((".{0,12}", any::<bool>()), 0..4),
            proptest::collection::vec(".{0,40}", 0..4),
        )
            .prop_map(
                |(net_actions, flags, hostapd_changed, warnings)| ApplyOutcome {
                    net_actions,
                    fw_changed: flags[0],
                    hostapd_changed,
                    dnsmasq_changed: flags[1],
                    netd_changed: flags[2],
                    pppoe_changed: flags[3],
                    warnings,
                },
            )
    }

    fn reply() -> impl Strategy<Value = Reply> {
        (
            any::<[bool; 2]>(),
            proptest::option::of(outcome()),
            proptest::option::of((any::<usize>(), any::<bool>())),
            proptest::collection::vec(".{0,40}", 0..3),
            proptest::option::of(".{0,80}"),
        )
            .prop_map(|(flags, outcome, leases, warnings, error)| Reply {
                installed: flags[0],
                written: flags[1],
                outcome,
                leases: leases.map(|(net_actions, resolv_changed)| LeaseOutcome {
                    net_actions,
                    resolv_changed,
                    warnings: Vec::new(),
                }),
                warnings,
                error,
            })
    }

    proptest! {
        /// Whatever arrives on the socket is one of the three requests or an error.
        #[test]
        fn a_request_line_of_any_bytes_never_panics(line in proptest::collection::vec(any::<u8>(), 0..80)) {
            if let Ok(req) = parse_request(&line) {
                let word = line.strip_suffix(b"\n").unwrap_or(&line);
                prop_assert_eq!(word, req.line().trim_end().as_bytes());
            }
        }

        /// Whatever the applier (or something in its place) answers is a reply or an error.
        #[test]
        fn a_reply_of_any_bytes_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
            let _ = parse_reply(&bytes);
        }

        /// Every reply the applier can build arrives as it was sent, on one line, whatever
        /// text the warnings and the error carry.
        #[test]
        fn every_reply_survives_the_wire(reply in reply()) {
            let line = reply.line();
            prop_assert_eq!(line.matches('\n').count(), 1);
            prop_assert_eq!(parse_reply(&read_reply(line.as_bytes()).unwrap()).unwrap(), reply);
        }
    }
}
