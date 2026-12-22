//! Control socket server (protocol in [`crate::control`]).

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rustix::rand::{GetRandomFlags, getrandom};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio::time::timeout;

use super::runtime::{Msg, Reply};
use crate::control::{
    JournalBudget, MAX_AUTH_LINE, MAX_CONNECTIONS, MAX_JOURNAL_CONNECTIONS, RefusalLog, Request,
    RequestError, TOKEN_BYTES, Token, UPGRADE_DEADLINE, error_response, journal_line, request_from,
    token_path,
};
use crate::journal::{SharedJournal, lock};

const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// A whole `journal` stream (up to 1 MiB) must finish within this, however slow the reader.
const JOURNAL_DEADLINE: Duration = Duration::from_secs(30);

/// Draw this boot's token, write it next to the socket and bind the socket, both with mode
/// 0600. The token is there, whole, before the socket is: whoever finds the socket finds its
/// token. Without a token there is no socket, since nobody could be told from anybody.
pub(super) fn open(path: &Path) -> io::Result<(UnixListener, Token)> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let token = draw_token()?;
    owr_common::atomic_write(&token_path(path), token.file_content().as_bytes(), 0o600)
        .map_err(io::Error::other)?;
    Ok((bind(path)?, token))
}

/// A token from the kernel's random number generator. Waits until the generator is seeded
/// (early in the boot that can take a moment): a token somebody could guess is no token.
fn draw_token() -> io::Result<Token> {
    let mut random = [0u8; TOKEN_BYTES];
    let mut filled = 0;
    while let Some(rest) = random.get_mut(filled..).filter(|rest| !rest.is_empty()) {
        match getrandom(rest, GetRandomFlags::empty()) {
            Ok(n) => filled = filled.saturating_add(n),
            Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(Token::from_random(&random))
}

/// Bind the socket and give it mode 0600. Until then it has the mode the umask leaves it:
/// 0755 as PID 1 (which sets 022), and connecting needs the right to write, so nobody but
/// root gets in before either. The umask itself is left alone, as it belongs to the whole
/// process; whoever connects needs the token in any case.
fn bind(path: &Path) -> io::Result<UnixListener> {
    // A stale socket from a previous run (test mode) would make bind fail.
    if path.exists() {
        fs::remove_file(path)?;
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// What every connection needs to check and answer a request.
struct Shared {
    token: Token,
    journal: SharedJournal,
    journal_slots: Semaphore,
    refusals: Mutex<RefusalLog>,
    tx: mpsc::Sender<Msg>,
}

/// Accept connections forever; at most [`MAX_CONNECTIONS`] are served concurrently, of which at
/// most [`MAX_JOURNAL_CONNECTIONS`] stream the journal. Only requests that start with `token`
/// are served.
pub(super) async fn serve(
    listener: UnixListener,
    token: Token,
    journal: SharedJournal,
    tx: mpsc::Sender<Msg>,
) {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let shared = Arc::new(Shared {
        token,
        journal,
        journal_slots: Semaphore::new(MAX_JOURNAL_CONNECTIONS),
        refusals: Mutex::new(RefusalLog::default()),
        tx,
    });
    loop {
        match listener.accept().await {
            Ok((stream, _addr)) => match Arc::clone(&slots).try_acquire_owned() {
                Ok(permit) => {
                    tokio::spawn(handle(stream, permit, Arc::clone(&shared)));
                }
                // Over the limit: closing immediately is the whole response.
                Err(_) => drop(stream),
            },
            Err(e) => {
                tracing::warn!("control accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// What the peer sent of its line, at most one byte more than a line may have, and whether it
/// finished the line (or closed its side) in time.
async fn read_line(stream: &mut UnixStream) -> (Vec<u8>, bool) {
    let mut line = Vec::new();
    let mut reader = BufReader::new(
        stream.take(
            u64::try_from(MAX_AUTH_LINE)
                .unwrap_or(u64::MAX)
                .saturating_add(1),
        ),
    );
    let complete = matches!(
        timeout(IO_TIMEOUT, reader.read_until(b'\n', &mut line)).await,
        Ok(Ok(_))
    );
    drop(reader);
    (line, complete)
}

/// Ask the event loop to handle `req`.
async fn forward(req: Request, tx: &mpsc::Sender<Msg>) -> Reply {
    // Verifying an upgrade bundle hashes the whole image before init can answer.
    let deadline = if matches!(req, Request::Upgrade(_)) {
        UPGRADE_DEADLINE
    } else {
        IO_TIMEOUT
    };
    let (reply, rx) = oneshot::channel();
    if tx.send(Msg::Control { req, reply }).await.is_err() {
        return Reply::text(error_response("init is shutting down"));
    }
    match timeout(deadline, rx).await {
        Ok(Ok(reply)) => reply,
        _ => Reply::text(error_response("no answer from init")),
    }
}

/// Write a complete reply and half-close, bounded by [`IO_TIMEOUT`]. The client may have gone
/// away; there is nothing to do about that.
async fn write_reply(stream: &mut UnixStream, text: &str) {
    let _ = timeout(IO_TIMEOUT, async {
        stream.write_all(text.as_bytes()).await?;
        stream.shutdown().await
    })
    .await;
}

/// Stream journal entries after `since` as NDJSON, one entry at a time, never more than the
/// [`JournalBudget`] allows. Memory use is one entry, however large the page.
async fn stream_journal(
    stream: &mut UnixStream,
    journal: &SharedJournal,
    since: u64,
    limit: usize,
) {
    let mut budget = JournalBudget::new(limit);
    let mut cursor = since;
    loop {
        // One entry per lock: the std mutex is never held across an await.
        let Some(entry) = lock(journal).iter_since(cursor).next().cloned() else {
            break;
        };
        let line = journal_line(&entry);
        if !budget.admit(line.len()) {
            break;
        }
        match timeout(IO_TIMEOUT, stream.write_all(line.as_bytes())).await {
            Ok(Ok(())) => {}
            // The client went away or stalled: stop, nothing else to tell it.
            Ok(Err(_)) | Err(_) => return,
        }
        cursor = entry.seq;
    }
    let _ = timeout(IO_TIMEOUT, stream.shutdown()).await;
}

/// Say in the log that a request came without the token, and from which process: a daemon
/// that asks init for something it has no business asking for is worth knowing about.
fn log_refusal(stream: &UnixStream, refusals: &Mutex<RefusalLog>) {
    let due = refusals
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .note(Instant::now());
    if let Some(count) = due {
        let pid = stream
            .peer_cred()
            .ok()
            .and_then(|cred| cred.pid())
            .map_or_else(|| "unknown".to_owned(), |pid| pid.to_string());
        tracing::warn!(
            "control request without the token refused (latest from pid {pid}; {count} refused \
             since the last such line)"
        );
    }
}

async fn handle(mut stream: UnixStream, _permit: OwnedSemaphorePermit, shared: Arc<Shared>) {
    let (line, complete) = read_line(&mut stream).await;
    let req = match request_from(&line, complete, &shared.token) {
        Ok(req) => req,
        Err(e) => {
            if e == RequestError::Unauthorized {
                log_refusal(&stream, &shared.refusals);
            }
            write_reply(&mut stream, &error_response(&e.to_string())).await;
            return;
        }
    };
    if let Request::Journal { since, limit } = req {
        let Ok(_journal_permit) = shared.journal_slots.try_acquire() else {
            write_reply(&mut stream, &error_response("too many journal requests")).await;
            return;
        };
        let _ = timeout(
            JOURNAL_DEADLINE,
            stream_journal(&mut stream, &shared.journal, since, limit),
        )
        .await;
        return;
    }
    let Reply { text, written } = forward(req, &shared.tx).await;
    write_reply(&mut stream, &text).await;
    // Tell init the reply is out: a reboot/poweroff must not overtake it.
    if let Some(written) = written {
        let _ = written.send(());
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream as StdStream;
    use std::path::PathBuf;

    use super::*;
    use crate::client::{ClientError, InitClient, read_token};
    use crate::control::ok_response;
    use crate::journal::{Journal, Source, shared};
    use crate::sandbox::{Roots, profile_in};
    use crate::services::{API_SERVICE, NETD_SERVICE, PPPOE_SERVICE};

    /// With this set, a kernel without Landlock fails the test that needs it (CI sets it).
    const REQUIRE_LANDLOCK_ENV: &str = "OWR_REQUIRE_LANDLOCK";
    const REFUSED: &str = "{\"ok\":false,\"error\":\"not authorized\"}\n";
    /// A journal line no client without the token may get to see.
    const JOURNAL_LINE: &str = "wan lease from 203.0.113.1";

    /// init's side as it runs on the router: the real socket and its token in `run`, and in
    /// the place of the event loop a task that says yes to every request and keeps it.
    struct Init {
        sock: PathBuf,
        token: Token,
        seen: Arc<Mutex<Vec<Request>>>,
        _runtime: tokio::runtime::Runtime,
    }

    impl Init {
        fn start(run: &Path) -> Self {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap();
            let sock = run.join(owr_common::paths::INIT_SOCK);
            let (listener, token) = {
                let _in_runtime = runtime.enter();
                open(&sock).unwrap()
            };
            let mut journal = Journal::default();
            journal.push(1, 6, Source::Init, JOURNAL_LINE);
            let (tx, mut rx) = mpsc::channel::<Msg>(8);
            runtime.spawn(serve(listener, token.clone(), shared(journal), tx));
            let seen = Arc::new(Mutex::new(Vec::new()));
            runtime.spawn({
                let seen = Arc::clone(&seen);
                async move {
                    while let Some(msg) = rx.recv().await {
                        if let Msg::Control { req, reply } = msg {
                            seen.lock().unwrap().push(req);
                            let _ = reply.send(Reply::text(ok_response()));
                        }
                    }
                }
            });
            Self {
                sock,
                token,
                seen,
                _runtime: runtime,
            }
        }

        fn seen(&self) -> Vec<Request> {
            self.seen.lock().unwrap().clone()
        }
    }

    /// Send `line` as it is, say that nothing follows, and read the line init answers with.
    /// Not to the end of the stream: init closes a connection whose line was too long without
    /// reading the rest of it, and the kernel then ends the stream with a reset where the
    /// end would be.
    fn raw(sock: &Path, line: &str) -> String {
        let mut stream = StdStream::connect(sock).unwrap();
        stream.set_read_timeout(Some(IO_TIMEOUT)).unwrap();
        stream.write_all(line.as_bytes()).unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        let mut answer = String::new();
        BufReader::new(stream).read_line(&mut answer).unwrap();
        answer
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn the_socket_and_its_token_are_for_root_and_every_start_draws_a_new_token() {
        let dir = tempfile::tempdir().unwrap();
        let first = Init::start(dir.path());
        let file = token_path(&first.sock);
        assert_eq!(mode(&first.sock), 0o600);
        assert_eq!(mode(&file), 0o600);
        assert_eq!(read_token(&file).unwrap(), first.token);
        assert_eq!(
            fs::read_to_string(&file).unwrap(),
            first.token.file_content()
        );

        // A second start in the same place (init in test mode) replaces both.
        let second = Init::start(dir.path());
        assert_ne!(second.token, first.token);
        assert_eq!(read_token(&file).unwrap(), second.token);
        assert_eq!(mode(&file), 0o600);
        // And the token of the first start opens nothing any more.
        assert_eq!(raw(&second.sock, &first.token.line("reboot\n")), REFUSED);
        assert_eq!(second.seen(), []);
    }

    #[test]
    fn a_request_without_the_token_reaches_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let init = Init::start(dir.path());
        let other = Token::from_random(&[0; TOKEN_BYTES]);
        for line in [
            "status\n".to_owned(),
            "reboot\n".to_owned(),
            "poweroff\n".to_owned(),
            "restart dnsmasq\n".to_owned(),
            "journal 0 1000\n".to_owned(),
            "upgrade /tmp/u downgrade wipe\n".to_owned(),
            other.line("reboot\n"),
            other.line("journal 0 1000\n"),
            "\n".to_owned(),
            // Nothing at all, a line that never ends, a line past the limit.
            String::new(),
            "reboot".to_owned(),
            format!("restart {}\n", "a".repeat(400)),
        ] {
            let answer = raw(&init.sock, &line);
            assert_eq!(answer, REFUSED, "{line:?}");
        }
        assert_eq!(init.seen(), [], "nothing reached the event loop");

        // The same requests with the token are served.
        let client = InitClient::connect(&init.sock).unwrap();
        client.restart("dnsmasq").unwrap();
        client.reboot().unwrap();
        assert_eq!(
            init.seen(),
            [Request::Restart("dnsmasq".to_owned()), Request::Reboot]
        );
        let journal = client.journal(0, 1000).unwrap();
        assert_eq!(journal.len(), 1);
        assert_eq!(journal.first().unwrap().msg, JOURNAL_LINE);
        // With the token, a line past the limit is told that it is too long.
        let long = init.token.line(&format!("restart {}\n", "a".repeat(400)));
        assert!(raw(&init.sock, &long).contains("longer than"), "{long:?}");
        assert_eq!(init.seen().len(), 2, "and is not acted on");
    }

    /// What one confined daemon gets when it goes for init.
    struct Attempt {
        /// Reading the token file by its name, and through `/proc/self/root`.
        token: Result<Token, ClientError>,
        token_through_proc: io::Result<String>,
        /// Asking for a restart the way every client does.
        restart: Result<(), ClientError>,
        /// Connecting and asking for a reboot without the token.
        bare: String,
    }

    /// The point of the token, on a real kernel: every confined daemon can connect to init's
    /// socket (Landlock does not stand in the way of that), but only the management API can
    /// read the token, so only the management API is served.
    ///
    /// Landlock confines the calling thread: each daemon is a thread that takes on its
    /// profile, with the settings and the run directory in a directory of the test. Needs no
    /// root.
    #[test]
    fn of_the_confined_daemons_only_the_management_api_is_served() {
        let dir = tempfile::tempdir().unwrap();
        let roots = Roots {
            config_dir: dir.path().join("etc").to_string_lossy().into_owned(),
            run_dir: dir.path().join("run").to_string_lossy().into_owned(),
        };
        let init = Init::start(Path::new(&roots.run_dir));
        let file = token_path(&init.sock);
        let through_proc =
            Path::new("/proc/self/root").join(file.strip_prefix("/").unwrap_or(&file));

        let attempt = |service: &str| -> Option<Attempt> {
            let profile = profile_in(service, &roots).unwrap();
            let (sock, file, through_proc) =
                (init.sock.clone(), file.clone(), through_proc.clone());
            std::thread::spawn(move || {
                if !crate::linux::restrict_files(&profile).unwrap() {
                    return None;
                }
                Some(Attempt {
                    token: read_token(&file),
                    token_through_proc: fs::read_to_string(&through_proc),
                    restart: InitClient::connect(&sock)
                        .map_err(ClientError::Io)
                        .and_then(|client| client.restart("dnsmasq")),
                    bare: raw(&sock, "reboot\n"),
                })
            })
            .join()
            .unwrap()
        };
        let denied = |kind: io::ErrorKind| kind == io::ErrorKind::PermissionDenied;

        for service in ["dnsmasq", "hostapd-phy0", PPPOE_SERVICE, NETD_SERVICE] {
            let Some(a) = attempt(service) else {
                assert!(
                    std::env::var_os(REQUIRE_LANDLOCK_ENV).is_none(),
                    "Landlock is not enforced on this kernel"
                );
                return;
            };
            assert!(
                matches!(&a.token, Err(ClientError::Io(e)) if denied(e.kind())),
                "{service}: {:?}",
                a.token
            );
            assert!(
                matches!(&a.token_through_proc, Err(e) if denied(e.kind())),
                "{service}: {:?}",
                a.token_through_proc
            );
            assert!(
                matches!(&a.restart, Err(ClientError::Io(e)) if denied(e.kind())),
                "{service}: {:?}",
                a.restart
            );
            assert_eq!(a.bare, REFUSED, "{service} can connect and is refused");
        }
        assert_eq!(init.seen(), [], "no confined daemon reached the event loop");

        let api = attempt(API_SERVICE).unwrap();
        assert_eq!(api.token.unwrap(), init.token);
        assert_eq!(
            api.token_through_proc.unwrap(),
            init.token.file_content(),
            "the way through /proc is a way to the same file"
        );
        api.restart.unwrap();
        assert_eq!(api.bare, REFUSED, "the API too needs the token");
        assert_eq!(init.seen(), [Request::Restart("dnsmasq".to_owned())]);
    }
}
