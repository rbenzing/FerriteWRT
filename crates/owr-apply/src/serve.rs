//! `owr-apply serve`: the applier (service `owr-applyd`), the one process that changes the
//! settings and the system while the router runs.
//!
//! It listens on `<RUN_DIR>/apply.sock` ([`crate::ipc`]) and answers one request after the
//! other, never two at once: a commit from the management API and a lease from the network
//! daemon cannot converge the network at the same time. What it does with a request is
//! [`crate::applier::handle`]; this module is the socket and the real [`System`].
//!
//! At start it binds the socket first and then converges with the leases that are there,
//! as if the network daemon had just asked. A lease the daemon obtained while no applier
//! listened is in its directory by then, and a request that arrives during that converge
//! waits in the socket's queue: no lease falls between the two.

use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use owr_board::Board;
use owr_config::Config;
use owr_init::client::{ClientError, InitClient};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::time::timeout;
use tracing::{error, info, warn};

use crate::applier::{Applied, Ctx, System, handle};
use crate::ipc::{MAX_REQUEST, Reply, Request, parse_request};
use crate::outcome::LeaseOutcome;
use crate::run::{ApplyError, Paths, apply_all, apply_leases};

/// How long a client gets to send its one line, and to take the reply.
const IO_TIMEOUT: Duration = Duration::from_secs(5);
/// Connections that may wait for their turn at once; further ones are closed unanswered.
const MAX_CONNECTIONS: usize = 32;

/// What one connection asked for, waiting for its turn.
struct Asked {
    request: Result<Request, String>,
    stream: UnixStream,
    /// Its place among [`MAX_CONNECTIONS`], given back once it is answered.
    _slot: OwnedSemaphorePermit,
}

/// The router: netlink, nft, sysctls and the daemon configs through [`crate::run`], and
/// init's control socket for the restarts.
#[derive(Debug, Clone)]
pub struct RealSystem {
    pub paths: Paths,
    pub init_sock: PathBuf,
}

impl System for RealSystem {
    async fn apply(&self, board: &Board, cfg: &Config) -> Applied {
        match apply_all(board, cfg, &self.paths).await {
            Ok(outcome) => Applied {
                outcome: Some(outcome),
                error: None,
            },
            Err(e) => {
                error!(error = %e, "applying the settings failed");
                Applied {
                    outcome: e.partial_outcome().cloned(),
                    error: Some(e.to_string()),
                }
            }
        }
    }

    async fn leases(&self, board: &Board, cfg: &Config) -> Result<LeaseOutcome, String> {
        apply_leases(board, cfg, &self.paths)
            .await
            .map_err(|e| e.to_string())
    }

    async fn restart(&self, services: &[String]) -> Vec<String> {
        let (sock, names) = (self.init_sock.clone(), services.to_vec());
        let all = names.join(", ");
        tokio::task::spawn_blocking(move || restart_all(&sock, &names))
            .await
            .unwrap_or_else(|e| vec![format!("could not restart {all}: {e}; reboot to apply")])
    }
}

/// Ask init to restart `names`; problems become warnings, never failures (the files are
/// written, a reboot picks them up).
pub fn restart_all(init_sock: &Path, names: &[String]) -> Vec<String> {
    let client = match InitClient::connect(init_sock) {
        Ok(client) => client,
        Err(e) => {
            warn!(error = %e, "init control socket unavailable");
            return vec![format!(
                "could not restart {}: init control socket unavailable ({e}); reboot to apply",
                names.join(", ")
            )];
        }
    };
    names
        .iter()
        .filter_map(|name| match client.restart(name) {
            Ok(()) => {
                info!(service = %name, "restarted after a change of the settings");
                None
            }
            Err(ClientError::UnknownService) => Some(format!(
                "{name} is not supervised by init; reboot to start it"
            )),
            Err(e) => {
                warn!(service = %name, error = %e, "restart failed");
                Some(format!("restarting {name} failed: {e}"))
            }
        })
        .collect()
}

/// Bind the applier's socket (mode 0600), replacing one a previous applier left behind.
pub fn bind(path: &Path) -> io::Result<UnixListener> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// The request of one connection; `None` when the client sent none in time.
async fn read_request(stream: &mut UnixStream) -> Option<Result<Request, String>> {
    let limit = u64::try_from(MAX_REQUEST).unwrap_or(u64::MAX);
    let mut line = Vec::new();
    let mut reader = BufReader::new(stream.take(limit.saturating_add(1)));
    match timeout(IO_TIMEOUT, reader.read_until(b'\n', &mut line)).await {
        Ok(Ok(n)) if n > 0 => Some(parse_request(&line).map_err(|e| e.to_string())),
        _ => None,
    }
}

async fn write_reply(stream: &mut UnixStream, reply: &Reply) {
    let line = reply.line();
    // The client may be gone; the request was carried out all the same.
    let _ = timeout(IO_TIMEOUT, async {
        stream.write_all(line.as_bytes()).await?;
        stream.shutdown().await
    })
    .await;
}

/// Answer requests on `listener`, one after the other, until `stop` completes.
///
/// Every connection sends its line to a task of its own, so that a client that connects and
/// says nothing holds up nobody; what was asked is then carried out here, in the order it
/// arrived, one request at a time.
pub async fn serve<S: System>(
    listener: UnixListener,
    ctx: &Ctx,
    system: &S,
    stop: impl Future<Output = ()>,
) {
    // Leases obtained while no applier listened (see the module documentation).
    let start = handle(Request::Leases, ctx, system).await;
    if let Some(e) = start.error {
        warn!(error = %e, "converging with the present leases failed");
    }
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let (asked_tx, mut asked) = mpsc::channel::<Asked>(MAX_CONNECTIONS);
    tokio::pin!(stop);
    loop {
        tokio::select! {
            () = &mut stop => break,
            accepted = listener.accept() => match accepted {
                Ok((mut stream, _addr)) => {
                    // Over the limit: closing at once is the whole answer.
                    let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
                        continue;
                    };
                    let asked_tx = asked_tx.clone();
                    tokio::spawn(async move {
                        if let Some(request) = read_request(&mut stream).await {
                            let _ = asked_tx.send(Asked { request, stream, _slot: slot }).await;
                        }
                    });
                }
                Err(e) => {
                    warn!(error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
            Some(Asked { request, mut stream, _slot }) = asked.recv() => {
                let reply = match request {
                    Ok(req) => {
                        info!(request = req.line().trim_end(), "request");
                        handle(req, ctx, system).await
                    }
                    Err(e) => Reply::refused(e),
                };
                if let Some(e) = &reply.error {
                    warn!(error = %e, "request not fully carried out");
                }
                write_reply(&mut stream, &reply).await;
            }
        }
    }
}

/// Run the applier on `sock` until SIGTERM, SIGINT or SIGHUP.
pub async fn run(ctx: Ctx, system: RealSystem, sock: &Path) -> Result<(), ApplyError> {
    let mut terminate = signal(SignalKind::terminate()).map_err(ApplyError::Signal)?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(ApplyError::Signal)?;
    let mut hangup = signal(SignalKind::hangup()).map_err(ApplyError::Signal)?;
    let listener = bind(sock).map_err(|source| ApplyError::Socket {
        path: sock.to_path_buf(),
        source,
    })?;
    info!(socket = %sock.display(), "applier listening");
    let stop = async {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
            _ = hangup.recv() => {}
        }
    };
    serve(listener, &ctx, &system, stop).await;
    info!("stopping");
    Ok(())
}
