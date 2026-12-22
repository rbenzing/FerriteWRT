//! The applier behind its socket: real connections, a recording system in place of the
//! router. Needs no root.

#![cfg(test)]
#![cfg(target_os = "linux")]

use std::future::ready;
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use owr_apply::applier::{Applied, Ctx, System};
use owr_apply::ipc::{Reply, Request, parse_reply, request};
use owr_apply::outcome::{ApplyOutcome, LeaseOutcome};
use owr_apply::serve::{bind, serve};
use owr_board::Board;
use owr_config::{Config, Role, Secret, Store, User};
use owr_init::linux::restrict_files;
use owr_init::sandbox::{Roots, profile_in};
use owr_init::services::NETD_SERVICE;

const HASH: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFy";

fn board() -> Board {
    owr_board::builtin("glinet_gl-mt6000").unwrap()
}

fn settings(hostname: &str) -> Config {
    let mut cfg = Config::defaults_for(&board());
    hostname.clone_into(&mut cfg.system.hostname);
    cfg.users = vec![User {
        name: "admin".to_owned(),
        role: Role::Admin,
        password_hash: Secret::from(HASH),
        enabled: true,
    }];
    cfg
}

/// Records what the applier asks of the system. `apply` takes `apply_time`, and counts how
/// many applies run at once.
#[derive(Default)]
struct Recorder {
    applied: Mutex<Vec<String>>,
    leases: AtomicUsize,
    restarted: Mutex<Vec<Vec<String>>>,
    apply_time: Duration,
    running: AtomicUsize,
    most_at_once: AtomicUsize,
}

impl System for Recorder {
    async fn apply(&self, _board: &Board, cfg: &Config) -> Applied {
        let now = self
            .running
            .fetch_add(1, Ordering::SeqCst)
            .saturating_add(1);
        self.most_at_once.fetch_max(now, Ordering::SeqCst);
        tokio::time::sleep(self.apply_time).await;
        self.running.fetch_sub(1, Ordering::SeqCst);
        self.applied
            .lock()
            .unwrap()
            .push(cfg.system.hostname.clone());
        Applied {
            outcome: Some(ApplyOutcome {
                dnsmasq_changed: true,
                ..ApplyOutcome::default()
            }),
            error: None,
        }
    }

    fn leases(
        &self,
        _board: &Board,
        _cfg: &Config,
    ) -> impl Future<Output = Result<LeaseOutcome, String>> {
        self.leases.fetch_add(1, Ordering::SeqCst);
        ready(Ok(LeaseOutcome {
            net_actions: 4,
            ..LeaseOutcome::default()
        }))
    }

    fn restart(&self, services: &[String]) -> impl Future<Output = Vec<String>> {
        self.restarted.lock().unwrap().push(services.to_vec());
        ready(Vec::new())
    }
}

/// A running applier in a directory of its own.
struct Applier {
    dir: tempfile::TempDir,
    sock: PathBuf,
    ctx: Ctx,
    system: Arc<Recorder>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Applier {
    fn start(system: Recorder) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let board = board();
        let store = Store::new(dir.path().join("etc").join("config.toml"));
        store.save_for(&settings("start"), &board).unwrap();
        std::fs::create_dir_all(dir.path().join("api")).unwrap();
        let ctx = Ctx {
            board,
            store,
            staged: dir.path().join("api").join("staged-config.toml"),
        };
        let sock = dir.path().join("apply.sock");
        // What a previous applier left behind is replaced, whatever it is.
        std::fs::write(&sock, "stale").unwrap();
        let system = Arc::new(system);
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let (ready_tx, ready_rx) = mpsc::channel();
        let thread = std::thread::spawn({
            let (ctx, sock, system) = (ctx.clone(), sock.clone(), Arc::clone(&system));
            move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                runtime.block_on(async {
                    let listener = bind(&sock).unwrap();
                    ready_tx.send(()).unwrap();
                    serve(listener, &ctx, &*system, async {
                        let _ = stopped.await;
                    })
                    .await;
                });
            }
        });
        ready_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        Self {
            dir,
            sock,
            ctx,
            system,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    fn stage(&self, cfg: &Config) {
        std::fs::write(&self.ctx.staged, cfg.to_toml_string().unwrap()).unwrap();
    }

    fn stored(&self) -> Config {
        self.ctx.store.read_for(&self.ctx.board).unwrap()
    }
}

impl Drop for Applier {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Send `line` as it is and return the answer: the one line a reply is.
///
/// The line and no further: the applier reads no more of a request than a request can be
/// long, and a connection closed with something unread in it ends, for the peer, in a reset
/// after the reply and not in an end of file.
fn raw(sock: &Path, line: &[u8]) -> Vec<u8> {
    let mut stream = UnixStream::connect(sock).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    stream.write_all(line).unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    let mut answer = Vec::new();
    BufReader::new(stream)
        .read_until(b'\n', &mut answer)
        .unwrap();
    answer
}

#[test]
fn a_commit_over_the_socket_installs_applies_and_restarts() {
    let applier = Applier::start(Recorder::default());
    let mode = std::fs::metadata(&applier.sock)
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600, "socket mode {mode:o}");

    applier.stage(&settings("committed"));
    let reply = request(&applier.sock, Request::Commit).unwrap();
    assert!(reply.installed && reply.written, "{reply:?}");
    assert_eq!(reply.error, None);
    assert!(reply.outcome.as_ref().is_some_and(|o| o.dnsmasq_changed));
    assert_eq!(applier.stored(), settings("committed"));
    assert_eq!(*applier.system.applied.lock().unwrap(), ["committed"]);
    assert_eq!(
        *applier.system.restarted.lock().unwrap(),
        [vec!["dnsmasq".to_owned()]]
    );

    applier.stage(&settings("stored"));
    let reply = request(&applier.sock, Request::Store).unwrap();
    assert!(reply.installed && reply.outcome.is_none(), "{reply:?}");
    assert_eq!(applier.stored(), settings("stored"));
    assert_eq!(applier.system.applied.lock().unwrap().len(), 1);
    assert!(applier.dir.path().join("etc").join("config.toml").exists());
}

/// The network daemon's side: at start the applier converges with the leases that are there
/// before it answers anybody, and `leases` gives the outcome of a converge.
#[test]
fn leases_are_converged_at_start_and_on_request() {
    let applier = Applier::start(Recorder::default());
    let outcome = request(&applier.sock, Request::Leases)
        .unwrap()
        .into_leases()
        .unwrap();
    assert_eq!(outcome.net_actions, 4);
    assert_eq!(
        applier.system.leases.load(Ordering::SeqCst),
        2,
        "once at start, once when asked"
    );
    assert_eq!(applier.stored(), settings("start"));
}

/// Anybody on the router can connect. What they send is one of the three words or it is
/// refused, and none of it reaches the settings: with nothing staged, nothing is installed.
#[test]
fn what_comes_over_the_socket_cannot_carry_settings() {
    let applier = Applier::start(Recorder::default());
    let before = std::fs::read(applier.ctx.store.path()).unwrap();
    let smuggled = format!(
        "commit {}\n",
        settings("smuggled").to_toml_string().unwrap()
    );
    for line in [
        b"commit\n".as_slice(),
        b"store\n",
        b"restart dnsmasq\n",
        b"commit now\n",
        b"\n",
        b"\0\0\0\0",
        smuggled.as_bytes(),
        &[b'x'; 4096],
    ] {
        let answer = raw(&applier.sock, line);
        let reply: Reply = parse_reply(&answer).unwrap();
        assert!(reply.error.is_some() && !reply.installed, "{reply:?}");
        assert_eq!(std::fs::read(applier.ctx.store.path()).unwrap(), before);
    }
    assert!(applier.system.applied.lock().unwrap().is_empty());

    // Clients that connect and say nothing hold nobody up.
    let silent: Vec<UnixStream> = (0..4)
        .map(|_| UnixStream::connect(&applier.sock).unwrap())
        .collect();
    let asked = std::time::Instant::now();
    assert!(
        request(&applier.sock, Request::Leases)
            .unwrap()
            .error
            .is_none()
    );
    assert!(
        asked.elapsed() < Duration::from_secs(3),
        "{:?}",
        asked.elapsed()
    );
    drop(silent);
}

/// Requests are answered one after the other: two commits never apply at the same time.
#[test]
fn two_requests_are_never_carried_out_at_once() {
    let applier = Applier::start(Recorder {
        apply_time: Duration::from_millis(300),
        ..Recorder::default()
    });
    applier.stage(&settings("busy"));
    let clients: Vec<_> = (0..3)
        .map(|_| {
            let sock = applier.sock.clone();
            std::thread::spawn(move || request(&sock, Request::Commit).unwrap())
        })
        .collect();
    for client in clients {
        let reply = client.join().unwrap();
        assert!(reply.installed && reply.error.is_none(), "{reply:?}");
    }
    assert_eq!(applier.system.applied.lock().unwrap().len(), 3);
    assert_eq!(applier.system.most_at_once.load(Ordering::SeqCst), 1);
}

/// With this set, a kernel without Landlock fails the tests that need it (CI sets it, so a
/// passing run there is a run in which Landlock was enforced).
const REQUIRE_LANDLOCK_ENV: &str = "OWR_REQUIRE_LANDLOCK";

fn said<T, E: std::fmt::Display>(result: Result<T, E>) -> Result<(), String> {
    result.map(|_| ()).map_err(|e| e.to_string())
}

/// The network daemon's own file access under its own sandbox profile: it reads its plan,
/// keeps its leases and asks the applier. The settings, the staged settings, the files of
/// the other daemons and its own plan are out of its reach: the kernel refuses.
///
/// Landlock restricts the calling thread and what it starts; the applier runs in a thread
/// started before, unrestricted, as on the router. Needs no root.
#[test]
fn confined_as_on_the_router_the_network_daemon_has_its_plan_and_its_leases_only() {
    let applier = Applier::start(Recorder::default());
    let run = applier.dir.path().to_path_buf();
    let plan = run.join(owr_common::paths::NETD_PLAN);
    let text = owr_apply::files::netd_json(&owr_apply::netd::NetdPlan::default()).unwrap();
    std::fs::write(&plan, text).unwrap();
    std::fs::write(run.join("dnsmasq.conf"), "as rendered").unwrap();
    applier.stage(&settings("staged-by-the-api"));
    let settings_file = applier.ctx.store.path().to_path_buf();
    let before = std::fs::read(&settings_file).unwrap();
    let lease_dir = run.join(owr_common::paths::LEASE_DIR);
    let lease = owr_net::dhcp::Lease {
        addr: "203.0.113.7/24".parse().unwrap(),
        routers: vec!["203.0.113.1".parse().unwrap()],
        dns: vec!["203.0.113.1".parse().unwrap()],
        domain: None,
        classless_routes: Vec::new(),
        lease_secs: 3600,
        t1: 1800,
        t2: 3150,
        server: "203.0.113.1".parse().unwrap(),
        obtained_at: std::time::SystemTime::now(),
    };

    let confined = std::thread::scope(|scope| {
        let confined = scope.spawn(|| {
            let text = |p: &Path| p.to_string_lossy().into_owned();
            let roots = Roots {
                config_dir: text(settings_file.parent().unwrap()),
                run_dir: text(&run),
            };
            let enforced = restrict_files(&profile_in(NETD_SERVICE, &roots).unwrap()).unwrap();
            assert!(
                enforced || std::env::var_os(REQUIRE_LANDLOCK_ENV).is_none(),
                "this kernel has no Landlock"
            );
            if !enforced {
                return false;
            }
            let attempts = [
                ("reading the settings", said(std::fs::read(&settings_file))),
                (
                    "reading the staged settings",
                    said(std::fs::read(&applier.ctx.staged)),
                ),
                (
                    "writing the settings",
                    said(std::fs::write(&settings_file, "x")),
                ),
                (
                    "staging settings",
                    said(std::fs::write(&applier.ctx.staged, "x")),
                ),
                ("writing its own plan", said(std::fs::write(&plan, "{}"))),
                (
                    "reading a daemon's configuration",
                    said(std::fs::read(run.join("dnsmasq.conf"))),
                ),
                (
                    "writing a daemon's configuration",
                    said(std::fs::write(run.join("dnsmasq.conf"), "x")),
                ),
                (
                    "removing the applier's socket",
                    said(std::fs::remove_file(&applier.sock)),
                ),
            ];
            for (what, result) in attempts {
                let refused = matches!(&result, Err(e) if e.contains("ermission denied"));
                assert!(refused, "{what}: {result:?}");
            }

            // What it is there for: its plan, its leases, and a word to the applier.
            owr_apply::files::read_netd_plan(&plan).unwrap();
            assert!(owr_apply::lease::save_lease(&lease_dir, "eth1", &lease).unwrap());
            let outcome = request(&applier.sock, Request::Leases)
                .unwrap()
                .into_leases()
                .unwrap();
            assert_eq!(outcome.net_actions, 4);
            assert!(owr_apply::lease::forget_lease(&lease_dir, "eth1").unwrap());
            true
        });
        confined.join().unwrap()
    });
    if !confined {
        return;
    }
    assert_eq!(std::fs::read(&settings_file).unwrap(), before);
    assert_eq!(applier.stored(), settings("start"));
    assert!(applier.system.applied.lock().unwrap().is_empty());
}
