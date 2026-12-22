use std::cell::RefCell;
use std::future::ready;
use std::path::Path;

use owr_config::{Role, Secret, User};
use proptest::prelude::*;

use super::*;

const HASH: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHRzb21lc2FsdA$Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFy";

fn board() -> Board {
    owr_board::builtin("glinet_gl-mt6000").unwrap()
}

fn user(name: &str, role: Role, enabled: bool) -> User {
    User {
        name: name.to_owned(),
        role,
        password_hash: Secret::from(HASH),
        enabled,
    }
}

/// A configuration the applier must accept; `n` picks one of several that differ.
fn valid(n: u8) -> Config {
    let mut cfg = Config::defaults_for(&board());
    cfg.system.hostname = format!("router{}", n % 4);
    cfg.users = vec![user("admin", Role::Admin, true)];
    if n >= 4 {
        cfg.users.push(user("guest", Role::Viewer, true));
    }
    cfg
}

fn text(cfg: &Config) -> String {
    cfg.to_toml_string().unwrap()
}

/// What `apply`, `leases` and `restart` were called with, and what they answer.
#[derive(Default)]
struct Recorder {
    applied: RefCell<Vec<Config>>,
    leases: RefCell<Vec<Config>>,
    restarted: RefCell<Vec<Vec<String>>>,
    apply_answer: Applied,
    restart_answer: Vec<String>,
    leases_answer: Option<String>,
}

impl System for Recorder {
    fn apply(&self, _board: &Board, cfg: &Config) -> impl Future<Output = Applied> {
        self.applied.borrow_mut().push(cfg.clone());
        ready(self.apply_answer.clone())
    }

    fn leases(
        &self,
        _board: &Board,
        cfg: &Config,
    ) -> impl Future<Output = Result<LeaseOutcome, String>> {
        self.leases.borrow_mut().push(cfg.clone());
        ready(match &self.leases_answer {
            Some(error) => Err(error.clone()),
            None => Ok(LeaseOutcome {
                net_actions: 1,
                ..LeaseOutcome::default()
            }),
        })
    }

    fn restart(&self, services: &[String]) -> impl Future<Output = Vec<String>> {
        self.restarted.borrow_mut().push(services.to_vec());
        ready(self.restart_answer.clone())
    }
}

struct Fixture {
    dir: tempfile::TempDir,
    ctx: Ctx,
}

impl Fixture {
    /// A router whose stored settings are `valid(0)` and where nothing is staged.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let board = board();
        let store = Store::new(dir.path().join("etc").join("config.toml"));
        store.save_for(&valid(0), &board).unwrap();
        let staging = dir.path().join("api");
        std::fs::create_dir_all(&staging).unwrap();
        let ctx = Ctx {
            board,
            store,
            staged: staging.join("staged-config.toml"),
        };
        Self { dir, ctx }
    }

    fn stage(&self, bytes: &[u8]) {
        std::fs::write(&self.ctx.staged, bytes).unwrap();
    }

    fn stored_bytes(&self) -> Vec<u8> {
        std::fs::read(self.ctx.store.path()).unwrap()
    }

    /// The stored settings as a process that starts now would read them.
    fn stored(&self) -> Config {
        Store::new(self.ctx.store.path())
            .read_for(&self.ctx.board)
            .unwrap()
    }

    /// The names in the settings directory: the settings file and nothing an interrupted or
    /// refused commit left behind.
    fn settings_dir(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(self.dir.path().join("etc"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    fn ask(&self, req: Request, system: &Recorder) -> Reply {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(handle(req, &self.ctx, system))
    }
}

fn changed() -> ApplyOutcome {
    ApplyOutcome {
        net_actions: 2,
        fw_changed: true,
        hostapd_changed: vec![("phy0".into(), true), ("phy1".into(), false)],
        dnsmasq_changed: true,
        netd_changed: false,
        pppoe_changed: false,
        warnings: vec!["sysctl x not available, skipped".into()],
    }
}

#[test]
fn commit_installs_applies_and_restarts_the_daemons_whose_files_changed() {
    let f = Fixture::new();
    let system = Recorder {
        apply_answer: Applied {
            outcome: Some(changed()),
            error: None,
        },
        restart_answer: vec!["restarting dnsmasq failed: busy".to_owned()],
        ..Recorder::default()
    };
    f.stage(text(&valid(1)).as_bytes());
    let reply = f.ask(Request::Commit, &system);
    assert_eq!(
        reply,
        Reply {
            installed: true,
            written: true,
            outcome: Some(changed()),
            leases: None,
            warnings: vec!["restarting dnsmasq failed: busy".to_owned()],
            error: None,
        }
    );
    assert_eq!(f.stored(), valid(1));
    assert_eq!(*system.applied.borrow(), [valid(1)]);
    assert_eq!(
        *system.restarted.borrow(),
        [vec!["hostapd-phy0".to_owned(), "dnsmasq".to_owned()]]
    );

    // The same settings again: nothing to write, still applied (the system may have drifted).
    let again = f.ask(Request::Commit, &system);
    assert!(again.installed && !again.written, "{again:?}");
    assert_eq!(system.applied.borrow().len(), 2);
}

#[test]
fn nothing_is_restarted_when_no_file_changed() {
    let f = Fixture::new();
    let system = Recorder {
        apply_answer: Applied {
            outcome: Some(ApplyOutcome::default()),
            error: None,
        },
        ..Recorder::default()
    };
    f.stage(text(&valid(1)).as_bytes());
    let reply = f.ask(Request::Commit, &system);
    assert!(
        reply.error.is_none() && reply.warnings.is_empty(),
        "{reply:?}"
    );
    assert!(system.restarted.borrow().is_empty());
}

#[test]
fn store_installs_and_applies_nothing() {
    let f = Fixture::new();
    let system = Recorder::default();
    f.stage(text(&valid(5)).as_bytes());
    let reply = f.ask(Request::Store, &system);
    assert_eq!(
        reply,
        Reply {
            installed: true,
            written: true,
            ..Reply::default()
        }
    );
    assert_eq!(f.stored(), valid(5));
    assert!(system.applied.borrow().is_empty());
    assert!(system.restarted.borrow().is_empty());
}

/// The settings are saved before they are applied. An apply that stops half way is reported
/// with what it changed, and the daemons whose files it wrote are restarted all the same.
#[test]
fn an_apply_that_stops_half_way_is_reported_and_its_daemons_restarted() {
    let f = Fixture::new();
    let system = Recorder {
        apply_answer: Applied {
            outcome: Some(changed()),
            error: Some("firewall: nft failed".to_owned()),
        },
        ..Recorder::default()
    };
    f.stage(text(&valid(2)).as_bytes());
    let reply = f.ask(Request::Commit, &system);
    assert!(reply.installed && reply.written);
    assert_eq!(reply.error.as_deref(), Some("firewall: nft failed"));
    assert_eq!(reply.outcome, Some(changed()));
    assert_eq!(f.stored(), valid(2), "saved; the next boot applies it");
    assert_eq!(system.restarted.borrow().len(), 1);

    // An apply that changed nothing before it failed: nothing to restart.
    let nothing = Recorder {
        apply_answer: Applied {
            outcome: None,
            error: Some("opening netlink socket: denied".to_owned()),
        },
        ..Recorder::default()
    };
    f.stage(text(&valid(3)).as_bytes());
    let reply = f.ask(Request::Commit, &nothing);
    assert!(reply.installed && reply.outcome.is_none() && reply.error.is_some());
    assert!(nothing.restarted.borrow().is_empty());
}

/// Staged settings that fail a check are refused whole: the reply says why, the settings
/// file keeps every byte, nothing is applied or restarted.
#[test]
fn settings_that_fail_a_check_change_nothing() {
    let no_admin = {
        let mut cfg = valid(1);
        cfg.users = vec![user("guest", Role::Viewer, true)];
        text(&cfg)
    };
    let disabled_admin = {
        let mut cfg = valid(1);
        cfg.users = vec![user("admin", Role::Admin, false)];
        text(&cfg)
    };
    let never_set_up = {
        let mut cfg = valid(1);
        cfg.users = Vec::new();
        text(&cfg)
    };
    let wrong_board = {
        let mut cfg = valid(1);
        cfg.network.wan.port = "no-such-port".to_owned();
        text(&cfg)
    };
    let oversized = format!(
        "{}\n#{}\n",
        text(&valid(1)),
        "x".repeat(usize::try_from(MAX_STAGED_BYTES).unwrap())
    );
    let cases: [(&str, Option<Vec<u8>>, &str); 9] = [
        ("nothing staged", None, "no settings are staged"),
        ("empty", Some(Vec::new()), "not usable"),
        (
            "not TOML",
            Some(b"this is not = [valid".to_vec()),
            "not usable",
        ),
        ("not UTF-8", Some(vec![0xff, 0xfe, 0x00]), "reading"),
        (
            "no administrator",
            Some(no_admin.into_bytes()),
            "role 'admin'",
        ),
        (
            "administrator disabled",
            Some(disabled_admin.into_bytes()),
            "role 'admin'",
        ),
        // Valid as the state before the first setup, but nobody who can ask for a commit
        // has it: asking means somebody is logged in.
        (
            "no users",
            Some(never_set_up.into_bytes()),
            "without an enabled administrator",
        ),
        (
            "not this board",
            Some(wrong_board.into_bytes()),
            "not usable",
        ),
        ("too large", Some(oversized.into_bytes()), "larger than"),
    ];
    for request in [Request::Commit, Request::Store] {
        for (name, staged, expected) in &cases {
            let f = Fixture::new();
            let before = f.stored_bytes();
            if let Some(bytes) = staged {
                f.stage(bytes);
            }
            let system = Recorder::default();
            let reply = f.ask(request, &system);
            let error = reply.error.clone().unwrap_or_default();
            assert!(error.contains(expected), "{name}: {error:?}");
            assert!(!reply.installed && !reply.written, "{name}: {reply:?}");
            assert!(reply.outcome.is_none(), "{name}");
            assert_eq!(f.stored_bytes(), before, "{name}");
            assert_eq!(f.settings_dir(), ["config.toml"], "{name}");
            assert!(system.applied.borrow().is_empty(), "{name}");
            assert!(system.restarted.borrow().is_empty(), "{name}");
        }
    }
}

/// The reason a refusal gives never repeats what was staged: it may hold a secret.
#[test]
fn a_refusal_does_not_echo_the_staged_text() {
    let f = Fixture::new();
    let mut staged = text(&valid(1));
    staged.push_str("\nsecret-marker-7c1f = [unterminated\n");
    f.stage(staged.as_bytes());
    let reply = f.ask(Request::Commit, &Recorder::default());
    let error = reply.error.unwrap();
    assert!(!error.contains("unterminated"), "{error}");
    assert!(!error.contains(HASH), "{error}");
}

/// The applier reads the staged file and writes a file of its own. Whoever staged it keeps
/// no hold on the settings: what they do to the staged file afterwards changes nothing.
#[test]
fn the_installed_settings_are_a_file_of_the_appliers_own() {
    let f = Fixture::new();
    let staged = text(&valid(1));
    f.stage(staged.as_bytes());
    let holder = std::fs::OpenOptions::new()
        .append(true)
        .open(&f.ctx.staged)
        .unwrap();
    assert!(f.ask(Request::Store, &Recorder::default()).installed);
    assert_eq!(std::fs::read(&f.ctx.staged).unwrap(), staged.as_bytes());

    // Written through the handle that was open during the commit, then replaced outright.
    {
        use std::io::Write as _;
        let mut holder = holder;
        holder.write_all(b"\n[bogus]\n").unwrap();
    }
    assert_eq!(f.stored(), valid(1));
    f.stage(text(&valid(2)).as_bytes());
    assert_eq!(f.stored(), valid(1), "staged is not installed until asked");
    assert_eq!(f.stored_bytes(), text(&valid(1)).as_bytes());
}

/// A lease converge uses the settings that are installed, never the ones that are staged.
#[test]
fn leases_are_converged_with_the_installed_settings() {
    let f = Fixture::new();
    f.stage(text(&valid(3)).as_bytes());
    let system = Recorder::default();
    let reply = f.ask(Request::Leases, &system);
    assert_eq!(reply.leases.as_ref().map(|l| l.net_actions), Some(1));
    assert!(reply.error.is_none() && !reply.installed);
    assert_eq!(*system.leases.borrow(), [valid(0)]);
    assert_eq!(f.stored(), valid(0));
    assert!(system.applied.borrow().is_empty());

    let failing = Recorder {
        leases_answer: Some("network: no such device".to_owned()),
        ..Recorder::default()
    };
    let reply = f.ask(Request::Leases, &failing);
    assert_eq!(reply.error.as_deref(), Some("network: no such device"));
    assert!(reply.leases.is_none());

    // Stored settings nobody can use: said so, and no converge with something else.
    std::fs::write(
        f.ctx.store.path(),
        "schema = 1\n[network.wan]\nport = \"\"\n",
    )
    .unwrap();
    let system = Recorder::default();
    let reply = f.ask(Request::Leases, &system);
    assert!(
        reply
            .error
            .unwrap()
            .contains("stored settings are unusable")
    );
    assert!(system.leases.borrow().is_empty());
}

/// Whoever writes the staging directory decides what is at the staged name. A link is not
/// followed and a FIFO is not waited for: an applier that hangs serves nobody.
#[cfg(target_os = "linux")]
#[test]
fn a_staged_name_that_is_no_regular_file_is_refused_without_waiting() {
    use std::sync::mpsc;
    use std::time::Duration;

    let f = Fixture::new();
    let before = f.stored_bytes();
    let elsewhere = f.dir.path().join("elsewhere.toml");
    std::fs::write(&elsewhere, text(&valid(1))).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &f.ctx.staged).unwrap();
    assert!(matches!(install(&f.ctx), Err(CommitError::NotAFile)));
    std::fs::remove_file(&f.ctx.staged).unwrap();

    std::fs::create_dir(&f.ctx.staged).unwrap();
    assert!(install(&f.ctx).is_err());
    std::fs::remove_dir(&f.ctx.staged).unwrap();

    rustix::fs::mknodat(
        rustix::fs::CWD,
        &f.ctx.staged,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    let (tx, rx) = mpsc::channel();
    let ctx = f.ctx.clone();
    std::thread::spawn(move || {
        let _ = tx.send(matches!(install(&ctx), Err(CommitError::NotAFile)));
    });
    let refused = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("the applier waited for the FIFO");
    assert!(refused);
    assert_eq!(f.stored_bytes(), before);
}

#[test]
fn only_changed_daemons_are_restarted_by_their_init_names() {
    assert_eq!(daemons_to_restart(&changed()), ["hostapd-phy0", "dnsmasq"]);
    let all = ApplyOutcome {
        netd_changed: true,
        pppoe_changed: true,
        ..changed()
    };
    assert_eq!(
        daemons_to_restart(&all),
        ["hostapd-phy0", "dnsmasq", "owr-netd", "pppoe-wan"]
    );
    assert_eq!(
        daemons_to_restart(&ApplyOutcome::default()),
        Vec::<String>::new()
    );
}

#[test]
fn restart_names_are_services_init_supervises() {
    let ctx = owr_init::services::ServiceContext {
        failsafe: false,
        apply_present: true,
        ssh_enabled: false,
        radio_phys: vec![0],
        sandbox: true,
    };
    let names: Vec<String> = owr_init::services::build_services(&ctx)
        .into_iter()
        .map(|s| s.name)
        .collect();
    let all = ApplyOutcome {
        netd_changed: true,
        pppoe_changed: true,
        ..changed()
    };
    for wanted in daemons_to_restart(&all) {
        assert!(names.contains(&wanted), "{wanted} not in {names:?}");
    }
}

// ------------------------------------------------------------------ generated sequences

/// One step of a generated history.
#[derive(Debug, Clone)]
enum Op {
    /// Stage settings the applier must accept.
    StageValid(u8),
    /// Stage settings it must refuse.
    StageRefused(Refused),
    /// Stage valid settings with bytes changed, cut off or inserted: accepted or not, what
    /// is stored afterwards must be sound.
    StageDamaged {
        which: u8,
        damage: Vec<Damage>,
    },
    /// Stage arbitrary bytes.
    StageBytes(Vec<u8>),
    Unstage,
    Ask(Request),
}

#[derive(Debug, Clone, Copy)]
enum Refused {
    NoUsers,
    NoAdmin,
    DisabledAdmin,
    WrongBoard,
    TooLarge,
}

#[derive(Debug, Clone)]
enum Damage {
    Cut(prop::sample::Index),
    Flip(prop::sample::Index, u8),
    Insert(prop::sample::Index, Vec<u8>),
    Drop(prop::sample::Index, u8),
}

fn refused_text(kind: Refused) -> Vec<u8> {
    let mut cfg = valid(1);
    match kind {
        Refused::NoUsers => cfg.users = Vec::new(),
        Refused::NoAdmin => cfg.users = vec![user("guest", Role::Viewer, true)],
        Refused::DisabledAdmin => cfg.users = vec![user("admin", Role::Admin, false)],
        Refused::WrongBoard => cfg.network.wan.port = "no-such-port".to_owned(),
        Refused::TooLarge => {
            let mut bytes = text(&cfg).into_bytes();
            let too_long = usize::try_from(MAX_STAGED_BYTES).unwrap().saturating_add(1);
            bytes.resize(too_long, b'\n');
            return bytes;
        }
    }
    text(&cfg).into_bytes()
}

fn damaged(which: u8, damage: &[Damage]) -> Vec<u8> {
    let mut bytes = text(&valid(which)).into_bytes();
    for d in damage {
        if bytes.is_empty() {
            break;
        }
        match d {
            Damage::Cut(at) => bytes.truncate(at.index(bytes.len())),
            Damage::Flip(at, bit) => {
                let i = at.index(bytes.len());
                bytes[i] ^= 1 << (bit % 8);
            }
            Damage::Insert(at, extra) => {
                let i = at.index(bytes.len());
                bytes.splice(i..i, extra.iter().copied());
            }
            Damage::Drop(at, n) => {
                let i = at.index(bytes.len());
                let end = i.saturating_add(usize::from(*n)).min(bytes.len());
                bytes.drain(i..end);
            }
        }
    }
    bytes
}

fn damage() -> impl Strategy<Value = Damage> {
    prop_oneof![
        any::<prop::sample::Index>().prop_map(Damage::Cut),
        (any::<prop::sample::Index>(), any::<u8>()).prop_map(|(i, b)| Damage::Flip(i, b)),
        (
            any::<prop::sample::Index>(),
            proptest::collection::vec(any::<u8>(), 1..12)
        )
            .prop_map(|(i, x)| Damage::Insert(i, x)),
        (any::<prop::sample::Index>(), 1u8..40).prop_map(|(i, n)| Damage::Drop(i, n)),
    ]
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        3 => (0u8..8).prop_map(Op::StageValid),
        2 => prop_oneof![
            Just(Refused::NoUsers),
            Just(Refused::NoAdmin),
            Just(Refused::DisabledAdmin),
            Just(Refused::WrongBoard),
            Just(Refused::TooLarge),
        ]
        .prop_map(Op::StageRefused),
        3 => (0u8..8, proptest::collection::vec(damage(), 1..4))
            .prop_map(|(which, damage)| Op::StageDamaged { which, damage }),
        1 => proptest::collection::vec(any::<u8>(), 0..200).prop_map(Op::StageBytes),
        1 => Just(Op::Unstage),
        6 => prop_oneof![
            Just(Request::Commit),
            Just(Request::Store),
            Just(Request::Leases)
        ]
        .prop_map(Op::Ask),
    ]
}

/// What the test knows about the staged file.
#[derive(Debug, Clone, PartialEq)]
enum Staged {
    Nothing,
    /// Must be installed when asked.
    Valid(Box<Config>),
    /// Must be refused when asked.
    Refused,
    /// May go either way.
    Unknown,
}

/// What must hold of the stored settings at every moment, whatever was staged and asked:
/// a process that starts now can read them, they fit the board, somebody can log in, and
/// they map to plans. And an interrupted or refused commit left no file behind.
fn assert_sound(f: &Fixture) -> Result<Config, TestCaseError> {
    let stored = Store::new(f.ctx.store.path()).read_for(&f.ctx.board);
    prop_assert!(
        stored.is_ok(),
        "stored settings unreadable: {:?}",
        stored.err()
    );
    let stored = stored.unwrap();
    prop_assert!(stored.has_enabled_admin());
    prop_assert!(crate::build_plans(&f.ctx.board, &stored).is_ok());
    prop_assert_eq!(
        f.stored_bytes(),
        text(&stored).into_bytes(),
        "canonical text"
    );
    prop_assert_eq!(f.settings_dir(), ["config.toml"]);
    Ok(stored)
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 48,
        ..ProptestConfig::default()
    })]

    /// Any history of staging and asking:
    ///
    /// * the stored settings change only through a commit or store of staged settings, and
    ///   then become exactly those (mutability);
    /// * valid staged settings are installed, and `commit` hands the system the settings that
    ///   are stored at that moment and no others (functionality);
    /// * whatever was staged, also damaged or cut off, the stored settings stay sound, and a
    ///   refusal leaves the settings file as it was to the byte (durability).
    #[test]
    fn the_stored_settings_stay_sound_and_change_only_by_a_commit(
        ops in proptest::collection::vec(op(), 1..14)
    ) {
        let f = Fixture::new();
        let system = Recorder {
            apply_answer: Applied { outcome: Some(changed()), error: None },
            ..Recorder::default()
        };
        let mut staged = Staged::Nothing;
        let mut installed = valid(0);
        for op in ops {
            let bytes_before = f.stored_bytes();
            let (applied_before, leases_before) =
                (system.applied.borrow().len(), system.leases.borrow().len());
            match &op {
                Op::StageValid(n) => {
                    f.stage(text(&valid(*n)).as_bytes());
                    staged = Staged::Valid(Box::new(valid(*n)));
                }
                Op::StageRefused(kind) => {
                    f.stage(&refused_text(*kind));
                    staged = Staged::Refused;
                }
                Op::StageDamaged { which, damage } => {
                    f.stage(&damaged(*which, damage));
                    staged = Staged::Unknown;
                }
                Op::StageBytes(bytes) => {
                    f.stage(bytes);
                    staged = Staged::Unknown;
                }
                Op::Unstage => {
                    let _ = std::fs::remove_file(&f.ctx.staged);
                    staged = Staged::Nothing;
                }
                Op::Ask(req @ (Request::Commit | Request::Store)) => {
                    let staged_bytes = std::fs::read(&f.ctx.staged).ok();
                    let reply = f.ask(*req, &system);
                    prop_assert_eq!(std::fs::read(&f.ctx.staged).ok(), staged_bytes,
                        "the applier changed the staged file");
                    match &staged {
                        Staged::Valid(cfg) => {
                            prop_assert!(reply.installed && reply.error.is_none(), "{:?}", reply);
                            prop_assert_eq!(reply.written, **cfg != installed);
                            installed = (**cfg).clone();
                        }
                        Staged::Nothing | Staged::Refused => {
                            prop_assert!(!reply.installed && reply.error.is_some(), "{:?}", reply);
                        }
                        Staged::Unknown => {
                            prop_assert_eq!(reply.installed, reply.error.is_none());
                            if reply.installed {
                                installed = f.stored();
                            }
                        }
                    }
                    if !reply.installed {
                        prop_assert!(!reply.written && reply.outcome.is_none());
                        prop_assert_eq!(&f.stored_bytes(), &bytes_before, "a refusal wrote");
                    }
                    let applies = usize::from(reply.installed && *req == Request::Commit);
                    prop_assert_eq!(system.applied.borrow().len(), applied_before.saturating_add(applies));
                    if applies == 1 {
                        let last = system.applied.borrow().last().cloned();
                        prop_assert_eq!(last.as_ref(), Some(&installed));
                    }
                }
                Op::Ask(Request::Leases) => {
                    let reply = f.ask(Request::Leases, &system);
                    prop_assert!(reply.leases.is_some() && !reply.installed, "{:?}", reply);
                    prop_assert_eq!(system.leases.borrow().len(), leases_before.saturating_add(1));
                    let last = system.leases.borrow().last().cloned();
                    prop_assert_eq!(last.as_ref(), Some(&installed));
                }
            }
            if !matches!(op, Op::Ask(Request::Commit | Request::Store)) {
                prop_assert_eq!(&f.stored_bytes(), &bytes_before, "{:?} wrote the settings", op);
                prop_assert_eq!(system.applied.borrow().len(), applied_before);
            }
            let stored = assert_sound(&f)?;
            prop_assert_eq!(&stored, &installed);
        }
    }

    /// The text of a staged file, whatever it is, never makes the checks panic, and what
    /// they accept is what the canonical text of the result reads back as.
    #[test]
    fn checking_any_text_never_panics(which in 0u8..8, damage in proptest::collection::vec(damage(), 0..5)) {
        let bytes = damaged(which, &damage);
        if let Ok(staged) = std::str::from_utf8(&bytes)
            && let Ok(cfg) = check(staged, &board())
        {
            prop_assert!(cfg.has_enabled_admin());
            prop_assert_eq!(check(&text(&cfg), &board()).ok(), Some(cfg));
        }
    }
}

#[test]
fn the_staged_path_is_where_the_api_stages() {
    // The fixture's layout mirrors production: settings and staging are different
    // directories, so that the right to stage is not the right to write the settings.
    let staged = Path::new(owr_common::paths::RUN_DIR).join(owr_common::paths::STAGED_CONFIG);
    let settings = Path::new(owr_common::paths::CONFIG_FILE);
    assert_ne!(staged.parent(), settings.parent());
    assert!(
        staged.starts_with(Path::new(owr_common::paths::RUN_DIR).join(owr_common::paths::API_DIR))
    );
}
