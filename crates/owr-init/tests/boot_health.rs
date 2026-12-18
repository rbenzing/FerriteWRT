//! The boot as a whole, with the service set of a real router: when does it count as
//! "running", and when does init stop petting the watchdog (which resets the board)?
//!
//! The runtime (`linux::runtime`) is a thin loop around the pure pieces driven here in the
//! same order: reap exits, `Manager::poll`, `Manager::settled`, `BootTracker::observe`,
//! `should_inhibit`.

#![allow(clippy::arithmetic_side_effects, clippy::unwrap_used)] // test helpers: fail loudly

use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::time::{Duration, Instant};

use owr_init::boot::{BootTracker, Progress};
use owr_init::manager::{Directive, Manager};
use owr_init::service::{Command, Event, ExitStatus};
use owr_init::services::{ServiceContext, build_services};
use owr_init::watchdog::{InhibitInputs, should_inhibit};

/// What a program does when init starts it.
#[derive(Debug, Clone, Copy)]
enum Program {
    /// Exits with this code after this long (oneshots, and daemons that crash).
    Exits(Duration, i32),
    /// Cannot be started at all (the spawn fails).
    CannotStart,
}

/// What happened during a simulated boot.
#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    /// Seconds after which the boot counted as running (the boot counter is reset then).
    running_after: Option<u64>,
    /// Seconds after which init first stopped petting the watchdog.
    reset_after: Option<u64>,
    /// Services in the failed state at the end.
    failed: Vec<String>,
}

struct Sim {
    manager: Manager,
    programs: HashMap<&'static str, Program>,
    exits: Vec<(Instant, u32)>,
    exit_codes: HashMap<u32, i32>,
    next_pid: u32,
}

impl Sim {
    fn exec(&mut self, directives: Vec<Directive>, now: Instant) {
        let mut queue: VecDeque<Directive> = directives.into();
        while let Some(d) = queue.pop_front() {
            let Command::Spawn(spec) = d.command else {
                continue;
            };
            let event = match self.programs.get(spec.name.as_str()) {
                Some(Program::CannotStart) => Event::SpawnFailed,
                program => {
                    self.next_pid += 1;
                    if let Some(Program::Exits(after, code)) = program {
                        self.exits.push((now + *after, self.next_pid));
                        self.exit_codes.insert(self.next_pid, *code);
                    }
                    Event::Spawned { pid: self.next_pid }
                }
            };
            queue.extend(self.manager.deliver(&d.service, event, now).unwrap());
        }
    }

    fn reap(&mut self, now: Instant) {
        let (due, later): (Vec<_>, Vec<_>) = self.exits.iter().partition(|(at, _)| *at <= now);
        self.exits = later;
        for (_, pid) in due {
            let status = ExitStatus::Code(self.exit_codes.remove(&pid).unwrap());
            let directives = self.manager.on_exit(pid, status, now);
            self.exec(directives, now);
        }
    }
}

/// Seconds simulated: well past the boot deadline and the crash-loop limit of a service.
const SECS: u64 = 400;

/// Boot a router with two radios and SSH. Programs not named in `programs` start and keep
/// running.
fn boot(programs: &[(&'static str, Program)]) -> Outcome {
    let specs = build_services(&ServiceContext {
        failsafe: false,
        apply_present: true,
        ssh_enabled: true,
        radio_phys: vec![0, 1],
        sandbox: true,
    });
    let mut all: HashMap<&'static str, Program> = HashMap::from([
        ("kmodloader", Program::Exits(Duration::from_secs(2), 0)),
        ("owr-apply", Program::Exits(Duration::from_secs(5), 0)),
    ]);
    all.extend(programs.iter().copied());
    let mut sim = Sim {
        manager: Manager::new(specs).unwrap(),
        programs: all,
        exits: Vec::new(),
        exit_codes: HashMap::new(),
        next_pid: 100,
    };
    let start = Instant::now();
    let mut tracker = BootTracker::new(start);
    let mut outcome = Outcome {
        running_after: None,
        reset_after: None,
        failed: Vec::new(),
    };
    // Every config file exists: both radios and the PPPoE client are wanted.
    let exists = |_: &Path| true;
    sim.manager.start_all();
    for tick in 0..SECS * 10 {
        let now = start + Duration::from_millis(tick * 100);
        let elapsed = tick / 10;
        sim.reap(now);
        let directives = sim.manager.poll(now, &exists);
        sim.exec(directives, now);
        let settled = sim.manager.settled(&exists);
        if tracker.observe(now, settled) == Progress::JustReached {
            outcome.running_after = Some(elapsed);
        }
        let inhibit = should_inhibit(InhibitInputs {
            normal_boot: true,
            bootcount_armed: true,
            reached_running: tracker.reached(),
            service_failed: sim.manager.required_failed(),
            boot_overdue: tracker.overdue(),
        });
        if inhibit && outcome.reset_after.is_none() {
            outcome.reset_after = Some(elapsed);
        }
    }
    outcome.failed = sim
        .manager
        .services()
        .filter(|s| s.is_failed())
        .map(|s| s.name().to_owned())
        .collect();
    outcome
}

/// Exits with an error shortly after every start.
const CRASHES: Program = Program::Exits(Duration::from_millis(200), 1);

/// When a healthy boot counts as running: the config was applied (2 s + 5 s here).
const RUNNING: Option<u64> = Some(7);

/// Every daemon the router can do without for the purpose of being managed: its failure is
/// reported, and resetting the board would not bring it back.
const OPTIONAL: [&str; 6] = [
    "dnsmasq",
    "owr-netd",
    "pppoe-wan",
    "hostapd-phy0",
    "hostapd-phy1",
    "dropbear",
];

#[test]
fn a_healthy_boot_is_running_once_the_config_is_applied() {
    assert_eq!(
        boot(&[]),
        Outcome {
            running_after: RUNNING,
            reset_after: None,
            failed: vec![],
        }
    );
}

#[test]
fn a_daemon_that_cannot_be_started_never_resets_the_board() {
    for name in OPTIONAL {
        assert_eq!(
            boot(&[(name, Program::CannotStart)]),
            Outcome {
                running_after: RUNNING,
                reset_after: None,
                failed: vec![name.to_owned()],
            },
            "{name}"
        );
    }
}

#[test]
fn a_daemon_that_crashes_at_every_start_never_resets_the_board() {
    for name in OPTIONAL {
        assert_eq!(
            boot(&[(name, CRASHES)]),
            Outcome {
                running_after: RUNNING,
                reset_after: None,
                failed: vec![name.to_owned()],
            },
            "{name}"
        );
    }
}

#[test]
fn all_optional_daemons_failing_together_never_reset_the_board() {
    let broken = OPTIONAL.map(|name| (name, Program::CannotStart));
    let outcome = boot(&broken);
    assert_eq!(outcome.running_after, RUNNING);
    assert_eq!(outcome.reset_after, None);
    assert_eq!(outcome.failed.len(), OPTIONAL.len());
}

/// The management API is how the router is repaired. Without it the boot has failed: the
/// watchdog resets the board, and the boot counter turns the third such boot into failsafe.
#[test]
fn a_boot_without_the_management_api_is_reset_at_the_deadline() {
    assert_eq!(
        boot(&[("owr-api", Program::CannotStart)]),
        Outcome {
            running_after: None,
            reset_after: Some(120),
            failed: vec!["owr-api".to_owned()],
        }
    );
}
