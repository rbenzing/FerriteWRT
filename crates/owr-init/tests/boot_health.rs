//! The boot as a whole, with the service set of a real router: when does it count as
//! "running", and when does init stop petting the watchdog (which resets the board)?
//!
//! The runtime (`linux::runtime`) is a thin loop around the pure pieces driven here in the
//! same order: reap exits, `Manager::poll`, health probes, `Manager::settled`,
//! `BootTracker::observe`, `should_inhibit`.

#![allow(clippy::arithmetic_side_effects, clippy::unwrap_used)] // test helpers: fail loudly

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::time::{Duration, Instant};

use owr_init::boot::{BootTracker, Progress};
use owr_init::manager::{Directive, Manager};
use owr_init::service::{Command, Event, ExitStatus, Signal, State};
use owr_init::services::{APPLY_TIMEOUT, ServiceContext, build_services};
use owr_init::watchdog::{InhibitInputs, should_inhibit};

/// What a program does when init starts it.
#[derive(Debug, Clone, Copy)]
enum Program {
    /// Starts and keeps running. Every program not named in a test does this.
    Runs,
    /// Exits with this code after this long (oneshots, and daemons that crash).
    Exits(Duration, i32),
    /// Cannot be started at all (the spawn fails).
    CannotStart,
    /// Runs until init terminates it and never does its job.
    Hangs,
    /// The management API as it is built: it listens on the LAN address, which exists only
    /// once `owr-apply` has configured the network. Started before that, it waits for the
    /// address. `owr-api` does this unless a test names another program for it.
    Api,
    /// Listens like a healthy API, then exits with this code after this long.
    ListensThenExits(Duration, i32),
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

/// Time the API needs from its start until it listens, when its address is there.
const API_START: Duration = Duration::from_millis(300);

struct Sim {
    manager: Manager,
    programs: HashMap<&'static str, Program>,
    /// How long after its start `owr-apply` has given the LAN its address; `None`: never.
    lan_after: Option<Duration>,
    lan_from: Option<Instant>,
    exits: Vec<(Instant, u32, ExitStatus)>,
    live: HashSet<u32>,
    /// Since when a process passes init's health check (the API: since it listens).
    healthy_from: HashMap<u32, Instant>,
    /// Processes that listen on the LAN address: not healthy before the LAN has it.
    needs_lan: HashSet<u32>,
    /// How often `owr-api` was started.
    api_starts: u32,
    next_pid: u32,
}

impl Sim {
    fn exec(&mut self, directives: Vec<Directive>, now: Instant) {
        let mut queue: VecDeque<Directive> = directives.into();
        while let Some(d) = queue.pop_front() {
            match d.command {
                Command::Spawn(spec) => {
                    let event = self.spawn(&spec.name, now);
                    queue.extend(self.manager.deliver(&d.service, event, now).unwrap());
                }
                Command::Kill { pid, signal } => self.kill(pid, signal, now),
                Command::ScheduleTick(_) | Command::Log(..) => {}
            }
        }
    }

    fn spawn(&mut self, name: &str, now: Instant) -> Event {
        let default = if name == "owr-api" {
            Program::Api
        } else {
            Program::Runs
        };
        let program = self.programs.get(name).copied().unwrap_or(default);
        if matches!(program, Program::CannotStart) {
            return Event::SpawnFailed;
        }
        if name == "owr-api" {
            self.api_starts += 1;
        }
        self.next_pid += 1;
        let pid = self.next_pid;
        self.live.insert(pid);
        if name == "owr-apply" && self.lan_from.is_none() {
            self.lan_from = self.lan_after.map(|after| now + after);
        }
        match program {
            Program::Runs => {
                self.healthy_from.insert(pid, now);
            }
            Program::Exits(after, code) => {
                self.exits.push((now + after, pid, ExitStatus::Code(code)));
            }
            Program::Api => {
                self.healthy_from.insert(pid, now + API_START);
                self.needs_lan.insert(pid);
            }
            Program::ListensThenExits(after, code) => {
                self.healthy_from.insert(pid, now + API_START);
                self.exits.push((now + after, pid, ExitStatus::Code(code)));
            }
            Program::Hangs | Program::CannotStart => {}
        }
        Event::Spawned { pid }
    }

    /// Every program here ends at once when it is told to.
    fn kill(&mut self, pid: u32, signal: Signal, now: Instant) {
        let status = match signal {
            Signal::Term => ExitStatus::Signal(15),
            Signal::Kill => ExitStatus::Signal(9),
            Signal::Hup => return,
        };
        if self.live.contains(&pid) {
            self.exits.retain(|(_, p, _)| *p != pid);
            self.exits.push((now, pid, status));
        }
    }

    fn reap(&mut self, now: Instant) {
        let (due, later): (Vec<_>, Vec<_>) =
            self.exits.iter().copied().partition(|(at, ..)| *at <= now);
        self.exits = later;
        for (_, pid, status) in due {
            self.live.remove(&pid);
            self.healthy_from.remove(&pid);
            self.needs_lan.remove(&pid);
            let directives = self.manager.on_exit(pid, status, now);
            self.exec(directives, now);
        }
    }

    /// What the runtime does for each running service that has a health check, every 2 to 3 s
    /// (here: every 2 s).
    fn probe_health(&mut self, now: Instant) {
        let targets: Vec<(String, u32)> = self
            .manager
            .services()
            .filter(|s| s.spec().health.is_some())
            .filter_map(|s| match s.state() {
                State::Running { pid, .. } => Some((s.name().to_owned(), pid)),
                _ => None,
            })
            .collect();
        for (name, pid) in targets {
            let lan = self.lan_from.is_some_and(|from| from <= now);
            let healthy = self.healthy_from.get(&pid).is_some_and(|from| *from <= now)
                && (lan || !self.needs_lan.contains(&pid));
            let event = if healthy {
                Event::HealthOk
            } else {
                Event::HealthFail
            };
            let directives = self.manager.deliver(&name, event, now).unwrap();
            self.exec(directives, now);
        }
    }
}

/// Seconds simulated: well past the boot deadline and the crash-loop limit of a service.
const SECS: u64 = 400;

/// In a healthy boot the LAN has its address one second into `owr-apply boot`.
const LAN_AFTER: Option<Duration> = Some(Duration::from_secs(1));

/// Boot a router with two radios and SSH. Programs not named in `programs` start and keep
/// running (`owr-api`: see [`Program::Api`]).
fn boot(programs: &[(&'static str, Program)]) -> Outcome {
    boot_with(LAN_AFTER, programs)
}

fn boot_with(lan_after: Option<Duration>, programs: &[(&'static str, Program)]) -> Outcome {
    simulate(lan_after, programs).0
}

/// The outcome of a boot, and how often init started `owr-api` during it.
fn simulate(lan_after: Option<Duration>, programs: &[(&'static str, Program)]) -> (Outcome, u32) {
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
        lan_after,
        lan_from: None,
        exits: Vec::new(),
        live: HashSet::new(),
        healthy_from: HashMap::new(),
        needs_lan: HashSet::new(),
        api_starts: 0,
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
        if tick > 0 && tick % 20 == 0 {
            sim.probe_health(now);
        }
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
    (outcome, sim.api_starts)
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

/// The API is started before the LAN has its address, in every boot. It waits for the address:
/// a healthy boot leaves no failed start behind (ten of them within 5 minutes are the end of
/// a service).
#[test]
fn in_a_healthy_boot_the_management_api_is_started_once() {
    let (outcome, api_starts) = simulate(LAN_AFTER, &[]);
    assert_eq!(outcome.running_after, RUNNING);
    assert_eq!(api_starts, 1);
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
fn a_boot_without_the_management_api_is_reset() {
    assert_eq!(
        boot(&[("owr-api", Program::CannotStart)]),
        Outcome {
            running_after: None,
            reset_after: Some(123),
            failed: vec!["owr-api".to_owned()],
        }
    );
}

/// Being started is not enough: an API that ends before it listens was never there.
#[test]
fn a_management_api_that_crashes_before_it_listens_fails_the_boot() {
    assert_eq!(
        boot(&[("owr-api", CRASHES)]),
        Outcome {
            running_after: None,
            reset_after: Some(125),
            failed: vec!["owr-api".to_owned()],
        }
    );
}

/// An API that stays up without ever listening is restarted, and the boot is overdue at the
/// deadline.
#[test]
fn a_management_api_that_never_listens_fails_the_boot() {
    let outcome = boot(&[("owr-api", Program::Hangs)]);
    assert_eq!(outcome.running_after, None);
    assert_eq!(outcome.reset_after, Some(240));
}

/// The API listens on the LAN address. When `owr-apply` never gets as far as giving the LAN
/// one, the API waits for it for ever and nobody can reach the router to repair it: that boot
/// has failed too, and is overdue at the deadline.
#[test]
fn a_boot_that_never_gives_the_lan_its_address_is_reset() {
    let failing_apply = Program::Exits(Duration::from_secs(5), 1);
    let outcome = boot_with(None, &[("owr-apply", failing_apply)]);
    assert_eq!(outcome.running_after, None);
    assert_eq!(outcome.reset_after, Some(240));
}

/// Loading the kernel modules and applying the config may each take their whole time limit
/// (60 s and 120 s). A boot that slow is still a boot: nothing resets it.
#[test]
fn steps_that_run_into_their_time_limits_never_reset_the_board() {
    assert_eq!(
        boot(&[
            ("kmodloader", Program::Hangs),
            ("owr-apply", Program::Hangs)
        ]),
        Outcome {
            running_after: Some(180),
            reset_after: None,
            failed: vec![],
        }
    );
}

/// The API waits for the LAN address for as long as `owr-apply` takes. Init restarts it
/// meanwhile, as it does with every service that is not healthy 30 s after its start: three
/// times here, far from the ten failures that are the end of a service.
#[test]
fn a_lan_address_that_comes_just_before_the_time_limit_is_still_found() {
    let lan_after = Some(APPLY_TIMEOUT.saturating_sub(Duration::from_secs(1)));
    let slow_apply = Program::Exits(APPLY_TIMEOUT.saturating_sub(Duration::from_millis(500)), 0);
    let (outcome, api_starts) = simulate(lan_after, &[("owr-apply", slow_apply)]);
    assert_eq!(
        outcome,
        Outcome {
            running_after: Some(122),
            reset_after: None,
            failed: vec![],
        }
    );
    assert_eq!(api_starts, 4);
}

/// What "running" does not cover: an API that listened and fails later. By then the boot
/// counter is back at 0, so a reset would repeat for ever; the failure is logged and shown.
#[test]
fn a_management_api_that_fails_after_it_listened_does_not_reset_the_board() {
    let listens_briefly = Program::ListensThenExits(Duration::from_secs(3), 1);
    assert_eq!(
        boot(&[("owr-api", listens_briefly)]),
        Outcome {
            running_after: RUNNING,
            reset_after: None,
            failed: vec!["owr-api".to_owned()],
        }
    );
}
