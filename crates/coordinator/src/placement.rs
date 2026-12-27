//! Coordinated placement (stage 3): exactly one host starts a runner for a
//! queued job that asks for a shared pool label (`runs-on: rm-pool-linux`).
//!
//! # What is tracked
//!
//! A runner registered with GitHub takes *any* queued job its labels cover,
//! not the one it was started for (design 4.4). So placement counts, per
//! repository and required label set (a [`JobKey`]):
//!
//! * the **queued** jobs: the ones `workflow_job` webhooks announced and no
//!   later event took away, plus any more the reconciliation sweep counted;
//! * the **leases**: launches sent to a host and not yet closed.
//!
//! and keeps `leases <= queued`. While fewer leases than queued jobs exist it
//! places one more; while more exist it cancels the newest (`cancel_launch`),
//! which a host honours only while that runner has not started.
//!
//! A lease closes, and its job (if still queued) is placed again, when:
//!
//! * its runner takes a job (the host's `attempt_started`) or its attempt
//!   ends (`attempt_finished`);
//! * its host disconnects or connects again;
//! * its host's heartbeat no longer lists it (the host dropped it);
//! * another runner of the same host takes a job of its queue: a runner takes
//!   *any* job of its labels, so the lease's runner would find nothing left;
//! * it expires ([`LEASE_TTL`], `COORDINATOR_LEASE_TTL`).
//!
//! A webhook `in_progress` or `completed` takes the job out of the
//! queue; the caller rebalances after [`CLAIM_GRACE`], by when the host whose
//! runner took it has normally closed that very lease, so a surplus lease
//! cancelled is one whose runner took nothing.
//!
//! # Choosing the host (design 4.5)
//!
//! Candidates: connected version-3 hosts whose target serving the repository
//! is covered by the sweep (launch mode), with an enabled pool profile whose
//! labels cover the job, not unfit, not draining, and with a free slot by
//! their last heartbeat once the leases already sent to them are counted.
//!
//! Stage 4: with [`crate::stats::Statistics`] attached, the queue's demand is
//! its heaviest queued job's expected peak memory; a host that cannot hold it
//! (less what its launches whose runner took no job yet reserve: each the
//! queue's next heaviest job, so `n` leases stand for its `n` heaviest, until
//! a webhook names the job its runner took) is passed over, and the rest are
//! ranked by [`crate::stats::score`]. Each
//! decision is logged with host ids and scores and kept for `stats`. With no
//! statistics for the queue, the order is stage 3's: a warm workspace for
//! the repository, then the most free RAM, then the fewest busy slots.
//!
//! 0.4.52: a host whose last heartbeat says its CPU is busy (90 % by
//! default) or its runner root's disk low (under 10 GiB by default) is a
//! **last resort** ([`crate::stats::Guards`]): tried after every other host
//! that can take the job now, never excluded outright. Among the rest, idle
//! cores add to the score.
//!
//! A queue short of memory for [`MEMORY_HOLD_AFTER`] **holds** the biggest host
//! that could take its job ([`MemoryWait`]): no other queue is given a launch
//! there until the job is, or jobs queued later would take the memory each time
//! some is freed. Its memory is not split with lighter jobs: the host may refuse
//! by figures of its own that placement does not know. The queue waiting longest
//! goes first.
//!
//! An `rm-pool-any` job has candidates of every operating system: every
//! host whose profile carries that label.
//!
//! The first is sent a `launch`; a refusal or no answer within
//! [`ACK_TIMEOUT`] moves on to the next. A queue left short is given a reason
//! ([`Unplaced`]), logged at most once a minute and shown by `stats`.
//!
//! # Logging
//!
//! Lease ids, host ids, job ids and counts only: never a repository name, a
//! label or a runner name, which came off the wire.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use runner_manager_domain::coordinator_protocol::{
    AttemptFinished, AttemptStarted, CancelLaunch, HostScore, Launch, LaunchAck, OpenLease,
    PendingQueue, PlacementDecision, RefusalReason, ServerMessage, is_managed_runner_name,
};
use runner_manager_domain::model::Label;
use runner_manager_domain::policy::excluded_label;
use tokio::sync::oneshot;

use crate::placement_log::{
    EventKind, FilterReason, Filtered, LogPage, LoggedDecision, LoggedEvent, LoggedScore,
    PlacementLog,
};
use crate::registry::{Candidate, Registry, is_pool_job};
use crate::stats::{
    Aggregates, Contender, Demand, FitFigures, Guards, LastResort, Load, Statistics, StatsConfig,
    WORKFLOW_SEPARATOR, roomiest, score,
};

/// How long a host has to answer a `launch`.
pub const ACK_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a lease counts once accepted by default
/// (`COORDINATOR_LEASE_TTL`): long enough for a cold runner to register and
/// take a job. A lease whose runner is not coming is normally closed long
/// before by the host's heartbeat or by another of its runners taking the job.
pub const LEASE_TTL: Duration = Duration::from_secs(2 * 60);

/// The shortest lease lifetime accepted.
pub const MIN_LEASE_TTL: Duration = Duration::from_secs(30);

/// A queue that stays unplaced for the same reason is logged at most this
/// often.
const UNPLACED_LOG_EVERY: Duration = Duration::from_secs(60);

/// How long a host's runner is remembered from its `attempt_started`, and a
/// runner that took a job before its host said so, for closing a lease when
/// another runner of the same host takes its queue's job.
const RUNNER_MEMORY: Duration = Duration::from_secs(10 * 60);

/// Runners remembered at most, each way.
const MAX_RUNNERS: usize = 10_000;

/// Pending queues and open leases `stats` shows at most.
const REPORT_PENDING: usize = 20;
const REPORT_LEASES: usize = 50;

/// How long after a job leaves the queue its key is rebalanced: time for the
/// host whose runner took it to report `attempt_started`, so the lease
/// cancelled as surplus is not that one.
pub const CLAIM_GRACE: Duration = Duration::from_secs(3);

/// How long a lease whose runner took a job (`attempt_started`) still counts,
/// waiting for the webhook that takes that job out of the queue; and how long
/// a job that left the queue waits for the claim of the runner that took it.
pub const CLAIM_HOLD: Duration = Duration::from_secs(30);

/// How long the memory a job was expected to need stays reserved on its host
/// after its runner took it: a build reaches its peak minutes in, and until
/// then the host's heartbeat still shows that memory free.
pub const RAMP_HOLD: Duration = Duration::from_secs(2 * 60);

/// How long a queue waits for memory before the biggest host that could take
/// its job is held for it: no other queue is given a launch there.
pub const MEMORY_HOLD_AFTER: Duration = Duration::from_secs(5 * 60);

/// How long such a hold lasts at most: what keeps the memory may be nothing
/// placement can wait out. The queue's wait then starts over.
pub const MEMORY_HOLD_AT_MOST: Duration = Duration::from_secs(60 * 60);

/// How often leases expire and unplaced jobs are retried.
pub const TICK: Duration = Duration::from_secs(5);

/// A job announced by a webhook and never taken away is forgotten after this.
const JOB_MEMORY: Duration = Duration::from_secs(6 * 60 * 60);

/// Queued jobs remembered at most, across every key.
const MAX_JOBS: usize = 10_000;

/// What decides which runners can take a job: its repository and its
/// required labels.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct JobKey {
    /// `owner/name`, lower-cased.
    pub repository: String,
    pub labels: BTreeSet<Label>,
}

impl JobKey {
    #[must_use]
    pub fn new(repository: &str, required: &[Label]) -> Self {
        Self {
            repository: repository.to_ascii_lowercase(),
            labels: required.iter().cloned().collect(),
        }
    }

    /// Its labels, comma-separated, as `stats` shows them.
    #[must_use]
    pub fn labels_csv(&self) -> String {
        self.labels
            .iter()
            .map(Label::as_str)
            .collect::<Vec<_>>()
            .join(",")
    }
}

/// One queue as a sweep listed it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SweptQueue {
    /// Job ids with their statistics key (`owner/repo/job`), when
    /// the listing named them.
    pub jobs: Vec<(u64, Option<String>)>,
    /// Jobs listed without an identity.
    pub unnamed: u32,
}

#[derive(Debug, Default)]
struct Queue {
    /// Job ids a webhook announced, when, and their statistics key
    /// (`owner/repo/job`) when the webhook named it.
    jobs: BTreeMap<u64, (Instant, Option<String>)>,
    /// Queued jobs the sweep counted beyond `jobs`.
    unnamed: u32,
}

impl Queue {
    fn len(&self) -> usize {
        self.jobs.len() + self.unnamed as usize
    }

    /// One job left the queue: the named one if known, else an unnamed one.
    /// Returns its statistics key, when it had one.
    fn take(&mut self, job_id: u64) -> Option<String> {
        let taken = self.jobs.remove(&job_id);
        if taken.is_none() {
            self.unnamed = self.unnamed.saturating_sub(1);
        }
        taken.and_then(|(_, job_key)| job_key)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeaseState {
    /// Sent; no answer yet.
    Offered,
    Accepted,
    /// Its runner took a job; held until the webhook takes that job out of
    /// the queue, so the job is not placed a second time meanwhile.
    Claimed(Instant),
}

impl LeaseState {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Offered => "offered",
            Self::Accepted => "accepted",
            Self::Claimed(_) => "claimed",
        }
    }
}

#[derive(Debug, Clone)]
struct Lease {
    key: JobKey,
    host_id: String,
    state: LeaseState,
    sent: Instant,
    expires: Instant,
    /// The memory its queue was expected to need when it was placed.
    estimate: u64,
}

/// Why a pool queue has fewer runners on their way than jobs queued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unplaced {
    /// No connected launch-mode host serves it with an enabled pool profile.
    NoCandidate,
    /// Every candidate is unfit or draining.
    UnfitOrDraining,
    /// Every candidate is full by its last heartbeat and open leases.
    NoFreeSlot,
    /// No candidate's free memory holds the queue's measured estimate.
    NoMemoryFit,
    /// Every candidate with a free slot is held for a queue that has waited
    /// longer for memory ([`MEMORY_HOLD_AFTER`]).
    MemoryHeld,
    /// The last candidate tried refused, for this reason.
    Refused(RefusalReason),
    /// The last candidate tried did not answer, or could not be reached.
    Unanswered,
}

impl Unplaced {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoCandidate => "no_candidate",
            Self::UnfitOrDraining => "unfit_or_draining",
            Self::NoFreeSlot => "no_free_slot",
            Self::NoMemoryFit => "no_memory_fit",
            Self::MemoryHeld => "memory_held",
            Self::Refused(_) => "refused",
            Self::Unanswered => "unanswered",
        }
    }

    const fn refusal(self) -> Option<RefusalReason> {
        match self {
            Self::Refused(reason) => Some(reason),
            _ => None,
        }
    }
}

/// A runner a host said took a job, or a job taken by a runner its host had
/// not said yet.
#[derive(Debug, Clone)]
struct Runner {
    host_id: String,
    /// The queue of the lease it was started for, if any.
    queue: Option<JobKey>,
    /// That lease.
    lease_id: Option<String>,
    at: Instant,
}

/// A queue short of runners for want of memory, since when, and the host it holds.
/// It ends when a host accepts a launch for the queue: its next job waits anew.
#[derive(Debug)]
struct MemoryWait {
    since: Instant,
    /// The host held once the wait reaches [`MEMORY_HOLD_AFTER`]; `None` while no
    /// candidate could take the job, or something else keeps it.
    host_id: Option<String>,
    /// When the hold took effect.
    held_since: Option<Instant>,
}

/// Memory a job whose lease closed may yet grow into.
#[derive(Debug)]
struct Ramping {
    /// Its lease; or the runner's lower-cased name, for a runner that had none left.
    lease_id: String,
    host_id: String,
    estimate: u64,
    /// It comes off the host's free memory as well for [`RAMP_HOLD`] from then,
    /// and is forgotten after [`JOB_MEMORY`] if its attempt's end was never heard.
    claimed_at: Instant,
}

#[derive(Debug, Default)]
struct State {
    queues: HashMap<JobKey, Queue>,
    /// Why each queue short of leases was not placed, and when it was last
    /// logged.
    unplaced: HashMap<JobKey, (Unplaced, Option<Instant>)>,
    /// What decided each queue's last weighing, for that log line.
    fit: HashMap<JobKey, FitFigures>,
    memory_waits: HashMap<JobKey, MemoryWait>,
    /// Runners whose `attempt_started` came in, by lower-cased name.
    runners: HashMap<String, Runner>,
    /// Jobs a webhook said a runner took before its host reported that
    /// runner, by lower-cased runner name, and what that job is expected to use.
    taken: HashMap<String, (JobKey, Instant, Option<u64>)>,
    leases: HashMap<String, Lease>,
    /// When a webhook last changed a key's queue, so a sweep that read
    /// GitHub before that does not overwrite it.
    touched: HashMap<JobKey, Instant>,
    /// Jobs that left the queue before the runner that took them was
    /// reported: the next claim on that key closes its lease outright.
    credits: HashMap<JobKey, VecDeque<Instant>>,
    /// Stage 4: the estimates of leases whose runner took its job, by lease,
    /// held for [`RAMP_HOLD`] from the claim or until its attempt ends.
    ramping: Vec<Ramping>,
    /// The last decisions and launch events, for the dashboard; its own lock,
    /// taken after this state's.
    log: Arc<PlacementLog>,
}

impl State {
    fn leases_for(&self, key: &JobKey) -> usize {
        self.leases
            .values()
            .filter(|lease| &lease.key == key)
            .count()
    }

    /// The estimates of `host_id`'s leases whose runner took no job yet:
    /// memory its heartbeat still shows free.
    fn reserved_on(&self, host_id: &str) -> u64 {
        let now = crate::clock::now();
        let leased = self
            .leases
            .values()
            .filter(|lease| lease.host_id == host_id)
            .filter(|lease| match lease.state {
                LeaseState::Claimed(at) => now.saturating_duration_since(at) < RAMP_HOLD,
                _ => true,
            })
            .fold(0u64, |sum, lease| sum.saturating_add(lease.estimate));
        self.ramping
            .iter()
            .filter(|ramping| {
                ramping.host_id == host_id
                    && now.saturating_duration_since(ramping.claimed_at) < RAMP_HOLD
            })
            .fold(leased, |sum, ramping| sum.saturating_add(ramping.estimate))
    }

    /// What every launch of `host_id` whose job has not ended is expected to
    /// use at its peak. Unlike [`Self::reserved_on`] it is held against the host's
    /// total memory, never its free memory, so what a job has grown to so far
    /// does not count twice.
    fn committed_on(&self, host_id: &str) -> u64 {
        let leased = self
            .leases
            .values()
            .filter(|lease| lease.host_id == host_id)
            .fold(0u64, |sum, lease| sum.saturating_add(lease.estimate));
        self.ramping
            .iter()
            .filter(|ramping| ramping.host_id == host_id)
            .fold(leased, |sum, ramping| sum.saturating_add(ramping.estimate))
    }

    /// A host running `n` attempts has at most `n` jobs left from before it said
    /// so, whether or not the ends of the others were heard of: reported during a
    /// broken link, say, or never, by a machine that died with them. Which ended is
    /// not known, so the `n` largest are kept: better too much spoken for than a
    /// long build forgotten.
    fn forget_ended(&mut self, candidates: &[Candidate]) {
        for candidate in candidates {
            let mut before: Vec<usize> = (0..self.ramping.len())
                .filter(|&index| {
                    let ramping = &self.ramping[index];
                    ramping.host_id == candidate.host_id
                        && ramping.claimed_at <= candidate.heartbeat_at
                })
                .collect();
            before.sort_unstable_by_key(|&index| std::cmp::Reverse(self.ramping[index].estimate));
            let keep = (candidate.heartbeat.busy_slots as usize).min(before.len());
            let gone: HashSet<usize> = before.split_off(keep).into_iter().collect();
            let mut index = 0;
            self.ramping.retain(|_| {
                index += 1;
                !gone.contains(&(index - 1))
            });
        }
    }

    /// The job `runner` took is known: its lease reserves what that job is
    /// expected to use, not the queue's next heaviest it was placed for. A runner
    /// with no lease left (cancelled too late to stop it) still uses it.
    fn job_known(
        &mut self,
        host_id: &str,
        runner: &str,
        lease_id: Option<&str>,
        estimate: Option<u64>,
    ) {
        let Some(estimate) = estimate else {
            return;
        };
        if let Some(lease) = lease_id.and_then(|id| self.leases.get_mut(id)) {
            lease.estimate = estimate;
        } else if let Some(ramping) = self
            .ramping
            .iter_mut()
            .find(|ramping| Some(ramping.lease_id.as_str()) == lease_id)
        {
            ramping.estimate = estimate;
        } else {
            self.ramping.push(Ramping {
                lease_id: runner.to_string(),
                host_id: host_id.to_string(),
                estimate,
                claimed_at: crate::clock::now(),
            });
        }
    }

    /// Removes a lease whose runner took its job; its estimate stays
    /// reserved on its host until [`RAMP_HOLD`] after the claim, and counts
    /// against its total memory until the job ends.
    fn release_claimed(&mut self, lease_id: &str, claimed_at: Instant) {
        if let Some(lease) = self.leases.remove(lease_id)
            && lease.estimate > 0
        {
            self.ramping.push(Ramping {
                lease_id: lease_id.to_string(),
                host_id: lease.host_id,
                estimate: lease.estimate,
                claimed_at,
            });
        }
    }

    fn job_keys(&self, key: &JobKey) -> (Vec<String>, bool) {
        self.queues.get(key).map_or((Vec::new(), true), |queue| {
            (
                queue
                    .jobs
                    .values()
                    .filter_map(|(_, job_key)| job_key.clone())
                    .collect(),
                queue.unnamed > 0 || queue.jobs.values().any(|(_, job_key)| job_key.is_none()),
            )
        })
    }

    /// Closes the oldest accepted lease `host_id` holds for `key`: another of
    /// its runners took that queue's job. The host is told to drop it.
    fn close_oldest_accepted(&mut self, registry: &Registry, host_id: &str, key: &JobKey) {
        let oldest = self
            .leases
            .iter()
            .filter(|(_, lease)| {
                lease.host_id == host_id && &lease.key == key && lease.state == LeaseState::Accepted
            })
            .min_by_key(|(_, lease)| lease.sent)
            .map(|(id, _)| id.clone());
        if let Some(lease_id) = oldest
            && self.cancel_lease(registry, &lease_id)
        {
            tracing::info!(%lease_id, %host_id, "a lease was closed: another runner of its host took its queue's job");
        }
    }

    /// Removes `lease_id` and tells its host to drop the launch; `false`
    /// when there was no such lease.
    fn cancel_lease(&mut self, registry: &Registry, lease_id: &str) -> bool {
        let Some(lease) = self.leases.remove(lease_id) else {
            return false;
        };
        registry.send(
            &lease.host_id,
            ServerMessage::CancelLaunch(CancelLaunch {
                lease_id: lease_id.to_string(),
            }),
        );
        self.note(EventKind::Cancelled, lease_id, &lease.host_id, Some(&lease));
        true
    }

    /// Records a launch event of `lease_id` on `host_id`; `lease`, when still
    /// at hand, names its repository.
    fn note(&self, kind: EventKind, lease_id: &str, host_id: &str, lease: Option<&Lease>) {
        self.note_with(LoggedEvent::new(kind, lease_id, host_id), lease);
    }

    fn note_with(&self, mut event: LoggedEvent, lease: Option<&Lease>) {
        if let Some(lease) = lease {
            event.repository = Some(lease.key.repository.clone());
        }
        self.log.event(event, crate::clock::now());
    }

    /// What every decision about `key` starts from: the queue as it stands.
    fn decision_base(&self, key: &JobKey) -> LoggedDecision {
        let queue = self.queues.get(key);
        let mut jobs: Vec<String> = Vec::new();
        for job_key in self.job_keys(key).0 {
            let job = job_key.split(WORKFLOW_SEPARATOR).next().unwrap_or_default();
            let job = job
                .strip_prefix(key.repository.as_str())
                .and_then(|rest| rest.strip_prefix('/'))
                .unwrap_or(job)
                .to_string();
            if jobs.len() < 8 && !jobs.contains(&job) {
                jobs.push(job);
            }
        }
        LoggedDecision {
            repository: key.repository.clone(),
            labels: key.labels_csv(),
            job_id: queue.and_then(|queue| queue.jobs.keys().next().copied()),
            jobs,
            queued: u32::try_from(queue.map_or(0, Queue::len)).unwrap_or(u32::MAX),
            leases: u32::try_from(self.leases_for(key)).unwrap_or(u32::MAX),
            ..LoggedDecision::default()
        }
    }

    /// The hosts held for queues that have waited longer for memory than `key`.
    /// The longest wait is never held up, so two queues never block each other.
    fn held_from(&self, key: &JobKey, now: Instant) -> HashSet<String> {
        let own = self.memory_waits.get(key).map(|wait| (wait.since, key));
        self.memory_waits
            .iter()
            .filter(|(other, wait)| {
                *other != key
                    && now.saturating_duration_since(wait.since) >= MEMORY_HOLD_AFTER
                    && own.is_none_or(|own| (wait.since, *other) < own)
            })
            .filter_map(|(_, wait)| wait.host_id.clone())
            .collect()
    }

    /// `key` was not placed: for want of memory (`short_of_memory`), or for a
    /// reason that starts no wait but does not end one either. `host_id` is the
    /// host to hold for it.
    fn note_memory_wait(&mut self, key: &JobKey, short_of_memory: bool, host_id: Option<String>) {
        let now = crate::clock::now();
        if short_of_memory {
            self.memory_waits
                .entry(key.clone())
                .or_insert_with(|| MemoryWait {
                    since: now,
                    host_id: None,
                    held_since: None,
                });
        }
        let held = self.held_from(key, now);
        let Some(wait) = self.memory_waits.get_mut(key) else {
            return;
        };
        wait.host_id = host_id;
        let waited = now.saturating_duration_since(wait.since);
        if let Some(host_id) = wait.host_id.as_ref().filter(|id| !held.contains(*id))
            && wait.held_since.is_none()
            && waited >= MEMORY_HOLD_AFTER
        {
            wait.held_since = Some(now);
            tracing::info!(
                %host_id,
                waited_secs = waited.as_secs(),
                "a host is held for a queue that waits for memory"
            );
        }
    }

    /// Ends the waits of queues every job of which has a launch some host
    /// accepted, and the holds that lasted [`MEMORY_HOLD_AT_MOST`]. A launch still
    /// being offered ends none: its host may refuse it.
    fn expire_memory_waits(&mut self, now: Instant) {
        let mut answered: HashMap<&JobKey, usize> = HashMap::new();
        for lease in self.leases.values() {
            if lease.state != LeaseState::Offered {
                *answered.entry(&lease.key).or_default() += 1;
            }
        }
        let queues = &self.queues;
        self.memory_waits.retain(|key, wait| {
            let waiting = queues.get(key).map_or(0, Queue::len)
                > answered.get(key).copied().unwrap_or_default();
            let lapsed = wait
                .held_since
                .is_some_and(|at| now.saturating_duration_since(at) >= MEMORY_HOLD_AT_MOST);
            if waiting && lapsed {
                tracing::warn!(
                    host_id = wait.host_id.as_deref(),
                    "a host is no longer held: the memory its queue waits for was not freed in time"
                );
            }
            waiting && !lapsed
        });
    }

    /// Records why `key` is short of runners; logs it at most once a minute.
    fn note_unplaced(&mut self, key: &JobKey, reason: Unplaced) {
        let now = crate::clock::now();
        let entry = self.unplaced.entry(key.clone()).or_insert((reason, None));
        let due = entry
            .1
            .is_none_or(|at| now.saturating_duration_since(at) >= UNPLACED_LOG_EVERY);
        entry.0 = reason;
        if due {
            entry.1 = Some(now);
            let queue = self.queues.get(key);
            let queued = queue.map_or(0, Queue::len);
            let oldest_job = queue
                .and_then(|queue| queue.jobs.iter().min_by_key(|(_, (at, _))| *at))
                .map(|(id, _)| *id);
            let leases = self.leases_for(key);
            let fit = self
                .fit
                .get(key)
                .filter(|_| matches!(reason, Unplaced::NoMemoryFit));
            tracing::info!(
                reason = reason.as_str(),
                refusal = reason.refusal().map_or("", RefusalReason::as_str),
                queued,
                leases,
                oldest_job = oldest_job.unwrap_or_default(),
                host_id = fit.map(|fit| fit.host_id.as_str()),
                free_ram_bytes = fit.and_then(|fit| fit.free_ram),
                total_ram_bytes = fit.and_then(|fit| fit.total_ram),
                reserved_bytes = fit.map(|fit| fit.reserved),
                committed_bytes = fit.map(|fit| fit.committed),
                ram_margin_bytes = fit.map(|fit| fit.ram_margin),
                required_bytes = fit.and_then(|fit| fit.required),
                "a pool queue is not placed"
            );
        }
    }

    /// How many of `key`'s queued jobs have no statistics key.
    fn unnamed_jobs(&self, key: &JobKey) -> usize {
        let (job_keys, _) = self.job_keys(key);
        self.queues
            .get(key)
            .map_or(0, Queue::len)
            .saturating_sub(job_keys.len())
    }

    /// What the next lease of `key` reserves: the heaviest queued job no open
    /// lease stands for yet. A runner takes any of them, so `n` leases stand
    /// for the queue's `n` heaviest, whichever each runner ends up with.
    fn lease_estimate(&self, key: &JobKey, aggregates: &Aggregates, config: &StatsConfig) -> u64 {
        let (job_keys, _) = self.job_keys(key);
        let estimates = aggregates.job_estimates(
            &key.repository,
            &job_keys,
            self.unnamed_jobs(key),
            config.default_job_ram,
        );
        let next = self.leases_for(key).min(estimates.len().saturating_sub(1));
        estimates
            .get(next)
            .copied()
            .unwrap_or(config.default_job_ram)
    }

    /// Launches on `host_id` its heartbeat at `heartbeat_at` cannot have
    /// counted yet: sent after it, and not claimed.
    fn unreported_on(&self, host_id: &str, heartbeat_at: Instant) -> u32 {
        u32::try_from(
            self.leases
                .values()
                .filter(|lease| lease.host_id == host_id && lease.sent > heartbeat_at)
                .filter(|lease| !matches!(lease.state, LeaseState::Claimed(_)))
                .count(),
        )
        .unwrap_or(u32::MAX)
    }
}

/// What one [`Placement::rebalance`] did, for tests and logs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rebalanced {
    /// Launches a host accepted.
    pub accepted: u32,
    /// Launches refused, unanswered or undeliverable.
    pub refused: u32,
    /// Leases cancelled because fewer jobs are queued than leases exist.
    pub cancelled: u32,
}

/// The placement state and the hosts it places on.
#[derive(Debug)]
pub struct Placement {
    registry: Arc<Registry>,
    state: Mutex<State>,
    waiting: Mutex<HashMap<String, (String, oneshot::Sender<LaunchAck>)>>,
    ack_timeout: Duration,
    lease_ttl: Duration,
    /// Stage 4: weighs placement by what jobs used; `None` places as stage 3.
    stats: Option<Arc<Statistics>>,
    /// The state's [`PlacementLog`], read without the state's lock.
    log: Arc<PlacementLog>,
}

impl Placement {
    #[must_use]
    pub fn new(registry: Arc<Registry>) -> Self {
        Self::with_timings(registry, ACK_TIMEOUT, LEASE_TTL)
    }

    /// [`Self::new`] with other timings, for tests.
    #[must_use]
    pub fn with_timings(
        registry: Arc<Registry>,
        ack_timeout: Duration,
        lease_ttl: Duration,
    ) -> Self {
        let log = Arc::new(PlacementLog::default());
        Self {
            registry,
            state: Mutex::new(State {
                log: Arc::clone(&log),
                ..State::default()
            }),
            waiting: Mutex::new(HashMap::new()),
            ack_timeout,
            lease_ttl,
            stats: None,
            log,
        }
    }

    /// Weighs placement with `stats` (stage 4), and judges last resorts by
    /// its settings.
    #[must_use]
    pub fn with_statistics(mut self, stats: Arc<Statistics>) -> Self {
        self.stats = Some(stats);
        self
    }

    #[must_use]
    pub const fn registry(&self) -> &Arc<Registry> {
        &self.registry
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn waiting(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<String, (String, oneshot::Sender<LaunchAck>)>> {
        self.waiting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// How many jobs of `key` are queued and how many leases are open.
    #[must_use]
    pub fn counts(&self, key: &JobKey) -> (usize, usize) {
        let state = self.state();
        (
            state.queues.get(key).map_or(0, Queue::len),
            state.leases_for(key),
        )
    }

    /// The statistics keys of `key`'s queued jobs, and whether any job has
    /// none.
    #[must_use]
    pub fn queued_job_keys(&self, key: &JobKey) -> (Vec<String>, bool) {
        self.state().job_keys(key)
    }

    // -- Events --------------------------------------------------------------

    /// A webhook announced a queued job; its key, or `None` (nothing
    /// recorded) for a job placement does not decide
    /// ([`Registry::is_placed`]).
    pub fn queued(&self, repository: &str, required: &[Label], job_id: u64) -> Option<JobKey> {
        self.queued_job(repository, required, job_id, None)
    }

    /// [`Self::queued`] for a job the webhook named: `job_key` is its
    /// statistics key, which tells placement how heavy it is.
    pub fn queued_job(
        &self,
        repository: &str,
        required: &[Label],
        job_id: u64,
        job_key: Option<String>,
    ) -> Option<JobKey> {
        if !self.registry.is_placed(repository, required) {
            return None;
        }
        let key = JobKey::new(repository, required);
        let mut state = self.state();
        let total: usize = state.queues.values().map(|queue| queue.jobs.len()).sum();
        if total >= MAX_JOBS {
            tracing::warn!("too many queued pool jobs are remembered; this one is not placed");
            return None;
        }
        let now = crate::clock::now();
        state.touched.insert(key.clone(), now);
        let queue = state.queues.entry(key.clone()).or_default();
        if queue.jobs.insert(job_id, (now, job_key)).is_none() && queue.unnamed > 0 {
            // A late webhook for a job the sweep already counted.
            queue.unnamed -= 1;
        }
        Some(key)
    }

    /// A webhook said a job left the queue: a runner took it
    /// (`in_progress`) or it ended (`completed`).
    pub fn dequeued(&self, repository: &str, required: &[Label], job_id: u64) -> Option<JobKey> {
        self.dequeued_by(repository, required, job_id, None)
    }

    /// [`Self::dequeued`], naming the runner that took the job (`in_progress`).
    /// A runner of this tool whose host started it for no lease of this
    /// queue closes that host's oldest accepted lease for the queue: the
    /// runner that lease was waiting for would find the job gone.
    pub fn dequeued_by(
        &self,
        repository: &str,
        required: &[Label],
        job_id: u64,
        runner: Option<&str>,
    ) -> Option<JobKey> {
        let key = JobKey::new(repository, required);
        let now = crate::clock::now();
        let mut state = self.state();
        // A job without a pool label was placed only if its queue is known.
        if !is_pool_job(required)
            && !state.queues.contains_key(&key)
            && !state.leases.values().any(|lease| lease.key == key)
        {
            return None;
        }
        state.touched.insert(key.clone(), now);
        let mut estimate = None;
        if let Some(queue) = state.queues.get_mut(&key) {
            estimate = queue
                .take(job_id)
                .and_then(|job_key| self.job_estimate(&key.repository, job_key));
            if queue.len() == 0 {
                state.queues.remove(&key);
            }
        }
        let runner = runner
            .filter(|name| is_managed_runner_name(name))
            .map(str::to_ascii_lowercase);
        if let Some(name) = runner {
            let known = state.runners.get(&name).cloned();
            if let Some(known) = &known {
                state.job_known(&known.host_id, &name, known.lease_id.as_deref(), estimate);
            }
            match known {
                // Started for no lease, or for another queue's.
                Some(known) if known.queue.as_ref() != Some(&key) => {
                    state.close_oldest_accepted(&self.registry, &known.host_id, &key);
                    return Some(key);
                }
                Some(_) => {}
                // Its host has not said yet: its `attempt_started` settles
                // this job, whichever lease (or none) the runner had.
                None if state.taken.len() < MAX_RUNNERS => {
                    state.taken.insert(name, (key.clone(), now, estimate));
                    return Some(key);
                }
                None => {}
            }
        }
        // The runner that took it closes its lease; if it already said so,
        // that lease goes now, else its claim will.
        let claimed = state
            .leases
            .iter()
            .filter(|(_, lease)| lease.key == key)
            .filter_map(|(id, lease)| match lease.state {
                LeaseState::Claimed(at) => Some((id.clone(), at)),
                _ => None,
            })
            .min_by_key(|(_, at)| *at);
        match claimed {
            Some((id, at)) => state.release_claimed(&id, at),
            None => state.credits.entry(key.clone()).or_default().push_back(now),
        }
        Some(key)
    }

    /// What a lease whose runner took the job `job_key` reserves.
    fn job_estimate(&self, repository: &str, job_key: String) -> Option<u64> {
        let stats = self.stats.as_ref()?;
        stats.with_aggregates(|aggregates| {
            aggregates
                .job_estimates(repository, &[job_key], 0, stats.config().default_job_ram)
                .first()
                .copied()
        })
    }

    /// The sweep listed `listed` queued pool jobs per required label set in
    /// `repository`, reading it from `read_at` on. `floor`: the listing was
    /// truncated, so it is a minimum and nothing is taken away. A key a
    /// webhook changed after `read_at` is left alone: the webhook is newer.
    /// Returns the keys that changed.
    pub fn swept(
        &self,
        repository: &str,
        listed: &HashMap<BTreeSet<Label>, SweptQueue>,
        read_at: Instant,
        floor: bool,
    ) -> Vec<JobKey> {
        let repository = repository.to_ascii_lowercase();
        let mut state = self.state();
        let mut keys: BTreeSet<JobKey> = state
            .queues
            .keys()
            .filter(|key| key.repository == repository)
            .cloned()
            .collect();
        keys.extend(listed.keys().map(|labels| JobKey {
            repository: repository.clone(),
            labels: labels.clone(),
        }));
        let mut changed = Vec::new();
        for key in keys {
            if state.touched.get(&key).is_some_and(|at| *at >= read_at) {
                continue;
            }
            let nothing = SweptQueue::default();
            let swept = listed.get(&key.labels).unwrap_or(&nothing);
            let queue = state.queues.entry(key.clone()).or_default();
            let before = queue.len();
            // The listing's ids are the webhooks' ids: a job known already
            // gains its name, and its workflow, which a webhook may not have
            // known; one not known yet is named from the start.
            for (id, job_key) in &swept.jobs {
                let known = queue
                    .jobs
                    .entry(*id)
                    .or_insert_with(|| (crate::clock::now(), None));
                // Not back to the job alone from a key that names its workflow.
                if job_key.as_ref().is_some_and(|new| {
                    known.1.as_ref().is_none_or(|old| {
                        new.contains(WORKFLOW_SEPARATOR) || !old.contains(WORKFLOW_SEPARATOR)
                    })
                }) {
                    known.1.clone_from(job_key);
                }
            }
            if !floor && swept.unnamed == 0 {
                // Every queued job is listed by id: any other has left.
                let ids: HashSet<u64> = swept.jobs.iter().map(|(id, _)| *id).collect();
                queue.jobs.retain(|id, _| ids.contains(id));
            }
            let total = u32::try_from(swept.jobs.len())
                .unwrap_or(u32::MAX)
                .saturating_add(swept.unnamed);
            let named = u32::try_from(queue.jobs.len()).unwrap_or(u32::MAX);
            if total >= named {
                queue.unnamed = if floor {
                    queue.unnamed.max(total - named)
                } else {
                    total - named
                };
            } else if floor {
                // A minimum below what is known says nothing.
            } else {
                // Some announced jobs left without a webhook saying so: the
                // oldest are the ones most likely gone.
                queue.unnamed = 0;
                let surplus = (named - total) as usize;
                let oldest: Vec<u64> = {
                    let mut by_age: Vec<(u64, Instant)> =
                        queue.jobs.iter().map(|(id, (at, _))| (*id, *at)).collect();
                    by_age.sort_by_key(|(_, at)| *at);
                    by_age.into_iter().take(surplus).map(|(id, _)| id).collect()
                };
                for id in oldest {
                    queue.jobs.remove(&id);
                }
            }
            if queue.len() != before {
                changed.push(key.clone());
            }
            if queue.len() == 0 {
                state.queues.remove(&key);
            }
        }
        changed
    }

    /// A host answered a launch. Ignored unless that host was sent it.
    pub fn acknowledged(&self, host_id: &str, ack: LaunchAck) {
        let waiter = self.waiting().remove(&ack.lease_id);
        match waiter {
            Some((expected, sender)) if expected == host_id => {
                let _ = sender.send(ack);
            }
            Some(other) => {
                // Not this host's lease: put it back for its real host.
                self.waiting().insert(ack.lease_id, other);
            }
            None => {}
        }
    }

    /// A host's runner took a job. Its lease closes if the job already left
    /// the queue; otherwise it is held as claimed until the webhook says so.
    pub fn attempt_started(&self, host_id: &str, started: &AttemptStarted) {
        let mut state = self.state();
        let name = started.runner_name.to_ascii_lowercase();
        let taken = state.taken.remove(&name);
        if is_managed_runner_name(&name) && state.runners.len() < MAX_RUNNERS {
            let queue = started
                .lease_id
                .as_ref()
                .and_then(|lease| state.leases.get(lease))
                .filter(|lease| lease.host_id == host_id)
                .map(|lease| lease.key.clone());
            state.runners.insert(
                name,
                Runner {
                    host_id: host_id.to_string(),
                    queue,
                    lease_id: started.lease_id.clone(),
                    at: crate::clock::now(),
                },
            );
        }
        let lease_key = started
            .lease_id
            .as_deref()
            .and_then(|lease| state.leases.get(lease))
            .filter(|lease| lease.host_id == host_id)
            .map(|lease| lease.key.clone());
        if let Some(lease_id) = started.lease_id.as_deref()
            && lease_key.is_some()
        {
            let lease = state.leases.get(lease_id).cloned();
            state.note(EventKind::Claimed, lease_id, host_id, lease.as_ref());
        }
        // A webhook already said this runner took a job of `taken`.
        if let Some((taken, _, estimate)) = taken {
            state.job_known(
                host_id,
                &started.runner_name.to_ascii_lowercase(),
                started.lease_id.as_deref(),
                estimate,
            );
            match (started.lease_id.as_deref(), lease_key) {
                // Its own lease's job: that lease is done.
                (Some(lease_id), Some(key)) if key == taken => {
                    state.release_claimed(lease_id, crate::clock::now());
                }
                // Another queue's job, or a runner of no lease: the host's
                // oldest lease for that queue is not coming to anything. Its own
                // lease is claimed, as when the host says so first.
                (lease_id, _) => {
                    if let Some(lease) = lease_id.and_then(|id| state.leases.get_mut(id))
                        && lease.host_id == host_id
                    {
                        lease.state = LeaseState::Claimed(crate::clock::now());
                    }
                    state.close_oldest_accepted(&self.registry, host_id, &taken);
                }
            }
            return;
        }
        let Some(lease_id) = started.lease_id.as_deref() else {
            return;
        };
        let Some(key) = state
            .leases
            .get(lease_id)
            .filter(|lease| lease.host_id == host_id)
            .map(|lease| lease.key.clone())
        else {
            return;
        };
        let credited = state
            .credits
            .get_mut(&key)
            .and_then(VecDeque::pop_front)
            .is_some();
        if credited {
            state.release_claimed(lease_id, crate::clock::now());
        } else if let Some(lease) = state.leases.get_mut(lease_id) {
            lease.state = LeaseState::Claimed(crate::clock::now());
        }
    }

    /// A host's attempt ended. Closes its lease, if it still had one, and
    /// stops reserving what its job might have grown into: a job that ended
    /// uses nothing, and a queue of short jobs would otherwise hold the host's
    /// memory for minutes after they finished.
    pub fn attempt_finished(&self, host_id: &str, finished: &AttemptFinished) {
        if let Some(lease_id) = finished.lease_id.as_deref() {
            let state = self.state();
            let lease = state
                .leases
                .get(lease_id)
                .filter(|lease| lease.host_id == host_id)
                .cloned();
            if lease.is_some() || state.log.knows(lease_id) {
                let mut event = LoggedEvent::new(EventKind::Finished, lease_id, host_id);
                event.duration_secs = finished.duration_secs;
                event.peak_rss_bytes = finished
                    .usage
                    .map(|usage| usage.peak_rss_bytes)
                    .filter(|peak| *peak > 0);
                state.note_with(event, lease.as_ref());
            }
        }
        self.close(host_id, finished.lease_id.as_deref());
        let runner = finished.runner_name.to_ascii_lowercase();
        let mut state = self.state();
        // A late webhook for it must not read as a runner still at work.
        state.runners.remove(&runner);
        state.ramping.retain(|ramping| {
            ramping.host_id != host_id
                || (Some(ramping.lease_id.as_str()) != finished.lease_id.as_deref()
                    && ramping.lease_id != runner)
        });
    }

    /// Closes `lease_id` if `host_id` holds it.
    fn close(&self, host_id: &str, lease_id: Option<&str>) {
        let Some(lease_id) = lease_id else {
            return;
        };
        let mut state = self.state();
        if state
            .leases
            .get(lease_id)
            .is_some_and(|lease| lease.host_id == host_id)
        {
            state.leases.remove(lease_id);
        }
    }

    /// A host's heartbeat listed the launches it still holds open (`held`):
    /// every accepted lease of that host it does not list is closed, and the
    /// number closed returned. One it lists is alive, however long its runner
    /// takes to come up, so its lifetime starts over: the lifetime is what ends
    /// a lease when its host stops saying so. A lease still being offered, or
    /// whose runner took a job, is left alone: the host reports those another
    /// way.
    ///
    /// Sound because one connection is ordered: a lease is accepted here only
    /// after its `launch_ack`, so a heartbeat read after that was sent after
    /// it, when the host already held the launch.
    pub fn reconcile_leases(&self, host_id: &str, held: &[String]) -> usize {
        let held: HashSet<&str> = held.iter().map(String::as_str).collect();
        let renewed = crate::clock::now() + self.lease_ttl;
        let mut state = self.state();
        for (id, lease) in &mut state.leases {
            if lease.host_id == host_id
                && lease.state == LeaseState::Accepted
                && held.contains(id.as_str())
            {
                lease.expires = lease.expires.max(renewed);
            }
        }
        let stale: Vec<String> = state
            .leases
            .iter()
            .filter(|(id, lease)| {
                lease.host_id == host_id
                    && lease.state == LeaseState::Accepted
                    && !held.contains(id.as_str())
            })
            .map(|(id, _)| id.clone())
            .collect();
        for lease_id in &stale {
            let lease = state.leases.remove(lease_id);
            state.note(EventKind::Lost, lease_id, host_id, lease.as_ref());
            tracing::info!(%lease_id, %host_id, "a lease was closed: its host no longer holds it");
        }
        stale.len()
    }

    /// A host disconnected, or connected again (its new link starts with no
    /// launch, whatever an old half-open one held): its leases close, and a
    /// launch it was answering is refused at once.
    pub fn host_gone(&self, host_id: &str) {
        let mut state = self.state();
        // Its running jobs' memory stays: a runner outlives a broken link.
        let claimed: Vec<(String, Instant)> = state
            .leases
            .iter()
            .filter(|(_, lease)| lease.host_id == host_id)
            .filter_map(|(id, lease)| match lease.state {
                LeaseState::Claimed(at) => Some((id.clone(), at)),
                _ => None,
            })
            .collect();
        for (lease_id, at) in claimed {
            state.release_claimed(&lease_id, at);
        }
        let lost: Vec<(String, Lease)> = state
            .leases
            .iter()
            .filter(|(_, lease)| lease.host_id == host_id)
            .map(|(id, lease)| (id.clone(), lease.clone()))
            .collect();
        for (lease_id, lease) in &lost {
            state.leases.remove(lease_id);
            state.note(EventKind::Lost, lease_id, host_id, Some(lease));
        }
        drop(state);
        self.waiting().retain(|_, (host, _)| host != host_id);
    }

    // -- Placement -----------------------------------------------------------

    /// Expires leases and forgets stale jobs; returns every key with fewer
    /// leases than queued jobs.
    pub fn expire(&self, now: Instant) -> Vec<JobKey> {
        let mut state = self.state();
        let before = state.leases.len();
        let held: Vec<(String, Instant)> = state
            .leases
            .iter()
            .filter_map(|(id, lease)| match lease.state {
                LeaseState::Claimed(at) if now.saturating_duration_since(at) >= CLAIM_HOLD => {
                    Some((id.clone(), at))
                }
                _ => None,
            })
            .collect();
        for (id, at) in held {
            state.release_claimed(&id, at);
        }
        let expired: Vec<(String, Lease)> = state
            .leases
            .iter()
            .filter(|(_, lease)| lease.expires <= now)
            .map(|(id, lease)| (id.clone(), lease.clone()))
            .collect();
        for (lease_id, lease) in &expired {
            state.leases.remove(lease_id);
            // One whose runner took a job is not news: that job runs on.
            if !matches!(lease.state, LeaseState::Claimed(_)) {
                state.note(EventKind::Expired, lease_id, &lease.host_id, Some(lease));
            }
        }
        state
            .ramping
            .retain(|ramping| now.saturating_duration_since(ramping.claimed_at) < JOB_MEMORY);
        for credits in state.credits.values_mut() {
            credits.retain(|at| now.saturating_duration_since(*at) < CLAIM_HOLD);
        }
        state.credits.retain(|_, credits| !credits.is_empty());
        state
            .touched
            .retain(|_, at| now.saturating_duration_since(*at) < JOB_MEMORY);
        state
            .runners
            .retain(|_, runner| now.saturating_duration_since(runner.at) < RUNNER_MEMORY);
        state
            .taken
            .retain(|_, (_, at, _)| now.saturating_duration_since(*at) < RUNNER_MEMORY);
        let expired = before - state.leases.len();
        if expired > 0 {
            tracing::info!(expired, "placement leases expired");
        }
        for queue in state.queues.values_mut() {
            queue
                .jobs
                .retain(|_, (at, _)| now.saturating_duration_since(*at) < JOB_MEMORY);
        }
        state.queues.retain(|_, queue| queue.len() > 0);
        state.expire_memory_waits(now);
        let short: Vec<JobKey> = state
            .queues
            .iter()
            .filter(|(key, queue)| queue.len() > state.leases_for(key))
            .map(|(key, _)| key.clone())
            .collect();
        state.unplaced.retain(|key, _| short.contains(key));
        state.fit.retain(|key, _| short.contains(key));
        short
    }

    /// The decisions and launch events after `cursor`, for the dashboard.
    #[must_use]
    pub fn log_since(&self, cursor: u64) -> LogPage {
        self.log.since(cursor)
    }

    /// The queues short of runners and the open leases, for `stats`.
    #[must_use]
    pub fn snapshot(&self) -> (Vec<PendingQueue>, Vec<OpenLease>) {
        let now = crate::clock::now();
        let state = self.state();
        let mut open: HashMap<&JobKey, usize> = HashMap::new();
        for lease in state.leases.values() {
            *open.entry(&lease.key).or_default() += 1;
        }
        let leases_for = |key: &JobKey| open.get(key).copied().unwrap_or(0);
        let mut pending: Vec<(Option<Instant>, PendingQueue)> = state
            .queues
            .iter()
            .filter(|(key, queue)| queue.len() > leases_for(key))
            .map(|(key, queue)| {
                let oldest = queue.jobs.values().map(|(at, _)| *at).min();
                let reason = state.unplaced.get(key).map(|(reason, _)| *reason);
                (
                    oldest,
                    PendingQueue {
                        repository: key.repository.clone(),
                        labels: key.labels_csv(),
                        queued: u32::try_from(queue.len()).unwrap_or(u32::MAX),
                        leases: u32::try_from(leases_for(key)).unwrap_or(u32::MAX),
                        oldest_wait_secs: oldest
                            .map(|at| now.saturating_duration_since(at).as_secs()),
                        reason: reason.map(|reason| reason.as_str().to_string()),
                        refusal: reason
                            .and_then(Unplaced::refusal)
                            .map(|refusal| refusal.as_str().to_string()),
                    },
                )
            })
            .collect();
        // The longest waiting first; queues only the sweep counted last.
        pending.sort_by_key(|(oldest, _)| oldest.map_or((1, now), |at| (0, at)));
        let mut leases: Vec<(Instant, OpenLease)> = state
            .leases
            .iter()
            .map(|(id, lease)| {
                (
                    lease.sent,
                    OpenLease {
                        host_id: lease.host_id.clone(),
                        lease_id: id.clone(),
                        state: lease.state.as_str().to_string(),
                        age_secs: now.saturating_duration_since(lease.sent).as_secs(),
                        repository: lease.key.repository.clone(),
                    },
                )
            })
            .collect();
        leases.sort_by(|(a_at, a), (b_at, b)| a.host_id.cmp(&b.host_id).then(a_at.cmp(b_at)));
        (
            pending
                .into_iter()
                .take(REPORT_PENDING)
                .map(|(_, queue)| queue)
                .collect(),
            leases
                .into_iter()
                .take(REPORT_LEASES)
                .map(|(_, lease)| lease)
                .collect(),
        )
    }

    /// Expires leases, then places every job still short of one.
    pub async fn retry_all(&self) {
        for key in self.expire(crate::clock::now()) {
            self.rebalance(&key).await;
        }
    }

    /// [`Self::rebalance`] after `delay`, off the caller's task.
    pub fn spawn_rebalance(self: &Arc<Self>, key: JobKey, delay: Duration) {
        let placement = Arc::clone(self);
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            placement.rebalance(&key).await;
        });
    }

    /// [`Self::retry_all`], off the caller's task: a slot was freed somewhere.
    pub fn spawn_retry_all(self: &Arc<Self>) {
        let placement = Arc::clone(self);
        tokio::spawn(async move { placement.retry_all().await });
    }

    /// Expires and retries every `tick` ([`TICK`] in service), forever.
    pub async fn run(self: Arc<Self>, tick: Duration) {
        let mut ticks = tokio::time::interval(tick);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticks.tick().await;
            self.retry_all().await;
        }
    }

    /// Brings `key`'s leases to its queued count: places one launch per
    /// missing lease, host by host, and cancels the newest surplus leases.
    pub async fn rebalance(&self, key: &JobKey) -> Rebalanced {
        let mut report = Rebalanced::default();
        // Each host tried, whether it may yet take the queue's job, and why
        // it did not (its refusal, or `unanswered`).
        let mut tried: HashMap<String, (bool, &'static str)> = HashMap::new();
        let mut last_failure = None;
        loop {
            let mut weighed = None;
            let offered = self.offer(key, &tried, last_failure, &mut report, &mut weighed);
            if let (Some(stats), Some(weighed)) = (&self.stats, weighed) {
                stats.decided(&weighed.decision);
            }
            let Some((lease_id, host_id, launch)) = offered else {
                return report;
            };
            let (sender, receiver) = oneshot::channel();
            self.waiting()
                .insert(lease_id.clone(), (host_id.clone(), sender));
            // The host reconnected since the offer (its leases were dropped):
            // the launch is not sent to its new link untracked.
            if !self.state().leases.contains_key(&lease_id) {
                self.waiting().remove(&lease_id);
                tried.insert(host_id, (false, Unplaced::Unanswered.as_str()));
                continue;
            }
            // `Ok(Err)`: undeliverable, or the host went away meanwhile.
            let answer = if self.registry.send(&host_id, ServerMessage::Launch(launch)) {
                tokio::time::timeout(self.ack_timeout, receiver)
                    .await
                    .map(|answer| answer.map_err(|_| ()))
            } else {
                Ok(Err(()))
            };
            self.waiting().remove(&lease_id);
            let mut still_able = false;
            let mut event = LoggedEvent::new(EventKind::Unanswered, &lease_id, &host_id);
            match answer {
                Ok(Ok(ack)) if ack.accepted => {
                    {
                        let mut state = self.state();
                        // Gone meanwhile (its host went away): that was recorded.
                        if let Some(lease) = state.leases.get_mut(&lease_id) {
                            lease.state = LeaseState::Accepted;
                            let lease = lease.clone();
                            state.note(EventKind::Accepted, &lease_id, &host_id, Some(&lease));
                            state.memory_waits.remove(key);
                        }
                    }
                    report.accepted += 1;
                    if let Some(stats) = &self.stats {
                        stats.count_launch();
                    }
                    tracing::info!(%lease_id, %host_id, "a host accepted a launch");
                    continue;
                }
                Ok(Ok(ack)) => {
                    tracing::info!(
                        %lease_id,
                        %host_id,
                        reason = ack.reason.map_or("unspecified", |reason| reason.as_str()),
                        "a host refused a launch; trying the next"
                    );
                    // Its slots are taken: a job too big for the rest waits for it.
                    // So is one whose memory is spoken for by running jobs.
                    still_able = matches!(
                        ack.reason,
                        Some(
                            RefusalReason::MaxCapacity
                                | RefusalReason::HostCapacity
                                | RefusalReason::Memory
                        )
                    );
                    let reason = ack.reason.unwrap_or(RefusalReason::Other);
                    last_failure = Some(Unplaced::Refused(reason));
                    event.kind = EventKind::Refused;
                    event.reason = Some(reason.as_str().to_string());
                }
                Ok(Err(_)) => {
                    tracing::info!(%lease_id, %host_id, "a launch could not be delivered; trying the next host");
                    last_failure = Some(Unplaced::Unanswered);
                }
                Err(_) => {
                    last_failure = Some(Unplaced::Unanswered);
                    tracing::warn!(%lease_id, %host_id, "a host did not answer a launch in time; trying the next");
                    // It may still accept late: tell it not to.
                    self.registry.send(
                        &host_id,
                        ServerMessage::CancelLaunch(CancelLaunch {
                            lease_id: lease_id.clone(),
                        }),
                    );
                }
            }
            let why = match last_failure {
                Some(Unplaced::Refused(reason)) => reason.as_str(),
                _ => Unplaced::Unanswered.as_str(),
            };
            {
                let mut state = self.state();
                // Gone meanwhile (its host went away): that was recorded.
                if let Some(lease) = state.leases.remove(&lease_id) {
                    state.note_with(event, Some(&lease));
                }
            }
            report.refused += 1;
            tried.insert(host_id, (still_able, why));
        }
    }

    /// Under the lock: cancels surplus leases, then picks the next host and
    /// records an offered lease for it, so a concurrent rebalance counts it.
    /// The decision is recorded in the [`PlacementLog`], and handed back in
    /// `weighed` when it was weighed by the statistics.
    fn offer(
        &self,
        key: &JobKey,
        tried: &HashMap<String, (bool, &'static str)>,
        last_failure: Option<Unplaced>,
        report: &mut Rebalanced,
        weighed: &mut Option<Weighed>,
    ) -> Option<(String, String, Launch)> {
        let required: Vec<Label> = key.labels.iter().cloned().collect();
        // Read before the placement lock: the registry has its own.
        let candidates = self.registry.launch_candidates(&key.repository, &required);
        let connected = self.registry.readiness();
        let mut state = self.state();
        state.forget_ended(&candidates);
        let queued = state.queues.get(key).map_or(0, Queue::len);
        let open = state.leases_for(key);
        if open > queued {
            self.cancel_surplus(&mut state, key, open - queued, report);
            return None;
        }
        if open == queued {
            state.unplaced.remove(key);
            state.fit.remove(key);
            return None;
        }
        let held = state.held_from(key, crate::clock::now());
        let untried = |candidate: &Candidate| !tried.contains_key(&candidate.host_id);
        let free = |candidate: &Candidate| {
            candidate.heartbeat.free_slots
                > state.unreported_on(&candidate.host_id, candidate.heartbeat_at)
        };
        let open_to = |c: &Candidate| untried(c) && fit(c) && free(c) && !held.contains(&c.host_id);
        let able = |c: &Candidate| tried.get(&c.host_id).is_none_or(|(able, _)| *able);
        // The host to hold if this queue goes on waiting for memory: the biggest,
        // the same one each time.
        let need = self.memory_need(&state, key);
        let to_hold = candidates
            .iter()
            .filter(|c| fit(c) && able(c) && c.ram_bytes.is_none_or(|ram| ram >= need))
            .max_by_key(|c| (c.ram_bytes, std::cmp::Reverse(&c.host_id)))
            .map(|c| c.host_id.clone());
        // Every connected host not eligible, and why: for the dashboard.
        let filtered: Vec<Filtered> = connected
            .iter()
            .filter(|(id, _)| !candidates.iter().any(|c| &c.host_id == id))
            .map(|(id, ready)| {
                let reason = if *ready {
                    FilterReason::NoCandidate
                } else {
                    FilterReason::NotReady
                };
                Filtered::new(id, reason)
            })
            .chain(candidates.iter().filter_map(|c| {
                if let Some((_, why)) = tried.get(&c.host_id) {
                    Some(Filtered::new(&c.host_id, FilterReason::Tried).detail(why))
                } else if !fit(c) {
                    let detail = if c.heartbeat.unfit {
                        "unfit"
                    } else {
                        "draining"
                    };
                    Some(Filtered::new(&c.host_id, FilterReason::UnfitOrDraining).detail(detail))
                } else if !free(c) {
                    Some(Filtered {
                        busy_slots: Some(c.heartbeat.busy_slots),
                        free_slots: Some(c.heartbeat.free_slots),
                        ..Filtered::new(&c.host_id, FilterReason::NoFreeSlot)
                    })
                } else if held.contains(&c.host_id) {
                    Some(Filtered::new(&c.host_id, FilterReason::MemoryHeld))
                } else {
                    None
                }
            }))
            .collect();
        // When nothing is left, the first filter that emptied the field says
        // why; a host tried this round says it best.
        if !candidates.iter().any(open_to) {
            let reason = if !tried.is_empty() {
                last_failure.unwrap_or(Unplaced::Unanswered)
            } else if candidates.is_empty() {
                Unplaced::NoCandidate
            } else if !candidates.iter().any(fit) {
                Unplaced::UnfitOrDraining
            } else if !candidates.iter().any(|c| fit(c) && free(c)) {
                Unplaced::NoFreeSlot
            } else {
                Unplaced::MemoryHeld
            };
            // Any host's, not only the last one's: another may have refused since.
            let short_of_memory = reason == Unplaced::MemoryHeld
                || tried
                    .values()
                    .any(|(_, why)| *why == RefusalReason::Memory.as_str());
            state.note_memory_wait(key, short_of_memory, to_hold);
            state.note_unplaced(key, reason);
            let decision = LoggedDecision {
                filtered,
                reason: Some(reason.as_str().to_string()),
                refusal: reason.refusal().map(|refusal| refusal.as_str().to_string()),
                ..state.decision_base(key)
            };
            state.log.decided(decision, crate::clock::now());
            return None;
        }
        // The hosts this queue waits for: their slots are taken, or they are held for
        // another. Not one that cannot
        // take it, for as long as that lasts: the job goes elsewhere.
        let fleet_ram = candidates
            .iter()
            .filter(|c| fit(c) && able(c) && !open_to(c))
            .map(|c| c.ram_bytes.unwrap_or(u64::MAX))
            .max();
        let eligible: Vec<Candidate> = candidates.into_iter().filter(|c| open_to(c)).collect();
        let mut logged = LoggedDecision {
            filtered,
            ..state.decision_base(key)
        };
        let chosen = match &self.stats {
            Some(stats) => {
                let mut fit = None;
                let chosen =
                    Self::weigh(stats, &state, key, eligible, fleet_ram, weighed, &mut fit);
                match fit {
                    Some(fit) => state.fit.insert(key.clone(), fit),
                    None => state.fit.remove(key),
                };
                if let Some(weighed) = weighed.as_ref() {
                    logged.estimate_bytes = weighed.decision.estimate_bytes;
                    logged
                        .estimate_source
                        .clone_from(&weighed.decision.estimate_source);
                    logged.method.clone_from(&weighed.decision.method);
                    logged.heavier_bytes = weighed.heavier;
                    logged.most_idle_millicores = weighed.most_idle;
                    logged.scores.clone_from(&weighed.scores);
                }
                chosen
            }
            None => {
                let ranked = rank(eligible, Guards::default());
                logged.method = "stage3".to_string();
                logged.estimate_source = "default".to_string();
                logged.scores = ranked
                    .iter()
                    .map(|candidate| {
                        let load = load(candidate, Guards::default());
                        LoggedScore {
                            score: HostScore {
                                host_id: candidate.host_id.clone(),
                                fits: true,
                                cpu_load_percent: load.cpu_load_percent,
                                disk_free_bytes: load.disk_free,
                                last_resort: load.last_resort.as_str().map(str::to_string),
                                ..HostScore::default()
                            },
                            ..context(candidate, &state, load)
                        }
                    })
                    .collect();
                ranked.into_iter().next().map(|chosen| (chosen, 0))
            }
        };
        let Some((chosen, estimate)) = chosen else {
            state.note_memory_wait(key, true, to_hold);
            state.note_unplaced(key, Unplaced::NoMemoryFit);
            logged.reason = Some(Unplaced::NoMemoryFit.as_str().to_string());
            state.log.decided(logged, crate::clock::now());
            return None;
        };
        logged.chosen = Some(chosen.host_id.clone());
        let lease_id = uuid::Uuid::new_v4().simple().to_string();
        let now = crate::clock::now();
        state.log.offering(logged, &lease_id, &chosen.host_id, now);
        let ttl = self.lease_ttl;
        let lease = Lease {
            key: key.clone(),
            host_id: chosen.host_id.clone(),
            state: LeaseState::Offered,
            sent: now,
            expires: now + ttl + self.ack_timeout,
            estimate,
        };
        state.leases.insert(lease_id.clone(), lease);
        let job_key = state
            .queues
            .get(key)
            .and_then(|queue| queue.jobs.keys().next())
            .map_or_else(
                || key.repository.clone(),
                |job| format!("{}#{job}", key.repository),
            );
        let ttl_secs = u32::try_from(ttl.as_secs()).unwrap_or(u32::MAX);
        let launch = Launch {
            target: chosen.target,
            profile: chosen.profile,
            job_key,
            lease_id: lease_id.clone(),
            expires_at: chrono::Utc::now().timestamp() + i64::from(ttl_secs),
            ttl_secs,
            exclusions: key
                .labels
                .iter()
                .filter(|label| excluded_label(label).is_some())
                .map(ToString::to_string)
                .collect(),
        };
        Some((lease_id, chosen.host_id, launch))
    }

    /// The memory a host must have in all to be worth holding for `key`: its
    /// heaviest measured job, else its estimate, and the margin. 0 without
    /// statistics: any host may do.
    fn memory_need(&self, state: &State, key: &JobKey) -> u64 {
        self.stats.as_ref().map_or(0, |stats| {
            let config = stats.config();
            let (job_keys, unnamed) = state.job_keys(key);
            let demand = stats.with_aggregates(|aggregates| {
                aggregates.demand(&key.repository, &job_keys, unnamed, config.default_job_ram)
            });
            demand
                .measured_job
                .unwrap_or(demand.estimate)
                .saturating_add(config.ram_margin)
        })
    }

    /// Stage 4: the queue's demand, every candidate's score, the decision
    /// logged and handed back in `weighed` (recorded once the placement
    /// lock is released); the best candidate that fits and the estimate its
    /// lease reserves, or `None` when none fits.
    fn weigh(
        stats: &Statistics,
        state: &State,
        key: &JobKey,
        eligible: Vec<Candidate>,
        fleet_ram: Option<u64>,
        weighed: &mut Option<Weighed>,
        figures: &mut Option<FitFigures>,
    ) -> Option<(Candidate, u64)> {
        if eligible.is_empty() {
            return None;
        }
        stats.with_aggregates(|aggregates| {
            let config = stats.config();
            let demand_of = |key: &JobKey, aggregates: &Aggregates| -> Demand {
                let (job_keys, unnamed) = state.job_keys(key);
                aggregates.demand(&key.repository, &job_keys, unnamed, config.default_job_ram)
            };
            let demand = Demand {
                fleet_ram,
                ..demand_of(key, aggregates)
            };
            // The heaviest measured demand of every other queue still short of
            // runners: a host only it fits is spared for it.
            let heavier = state
                .queues
                .iter()
                .filter(|(other, queue)| *other != key && queue.len() > state.leases_for(other))
                .map(|(other, _)| demand_of(other, aggregates))
                .filter(|other| other.source != crate::stats::EstimateSource::Default)
                .map(|other| other.estimate)
                .max();
            let contenders: Vec<Contender> = eligible
                .iter()
                .map(|candidate| Contender {
                    host_id: candidate.host_id.clone(),
                    warm: candidate.warm,
                    free_ram: candidate.heartbeat.free_ram_bytes,
                    total_ram: candidate.ram_bytes,
                    busy_slots: candidate.heartbeat.busy_slots,
                    reserved: state.reserved_on(&candidate.host_id),
                    committed: state.committed_on(&candidate.host_id),
                    load: load(candidate, config.guards),
                })
                .collect();
            let scored = score(&contenders, &demand, heavier, config, aggregates);
            *figures = roomiest(&contenders, &demand, config);
            let fit = figures.as_ref();
            let best = scored.first().filter(|(_, best)| best.fits);
            let chosen = best.map(|(contender, _)| contender.host_id.clone());
            let chosen_load = best.map(|(contender, _)| contender.load);
            let method = if demand.measured {
                "weighted"
            } else {
                "stage3"
            };
            tracing::info!(
                host_id = chosen.as_deref().unwrap_or("none"),
                estimate_bytes = demand.estimate,
                estimate = demand.source.as_str(),
                method,
                candidates = scored.len(),
                fitting = scored.iter().filter(|(_, score)| score.fits).count(),
                jobs_named = state.job_keys(key).0.len(),
                jobs_measured = state
                    .job_keys(key)
                    .0
                    .iter()
                    .filter(|job| {
                        aggregates
                            .job(job)
                            .is_some_and(|figures| figures.p90_peak_rss_bytes.is_some())
                    })
                    .count(),
                jobs_unnamed = state.unnamed_jobs(key),
                roomiest_host_id = fit.map(|fit| fit.host_id.as_str()),
                free_ram_bytes = fit.and_then(|fit| fit.free_ram),
                total_ram_bytes = fit.and_then(|fit| fit.total_ram),
                reserved_bytes = fit.map(|fit| fit.reserved),
                committed_bytes = fit.map(|fit| fit.committed),
                ram_margin_bytes = config.ram_margin,
                required_bytes = fit.and_then(|fit| fit.required),
                chosen_cores = chosen_load.map(|load| load.cores),
                chosen_cpu_load_percent = chosen_load.and_then(|load| load.cpu_load_percent),
                chosen_disk_free_bytes = chosen_load.and_then(|load| load.disk_free),
                chosen_last_resort = chosen_load.and_then(|load| load.last_resort.as_str()),
                last_resorts = scored
                    .iter()
                    .filter(|(contender, _)| contender.load.last_resort != LastResort::No)
                    .count(),
                cpu_busy_percent = config.guards.cpu_busy_percent,
                min_disk_free_bytes = config.guards.min_disk_free,
                "a pool queue was weighed"
            );
            for (contender, host) in &scored {
                tracing::debug!(
                    host_id = %host.host_id,
                    free_ram_bytes = contender.free_ram,
                    total_ram_bytes = contender.total_ram,
                    reserved_bytes = contender.reserved,
                    cores = contender.load.cores,
                    cpu_load_percent = contender.load.cpu_load_percent,
                    disk_free_bytes = contender.load.disk_free,
                    last_resort = contender.load.last_resort.as_str(),
                    fits = host.fits,
                    cache = host.cache,
                    headroom = host.headroom,
                    speed = host.speed,
                    cpu = host.cpu,
                    bigfit = host.bigfit,
                    total = host.total,
                    "placement score"
                );
            }
            let scores = scored
                .iter()
                .map(|(contender, score)| {
                    let free_slots = eligible
                        .iter()
                        .find(|candidate| candidate.host_id == contender.host_id)
                        .map_or(0, |candidate| candidate.heartbeat.free_slots);
                    LoggedScore {
                        score: score.clone(),
                        warm: contender.warm,
                        ram_bytes: contender.total_ram,
                        free_ram_bytes: contender.free_ram,
                        reserved_bytes: contender.reserved,
                        available_bytes: contender.available(),
                        busy_slots: contender.busy_slots,
                        free_slots,
                        cores: contender.load.cores,
                        idle_millicores: contender.load.idle_millicores(),
                    }
                })
                .collect();
            *weighed = Some(Weighed {
                decision: PlacementDecision {
                    at: chrono::Utc::now().timestamp(),
                    repository: key.repository.clone(),
                    labels: key.labels_csv(),
                    estimate_bytes: demand.estimate,
                    estimate_source: demand.source.as_str().to_string(),
                    method: method.to_string(),
                    chosen: chosen.clone(),
                    scores: scored.iter().map(|(_, score)| score.clone()).collect(),
                },
                scores,
                heavier,
                most_idle: scored
                    .iter()
                    .map(|(contender, _)| contender.load.idle_millicores())
                    .max()
                    .unwrap_or(0),
            });
            let chosen = chosen?;
            eligible
                .into_iter()
                .find(|candidate| candidate.host_id == chosen)
                .map(|candidate| (candidate, state.lease_estimate(key, aggregates, config)))
        })
    }

    fn cancel_surplus(
        &self,
        state: &mut State,
        key: &JobKey,
        surplus: usize,
        report: &mut Rebalanced,
    ) {
        // Newest first: the oldest lease's runner is the likeliest to be about
        // to take a job. An offered lease is left to its pending answer.
        let mut accepted: Vec<(String, Instant)> = state
            .leases
            .iter()
            .filter(|(_, lease)| &lease.key == key && lease.state == LeaseState::Accepted)
            .map(|(id, lease)| (id.clone(), lease.sent))
            .collect();
        accepted.sort_by_key(|(_, at)| std::cmp::Reverse(*at));
        for (lease_id, _) in accepted.into_iter().take(surplus) {
            if state.cancel_lease(&self.registry, &lease_id) {
                report.cancelled += 1;
                tracing::info!(%lease_id, "a launch was cancelled: its job is no longer queued");
            }
        }
    }
}

/// A decision the statistics weighed: what `stats` keeps, and what the
/// [`PlacementLog`] shows besides.
#[derive(Debug)]
struct Weighed {
    decision: PlacementDecision,
    scores: Vec<LoggedScore>,
    heavier: Option<u64>,
    most_idle: u64,
}

/// What a stage-3 decision shows of `candidate`.
fn context(candidate: &Candidate, state: &State, load: Load) -> LoggedScore {
    LoggedScore {
        warm: candidate.warm,
        ram_bytes: candidate.ram_bytes,
        free_ram_bytes: candidate.heartbeat.free_ram_bytes,
        reserved_bytes: state.reserved_on(&candidate.host_id),
        busy_slots: candidate.heartbeat.busy_slots,
        free_slots: candidate.heartbeat.free_slots,
        cores: candidate.cores,
        idle_millicores: load.idle_millicores(),
        ..LoggedScore::default()
    }
}

/// Whether `candidate` may be given launches at all.
fn fit(candidate: &Candidate) -> bool {
    !candidate.heartbeat.unfit && !candidate.heartbeat.draining
}

/// `candidate`'s CPU and disk, and whether they make it a last resort.
fn load(candidate: &Candidate, guards: Guards) -> Load {
    let cpu_load_percent = candidate.heartbeat.cpu_load_percent;
    Load {
        cores: candidate.cores,
        cpu_load_percent,
        disk_free: candidate.disk_free_bytes,
        last_resort: guards.last_resort(cpu_load_percent, candidate.disk_free_bytes),
    }
}

/// Best first: not a last resort, then a warm workspace, then the most free
/// RAM, then the fewest busy slots, then the host id so the order is stable.
fn rank(candidates: Vec<Candidate>, guards: Guards) -> Vec<Candidate> {
    let mut ranked: Vec<(LastResort, Candidate)> = candidates
        .into_iter()
        .map(|candidate| (load(&candidate, guards).last_resort, candidate))
        .collect();
    ranked.sort_by(|(a_resort, a), (b_resort, b)| {
        a_resort
            .cmp(b_resort)
            .then_with(|| b.warm.cmp(&a.warm))
            .then_with(|| {
                b.heartbeat
                    .free_ram_bytes
                    .unwrap_or(0)
                    .cmp(&a.heartbeat.free_ram_bytes.unwrap_or(0))
            })
            .then_with(|| a.heartbeat.busy_slots.cmp(&b.heartbeat.busy_slots))
            .then_with(|| a.host_id.cmp(&b.host_id))
    });
    ranked.into_iter().map(|(_, candidate)| candidate).collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use runner_manager_domain::coordinator_protocol::{
        Heartbeat, Hello, LAUNCH_VERSION, Profile, RefusalReason, Target, TargetRef, TargetScope,
    };
    use tokio::sync::mpsc;

    use super::*;
    use crate::registry::{Coverage, Outbound};
    use crate::webhook::required_labels;

    const POOL: &[&str] = &["rm-pool-linux"];

    fn required(labels: &[&str]) -> Vec<Label> {
        required_labels(&labels.iter().map(ToString::to_string).collect::<Vec<_>>())
            .expect("resolvable")
    }

    fn covering() -> Coverage {
        Coverage {
            interval: Some(Duration::from_secs(120)),
            repositories: BTreeSet::from(["octo/app".to_string()]),
            accounts: BTreeSet::new(),
        }
    }

    /// How a fake host answers a launch.
    #[derive(Clone, Copy)]
    enum Answer {
        Accept,
        Refuse,
        /// Refuse for a reason other than its slots.
        Disabled,
        /// Refuse: its memory is spoken for by running jobs (0.4.53).
        Memory,
        Silent,
    }

    struct FakeHost {
        rx: mpsc::Receiver<Outbound>,
    }

    /// Connects `id` at `version` with a pool profile (or not), `free` free
    /// slots and `ram` free RAM.
    fn connect(
        registry: &Registry,
        id: &str,
        version: u32,
        labels: &[&str],
        free: u32,
        ram: u64,
    ) -> FakeHost {
        connect_sized(registry, id, version, labels, free, ram, None)
    }

    /// [`connect`], saying how much memory the host has in all.
    fn connect_sized(
        registry: &Registry,
        id: &str,
        version: u32,
        labels: &[&str],
        free: u32,
        ram: u64,
        total: Option<u64>,
    ) -> FakeHost {
        connect_hello(registry, id, version, labels, (free, ram, total), false)
    }

    /// [`connect`] for a host that leaves the jobs its pool profile covers
    /// without a pool label to placement (`plain_placement`).
    fn connect_plain(registry: &Registry, id: &str, labels: &[&str], ram: u64) -> FakeHost {
        connect_hello(registry, id, LAUNCH_VERSION, labels, (2, ram, None), true)
    }

    fn connect_hello(
        registry: &Registry,
        id: &str,
        version: u32,
        labels: &[&str],
        (free, ram, total): (u32, u64, Option<u64>),
        plain_placement: bool,
    ) -> FakeHost {
        let (tx, rx) = mpsc::channel(64);
        let connection = registry.register(id, version, tx);
        registry.set_hello(
            id,
            connection,
            Hello {
                protocol_version: version,
                host_id: id.into(),
                os: "linux".into(),
                arch: "x64".into(),
                cores: 8,
                ram_bytes: total,
                disk_free_bytes: None,
                targets: vec![Target {
                    scope: TargetScope::Repo,
                    name: "octo/app".into(),
                    profiles: vec![Profile {
                        name: "pool".into(),
                        labels: labels.iter().map(ToString::to_string).collect(),
                        enabled: true,
                        warm: false,
                    }],
                }],
                remote_changes: false,
                label_exclusions: true,
                plain_placement,
            },
        );
        registry.set_heartbeat(
            id,
            connection,
            Heartbeat {
                free_slots: free,
                busy_slots: 0,
                free_ram_bytes: Some(ram),
                ..Heartbeat::default()
            },
        );
        FakeHost { rx }
    }

    /// Answers every launch `host` receives, forever; returns what it saw.
    fn answer(
        placement: &Arc<Placement>,
        id: &'static str,
        mut host: FakeHost,
        how: Answer,
    ) -> tokio::task::JoinHandle<Vec<ServerMessage>> {
        let placement = Arc::clone(placement);
        tokio::spawn(async move {
            let mut seen = Vec::new();
            while let Ok(Some(Outbound::Send(message))) =
                tokio::time::timeout(Duration::from_millis(400), host.rx.recv()).await
            {
                if let ServerMessage::Launch(launch) = &message {
                    match how {
                        Answer::Accept => {
                            placement.acknowledged(id, LaunchAck::accepted(&launch.lease_id));
                        }
                        Answer::Refuse => placement.acknowledged(
                            id,
                            LaunchAck::refused(&launch.lease_id, RefusalReason::HostCapacity),
                        ),
                        Answer::Disabled => placement.acknowledged(
                            id,
                            LaunchAck::refused(&launch.lease_id, RefusalReason::Disabled),
                        ),
                        Answer::Memory => placement.acknowledged(
                            id,
                            LaunchAck::refused(&launch.lease_id, RefusalReason::Memory),
                        ),
                        Answer::Silent => {}
                    }
                }
                seen.push(message);
            }
            seen
        })
    }

    fn launches(seen: &[ServerMessage]) -> usize {
        seen.iter()
            .filter(|message| matches!(message, ServerMessage::Launch(_)))
            .count()
    }

    fn setup() -> (Arc<Registry>, Arc<Placement>) {
        setup_with_ttl(Duration::from_secs(300))
    }

    fn setup_with_ttl(lease_ttl: Duration) -> (Arc<Registry>, Arc<Placement>) {
        let registry = Arc::new(Registry::default());
        registry.set_coverage(covering());
        let placement = Arc::new(Placement::with_timings(
            Arc::clone(&registry),
            Duration::from_millis(150),
            lease_ttl,
        ));
        (registry, placement)
    }

    #[tokio::test]
    async fn exactly_one_of_several_eligible_hosts_is_sent_a_launch() {
        let (registry, placement) = setup();
        let a = connect(&registry, "a", LAUNCH_VERSION, POOL, 2, 8 << 30);
        let b = connect(&registry, "b", LAUNCH_VERSION, POOL, 2, 64 << 30);
        let c = connect(&registry, "c", LAUNCH_VERSION, POOL, 2, 16 << 30);
        let hosts = [
            answer(&placement, "a", a, Answer::Accept),
            answer(&placement, "b", b, Answer::Accept),
            answer(&placement, "c", c, Answer::Accept),
        ];

        // The webhook's wake skips every host in launch mode.
        assert_eq!(
            registry.wake_for_job("octo/app", &["rm-pool-linux".into()], "d"),
            0
        );
        let key = placement
            .queued("Octo/App", &required(POOL), 7)
            .expect("a pool job");
        let report = placement.rebalance(&key).await;
        assert_eq!(
            report,
            Rebalanced {
                accepted: 1,
                ..Rebalanced::default()
            }
        );
        assert_eq!(placement.counts(&key), (1, 1));
        // Placed again: nothing more to do.
        assert_eq!(placement.rebalance(&key).await, Rebalanced::default());

        let mut seen = Vec::new();
        for host in hosts {
            seen.push(launches(&host.await.expect("host")));
        }
        assert_eq!(seen, vec![0, 1, 0], "the host with the most free RAM, once");
    }

    /// The dashboard's log holds each decision with every connected host's
    /// reason for being passed over, and every launch's fate.
    #[tokio::test]
    async fn the_log_records_each_host_s_reason_and_each_launch_event() {
        use crate::placement_log::FilterReason;
        let (registry, placement) = setup();
        let refuser = connect(&registry, "refuser", LAUNCH_VERSION, POOL, 2, 64 << 30);
        let ok = connect(&registry, "ok", LAUNCH_VERSION, POOL, 2, 8 << 30);
        let _full = connect(&registry, "full", LAUNCH_VERSION, POOL, 0, 32 << 30);
        let _drain = connect(&registry, "drain", LAUNCH_VERSION, POOL, 2, 32 << 30);
        let _other = connect(
            &registry,
            "other",
            LAUNCH_VERSION,
            &["rm-pool-mac"],
            2,
            32 << 30,
        );
        let (connection, _) = registry.link("drain").expect("connected");
        registry.set_heartbeat(
            "drain",
            connection,
            Heartbeat {
                free_slots: 2,
                draining: true,
                free_ram_bytes: Some(32 << 30),
                ..Heartbeat::default()
            },
        );
        let hosts = [
            answer(&placement, "refuser", refuser, Answer::Refuse),
            answer(&placement, "ok", ok, Answer::Accept),
        ];
        let key = placement
            .queued("octo/app", &required(POOL), 7)
            .expect("a pool job");
        assert_eq!(placement.rebalance(&key).await.accepted, 1);

        let page = placement.log_since(0);
        let reasons = |decision: &LoggedDecision| {
            let mut reasons: Vec<(String, FilterReason, Option<String>)> = decision
                .filtered
                .iter()
                .map(|f| (f.host_id.clone(), f.reason, f.detail.clone()))
                .collect();
            reasons.sort_by(|a, b| a.0.cmp(&b.0));
            reasons
        };
        let [first, second] = page.decisions.as_slice() else {
            panic!("two decisions: {:?}", page.decisions);
        };
        assert_eq!(first.chosen.as_deref(), Some("refuser"));
        assert_eq!(first.job_id, Some(7));
        assert_eq!(
            reasons(first),
            [
                (
                    "drain".into(),
                    FilterReason::UnfitOrDraining,
                    Some("draining".into())
                ),
                ("full".into(), FilterReason::NoFreeSlot, None),
                ("other".into(), FilterReason::NoCandidate, None),
            ]
        );
        assert_eq!(
            first
                .scores
                .iter()
                .map(|s| s.score.host_id.as_str())
                .collect::<Vec<_>>(),
            ["refuser", "ok"]
        );
        assert_eq!(second.chosen.as_deref(), Some("ok"));
        assert!(reasons(second).contains(&(
            "refuser".into(),
            FilterReason::Tried,
            Some("host_capacity".into())
        )));
        let events: Vec<(EventKind, &str, Option<u64>, Option<&str>)> = page
            .events
            .iter()
            .map(|e| (e.kind, e.host_id.as_str(), e.decision, e.reason.as_deref()))
            .collect();
        assert_eq!(
            events,
            [
                (EventKind::Offered, "refuser", Some(first.id), None),
                (
                    EventKind::Refused,
                    "refuser",
                    Some(first.id),
                    Some("host_capacity")
                ),
                (EventKind::Offered, "ok", Some(second.id), None),
                (EventKind::Accepted, "ok", Some(second.id), None),
            ]
        );

        let lease = page.events[3].lease_id.clone();
        placement.attempt_started("ok", &started_by("rm-ok-1", Some(&lease)));
        placement.attempt_finished(
            "ok",
            &AttemptFinished {
                lease_id: Some(lease.clone()),
                runner_name: "rm-ok-1".into(),
                outcome:
                    runner_manager_domain::coordinator_protocol::AttemptOutcomeKind::CompletedJob,
                duration_secs: Some(42),
                usage: None,
            },
        );
        let later = placement.log_since(page.cursor);
        let tail: Vec<(EventKind, Option<u64>, Option<u64>)> = later
            .events
            .iter()
            .map(|e| (e.kind, e.decision, e.duration_secs))
            .collect();
        assert_eq!(
            tail,
            [
                (EventKind::Claimed, Some(second.id), None),
                (EventKind::Finished, Some(second.id), Some(42)),
            ]
        );
        assert!(later.decisions.is_empty());
        assert_eq!(later.counters.offered, 2);
        assert_eq!(later.counters.finished, 1);
        for host in hosts {
            host.await.expect("host");
        }
    }

    /// A launch closed with no answer from its runner says so, and a host
    /// not ready to be a candidate is told apart from one that serves none.
    #[tokio::test]
    async fn a_lost_lease_and_a_host_not_ready_are_logged() {
        use crate::placement_log::FilterReason;
        let (registry, placement) = setup();
        let host = connect(&registry, "a", LAUNCH_VERSION, POOL, 2, 8 << 30);
        let host = answer(&placement, "a", host, Answer::Accept);
        let (tx, _rx) = mpsc::channel(4);
        registry.register("bare", LAUNCH_VERSION, tx);
        let key = placement
            .queued("octo/app", &required(POOL), 7)
            .expect("a pool job");
        assert_eq!(placement.rebalance(&key).await.accepted, 1);
        placement.host_gone("a");
        let page = placement.log_since(0);
        let kinds: Vec<EventKind> = page.events.iter().map(|e| e.kind).collect();
        assert_eq!(
            kinds,
            [EventKind::Offered, EventKind::Accepted, EventKind::Lost]
        );
        assert!(
            page.events
                .iter()
                .all(|e| e.decision == Some(page.decisions[0].id))
        );
        assert!(
            page.decisions[0]
                .filtered
                .iter()
                .any(|f| f.host_id == "bare" && f.reason == FilterReason::NotReady)
        );
        host.await.expect("host");
    }

    /// A queue nothing can take is logged with each host's reason, once.
    #[tokio::test]
    async fn an_unplaced_queue_is_logged_with_its_reason_once() {
        use crate::placement_log::FilterReason;
        let (registry, placement) = setup();
        let _full = connect(&registry, "full", LAUNCH_VERSION, POOL, 0, 32 << 30);
        let key = placement
            .queued("octo/app", &required(POOL), 7)
            .expect("a pool job");
        placement.rebalance(&key).await;
        placement.rebalance(&key).await;
        let page = placement.log_since(0);
        assert_eq!(
            page.decisions.len(),
            1,
            "a repeat within a minute is not logged"
        );
        let decision = &page.decisions[0];
        assert_eq!(decision.chosen, None);
        assert_eq!(decision.reason.as_deref(), Some("no_free_slot"));
        assert!(decision.scores.is_empty());
        assert_eq!(decision.filtered.len(), 1);
        assert_eq!(decision.filtered[0].reason, FilterReason::NoFreeSlot);
        assert_eq!(decision.filtered[0].free_slots, Some(0));
    }

    /// A job asking for no pool label (`[self-hosted, linux]`) that the pool
    /// profiles of hosts leaving such jobs to placement cover is placed on one
    /// of them, like a pool job, and none of them is woken for it.
    #[tokio::test]
    async fn a_job_without_a_pool_label_is_placed_on_one_host_of_the_pool() {
        let (registry, placement) = setup();
        let labels = &["rm-pool-linux", "self-hosted", "linux"];
        let small = connect_plain(&registry, "small", labels, 8 << 30);
        let big = connect_plain(&registry, "big", labels, 64 << 30);
        let hosts = [
            answer(&placement, "small", small, Answer::Accept),
            answer(&placement, "big", big, Answer::Accept),
        ];
        let plain = &["self-hosted", "linux"];

        assert!(registry.is_placed("octo/app", &required(plain)));
        assert_eq!(
            registry.wake_for_job("octo/app", &["self-hosted".into(), "linux".into()], "d"),
            0
        );
        let key = placement
            .queued("octo/app", &required(plain), 7)
            .expect("placed");
        assert_eq!(
            placement.rebalance(&key).await,
            Rebalanced {
                accepted: 1,
                ..Rebalanced::default()
            }
        );
        let mut seen = Vec::new();
        for host in hosts {
            seen.push(launches(&host.await.expect("host")));
        }
        assert_eq!(seen, vec![0, 1], "the host with the most free RAM, once");
    }

    /// A host that does not say `plain_placement` serves such a job from its
    /// own reading: it is woken, and placement leaves the job alone, or the
    /// host would start a second runner for it.
    #[tokio::test]
    async fn a_job_without_a_pool_label_is_only_woken_for_on_older_hosts() {
        let (registry, placement) = setup();
        let _old = connect(
            &registry,
            "old",
            LAUNCH_VERSION,
            &["rm-pool-linux", "self-hosted", "linux"],
            2,
            8 << 30,
        );
        let plain = &["self-hosted", "linux"];

        assert!(!registry.is_placed("octo/app", &required(plain)));
        assert!(placement.queued("octo/app", &required(plain), 7).is_none());
        assert_eq!(
            registry.wake_for_job("octo/app", &["self-hosted".into(), "linux".into()], "d"),
            1
        );
        assert!(
            placement
                .dequeued("octo/app", &required(plain), 7)
                .is_none(),
            "a job never placed leaves nothing behind"
        );
    }

    /// A stored label for another OS's pool makes no pool profile on this
    /// host (`os: linux` carrying `rm-pool-macos`): the host would refuse the
    /// launch, so it is no candidate and is woken instead.
    #[tokio::test]
    async fn another_oss_pool_label_makes_no_candidate() {
        let (registry, _placement) = setup();
        let _linux = connect_plain(
            &registry,
            "linux",
            &["rm-pool-macos", "self-hosted"],
            8 << 30,
        );

        assert!(!registry.is_placed("octo/app", &required(&["self-hosted"])));
        assert!(
            registry
                .launch_candidates("octo/app", &required(&["rm-pool-macos"]))
                .is_empty()
        );
        assert_eq!(
            registry.wake_for_job("octo/app", &["self-hosted".into()], "d"),
            1
        );
    }

    /// Hosts whose profile serving the job is no pool profile still read it
    /// themselves, so they are woken while the pool's hosts are placed.
    #[tokio::test]
    async fn a_host_outside_the_pool_is_still_woken_for_a_placed_job() {
        let (registry, _placement) = setup();
        let _pool = connect_plain(
            &registry,
            "pool",
            &["rm-pool-linux", "self-hosted"],
            8 << 30,
        );
        let _other = connect_plain(&registry, "other", &["self-hosted"], 8 << 30);

        assert!(registry.is_placed("octo/app", &required(&["self-hosted"])));
        assert_eq!(
            registry.wake_for_job("octo/app", &["self-hosted".into()], "d"),
            1,
            "only the host outside the pool"
        );
    }

    #[tokio::test]
    async fn a_launch_names_its_jobs_exclusions_and_goes_where_they_hold() {
        let (registry, placement) = setup();
        let guest = connect(
            &registry,
            "guest",
            LAUNCH_VERSION,
            &["rm-pool-linux", "wsl"],
            2,
            64 << 30,
        );
        let native = connect(&registry, "native", LAUNCH_VERSION, POOL, 2, 8 << 30);
        let hosts = [
            answer(&placement, "guest", guest, Answer::Accept),
            answer(&placement, "native", native, Answer::Accept),
        ];
        let key = placement
            .queued("octo/app", &required(&["rm-pool-linux", "not-wsl"]), 7)
            .expect("a pool job");
        assert_eq!(placement.rebalance(&key).await.accepted, 1);

        let mut sent = Vec::new();
        for host in hosts {
            sent.push(host.await.expect("host"));
        }
        assert_eq!(launches(&sent[0]), 0, "the WSL host carries `wsl`");
        let Some(launch) = sent[1].iter().find_map(|message| match message {
            ServerMessage::Launch(launch) => Some(launch),
            _ => None,
        }) else {
            panic!("the native host gets the launch: {sent:?}");
        };
        assert_eq!(launch.exclusions, vec!["not-wsl".to_string()]);
    }

    #[tokio::test]
    async fn a_refusal_or_silence_moves_on_to_the_next_host() {
        let (registry, placement) = setup();
        let refuses = connect(&registry, "refuses", LAUNCH_VERSION, POOL, 1, 64 << 30);
        let silent = connect(&registry, "silent", LAUNCH_VERSION, POOL, 1, 32 << 30);
        let accepts = connect(&registry, "accepts", LAUNCH_VERSION, POOL, 1, 8 << 30);
        let refuses = answer(&placement, "refuses", refuses, Answer::Refuse);
        let silent = answer(&placement, "silent", silent, Answer::Silent);
        let accepts = answer(&placement, "accepts", accepts, Answer::Accept);

        let key = placement
            .queued("octo/app", &required(POOL), 1)
            .expect("pool");
        let report = placement.rebalance(&key).await;
        assert_eq!(report.accepted, 1);
        assert_eq!(report.refused, 2);
        assert_eq!(placement.counts(&key), (1, 1));
        assert_eq!(launches(&refuses.await.expect("host")), 1);
        let silent = silent.await.expect("host");
        assert_eq!(launches(&silent), 1);
        assert!(
            silent
                .iter()
                .any(|message| matches!(message, ServerMessage::CancelLaunch(_))),
            "a host that did not answer in time is told to drop it"
        );
        assert_eq!(launches(&accepts.await.expect("host")), 1);
    }

    #[tokio::test]
    async fn queued_jobs_never_get_more_leases_than_jobs_or_slots() {
        let (registry, placement) = setup();
        // Two jobs, five hosts with room: exactly two launches.
        let mut hosts = Vec::new();
        for id in ["h1", "h2", "h3", "h4", "h5"] {
            let host = connect(&registry, id, LAUNCH_VERSION, POOL, 1, 8 << 30);
            hosts.push(answer(&placement, id, host, Answer::Accept));
        }
        let pool = required(POOL);
        let key = placement.queued("octo/app", &pool, 1).expect("pool");
        placement.queued("octo/app", &pool, 2);
        // Two rebalances racing for the same key.
        let (one, two) = tokio::join!(placement.rebalance(&key), placement.rebalance(&key));
        assert_eq!(one.accepted + two.accepted, 2);
        assert_eq!(placement.counts(&key), (2, 2));
        let mut total = 0;
        for host in hosts {
            let launched = launches(&host.await.expect("host"));
            assert!(launched <= 1, "one slot each");
            total += launched;
        }
        assert_eq!(total, 2);

        // Five jobs, two hosts with one slot each: two leases, and a second
        // pass sends nothing more until a slot frees.
        let (registry, placement) = setup();
        let one = connect(&registry, "one", LAUNCH_VERSION, POOL, 1, 8 << 30);
        let two = connect(&registry, "two", LAUNCH_VERSION, POOL, 1, 8 << 30);
        let one = answer(&placement, "one", one, Answer::Accept);
        let two = answer(&placement, "two", two, Answer::Accept);
        for job in 1..=5 {
            placement.queued("octo/app", &pool, job);
        }
        assert_eq!(placement.rebalance(&key).await.accepted, 2);
        assert_eq!(placement.rebalance(&key).await, Rebalanced::default());
        assert_eq!(placement.counts(&key), (5, 2));
        assert_eq!(launches(&one.await.expect("host")), 1);
        assert_eq!(launches(&two.await.expect("host")), 1);
    }

    #[tokio::test]
    async fn a_lease_expires_and_its_job_is_placed_again() {
        let (registry, placement) = setup_with_ttl(Duration::from_millis(50));
        let host = connect(&registry, "h", LAUNCH_VERSION, POOL, 4, 8 << 30);
        let host = answer(&placement, "h", host, Answer::Accept);
        let key = placement
            .queued("octo/app", &required(POOL), 1)
            .expect("pool");
        assert_eq!(placement.rebalance(&key).await.accepted, 1);
        assert!(placement.expire(Instant::now()).is_empty(), "not yet");
        let later = Instant::now() + Duration::from_secs(1);
        assert_eq!(placement.expire(later), vec![key.clone()]);
        assert_eq!(placement.counts(&key), (1, 0));
        assert_eq!(placement.rebalance(&key).await.accepted, 1);
        assert_eq!(launches(&host.await.expect("host")), 2);
    }

    /// Listed by its host's heartbeat, a lease lives on however long its runner
    /// takes; no longer heard of, its lifetime ends it.
    #[tokio::test]
    async fn a_heartbeat_listing_a_lease_renews_it() {
        let ttl = Duration::from_secs(60);
        let (registry, placement) = setup_with_ttl(ttl);
        let host = connect(&registry, "h", LAUNCH_VERSION, POOL, 4, 8 << 30);
        let _host = answer(&placement, "h", host, Answer::Accept);
        let key = placement
            .queued("octo/app", &required(POOL), 1)
            .expect("pool");
        assert_eq!(placement.rebalance(&key).await.accepted, 1);
        let id = placement.state().leases.keys().next().unwrap().clone();
        // As though nearly out of time.
        placement.state().leases.get_mut(&id).unwrap().expires = Instant::now();

        assert_eq!(
            placement.reconcile_leases("h", std::slice::from_ref(&id)),
            0
        );

        assert!(
            placement.expire(Instant::now() + ttl / 2).is_empty(),
            "renewed"
        );
        assert_eq!(placement.expire(Instant::now() + ttl * 2), vec![key]);
    }

    #[tokio::test]
    async fn a_job_that_left_the_queue_cancels_its_surplus_lease_and_a_claim_closes_one() {
        let (registry, placement) = setup();
        let host = connect(&registry, "h", LAUNCH_VERSION, POOL, 4, 8 << 30);
        let host = answer(&placement, "h", host, Answer::Accept);
        let pool = required(POOL);
        let key = placement.queued("octo/app", &pool, 1).expect("pool");
        placement.queued("octo/app", &pool, 2);
        assert_eq!(placement.rebalance(&key).await.accepted, 2);

        // Job 1 was cancelled while queued: one lease too many.
        placement.dequeued("octo/app", &pool, 1);
        assert_eq!(placement.rebalance(&key).await.cancelled, 1);
        assert_eq!(placement.counts(&key), (1, 1));

        // The remaining lease's runner takes job 2: the host says so.
        let seen_lease = {
            let state = placement.state();
            state.leases.keys().next().cloned().expect("a lease")
        };
        placement.attempt_started(
            "h",
            &AttemptStarted {
                lease_id: Some(seen_lease),
                runner_name: "runner-manager-x".into(),
                target: TargetRef {
                    scope: TargetScope::Repo,
                    name: "octo/app".into(),
                },
                profile: "pool".into(),
            },
        );
        placement.dequeued("octo/app", &pool, 2);
        assert_eq!(placement.counts(&key), (0, 0));
        assert_eq!(placement.rebalance(&key).await, Rebalanced::default());
        let seen = host.await.expect("host");
        assert_eq!(launches(&seen), 2);
        assert_eq!(
            seen.iter()
                .filter(|message| matches!(message, ServerMessage::CancelLaunch(_)))
                .count(),
            1
        );
    }

    #[tokio::test]
    async fn older_uncovered_unfit_or_full_hosts_are_not_candidates_and_are_woken_instead() {
        let (registry, placement) = setup();
        // A version-2 host serving the pool label: woken, never launched.
        let mut old = connect(&registry, "old", 2, POOL, 4, 64 << 30);
        // A host with no free slot.
        let full = connect(&registry, "full", LAUNCH_VERSION, POOL, 0, 64 << 30);
        // A host without the pool label.
        let plain = connect(&registry, "plain", LAUNCH_VERSION, &["linux"], 4, 64 << 30);
        let full = answer(&placement, "full", full, Answer::Accept);
        let plain = answer(&placement, "plain", plain, Answer::Accept);
        // Only the full host qualifies by version, coverage and labels; its
        // slots rule it out at placement.
        let candidates: Vec<String> = placement
            .registry()
            .launch_candidates("octo/app", &required(POOL))
            .into_iter()
            .map(|candidate| candidate.host_id)
            .collect();
        assert_eq!(candidates, vec!["full".to_string()]);
        let key = placement
            .queued("octo/app", &required(POOL), 1)
            .expect("pool");
        assert_eq!(placement.rebalance(&key).await, Rebalanced::default());
        assert_eq!(placement.counts(&key), (1, 0), "waits for a host");

        // The version-2 host still gets the wake it always got.
        while old.rx.try_recv().is_ok() {}
        assert_eq!(
            registry.wake_for_job("octo/app", &["rm-pool-linux".into()], "d"),
            1
        );
        assert!(matches!(
            old.rx.try_recv(),
            Ok(Outbound::Send(ServerMessage::Wake(_)))
        ));
        assert_eq!(launches(&full.await.expect("host")), 0);
        assert_eq!(launches(&plain.await.expect("host")), 0);
        // Not a pool job: placement does not track it.
        assert!(
            placement
                .queued("octo/app", &required(&["linux"]), 9)
                .is_none()
        );
    }

    #[tokio::test]
    async fn the_sweep_count_adds_unnamed_jobs_and_drops_stale_ones() {
        let (registry, placement) = setup();
        let host = connect(&registry, "h", LAUNCH_VERSION, POOL, 8, 8 << 30);
        let host = answer(&placement, "h", host, Answer::Accept);
        let pool = required(POOL);
        let labels: BTreeSet<Label> = pool.iter().cloned().collect();
        let key = placement.queued("octo/app", &pool, 1).expect("pool");
        let read_at = Instant::now();
        let count = |unnamed| SweptQueue {
            jobs: Vec::new(),
            unnamed,
        };
        // Three queued by the sweep's count, one of them announced.
        let three = HashMap::from([(labels.clone(), count(3))]);
        assert_eq!(
            placement.swept("Octo/App", &three, read_at, false),
            vec![key.clone()]
        );
        assert_eq!(placement.counts(&key).0, 3);
        assert_eq!(placement.rebalance(&key).await.accepted, 3);
        // A late webhook for one the sweep already counted is not a fourth.
        placement.queued("octo/app", &pool, 2);
        assert_eq!(placement.counts(&key).0, 3);
        // A sweep that read before that webhook does not overwrite it.
        assert!(
            placement
                .swept("octo/app", &HashMap::new(), read_at, false)
                .is_empty()
        );
        assert_eq!(placement.counts(&key).0, 3);
        // A truncated listing is a minimum: it never takes jobs away.
        let later = Instant::now();
        let one = HashMap::from([(labels.clone(), count(1))]);
        assert!(placement.swept("octo/app", &one, later, true).is_empty());
        assert_eq!(placement.counts(&key).0, 3);
        // The next full sweep sees none: the queue empties and the leases are
        // cancelled.
        placement.swept("octo/app", &HashMap::new(), later, false);
        assert_eq!(placement.counts(&key).0, 0);
        assert_eq!(placement.rebalance(&key).await.cancelled, 3);
        drop(host);
    }

    #[tokio::test]
    async fn a_claimed_lease_holds_its_job_until_the_webhook_and_either_order_closes_it() {
        let (registry, placement) = setup();
        let host = connect(&registry, "h", LAUNCH_VERSION, POOL, 8, 8 << 30);
        let host = answer(&placement, "h", host, Answer::Accept);
        let pool = required(POOL);
        let key = placement.queued("octo/app", &pool, 1).expect("pool");
        placement.queued("octo/app", &pool, 2);
        assert_eq!(placement.rebalance(&key).await.accepted, 2);
        let leases: Vec<String> = placement.state().leases.keys().cloned().collect();
        let started = |lease: &str| AttemptStarted {
            lease_id: Some(lease.to_string()),
            runner_name: "runner-manager-x".into(),
            target: TargetRef {
                scope: TargetScope::Repo,
                name: "octo/app".into(),
            },
            profile: "pool".into(),
        };

        // Claim first: the lease still counts, so nothing is placed twice.
        placement.attempt_started("h", &started(&leases[0]));
        assert_eq!(placement.counts(&key), (2, 2));
        assert_eq!(placement.rebalance(&key).await, Rebalanced::default());
        placement.dequeued("octo/app", &pool, 1);
        assert_eq!(placement.counts(&key), (1, 1));

        // Webhook first: the other lease is not cancelled as surplus once
        // its claim arrives.
        placement.dequeued("octo/app", &pool, 2);
        placement.attempt_started("h", &started(&leases[1]));
        assert_eq!(placement.counts(&key), (0, 0));
        assert_eq!(placement.rebalance(&key).await, Rebalanced::default());
        assert_eq!(launches(&host.await.expect("host")), 2);
    }

    fn started_by(runner: &str, lease: Option<&str>) -> AttemptStarted {
        AttemptStarted {
            lease_id: lease.map(ToString::to_string),
            runner_name: runner.into(),
            target: TargetRef {
                scope: TargetScope::Repo,
                name: "octo/app".into(),
            },
            profile: "pool".into(),
        }
    }

    fn cancels(seen: &[ServerMessage]) -> Vec<String> {
        seen.iter()
            .filter_map(|message| match message {
                ServerMessage::CancelLaunch(cancel) => Some(cancel.lease_id.clone()),
                _ => None,
            })
            .collect()
    }

    /// The host's heartbeat lists the launches it still holds: an accepted
    /// lease it no longer lists is closed and its job placed again at once;
    /// an older host's heartbeat (no list) changes nothing.
    #[tokio::test]
    async fn a_lease_its_host_no_longer_holds_is_closed_by_its_heartbeat() {
        let (registry, placement) = setup();
        let host = connect(&registry, "h", LAUNCH_VERSION, POOL, 8, 8 << 30);
        let host = answer(&placement, "h", host, Answer::Accept);
        let pool = required(POOL);
        let key = placement.queued("octo/app", &pool, 1).expect("pool");
        placement.queued("octo/app", &pool, 2);
        placement.queued("octo/app", &pool, 3);
        assert_eq!(placement.rebalance(&key).await.accepted, 3);
        let mut leases: Vec<(String, Instant)> = placement
            .state()
            .leases
            .iter()
            .map(|(id, lease)| (id.clone(), lease.sent))
            .collect();
        leases.sort_by_key(|(_, at)| *at);
        let ids: Vec<String> = leases.into_iter().map(|(id, _)| id).collect();
        // One claimed: held whatever the list says.
        placement.attempt_started("h", &started_by("runner-manager-c", Some(&ids[2])));
        assert_eq!(
            placement.reconcile_leases("h", std::slice::from_ref(&ids[0])),
            1,
            "only the accepted lease the host dropped"
        );
        assert_eq!(placement.counts(&key), (3, 2));
        assert!(!placement.state().leases.contains_key(&ids[1]));
        // Another host's list says nothing about these.
        assert_eq!(placement.reconcile_leases("other", &[]), 0);
        // Placed again.
        assert_eq!(placement.rebalance(&key).await.accepted, 1);
        assert_eq!(placement.counts(&key), (3, 3));
        assert_eq!(launches(&host.await.expect("host")), 4);
    }

    /// A runner of a host takes a job of a queue it holds no lease for (an
    /// idle runner, or one started for a dropped launch): the host's oldest
    /// accepted lease for that queue is closed, and the host told, whether
    /// the host's report or the webhook comes first.
    #[tokio::test]
    async fn another_runner_of_the_host_taking_the_job_closes_its_oldest_lease() {
        let (registry, placement) = setup();
        let host = connect(&registry, "h", LAUNCH_VERSION, POOL, 8, 8 << 30);
        let host = answer(&placement, "h", host, Answer::Accept);
        let pool = required(POOL);
        let key = placement.queued("octo/app", &pool, 1).expect("pool");
        placement.queued("octo/app", &pool, 2);
        placement.queued("octo/app", &pool, 3);
        assert_eq!(placement.rebalance(&key).await.accepted, 3);
        let oldest = |placement: &Placement| {
            placement
                .state()
                .leases
                .iter()
                .min_by_key(|(_, lease)| lease.sent)
                .map(|(id, _)| id.clone())
                .expect("a lease")
        };

        // The host's report first, then the webhook naming that runner.
        let first = oldest(&placement);
        placement.attempt_started("h", &started_by("runner-manager-idle1", None));
        assert_eq!(
            placement.counts(&key),
            (3, 3),
            "a lease-less claim alone closes nothing"
        );
        placement.dequeued_by("octo/app", &pool, 1, Some("Runner-Manager-Idle1"));
        assert_eq!(placement.counts(&key), (2, 2));
        assert!(!placement.state().leases.contains_key(&first));

        // The webhook first: its runner's report decides.
        let second = oldest(&placement);
        placement.dequeued_by("octo/app", &pool, 2, Some("runner-manager-idle2"));
        assert_eq!(placement.counts(&key), (1, 2), "not yet known whose runner");
        placement.attempt_started("h", &started_by("runner-manager-idle2", None));
        assert_eq!(placement.counts(&key), (1, 1));
        assert!(!placement.state().leases.contains_key(&second));
        assert!(
            placement
                .state()
                .credits
                .get(&key)
                .is_none_or(VecDeque::is_empty)
        );

        // A runner started for this very queue's lease is the ordinary claim.
        let third = oldest(&placement);
        placement.attempt_started("h", &started_by("runner-manager-own", Some(&third)));
        placement.dequeued_by("octo/app", &pool, 3, Some("runner-manager-own"));
        assert_eq!(placement.counts(&key), (0, 0));

        let seen = host.await.expect("host");
        assert_eq!(
            cancels(&seen),
            vec![first, second],
            "the host drops them too"
        );
    }

    /// A runner started for one queue's lease takes another queue's job, and
    /// the webhook says so before its host does: the other queue's lease of
    /// that host closes, the runner's own lease is left for its heartbeat,
    /// and no credit is left behind.
    #[tokio::test]
    async fn a_runner_taking_another_queues_job_closes_that_queues_lease_in_either_order() {
        let (registry, placement) = setup();
        let host = connect(
            &registry,
            "h",
            LAUNCH_VERSION,
            &["rm-pool-linux", "gpu"],
            8,
            8 << 30,
        );
        let host = answer(&placement, "h", host, Answer::Accept);
        let plain = required(&["rm-pool-linux"]);
        let gpu = required(&["rm-pool-linux", "gpu"]);
        let plain_key = placement.queued("octo/app", &plain, 1).expect("pool");
        let gpu_key = placement.queued("octo/app", &gpu, 2).expect("pool");
        assert_eq!(placement.rebalance(&plain_key).await.accepted, 1);
        assert_eq!(placement.rebalance(&gpu_key).await.accepted, 1);
        let lease_of = |placement: &Placement, key: &JobKey| {
            placement
                .state()
                .leases
                .iter()
                .find(|(_, lease)| &lease.key == key)
                .map(|(id, _)| id.clone())
                .expect("a lease")
        };
        let plain_lease = lease_of(&placement, &plain_key);
        let gpu_lease = lease_of(&placement, &gpu_key);

        // The plain lease's runner took the gpu job; the webhook came first.
        placement.dequeued_by("octo/app", &gpu, 2, Some("runner-manager-p"));
        placement.attempt_started("h", &started_by("runner-manager-p", Some(&plain_lease)));
        assert_eq!(
            placement.counts(&gpu_key),
            (0, 0),
            "the gpu lease is not coming"
        );
        assert_eq!(
            placement.counts(&plain_key),
            (1, 1),
            "the plain one is its heartbeat's"
        );
        assert!(
            placement.state().credits.is_empty(),
            "no credit for a later claim"
        );
        assert!(placement.state().taken.is_empty());
        let seen = host.await.expect("host");
        assert_eq!(cancels(&seen), vec![gpu_lease]);
    }

    /// A queue left short says why, and `stats` lists it with the open
    /// leases.
    #[tokio::test]
    async fn an_unplaced_queue_says_why_and_the_snapshot_lists_queues_and_leases() {
        let (registry, placement) = setup();
        let pool = required(POOL);
        let key = placement.queued("octo/app", &pool, 1).expect("pool");
        placement.rebalance(&key).await;
        let reason = |placement: &Placement| {
            let (pending, _) = placement.snapshot();
            pending
                .first()
                .map(|queue| (queue.reason.clone(), queue.refusal.clone()))
        };
        assert_eq!(
            reason(&placement),
            Some((Some("no_candidate".into()), None))
        );
        let _full = connect(&registry, "full", LAUNCH_VERSION, POOL, 0, 8 << 30);
        placement.rebalance(&key).await;
        assert_eq!(
            reason(&placement),
            Some((Some("no_free_slot".into()), None))
        );
        let refuses = connect(&registry, "refuses", LAUNCH_VERSION, POOL, 1, 8 << 30);
        let refuses = answer(&placement, "refuses", refuses, Answer::Refuse);
        placement.rebalance(&key).await;
        assert_eq!(
            reason(&placement),
            Some((Some("refused".into()), Some("host_capacity".into())))
        );
        let (pending, leases) = placement.snapshot();
        assert_eq!(pending[0].repository, "octo/app");
        assert_eq!(pending[0].labels, "rm-pool-linux");
        assert_eq!((pending[0].queued, pending[0].leases), (1, 0));
        assert!(pending[0].oldest_wait_secs.is_some());
        assert!(leases.is_empty());
        refuses.await.expect("host");

        let accepts = connect(&registry, "accepts", LAUNCH_VERSION, POOL, 1, 8 << 30);
        let accepts = answer(&placement, "accepts", accepts, Answer::Accept);
        assert_eq!(placement.rebalance(&key).await.accepted, 1);
        let (pending, leases) = placement.snapshot();
        assert!(pending.is_empty(), "placed: nothing waits");
        assert_eq!(leases.len(), 1);
        assert_eq!(
            (leases[0].host_id.as_str(), leases[0].state.as_str()),
            ("accepts", "accepted")
        );
        accepts.await.expect("host");
    }

    #[tokio::test]
    async fn a_launch_already_counted_by_the_last_heartbeat_does_not_take_a_second_slot() {
        let (registry, placement) = setup();
        let (tx, mut rx) = mpsc::channel(64);
        let connection = registry.register("h", LAUNCH_VERSION, tx);
        drop(connect(&registry, "other", 2, POOL, 0, 0));
        registry.set_hello(
            "h",
            connection,
            Hello {
                protocol_version: LAUNCH_VERSION,
                host_id: "h".into(),
                os: "linux".into(),
                arch: "x64".into(),
                cores: 2,
                ram_bytes: None,
                disk_free_bytes: None,
                targets: vec![Target {
                    scope: TargetScope::Repo,
                    name: "octo/app".into(),
                    profiles: vec![Profile {
                        name: "pool".into(),
                        labels: vec!["rm-pool-linux".into()],
                        enabled: true,
                        warm: false,
                    }],
                }],
                remote_changes: false,
                label_exclusions: false,
                plain_placement: false,
            },
        );
        let beat = |free| Heartbeat {
            free_slots: free,
            ..Heartbeat::default()
        };
        registry.set_heartbeat("h", connection, beat(2));
        let placing = {
            let placement = Arc::clone(&placement);
            tokio::spawn(async move {
                while let Some(message) = rx.recv().await {
                    if let Outbound::Send(ServerMessage::Launch(launch)) = message {
                        placement.acknowledged("h", LaunchAck::accepted(&launch.lease_id));
                    }
                }
            })
        };
        let pool = required(POOL);
        let key = placement.queued("octo/app", &pool, 1).expect("pool");
        assert_eq!(placement.rebalance(&key).await.accepted, 1);
        // The heartbeat after it counts its runner: one slot left, and the
        // second job still fits.
        registry.set_heartbeat("h", connection, beat(1));
        placement.queued("octo/app", &pool, 2);
        assert_eq!(placement.rebalance(&key).await.accepted, 1);
        // Full by its heartbeat and one unreported launch: a third waits.
        placement.queued("octo/app", &pool, 3);
        assert_eq!(placement.rebalance(&key).await, Rebalanced::default());
        placing.abort();
    }

    #[tokio::test]
    async fn a_disconnected_host_loses_its_leases_and_answers_only_count_from_their_host() {
        let (registry, placement) = setup();
        let host = connect(&registry, "h", LAUNCH_VERSION, POOL, 2, 8 << 30);
        let mut host = host;
        let key = placement
            .queued("octo/app", &required(POOL), 1)
            .expect("pool");
        let rebalance = {
            let placement = Arc::clone(&placement);
            let key = key.clone();
            tokio::spawn(async move { placement.rebalance(&key).await })
        };
        let launch = loop {
            match host.rx.recv().await {
                Some(Outbound::Send(ServerMessage::Launch(launch))) => break launch,
                Some(_) => {}
                None => panic!("a launch"),
            }
        };
        // Another host cannot answer for it.
        placement.acknowledged("intruder", LaunchAck::accepted(&launch.lease_id));
        placement.host_gone("h");
        let report = rebalance.await.expect("rebalance");
        assert_eq!(report.accepted, 0);
        assert_eq!(placement.counts(&key), (1, 0));
    }

    fn measured(
        placement: Placement,
        store: crate::store::Store,
    ) -> (Arc<Placement>, Arc<Statistics>) {
        let stats = Arc::new(Statistics::load(
            Arc::new(Mutex::new(store)),
            crate::stats::StatsConfig::default(),
        ));
        (
            Arc::new(placement.with_statistics(Arc::clone(&stats))),
            stats,
        )
    }

    /// A light job with samples is estimated at its own p90, though a heavy
    /// job of the same repository (another queue) pulls the repository's p90
    /// far above it, whether a webhook or only the sweep named the job. A job
    /// never measured in the same queue still counts as the repository.
    #[tokio::test]
    async fn a_queue_is_estimated_by_its_own_jobs_not_by_its_repository() {
        let registry = Arc::new(Registry::default());
        registry.set_coverage(covering());
        let (placement, stats) = measured(
            Placement::with_timings(
                Arc::clone(&registry),
                Duration::from_millis(150),
                Duration::from_secs(300),
            ),
            crate::store::Store::open_in_memory().expect("store"),
        );
        // Samples: `light` peaked at 1 GiB, `heavy` at 12 GiB, five of each so
        // the repository's p90 is the heavy job's.
        for (index, (job, peak)) in std::iter::repeat_n(("light", 1_u64 << 30), 5)
            .chain(std::iter::repeat_n(("heavy", 12_u64 << 30), 5))
            .enumerate()
        {
            teach(&stats, &format!("runner-manager-{index}"), job, peak);
        }
        let host = connect(
            &registry,
            "h",
            LAUNCH_VERSION,
            &["rm-pool-linux", "heavy", "other"],
            8,
            64 << 30,
        );
        let host = answer(&placement, "h", host, Answer::Accept);
        let decide = |placement: &Placement, key: &JobKey| {
            let mut decision = None;
            placement.offer(
                key,
                &HashMap::new(),
                None,
                &mut Rebalanced::default(),
                &mut decision,
            );
            let decision = decision.expect("weighed").decision;
            (decision.estimate_bytes, decision.estimate_source)
        };
        let job_source = "job".to_string();
        let light = required(&["rm-pool-linux"]);
        let heavy = required(&["rm-pool-linux", "heavy"]);
        placement.queued_job("octo/app", &heavy, 2, Some("octo/app/heavy".into()));
        // Named by the webhook.
        let key = placement
            .queued_job("octo/app", &light, 1, Some("octo/app/light".into()))
            .expect("pool");
        assert_eq!(decide(&placement, &key), (1 << 30, job_source.clone()));
        // Named only by the sweep's listing: the same estimate.
        let swept = required(&["rm-pool-linux", "other"]);
        let labels: BTreeSet<Label> = swept.iter().cloned().collect();
        let listed = HashMap::from([(
            labels,
            SweptQueue {
                jobs: vec![(3, Some("octo/app/light".into()))],
                unnamed: 0,
            },
        )]);
        // (A truncated listing: the queues it does not list are left alone.)
        let swept_key = placement.swept("octo/app", &listed, Instant::now(), true)[0].clone();
        assert_eq!(decide(&placement, &swept_key), (1 << 30, job_source));
        // A job never measured in that queue: the repository's p90.
        placement.queued_job("octo/app", &light, 4, Some("octo/app/new".into()));
        assert_eq!(
            decide(&placement, &key),
            (12 << 30, "repository".to_string())
        );
        drop(host);
    }

    /// One finished attempt of `job` on another host, peaking at `peak`.
    fn teach(stats: &Statistics, runner: &str, job: &str, peak: u64) {
        use runner_manager_domain::coordinator_protocol::{AttemptOutcomeKind, AttemptUsage};

        stats.job_identified(
            runner,
            crate::stats::JobIdentity::new("octo/app", Some(job)).expect("named"),
            crate::stats::JobTimes::parse(None, None, Some("2026-11-07T10:10:00Z")),
        );
        stats.attempt_finished(
            "elsewhere",
            &AttemptFinished {
                lease_id: None,
                runner_name: runner.to_string(),
                outcome: AttemptOutcomeKind::CompletedJob,
                duration_secs: Some(60),
                usage: Some(AttemptUsage {
                    peak_rss_bytes: peak,
                    samples: 10,
                    ..AttemptUsage::default()
                }),
            },
            None,
        );
    }

    /// Placement with samples: `light` peaks at 0.5 GiB, `mem` at 3.5 GiB, so
    /// the repository's p90 is `mem`'s. One host with 8 GiB available.
    fn light_and_mem() -> (Arc<Registry>, Arc<Placement>) {
        let registry = Arc::new(Registry::default());
        registry.set_coverage(covering());
        let (placement, stats) = measured(
            Placement::with_timings(
                Arc::clone(&registry),
                Duration::from_millis(150),
                Duration::from_secs(300),
            ),
            crate::store::Store::open_in_memory().expect("store"),
        );
        for (index, (job, peak)) in std::iter::repeat_n(("light", 1_u64 << 29), 5)
            .chain(std::iter::repeat_n(("mem", 7_u64 << 29), 5))
            .enumerate()
        {
            teach(&stats, &format!("runner-manager-{index}"), job, peak);
        }
        (registry, placement)
    }

    /// Live experiment E4b's `no_memory_fit`: `mem`'s samples must not block a
    /// queue of light jobs on a host with room for them.
    #[tokio::test]
    async fn a_queue_of_light_jobs_is_not_blocked_by_another_jobs_samples() {
        let (registry, placement) = light_and_mem();
        let host = connect(&registry, "h", LAUNCH_VERSION, POOL, 16, 8 << 30);
        let host = answer(&placement, "h", host, Answer::Accept);
        let pool = required(POOL);
        let mut key = None;
        for id in 1..=8 {
            key = placement.queued_job("octo/app", &pool, id, Some("octo/app/light".into()));
        }
        let key = key.expect("pool");
        assert_eq!(placement.rebalance(&key).await.accepted, 8);
        assert_eq!(placement.state().reserved_on("h"), 4 << 30);
        assert!(placement.snapshot().0.is_empty(), "nothing waits");
        drop(host);
    }

    /// A lease reserves one job's memory: a queue holding one heavy job and
    /// three light ones reserves the heavy job once, not once per lease.
    #[tokio::test]
    async fn a_lease_reserves_the_next_heaviest_job_not_the_heaviest_each_time() {
        let (registry, placement) = light_and_mem();
        let host = connect(&registry, "h", LAUNCH_VERSION, POOL, 16, 8 << 30);
        let host = answer(&placement, "h", host, Answer::Accept);
        let pool = required(POOL);
        let key = placement
            .queued_job("octo/app", &pool, 1, Some("octo/app/mem".into()))
            .expect("pool");
        for id in 2..=4 {
            placement.queued_job("octo/app", &pool, id, Some("octo/app/light".into()));
        }
        // 3.5 GiB, then 0.5 each. The third lease leaves 4 GiB, which still
        // holds the heaviest job and its margin; the fourth would not, since
        // any of the runners may take it.
        assert_eq!(placement.rebalance(&key).await.accepted, 3);
        assert_eq!(placement.state().reserved_on("h"), (7 << 29) + (2 << 29));
        assert_eq!(
            placement.snapshot().0[0].reason.as_deref(),
            Some("no_memory_fit")
        );
        // What the log says about it: free memory, what is spoken for, and need.
        let state = placement.state();
        let fit = &state.fit[&key];
        assert_eq!(fit.host_id, "h");
        assert_eq!(fit.free_ram, Some(8 << 30));
        assert_eq!(fit.reserved, (7 << 29) + (2 << 29));
        assert_eq!(fit.required, Some(7 << 29));
        drop(state);
        drop(host);
    }

    /// Regression guard, from live experiments E4 → E4b → E4c, where one
    /// scenario got slower every time it ran: heavy samples accumulate round
    /// after round, and a queue of light jobs is still placed at once, first
    /// as a job never measured and from then on by its own samples. Short jobs
    /// that ended leave nothing reserved for the next round.
    #[tokio::test]
    async fn a_queue_of_light_jobs_stays_placed_as_heavy_samples_accumulate() {
        use runner_manager_domain::coordinator_protocol::{AttemptOutcomeKind, AttemptUsage};

        const GIB: u64 = 1 << 30;
        let registry = Arc::new(Registry::default());
        registry.set_coverage(covering());
        let (placement, stats) = measured(
            Placement::with_timings(
                Arc::clone(&registry),
                Duration::from_millis(150),
                Duration::from_secs(300),
            ),
            crate::store::Store::open_in_memory().expect("store"),
        );
        let host = connect(&registry, "h", LAUNCH_VERSION, POOL, 64, 18 * GIB);
        let host = answer(&placement, "h", host, Answer::Accept);
        let pool = required(POOL);
        let key = JobKey::new("octo/app", &pool);
        let mut job_id = 0;
        for round in 0..6 {
            // Heavy jobs measured elsewhere, under this round's run title.
            for index in 0..4 {
                teach(
                    &stats,
                    &format!("runner-manager-mem-{round}-{index}"),
                    "mem",
                    7 * GIB / 2,
                );
            }
            // Six light jobs: every one placed, none waiting.
            for _ in 0..6 {
                job_id += 1;
                placement.queued_job("octo/app", &pool, job_id, Some("octo/app/light".into()));
            }
            let placed = placement.rebalance(&key).await;
            assert_eq!(placed.accepted, 6, "round {round}");
            assert!(placement.snapshot().0.is_empty(), "round {round}");
            let report = stats.report(chrono::Utc::now()).expect("report");
            let decided = report.decisions.first().expect("decided");
            if round == 0 {
                assert_eq!(decided.estimate_source, "repository");
            } else {
                assert_eq!(
                    (decided.estimate_source.as_str(), decided.estimate_bytes),
                    ("job", GIB / 8),
                    "round {round}: by its own samples"
                );
            }
            // Their runners take them, run, end, and teach their own weight.
            let leases: Vec<String> = placement.state().leases.keys().cloned().collect();
            for (index, lease) in leases.iter().enumerate() {
                let runner = format!("runner-manager-light-{round}-{index}");
                placement.attempt_started("h", &started_by(&runner, Some(lease)));
                let job = job_id - index as u64;
                placement.dequeued_by("octo/app", &pool, job, Some(&runner));
                let finished = AttemptFinished {
                    lease_id: Some(lease.clone()),
                    runner_name: runner.clone(),
                    outcome: AttemptOutcomeKind::CompletedJob,
                    duration_secs: Some(20),
                    usage: Some(AttemptUsage {
                        peak_rss_bytes: GIB / 8,
                        samples: 10,
                        ..AttemptUsage::default()
                    }),
                };
                stats.job_identified(
                    &runner,
                    crate::stats::JobIdentity::new("octo/app", Some("light")).expect("named"),
                    crate::stats::JobTimes::parse(None, None, Some("2026-11-07T10:10:00Z")),
                );
                stats.attempt_finished("h", &finished, None);
                placement.attempt_finished("h", &finished);
            }
            assert_eq!(placement.state().reserved_on("h"), 0, "round {round}");
        }
        drop(host);
    }

    /// A sweep listing jobs by id names the ones a webhook did not, keeps
    /// them apart from its count, and removes the ones no longer listed.
    #[tokio::test]
    async fn a_sweep_listing_jobs_by_id_matches_the_webhooks_ids() {
        let (_registry, placement) = setup();
        let pool = required(POOL);
        let labels: BTreeSet<Label> = pool.iter().cloned().collect();
        let key = placement.queued("octo/app", &pool, 1).expect("pool");
        let listing = |jobs: &[(u64, &str)]| {
            HashMap::from([(
                labels.clone(),
                SweptQueue {
                    jobs: jobs
                        .iter()
                        .map(|(id, name)| (*id, Some((*name).to_string())))
                        .collect(),
                    unnamed: 0,
                },
            )])
        };
        // Job 1, announced nameless, gains its name; job 2 is new, not a count.
        let read = Instant::now();
        placement.swept("octo/app", &listing(&[(1, "k1"), (2, "k2")]), read, false);
        assert_eq!(placement.counts(&key).0, 2);
        let (mut keys, unnamed) = placement.queued_job_keys(&key);
        keys.sort();
        assert_eq!((keys, unnamed), (vec!["k1".into(), "k2".into()], false));
        // Its webhook, late, is not a third job.
        placement.queued_job("octo/app", &pool, 2, Some("k2".into()));
        assert_eq!(placement.counts(&key).0, 2);
        // A truncated listing takes nothing away; a full one does, by id.
        let later = Instant::now();
        placement.swept("octo/app", &listing(&[(2, "k2")]), later, true);
        assert_eq!(placement.counts(&key).0, 2);
        placement.swept("octo/app", &listing(&[(2, "k2")]), later, false);
        assert_eq!(placement.queued_job_keys(&key).0, vec!["k2".to_string()]);
    }

    #[tokio::test]
    async fn a_measured_heavy_queue_goes_to_the_host_it_fits_and_the_decision_is_kept() {
        use runner_manager_domain::coordinator_protocol::{AttemptOutcomeKind, AttemptUsage};

        let registry = Arc::new(Registry::default());
        registry.set_coverage(covering());
        let (placement, stats) = measured(
            Placement::with_timings(
                Arc::clone(&registry),
                Duration::from_millis(150),
                Duration::from_secs(300),
            ),
            crate::store::Store::open_in_memory().expect("store"),
        );
        // `build` once peaked at 12 GiB.
        let identity = crate::stats::JobIdentity::new("octo/app", Some("build")).expect("named");
        stats.job_identified(
            "runner-manager-x",
            identity.clone(),
            crate::stats::JobTimes::parse(None, None, Some("2026-11-07T10:10:00Z")),
        );
        stats.attempt_finished(
            "elsewhere",
            &AttemptFinished {
                lease_id: None,
                runner_name: "runner-manager-x".into(),
                outcome: AttemptOutcomeKind::CompletedJob,
                duration_secs: Some(600),
                usage: Some(AttemptUsage {
                    peak_rss_bytes: 12 << 30,
                    samples: 10,
                    ..AttemptUsage::default()
                }),
            },
            None,
        );
        // The roomiest by free memory now cannot hold it with the margin
        // once the lease it already holds is counted; stage 3 would pick it.
        let small = connect(&registry, "small", LAUNCH_VERSION, POOL, 2, 8 << 30);
        let big = connect(&registry, "big", LAUNCH_VERSION, POOL, 2, 20 << 30);
        let small = answer(&placement, "small", small, Answer::Accept);
        let big = answer(&placement, "big", big, Answer::Accept);
        let pool = required(POOL);
        let key = placement
            .queued_job("octo/app", &pool, 1, Some(identity.key()))
            .expect("pool");
        assert_eq!(placement.rebalance(&key).await.accepted, 1);
        // A second build: `big` has 20 GiB free by its heartbeat, but 12 are
        // spoken for by the first lease, so nothing fits and it waits.
        placement.queued_job("octo/app", &pool, 2, Some(identity.key()));
        assert_eq!(placement.rebalance(&key).await, Rebalanced::default());
        assert_eq!(placement.counts(&key), (2, 1));
        // Its runner takes job 1: the lease closes, but the memory it will
        // need stays reserved while the build ramps up.
        let lease = placement
            .state()
            .leases
            .keys()
            .next()
            .cloned()
            .expect("a lease");
        placement.attempt_started(
            "big",
            &AttemptStarted {
                lease_id: Some(lease),
                runner_name: "runner-manager-y".into(),
                target: TargetRef {
                    scope: TargetScope::Repo,
                    name: "octo/app".into(),
                },
                profile: "pool".into(),
            },
        );
        placement.dequeued("octo/app", &pool, 1);
        assert_eq!(placement.counts(&key), (1, 0));
        assert_eq!(placement.state().reserved_on("big"), 12 << 30);
        assert_eq!(placement.rebalance(&key).await, Rebalanced::default());
        assert_eq!(placement.state().reserved_on("small"), 0);
        assert_eq!(launches(&big.await.expect("host")), 1);
        assert_eq!(launches(&small.await.expect("host")), 0);

        let report = stats.report(chrono::Utc::now()).expect("report");
        let placed = report
            .decisions
            .iter()
            .find(|decision| decision.chosen.is_some())
            .expect("the placement was kept");
        assert_eq!(placed.chosen.as_deref(), Some("big"));
        assert_eq!(
            (placed.estimate_bytes, placed.estimate_source.as_str()),
            (12 << 30, "job")
        );
        assert_eq!(placed.method, "weighted");
        assert!(
            placed
                .scores
                .iter()
                .any(|score| score.host_id == "small" && !score.fits)
        );
        assert!(
            report
                .decisions
                .iter()
                .any(|decision| decision.chosen.is_none()),
            "the queue nothing fits is shown too"
        );
        assert_eq!(report.launches, 1);
    }

    #[tokio::test]
    async fn with_statistics_but_no_data_the_choice_is_stage_threes() {
        let (registry, plain) = setup();
        let a = connect(&registry, "a", LAUNCH_VERSION, POOL, 2, 1 << 30);
        let b = connect(&registry, "b", LAUNCH_VERSION, POOL, 2, 3 << 30);
        drop((a, b));
        let candidates = registry.launch_candidates("octo/app", &required(POOL));
        let stage_three: Vec<String> = rank(candidates, Guards::default())
            .into_iter()
            .map(|candidate| candidate.host_id)
            .collect();
        drop(plain);
        let (placement, _stats) = measured(
            Placement::with_timings(
                Arc::clone(&registry),
                Duration::from_millis(150),
                Duration::from_secs(300),
            ),
            crate::store::Store::open_in_memory().expect("store"),
        );
        let key = placement
            .queued_job("octo/app", &required(POOL), 1, Some("octo/app/new".into()))
            .expect("pool");
        let mut decision = None;
        let offered = placement.offer(
            &key,
            &HashMap::new(),
            None,
            &mut Rebalanced::default(),
            &mut decision,
        );
        let (_, host, _) = offered.expect("placed though 1 GiB free is under the default 2 GiB");
        assert_eq!(host, stage_three[0]);
        let decision = decision.expect("recorded").decision;
        assert_eq!(decision.method, "stage3");
        assert_eq!(decision.estimate_source, "default");
        assert!(decision.scores.iter().all(|score| score.fits));
    }

    /// One accepted launch for the one queued `mem` job on the only host; returns
    /// everything around it, and that lease.
    async fn one_lease() -> (
        Arc<Placement>,
        JobKey,
        String,
        tokio::task::JoinHandle<Vec<ServerMessage>>,
    ) {
        let (registry, placement) = light_and_mem();
        let host = connect_sized(
            &registry,
            "h",
            LAUNCH_VERSION,
            POOL,
            8,
            20 << 30,
            Some(20 << 30),
        );
        let host = answer(&placement, "h", host, Answer::Accept);
        let key = placement
            .queued_job("octo/app", &required(POOL), 1, Some("octo/app/mem".into()))
            .expect("pool");
        assert_eq!(placement.rebalance(&key).await.accepted, 1);
        let lease = placement
            .state()
            .leases
            .keys()
            .next()
            .cloned()
            .expect("a lease");
        (placement, key, lease, host)
    }

    /// A lease is placed for the queue's next heaviest job, and its runner takes
    /// any: once a webhook names that job, it reserves what that job needs.
    /// Whichever of the host and the webhook says so first.
    #[tokio::test]
    async fn a_lease_reserves_the_job_its_runner_took_once_that_is_known() {
        for host_first in [true, false] {
            let (placement, _key, lease, host) = one_lease().await;
            let pool = required(POOL);
            assert_eq!(placement.state().reserved_on("h"), 7 << 29);
            placement.queued_job("octo/app", &pool, 2, Some("octo/app/light".into()));
            let runner = "runner-manager-took-light";
            if host_first {
                placement.attempt_started("h", &started_by(runner, Some(&lease)));
            }
            placement.dequeued_by("octo/app", &pool, 2, Some(runner));
            if !host_first {
                placement.attempt_started("h", &started_by(runner, Some(&lease)));
            }
            assert_eq!(placement.state().committed_on("h"), 1 << 29);
            drop(host);
        }
    }

    /// Past [`RAMP_HOLD`] it no longer comes off the host's free memory, by then
    /// showing what it has grown to, but it is spoken for until its attempt ends.
    #[tokio::test(start_paused = true)]
    async fn a_jobs_memory_stays_committed_until_it_ends_not_only_while_it_ramps() {
        let (placement, _key, lease, host) = one_lease().await;
        let pool = required(POOL);
        let runner = "runner-manager-long";
        placement.attempt_started("h", &started_by(runner, Some(&lease)));
        placement.dequeued_by("octo/app", &pool, 1, Some(runner));
        assert_eq!(placement.state().reserved_on("h"), 7 << 29);
        assert_eq!(placement.state().committed_on("h"), 7 << 29);
        tokio::time::advance(RAMP_HOLD + Duration::from_secs(1)).await;
        placement.expire(crate::clock::now());
        assert_eq!(placement.state().reserved_on("h"), 0);
        assert_eq!(placement.state().committed_on("h"), 7 << 29);
        placement.attempt_finished(
            "h",
            &AttemptFinished {
                lease_id: Some(lease),
                runner_name: runner.into(),
                outcome:
                    runner_manager_domain::coordinator_protocol::AttemptOutcomeKind::CompletedJob,
                duration_secs: Some(600),
                usage: None,
            },
        );
        assert_eq!(placement.state().committed_on("h"), 0);
        drop(host);
    }

    /// A runner outlives a broken link, and its memory counts until its host says
    /// otherwise: a host that runs nothing has no job left growing.
    #[tokio::test]
    async fn a_running_jobs_memory_survives_a_broken_link_until_its_host_says_it_is_idle() {
        let (placement, key, lease, host) = one_lease().await;
        let pool = required(POOL);
        let runner = "runner-manager-long";
        placement.attempt_started("h", &started_by(runner, Some(&lease)));
        placement.dequeued_by("octo/app", &pool, 1, Some(runner));
        placement.host_gone("h");
        assert_eq!(placement.state().committed_on("h"), 7 << 29);
        // Back, with a heartbeat saying it runs nothing, after that claim.
        let registry = Arc::clone(placement.registry());
        let back = connect_sized(
            &registry,
            "h",
            LAUNCH_VERSION,
            POOL,
            8,
            20 << 30,
            Some(20 << 30),
        );
        placement.rebalance(&key).await;
        assert_eq!(placement.state().committed_on("h"), 0);
        drop((host, back));
    }

    /// A big host that cannot take a job does not keep it from a smaller host that
    /// would; one whose slots are taken does, as with a heartbeat that says so.
    #[tokio::test]
    async fn a_heavy_job_goes_elsewhere_only_when_the_big_host_cannot_take_it() {
        // A memory refusal is a busy host too: its running jobs will end.
        for (how, accepted) in [
            (Answer::Disabled, 1),
            (Answer::Refuse, 0),
            (Answer::Memory, 0),
        ] {
            let (registry, placement) = light_and_mem();
            let big = connect_sized(
                &registry,
                "big",
                LAUNCH_VERSION,
                POOL,
                2,
                20 << 30,
                Some(20 << 30),
            );
            let small = connect_sized(
                &registry,
                "small",
                LAUNCH_VERSION,
                POOL,
                2,
                2 << 30,
                Some(2 << 30),
            );
            let big = answer(&placement, "big", big, how);
            let small = answer(&placement, "small", small, Answer::Accept);
            let key = placement
                .queued_job("octo/app", &required(POOL), 1, Some("octo/app/mem".into()))
                .expect("pool");
            let report = placement.rebalance(&key).await;
            assert_eq!((report.accepted, report.refused), (accepted, 1));
            drop((big, small));
        }
    }

    /// Past what its host says it runs, a job's end was missed. Which is not known,
    /// so the largest are kept.
    #[tokio::test]
    async fn a_host_holds_no_more_jobs_memory_than_it_says_it_runs() {
        let (placement, key, lease, host) = one_lease().await;
        let pool = required(POOL);
        placement.attempt_started("h", &started_by("runner-manager-a", Some(&lease)));
        placement.dequeued_by("octo/app", &pool, 1, Some("runner-manager-a"));
        for (id, runner) in [(2, "runner-manager-b"), (3, "runner-manager-c")] {
            placement.attempt_started("h", &started_by(runner, None));
            placement.queued_job("octo/app", &pool, id, Some("octo/app/light".into()));
            placement.dequeued_by("octo/app", &pool, id, Some(runner));
        }
        assert_eq!(placement.state().committed_on("h"), (7 << 29) + (2 << 29));
        let registry = Arc::clone(placement.registry());
        let (tx, rx) = mpsc::channel(8);
        let connection = registry.register("h", LAUNCH_VERSION, tx);
        registry.set_hello(
            "h",
            connection,
            Hello {
                protocol_version: LAUNCH_VERSION,
                host_id: "h".into(),
                os: "linux".into(),
                arch: "x64".into(),
                cores: 8,
                ram_bytes: Some(20 << 30),
                disk_free_bytes: None,
                targets: vec![Target {
                    scope: TargetScope::Repo,
                    name: "octo/app".into(),
                    profiles: vec![Profile {
                        name: "pool".into(),
                        labels: POOL.iter().map(ToString::to_string).collect(),
                        enabled: true,
                        warm: false,
                    }],
                }],
                remote_changes: false,
                label_exclusions: false,
                plain_placement: false,
            },
        );
        registry.set_heartbeat(
            "h",
            connection,
            Heartbeat {
                free_slots: 4,
                busy_slots: 2,
                free_ram_bytes: Some(20 << 30),
                ..Heartbeat::default()
            },
        );
        placement.rebalance(&key).await;
        assert_eq!(placement.state().committed_on("h"), (7 << 29) + (1 << 29));
        drop((host, rx));
    }

    /// The webhook usually beats the host. A runner of one queue's lease taking
    /// another queue's job must keep its memory counted, whichever came first.
    #[tokio::test]
    async fn a_runner_taking_another_queues_job_keeps_its_memory_counted_if_the_webhook_is_first() {
        let (registry, placement) = light_and_mem();
        let labels = ["rm-pool-linux", "heavy"];
        let host = connect_sized(
            &registry,
            "h",
            LAUNCH_VERSION,
            &labels,
            8,
            20 << 30,
            Some(20 << 30),
        );
        let host = answer(&placement, "h", host, Answer::Accept);
        let heavy = placement
            .queued_job(
                "octo/app",
                &required(&labels),
                1,
                Some("octo/app/mem".into()),
            )
            .expect("pool");
        assert_eq!(placement.rebalance(&heavy).await.accepted, 1);
        let lease = placement
            .state()
            .leases
            .keys()
            .next()
            .cloned()
            .expect("a lease");
        let plain = required(POOL);
        placement.queued_job("octo/app", &plain, 2, Some("octo/app/light".into()));
        let runner = "runner-manager-crossed";
        placement.dequeued_by("octo/app", &plain, 2, Some(runner));
        placement.attempt_started("h", &started_by(runner, Some(&lease)));
        // Its next heartbeat no longer lists that launch.
        placement.reconcile_leases("h", &[]);
        assert_eq!(placement.state().committed_on("h"), 1 << 29);
        drop(host);
    }

    /// A runner whose lease was cancelled too late to stop it still runs what it
    /// takes.
    #[tokio::test]
    async fn a_job_taken_by_a_runner_with_no_lease_counts_until_its_attempt_ends() {
        let (placement, _key, _lease, host) = one_lease().await;
        let runner = "runner-manager-unbound";
        placement.attempt_started("h", &started_by(runner, None));
        placement.dequeued_by("octo/app", &required(POOL), 1, Some(runner));
        assert_eq!(placement.state().committed_on("h"), 7 << 29);
        placement.attempt_finished(
            "h",
            &AttemptFinished {
                lease_id: None,
                runner_name: runner.into(),
                outcome:
                    runner_manager_domain::coordinator_protocol::AttemptOutcomeKind::CompletedJob,
                duration_secs: Some(60),
                usage: None,
            },
        );
        assert_eq!(placement.state().committed_on("h"), 0);
        drop(host);
    }

    /// Placement by the samples of `light_and_mem`, a Mac of 24 GiB and one of
    /// 3 GiB, and two queues: `mem` jobs, and later `light` ones.
    struct TwoQueues {
        placement: Arc<Placement>,
        registry: Arc<Registry>,
        hosts: Vec<(&'static str, FakeHost, Answer)>,
        mem: JobKey,
        light: JobKey,
    }

    impl TwoQueues {
        fn new() -> Self {
            let (registry, placement) = light_and_mem();
            let labels = &["rm-pool-linux", "heavy"];
            let hosts = [("big", 24_u64 << 30), ("small", 3 << 30)]
                .map(|(id, total)| {
                    let host = connect_sized(
                        &registry,
                        id,
                        LAUNCH_VERSION,
                        labels,
                        if id == "big" { 8 } else { 0 },
                        total,
                        Some(total),
                    );
                    (id, host, Answer::Accept)
                })
                .into();
            let queue = |labels: &[&str], id, job: &str| {
                placement
                    .queued_job("octo/app", &required(labels), id, Some(job.to_string()))
                    .expect("pool")
            };
            let mem = queue(labels, 1, "octo/app/mem");
            let light = queue(POOL, 2, "octo/app/light");
            for id in 3..=9 {
                queue(POOL, id, "octo/app/light");
            }
            Self {
                placement,
                registry,
                hosts,
                mem,
                light,
            }
        }

        fn answers(&mut self, how: Answer) {
            self.hosts[0].2 = how;
        }

        /// One more job of `key` offered, at most: the launches accepted.
        async fn place(&mut self, key: &JobKey) -> u32 {
            let placement = Arc::clone(&self.placement);
            let rebalance = placement.rebalance(key);
            tokio::pin!(rebalance);
            loop {
                tokio::select! {
                    biased;
                    report = &mut rebalance => return report.accepted,
                    () = tokio::task::yield_now() => {
                        for (id, host, how) in &mut self.hosts {
                            while let Ok(Outbound::Send(message)) = host.rx.try_recv() {
                                let ServerMessage::Launch(launch) = message else {
                                    continue;
                                };
                                let ack = match how {
                                    Answer::Memory => LaunchAck::refused(
                                        &launch.lease_id,
                                        RefusalReason::Memory,
                                    ),
                                    _ => LaunchAck::accepted(&launch.lease_id),
                                };
                                self.placement.acknowledged(id, ack);
                            }
                        }
                    }
                }
            }
        }

        fn reason(&self, key: &JobKey) -> Option<Unplaced> {
            self.placement
                .state()
                .unplaced
                .get(key)
                .map(|(why, _)| *why)
        }

        fn heartbeat(&self, free_slots: u32) {
            let connection = (0..)
                .find(|connection| self.registry.is_current("big", *connection))
                .expect("connected");
            self.registry.set_heartbeat(
                "big",
                connection,
                Heartbeat {
                    free_slots,
                    free_ram_bytes: Some(24 << 30),
                    ..Heartbeat::default()
                },
            );
        }
    }

    /// DEV-1097: a job its host kept refusing for memory waited 57 minutes while
    /// jobs queued later in another repository took that memory. By placement's own
    /// figures both fit, so only a host kept free of other launches helps.
    #[tokio::test(start_paused = true)]
    async fn a_host_is_held_for_a_queue_that_has_waited_long_for_its_memory() {
        let mut two = TwoQueues::new();
        let (mem, light) = (two.mem.clone(), two.light.clone());
        two.answers(Answer::Memory);
        assert_eq!(two.place(&mem).await, 0);
        assert_eq!(
            two.reason(&mem),
            Some(Unplaced::Refused(RefusalReason::Memory))
        );
        // Not yet: others go on.
        two.answers(Answer::Accept);
        tokio::time::advance(MEMORY_HOLD_AFTER - Duration::from_secs(1)).await;
        assert_eq!(two.place(&light).await, 8);
        for id in 10..=11 {
            let pool = required(POOL);
            two.placement
                .queued_job("octo/app", &pool, id, Some("octo/app/light".into()));
        }
        two.heartbeat(8);
        // From the limit on, nothing of another queue starts there.
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(two.place(&light).await, 0);
        assert_eq!(two.reason(&light), Some(Unplaced::MemoryHeld));
        let page = two.placement.log_since(0);
        let blocked = page.decisions.last().expect("a decision");
        assert_eq!(blocked.reason.as_deref(), Some("memory_held"));
        assert!(
            blocked
                .filtered
                .iter()
                .any(|host| host.host_id == "big" && host.reason == FilterReason::MemoryHeld)
        );
        // The job it is held for takes it, and that ends the hold.
        assert_eq!(two.place(&mem).await, 1);
        assert_eq!(two.place(&light).await, 2);
        assert!(two.placement.state().memory_waits.is_empty());
    }

    /// Two queues short of memory never hold a host against each other: the longer
    /// wait goes first.
    #[tokio::test(start_paused = true)]
    async fn the_queue_waiting_longest_for_memory_is_never_held_up() {
        let mut two = TwoQueues::new();
        let (mem, light) = (two.mem.clone(), two.light.clone());
        two.answers(Answer::Memory);
        two.place(&light).await;
        tokio::time::advance(Duration::from_secs(1)).await;
        two.place(&mem).await;
        tokio::time::advance(MEMORY_HOLD_AFTER).await;
        two.answers(Answer::Accept);
        assert_eq!(two.place(&mem).await, 0);
        assert_eq!(two.reason(&mem), Some(Unplaced::MemoryHeld));
        assert!(two.place(&light).await > 0);
        assert_eq!(two.place(&mem).await, 1);
    }

    /// A wait outlasts a launch still being offered and a host with no free slot;
    /// a hold ends when the queue does, and after [`MEMORY_HOLD_AT_MOST`].
    #[tokio::test(start_paused = true)]
    async fn a_hold_outlasts_an_offer_and_ends_with_its_queue_or_its_time() {
        let mut two = TwoQueues::new();
        let (mem, light) = (two.mem.clone(), two.light.clone());
        let held = |two: &TwoQueues| {
            let state = two.placement.state();
            !state.held_from(&light, crate::clock::now()).is_empty()
        };
        two.answers(Answer::Memory);
        two.place(&mem).await;
        tokio::time::advance(MEMORY_HOLD_AFTER).await;
        two.heartbeat(0);
        two.place(&mem).await;
        assert_eq!(two.reason(&mem), Some(Unplaced::NoFreeSlot));
        assert!(held(&two));
        two.heartbeat(8);
        let offered = two.placement.offer(
            &mem,
            &HashMap::new(),
            None,
            &mut Rebalanced::default(),
            &mut None,
        );
        let (lease_id, ..) = offered.expect("offered");
        two.placement.expire(crate::clock::now());
        assert!(held(&two), "its host may refuse it");
        two.placement.state().leases.remove(&lease_id);

        tokio::time::advance(MEMORY_HOLD_AT_MOST).await;
        two.placement.expire(crate::clock::now());
        assert!(!held(&two), "not for ever");

        two.place(&mem).await;
        tokio::time::advance(MEMORY_HOLD_AFTER).await;
        assert!(held(&two));
        let required = required(&["rm-pool-linux", "heavy"]);
        two.placement.dequeued("octo/app", &required, 1);
        two.placement.expire(crate::clock::now());
        assert!(!held(&two), "its job is gone");
    }

    /// Connects `id` with a pool profile of `labels`, 8 free slots, `ram` free
    /// and in all, and its last heartbeat's CPU load and free disk.
    fn connect_loaded(
        registry: &Registry,
        id: &str,
        labels: &[&str],
        ram: u64,
        cpu: Option<u32>,
        disk: Option<u64>,
    ) -> FakeHost {
        let (tx, rx) = mpsc::channel(64);
        let connection = registry.register(id, LAUNCH_VERSION, tx);
        registry.set_hello(
            id,
            connection,
            Hello {
                protocol_version: LAUNCH_VERSION,
                host_id: id.into(),
                os: "linux".into(),
                arch: "x64".into(),
                cores: 8,
                ram_bytes: Some(ram),
                disk_free_bytes: Some(500 << 30),
                targets: vec![Target {
                    scope: TargetScope::Repo,
                    name: "octo/app".into(),
                    profiles: vec![Profile {
                        name: "pool".into(),
                        labels: labels.iter().map(ToString::to_string).collect(),
                        enabled: true,
                        warm: false,
                    }],
                }],
                remote_changes: false,
                label_exclusions: false,
                plain_placement: false,
            },
        );
        registry.set_heartbeat(
            id,
            connection,
            Heartbeat {
                free_slots: 8,
                free_ram_bytes: Some(ram),
                cpu_load_percent: cpu,
                disk_free_bytes: disk,
                ..Heartbeat::default()
            },
        );
        FakeHost { rx }
    }

    fn host_ids(candidates: Vec<Candidate>) -> Vec<String> {
        candidates.into_iter().map(|c| c.host_id).collect()
    }

    /// `rm-pool-any`: every host whose profile carries it is a candidate,
    /// whatever its OS pool; an OS pool job still reaches only its own hosts,
    /// and extra labels narrow both alike.
    #[tokio::test]
    async fn an_any_pool_job_is_placed_across_operating_systems() {
        let (registry, placement) = setup();
        let linux = connect_loaded(
            &registry,
            "linux",
            &["rm-pool-linux", "rm-pool-any"],
            16 << 30,
            None,
            None,
        );
        let mac = connect_loaded(
            &registry,
            "mac",
            &["rm-pool-macos", "rm-pool-any", "heavy"],
            64 << 30,
            None,
            None,
        );
        let windows = connect_loaded(
            &registry,
            "windows",
            &["rm-pool-windows"],
            64 << 30,
            None,
            None,
        );
        let mut any = host_ids(registry.launch_candidates("octo/app", &required(&["rm-pool-any"])));
        any.sort();
        assert_eq!(any, ["linux", "mac"]);
        assert_eq!(
            host_ids(registry.launch_candidates("octo/app", &required(POOL))),
            ["linux"]
        );
        assert_eq!(
            host_ids(registry.launch_candidates("octo/app", &required(&["rm-pool-any", "heavy"]))),
            ["mac"]
        );
        // The webhook wakes none of them: placement launches one.
        assert_eq!(
            registry.wake_for_job("octo/app", &["rm-pool-any".into()], "d"),
            0
        );
        let hosts = [
            answer(&placement, "linux", linux, Answer::Accept),
            answer(&placement, "mac", mac, Answer::Accept),
            answer(&placement, "windows", windows, Answer::Accept),
        ];
        let key = placement
            .queued("octo/app", &required(&["rm-pool-any"]), 1)
            .expect("a pool job");
        assert_eq!(placement.rebalance(&key).await.accepted, 1);
        let mut seen = Vec::new();
        for host in hosts {
            seen.push(launches(&host.await.expect("host")));
        }
        // Stage 3's order without statistics: the most free memory.
        assert_eq!(seen, [0, 1, 0]);
    }

    /// A host whose CPU is busy or whose disk is low is tried after the rest,
    /// low disk last, with statistics or without; never excluded outright.
    #[tokio::test]
    async fn a_busy_or_nearly_full_host_is_a_last_resort() {
        let (registry, _placement) = setup();
        let low_disk = connect_loaded(
            &registry,
            "low-disk",
            POOL,
            64 << 30,
            Some(5),
            Some(2 << 30),
        );
        let busy = connect_loaded(&registry, "busy", POOL, 48 << 30, Some(95), None);
        let calm = connect_loaded(&registry, "calm", POOL, 8 << 30, Some(89), Some(11 << 30));
        let candidates = || registry.launch_candidates("octo/app", &required(POOL));
        // The heartbeat's disk, else the hello's.
        let disks: BTreeMap<String, Option<u64>> = candidates()
            .into_iter()
            .map(|c| (c.host_id, c.disk_free_bytes))
            .collect();
        assert_eq!(disks["busy"], Some(500 << 30));
        assert_eq!(disks["low-disk"], Some(2 << 30));
        assert_eq!(
            host_ids(rank(candidates(), Guards::default())),
            ["calm", "busy", "low-disk"]
        );
        // Thresholds are settings.
        let lenient = Guards {
            cpu_busy_percent: 100,
            min_disk_free: 1 << 30,
        };
        assert_eq!(
            host_ids(rank(candidates(), lenient)),
            ["low-disk", "busy", "calm"]
        );

        // Weighed: the same order, and the decision says why.
        let (placement, _stats) = measured(
            Placement::with_timings(
                Arc::clone(&registry),
                Duration::from_millis(150),
                Duration::from_secs(300),
            ),
            crate::store::Store::open_in_memory().expect("store"),
        );
        let hosts = [
            answer(&placement, "low-disk", low_disk, Answer::Refuse),
            answer(&placement, "busy", busy, Answer::Accept),
            answer(&placement, "calm", calm, Answer::Refuse),
        ];
        let key = placement
            .queued_job("octo/app", &required(POOL), 1, Some("octo/app/j".into()))
            .expect("pool");
        let mut decision = None;
        let offered = placement.offer(
            &key,
            &HashMap::new(),
            None,
            &mut Rebalanced::default(),
            &mut decision,
        );
        assert_eq!(offered.expect("placed").1, "calm");
        placement.state().leases.clear();
        let decision = decision.expect("recorded").decision;
        let resorts: Vec<(&str, Option<&str>)> = decision
            .scores
            .iter()
            .map(|score| (score.host_id.as_str(), score.last_resort.as_deref()))
            .collect();
        assert_eq!(
            resorts,
            [
                ("calm", None),
                ("busy", Some("cpu_busy")),
                ("low-disk", Some("low_disk"))
            ]
        );
        assert_eq!(decision.scores[0].cpu_load_percent, Some(89));
        assert_eq!(decision.scores[2].disk_free_bytes, Some(2 << 30));
        // The calm host refuses (its slots are taken): the busy one takes it
        // rather than the job waiting.
        assert_eq!(placement.rebalance(&key).await.accepted, 1);
        let mut seen = Vec::new();
        for host in hosts {
            seen.push(launches(&host.await.expect("host")));
        }
        assert_eq!(seen, [0, 1, 1]);

        // The only host left with room is the one low on disk: it gets the job.
        let (registry, placement) = setup();
        let calm = connect_loaded(&registry, "calm", POOL, 8 << 30, Some(10), None);
        let low_disk = connect_loaded(&registry, "low-disk", POOL, 64 << 30, None, Some(1 << 30));
        let hosts = [
            answer(&placement, "calm", calm, Answer::Refuse),
            answer(&placement, "low-disk", low_disk, Answer::Accept),
        ];
        let key = placement
            .queued("octo/app", &required(POOL), 2)
            .expect("pool");
        assert_eq!(placement.rebalance(&key).await.accepted, 1);
        let mut seen = Vec::new();
        for host in hosts {
            seen.push(launches(&host.await.expect("host")));
        }
        assert_eq!(seen, [1, 1], "the calm host first, then the last resort");
    }
}
