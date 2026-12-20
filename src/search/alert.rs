//! Secret-free operator alerts: verified hit, hit that cannot be stored, search halted.
//!
//! Every send runs in its own thread, so storage, checkpoints and the claim service never wait
//! for the network. Only the fixed texts of [`FixedAlert`] are ever sent. A failed send is
//! logged without any detail beyond the error class and retried on a schedule.

use crate::claim::net::error::NetError;
use crate::claim::net::http::Transport;
use crate::claim::net::telegram::{FixedAlert, TelegramNotifier};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

/// Minimum gap between two restart reminders.
pub const REMINDER_MIN_GAP_SECS: u64 = 6 * 60 * 60;
/// File next to `FOUND_KEY*.txt` that remembers when the last reminder was sent.
pub const REMINDER_MARKER_FILENAME: &str = "ALERT_REMINDER_TS";

/// Immediately, after 60 s, 10 min, then 1 h. After the last entry the last gap repeats (see
/// [`Alerter`]), so an alert is retried hourly for as long as the process lives.
pub fn default_retry_schedule() -> Vec<Duration> {
    vec![
        Duration::ZERO,
        Duration::from_secs(60),
        Duration::from_secs(10 * 60),
        Duration::from_secs(60 * 60),
    ]
}

pub trait AlertSender: Send + Sync + 'static {
    fn send(&self, alert: FixedAlert) -> Result<(), NetError>;
}

impl<T: Transport + Send + Sync + 'static> AlertSender for TelegramNotifier<T> {
    fn send(&self, alert: FixedAlert) -> Result<(), NetError> {
        self.send_fixed(alert)
    }
}

/// Sends are retried along `schedule`; once it is used up the last gap repeats until one send
/// succeeds. Production is unbounded; tests may bound it with [`Alerter::with_max_attempts`].
pub struct Alerter<S: AlertSender> {
    sender: Arc<S>,
    schedule: Vec<Duration>,
    max_attempts: Option<usize>,
    halt_alert_started: AtomicBool,
}

impl<S: AlertSender> Alerter<S> {
    pub fn new(sender: S, schedule: Vec<Duration>) -> Self {
        Self {
            sender: Arc::new(sender),
            schedule,
            max_attempts: None,
            halt_alert_started: AtomicBool::new(false),
        }
    }

    /// Limits the number of attempts per alert (tests only; production is unbounded).
    pub fn with_max_attempts(mut self, max_attempts: usize) -> Self {
        self.max_attempts = Some(max_attempts);
        self
    }

    /// Verified hit stored durably. `None` only if the thread could not be created.
    pub fn hit_saved(&self) -> Option<JoinHandle<bool>> {
        self.spawn(FixedAlert::HitSaved)
    }

    /// Verified hit exists but storing it fails.
    pub fn hit_persist_failing(&self) -> Option<JoinHandle<bool>> {
        self.spawn(FixedAlert::HitPersistFailing)
    }

    /// Search halted by a fatal error. At most one alert per process.
    pub fn search_halted(&self) -> Option<JoinHandle<bool>> {
        if self.halt_alert_started.swap(true, Ordering::SeqCst) {
            return None;
        }
        self.spawn(FixedAlert::SearchHalted)
    }

    /// Restart with an existing hit. Sends at most one alert per [`REMINDER_MIN_GAP_SECS`],
    /// remembered in `marker` (mode 0600). Without a recordable marker nothing is sent: a
    /// launchd restart loop must never flood the chat.
    pub fn hit_reminder(&self, marker: &Path, now_unix: u64) -> Option<JoinHandle<bool>> {
        match claim_reminder_slot(marker, now_unix, REMINDER_MIN_GAP_SECS) {
            Ok(true) => self.spawn(FixedAlert::HitReminder),
            Ok(false) => None,
            Err(error) => {
                crate::safe_eprintln!(
                    "WARNING: restart reminder skipped, marker not writable: {error}"
                );
                None
            }
        }
    }

    /// The returned handle yields whether any attempt succeeded. A thread that cannot be
    /// created is logged and reported as `None`; the caller carries on.
    fn spawn(&self, alert: FixedAlert) -> Option<JoinHandle<bool>> {
        let sender = Arc::clone(&self.sender);
        let schedule = self.schedule.clone();
        let max_attempts = self.max_attempts;
        let spawned = thread::Builder::new()
            .name("telegram-alert".to_string())
            .spawn(move || {
                let last_gap = schedule.last().copied().unwrap_or(Duration::ZERO);
                let mut attempt = 0usize;
                loop {
                    if max_attempts.is_some_and(|max| attempt >= max) {
                        return false;
                    }
                    let delay = schedule.get(attempt).copied().unwrap_or(last_gap.max(Duration::from_millis(1)));
                    if !delay.is_zero() {
                        thread::sleep(delay);
                    }
                    attempt += 1;
                    match sender.send(alert) {
                        Ok(()) => return true,
                        Err(error) => {
                            crate::safe_eprintln!(
                                "WARNING: Telegram alert {alert:?} failed (attempt {attempt}): {error}"
                            );
                        }
                    }
                }
            });
        match spawned {
            Ok(handle) => Some(handle),
            Err(error) => {
                crate::safe_eprintln!("WARNING: cannot start Telegram alert thread: {error}");
                None
            }
        }
    }
}

/// Decides whether a reminder is due and, if so, records `now_unix` before returning `true`.
pub fn claim_reminder_slot(
    marker: &Path,
    now_unix: u64,
    min_gap_secs: u64,
) -> Result<bool, String> {
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let last = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(marker)
        .ok()
        .and_then(|file| {
            use std::io::Read as _;
            let mut text = String::new();
            file.take(64).read_to_string(&mut text).ok()?;
            text.trim().parse::<u64>().ok()
        });
    if let Some(last) = last {
        // A timestamp from the future by more than one gap is corrupt and must not mute
        // the alert forever.
        let plausible = last <= now_unix.saturating_add(min_gap_secs);
        if plausible && now_unix.saturating_sub(last) < min_gap_secs {
            return Ok(false);
        }
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(marker)
        .map_err(|error| format!("{error}"))?;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
        .map_err(|error| format!("{error}"))?;
    file.write_all(format!("{now_unix}\n").as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|error| format!("{error}"))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;

    struct FakeSender {
        sent: Mutex<Vec<FixedAlert>>,
        fail_first: AtomicUsize,
    }
    impl FakeSender {
        fn new(fail_first: usize) -> Arc<Self> {
            Arc::new(Self {
                sent: Mutex::new(Vec::new()),
                fail_first: AtomicUsize::new(fail_first),
            })
        }
    }
    struct Shared(Arc<FakeSender>);
    impl AlertSender for Shared {
        fn send(&self, alert: FixedAlert) -> Result<(), NetError> {
            self.0.sent.lock().unwrap().push(alert);
            if self
                .0
                .fail_first
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
            {
                return Err(NetError::BadResponse);
            }
            Ok(())
        }
    }

    fn fast() -> Vec<Duration> {
        vec![
            Duration::ZERO,
            Duration::from_millis(1),
            Duration::from_millis(1),
        ]
    }

    fn temp_marker(label: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "puzzle71-alert-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        dir.join(REMINDER_MARKER_FILENAME)
    }

    #[test]
    fn each_event_sends_its_fixed_text_exactly_once() {
        for (event, expected) in [
            (0, FixedAlert::HitSaved),
            (1, FixedAlert::HitPersistFailing),
            (2, FixedAlert::SearchHalted),
        ] {
            let fake = FakeSender::new(0);
            let alerter = Alerter::new(Shared(Arc::clone(&fake)), fast());
            let handle = match event {
                0 => alerter.hit_saved().expect("thread"),
                1 => alerter.hit_persist_failing().expect("thread"),
                _ => alerter.search_halted().expect("first halt alert"),
            };
            assert!(handle.join().unwrap());
            assert_eq!(*fake.sent.lock().unwrap(), vec![expected]);
        }
    }

    #[test]
    fn failed_sends_are_retried_until_one_succeeds_then_stop() {
        let fake = FakeSender::new(2);
        let alerter = Alerter::new(Shared(Arc::clone(&fake)), fast());
        assert!(alerter.hit_saved().unwrap().join().unwrap());
        assert_eq!(fake.sent.lock().unwrap().len(), 3, "2 failures + 1 success");
    }

    #[test]
    fn persistent_failure_stops_after_the_schedule_without_panic() {
        let fake = FakeSender::new(usize::MAX);
        let alerter = Alerter::new(Shared(Arc::clone(&fake)), fast()).with_max_attempts(3);
        assert!(!alerter.hit_saved().unwrap().join().unwrap());
        assert_eq!(fake.sent.lock().unwrap().len(), 3);
    }

    #[test]
    fn retries_continue_past_the_schedule_until_one_succeeds() {
        // The schedule has three entries; five failures must not end the retrying.
        let fake = FakeSender::new(5);
        let alerter = Alerter::new(Shared(Arc::clone(&fake)), fast());
        assert!(alerter.hit_saved().unwrap().join().unwrap());
        assert_eq!(fake.sent.lock().unwrap().len(), 6, "5 failures + 1 success");
    }

    #[test]
    fn bounded_variant_stops_exactly_at_the_limit_beyond_the_schedule() {
        let fake = FakeSender::new(usize::MAX);
        let alerter = Alerter::new(Shared(Arc::clone(&fake)), fast()).with_max_attempts(7);
        assert!(!alerter.hit_saved().unwrap().join().unwrap());
        assert_eq!(fake.sent.lock().unwrap().len(), 7);
    }

    /// Sender that blocks until the test releases it.
    struct BlockingSender {
        release: Mutex<std::sync::mpsc::Receiver<()>>,
        entered: AtomicUsize,
    }
    impl AlertSender for BlockingSender {
        fn send(&self, _alert: FixedAlert) -> Result<(), NetError> {
            self.entered.fetch_add(1, Ordering::SeqCst);
            let _ = self.release.lock().unwrap().recv();
            Ok(())
        }
    }

    #[test]
    fn a_blocked_sender_never_blocks_the_caller() {
        use std::time::Instant;
        const BOUND: Duration = Duration::from_millis(200);
        let (release, receiver) = std::sync::mpsc::channel();
        let sender = BlockingSender {
            release: Mutex::new(receiver),
            entered: AtomicUsize::new(0),
        };
        let alerter = Arc::new(Alerter::new(sender, fast()));
        let marker = temp_marker("blocking");

        // The calls run in a helper thread so that a caller that blocks fails the test on
        // the time bound instead of hanging it.
        let (done, done_rx) = std::sync::mpsc::channel();
        let caller = {
            let alerter = Arc::clone(&alerter);
            let marker = marker.clone();
            thread::spawn(move || {
                let handles = [
                    alerter.hit_saved(),
                    alerter.hit_persist_failing(),
                    alerter.search_halted(),
                    alerter.hit_reminder(&marker, 1_800_000_000),
                ];
                let _ = done.send(());
                handles
            })
        };
        let in_time = done_rx.recv_timeout(BOUND).is_ok();
        if !in_time {
            // Unstick everything so the test can fail cleanly.
            for _ in 0..16 {
                let _ = release.send(());
            }
        }
        let handles: Vec<_> = caller
            .join()
            .unwrap()
            .into_iter()
            .map(|h| h.expect("every call spawned a thread"))
            .collect();
        assert!(
            in_time,
            "alert calls were still blocked after {BOUND:?} while the sender was stuck"
        );

        // The senders are really stuck inside the transport right now.
        let deadline = Instant::now() + Duration::from_secs(5);
        while alerter.sender.entered.load(Ordering::SeqCst) < 4 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(alerter.sender.entered.load(Ordering::SeqCst), 4);
        for _ in 0..4 {
            release.send(()).unwrap();
        }
        for handle in handles {
            assert!(handle.join().unwrap());
        }
        std::fs::remove_dir_all(marker.parent().unwrap()).unwrap();
    }

    #[test]
    fn symlinked_marker_is_refused_and_its_target_untouched() {
        let marker = temp_marker("symlink");
        let target = marker.parent().unwrap().join("victim");
        std::fs::write(&target, "keep").unwrap();
        std::os::unix::fs::symlink(&target, &marker).unwrap();
        assert!(claim_reminder_slot(&marker, 1_000_000, 100).is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
        std::fs::remove_dir_all(marker.parent().unwrap()).unwrap();
    }

    #[test]
    fn halt_alert_is_sent_at_most_once_per_process() {
        let fake = FakeSender::new(0);
        let alerter = Alerter::new(Shared(Arc::clone(&fake)), fast());
        alerter.search_halted().expect("first").join().unwrap();
        assert!(alerter.search_halted().is_none());
        assert!(alerter.search_halted().is_none());
        assert_eq!(fake.sent.lock().unwrap().len(), 1);
    }

    #[test]
    fn restart_reminder_is_throttled_to_one_per_six_hours() {
        let marker = temp_marker("throttle");
        let fake = FakeSender::new(0);
        let alerter = Alerter::new(Shared(Arc::clone(&fake)), fast());
        let t0 = 1_800_000_000;
        // A launchd-style restart loop: many starts within seconds.
        let mut handles = Vec::new();
        for i in 0..20 {
            handles.extend(alerter.hit_reminder(&marker, t0 + i));
        }
        assert_eq!(handles.len(), 1);
        for handle in handles {
            handle.join().unwrap();
        }
        // Just inside the gap: still muted. At the gap: due again.
        assert!(
            alerter
                .hit_reminder(&marker, t0 + REMINDER_MIN_GAP_SECS - 1)
                .is_none()
        );
        let again = alerter
            .hit_reminder(&marker, t0 + REMINDER_MIN_GAP_SECS)
            .expect("due after six hours");
        again.join().unwrap();
        assert_eq!(
            *fake.sent.lock().unwrap(),
            vec![FixedAlert::HitReminder, FixedAlert::HitReminder]
        );
        let mode = std::fs::metadata(&marker).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        std::fs::remove_dir_all(marker.parent().unwrap()).unwrap();
    }

    #[test]
    fn corrupt_or_future_marker_does_not_mute_the_reminder_forever() {
        let marker = temp_marker("corrupt");
        std::fs::write(&marker, "not a number").unwrap();
        assert_eq!(claim_reminder_slot(&marker, 1_000_000, 100), Ok(true));
        std::fs::write(&marker, "99999999999\n").unwrap();
        assert_eq!(claim_reminder_slot(&marker, 1_000_000, 100), Ok(true));
        std::fs::remove_dir_all(marker.parent().unwrap()).unwrap();
    }

    #[test]
    fn unwritable_marker_sends_nothing() {
        let marker = std::env::temp_dir()
            .join("puzzle71-no-such-dir-for-marker")
            .join(REMINDER_MARKER_FILENAME);
        let fake = FakeSender::new(0);
        let alerter = Alerter::new(Shared(Arc::clone(&fake)), fast());
        assert!(alerter.hit_reminder(&marker, 5).is_none());
        assert!(fake.sent.lock().unwrap().is_empty());
    }

    #[test]
    fn telegram_failure_through_the_real_notifier_does_not_panic() {
        use crate::claim::net::allowlist::Method;
        use crate::claim::net::http::HttpResponse;
        struct Down;
        impl Transport for Down {
            fn execute(
                &self,
                _: Method,
                _: &str,
                _: Option<&str>,
                _: u64,
            ) -> Result<HttpResponse, NetError> {
                Err(NetError::BadResponse)
            }
        }
        // Missing config file: the notifier fails before any transport use.
        let notifier = TelegramNotifier::new(Down, std::path::PathBuf::from("/nonexistent/x.json"));
        let alerter = Alerter::new(notifier, fast());
        let alerter = alerter.with_max_attempts(2);
        assert!(!alerter.hit_saved().unwrap().join().unwrap());
    }
}
