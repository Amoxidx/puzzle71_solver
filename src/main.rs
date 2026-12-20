//! Bitcoin Puzzle #71 Local Energy-Efficient Lottery Solver & Web Control Center.
//!
//! Exclusively targets Bitcoin Puzzle #71.
//! Local search for Apple Silicon; hit notifications and claims use network services.

use puzzle71_solver::bench::run_comprehensive_benchmark;
use puzzle71_solver::claim::{
    ClaimService, CurlTransport, EsploraUtxoSource, FoundKeyFile, SlipstreamSubmitter,
    TelegramNotifier, find_verified_found_key,
};
use puzzle71_solver::cli::{CliAction, CliOptions};
use puzzle71_solver::crypto::cpu_engine::run_mini_puzzle_test;
use puzzle71_solver::hit_handler::{
    FOUND_KEY_FILENAME, VerifiedHit, recover_staged_hit, verify_candidate,
};
use puzzle71_solver::metal_engine::metal_solver::MetalSolver;
use puzzle71_solver::power::controller::{PowerGovernor, PowerMode};
use puzzle71_solver::puzzle_config::{RANGE_MAX, RANGE_MIN, TARGET_ADDRESS, TARGET_HASH160};
use puzzle71_solver::search::alert::{Alerter, REMINDER_MARKER_FILENAME, default_retry_schedule};
use puzzle71_solver::search::block_progress::BlockProgress;
use puzzle71_solver::search::block_scan::{
    BlockHooks, BlockOutcome, BlockSpec, CandidateChecker, DispatchShape, NextShape, scan_block,
};
use puzzle71_solver::search::checkpoint::DEFAULT_CHECKPOINT_FILE;
use puzzle71_solver::search::finalize::{FinalizeOps, finalize_session};
use puzzle71_solver::search::profile::dispatch_profile;
use puzzle71_solver::search::recheck::RecheckPlan;
use puzzle71_solver::search::rng::select_random_block_start;
use puzzle71_solver::search::store::{CheckpointLock, CheckpointStore};
use puzzle71_solver::ui::terminal::SolverStats;
use puzzle71_solver::web::server::{
    PublicClaimSnapshot, PublicHitStatus, SharedSolverState, start_web_server,
};

use std::env;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

fn main() {
    let CliOptions {
        mode,
        electricity_price,
        block_size,
        web_host,
        web_port,
        enable_tui,
        action,
        recheck_source,
        prepare_recheck_from,
    } = CliOptions::parse(env::args().skip(1)).unwrap_or_else(|error| {
        eprintln!("{error}");
        std::process::exit(1);
    });
    match action {
        CliAction::Search => {}
        CliAction::Help => {
            print_help();
            return;
        }
        CliAction::Benchmark => {
            if let Err(error) = run_comprehensive_benchmark(electricity_price) {
                eprintln!("Benchmark failed: {error}");
                std::process::exit(1);
            }
            return;
        }
        CliAction::SelfTest => {
            run_self_test();
            return;
        }
        CliAction::TelegramTest => {
            let notifier = TelegramNotifier::new(CurlTransport, telegram_config_path());
            match notifier.send_test_alert() {
                Ok(()) => println!("Telegram-Test gesendet"),
                Err(error) => {
                    eprintln!("Telegram-Test fehlgeschlagen: {error}");
                    std::process::exit(1);
                }
            }
            return;
        }
        CliAction::PrepareRecheck => {
            let result = (|| {
                let plan = RecheckPlan::load(
                    recheck_source.as_ref().expect("validated source"),
                    block_size,
                )?;
                let lock = CheckpointLock::acquire_recheck(DEFAULT_CHECKPOINT_FILE, &plan)?;
                let store = CheckpointStore::initialize_recheck(
                    lock,
                    block_size,
                    plan,
                    prepare_recheck_from.expect("validated history copy"),
                )?;
                let progress = store.recheck_progress().expect("initialized recheck");
                println!(
                    "Prepared targeted recheck: {} blocks, source {}. No search started.",
                    progress.identity.total_blocks, progress.identity.source_sha256
                );
                Ok::<_, String>(())
            })();
            if let Err(error) = result {
                eprintln!("Cannot prepare targeted recheck: {error}");
                std::process::exit(1);
            }
            return;
        }
    }

    // Retain a source error until after verified-hit recovery. A broken history must
    // not prevent access to a securely saved hit; it must still prevent searching.
    let recheck_plan = recheck_source
        .as_ref()
        .map(|source| RecheckPlan::load(source, block_size))
        .transpose();

    // Step 1: Execute mandatory CPU cryptographic and 24-bit Mini-Puzzle test
    println!("Executing mandatory cryptographic and 24-bit Mini-Puzzle self-test...");
    run_self_test();

    // Step 2: Set up graceful SIGINT / SIGTERM signal handling
    unsafe {
        libc::signal(libc::SIGINT, handle_sigint as *const () as usize);
        libc::signal(libc::SIGTERM, handle_sigint as *const () as usize);
    }

    init_alerter();

    // Protect search progress and recovered claims before either path can write.
    let checkpoint_lock = acquire_search_lock(
        recheck_source.as_deref(),
        recheck_plan.as_ref().ok().and_then(Option::as_ref),
    )
    .unwrap_or_else(|error| {
        eprintln!("CRITICAL: {error}");
        std::process::exit(1);
    });

    let found_key_scan =
        find_verified_found_key(Path::new("."), TARGET_HASH160, RANGE_MIN..=RANGE_MAX);
    if let Some(found_path) = found_key_scan.found {
        resume_from_found_key(
            &web_host,
            web_port,
            found_path,
            found_key_scan.timestamp_unix,
        );
        return;
    }
    if !found_key_scan.unloadable.is_empty() {
        let details = found_key_scan
            .unloadable
            .iter()
            .map(|(name, reason)| format!("{name}: {reason:?}"))
            .collect::<Vec<_>>()
            .join(", ");
        eprintln!("WARNING: FOUND_KEY file present but not loadable ({details})");
    }
    match recover_staged_hit(Path::new(".")) {
        Ok(Some(hit)) => {
            resume_from_staged_hit(&web_host, web_port, hit);
            return;
        }
        Ok(None) => {}
        Err(error) => {
            eprintln!("Cannot inspect recoverable hit files: {error}");
            std::process::exit(1);
        }
    }

    // Step 3: Load existing checkpoint if available
    let mut checkpoint = recheck_plan
        .and_then(|plan| match plan {
            Some(plan) => CheckpointStore::open_recheck(checkpoint_lock, block_size, plan),
            None => CheckpointStore::open(checkpoint_lock, block_size),
        })
        .unwrap_or_else(|e| {
            eprintln!("CRITICAL: Refusing to ignore invalid checkpoint: {}", e);
            std::process::exit(1);
        });
    println!(
        "Loaded checkpoint: {} keys previously tested across {} blocks.",
        checkpoint.total_keys_tested(),
        checkpoint.total_blocks_tested()
    );

    // Step 4: Setup shared state & launch Localhost Web Dashboard Server
    let shared_state = SharedSolverState::new();
    shared_state.request_mode(mode);
    *shared_state.runtime_secs.lock().unwrap() = checkpoint.total_runtime_secs();
    *shared_state.total_keys_tested.lock().unwrap() = checkpoint.total_keys_tested();
    shared_state
        .total_blocks_tested
        .store(checkpoint.total_blocks_tested(), Ordering::SeqCst);
    shared_state
        .checkpoint_saved_timestamp
        .store(checkpoint.last_saved_timestamp(), Ordering::SeqCst);
    shared_state
        .progress_available
        .store(true, Ordering::SeqCst);
    *shared_state.recheck_progress.lock().unwrap() = checkpoint.recheck_progress();

    start_web_server(&web_host, web_port, shared_state.clone()).unwrap_or_else(|e| {
        eprintln!(
            "CRITICAL: Could not start web server on {}:{}: {}",
            web_host, web_port, e
        );
        std::process::exit(1);
    });

    // Step 5: Initialize Metal GPU solver and Power Governor
    let solver = MetalSolver::new().expect("Failed to initialize Metal GPU Solver");
    solver
        .self_test()
        .expect("Independent GPU self-test failed; refusing to search");
    let mut governor = PowerGovernor::new(mode);
    shared_state.publish_governor_duty(mode, governor.target_duty_cycle());

    let mut total_keys_session = 0u128;
    let mut active_runtime_session = Duration::ZERO;
    let runtime_before_session = checkpoint.total_runtime_secs();
    let mut last_render_instant = Instant::now();
    let mut last_save_instant = Instant::now();
    let mut pause_checkpoint_saved = false;
    let mut terminal_state = false;
    let mut pending_hit: Option<VerifiedHit> = None;

    println!(
        "Starting Bitcoin Puzzle #71 lottery search in [{}] mode...",
        mode.name()
    );

    // Step 6: Main Lottery Search Loop
    'search: while !SHUTDOWN_SIGNAL.load(Ordering::SeqCst) {
        if checkpoint.is_complete() {
            println!("Every block in the configured keyspace has completed.");
            break 'search;
        }
        if !shared_state.is_running.load(Ordering::SeqCst) {
            *shared_state.current_keys_per_sec.lock().unwrap() = 0.0;
            if !pause_checkpoint_saved {
                if let Err(error) = persist_checkpoint(
                    &mut checkpoint,
                    runtime_before_session,
                    active_runtime_session,
                    &shared_state,
                ) {
                    set_fatal_error(&shared_state, error);
                    terminal_state = true;
                    break 'search;
                }
                pause_checkpoint_saved = true;
            }
            thread::sleep(Duration::from_millis(200));
            continue;
        }
        pause_checkpoint_saved = false;

        let web_mode = *shared_state.mode.lock().unwrap();
        governor.set_mode(web_mode);

        // Pending archived blocks bypass global dedup; once done, use the existing RNG.
        let rechecking = checkpoint.next_recheck_block();
        let block_start = if let Some(index) = rechecking {
            RANGE_MIN + index as u128 * block_size
        } else {
            match select_random_block_start(block_size) {
                Ok(k) => k,
                Err(e) => {
                    set_fatal_error(&shared_state, format!("Secure RNG failed: {}", e));
                    terminal_state = true;
                    break 'search;
                }
            }
        };

        let block_index = ((block_start - RANGE_MIN) / block_size) as u64;

        // Skip if already scanned
        if rechecking.is_none() && checkpoint.is_scanned(block_index) {
            continue;
        }

        let mut progress = BlockProgress::new(block_size).expect("validated block size");
        let checker = CandidateChecker {
            target_hash160: TARGET_HASH160,
            verify: &verify_candidate,
            evidence_dir: PathBuf::from("."),
            rescan_workers: thread::available_parallelism().map_or(4, |n| n.get()),
        };
        let mut hooks = MainHooks {
            shared_state: &shared_state,
            governor: &mut governor,
            checkpoint: &mut checkpoint,
            total_keys_session: &mut total_keys_session,
            active_runtime_session: &mut active_runtime_session,
            runtime_before_session,
            last_save_instant: &mut last_save_instant,
            pause_checkpoint_saved: &mut pause_checkpoint_saved,
            requested_mode: mode,
            cycle_started: Instant::now(),
        };
        let outcome = scan_block(
            &solver,
            &checker,
            &BlockSpec {
                index: block_index,
                start: block_start,
            },
            &mut progress,
            &mut hooks,
        );
        match outcome {
            BlockOutcome::Completed => {}
            BlockOutcome::Hit(hit) => {
                shared_state.is_running.store(false, Ordering::SeqCst);
                *shared_state.hit.lock().unwrap() = Some(PublicHitStatus {
                    bitcoin_address: hit.bitcoin_address().to_string(),
                    saved_filename: String::new(),
                    timestamp_unix: hit.timestamp_unix(),
                    storage_pending: true,
                });

                puzzle71_solver::safe_println!("\n  PUZZLE #71 MATCH VERIFIED AND CONFIRMED!");
                puzzle71_solver::safe_println!("  Bitcoin Adresse:   {}", hit.bitcoin_address());
                puzzle71_solver::safe_println!(
                    "  Saving the verified hit locally with owner-only permissions..."
                );
                puzzle71_solver::safe_println!("  DO NOT UPLOAD OR SHARE THIS KEY!");
                pending_hit = Some(hit);
                terminal_state = true;
                break 'search;
            }
            BlockOutcome::Fatal(error) => {
                set_fatal_error(&shared_state, error);
                terminal_state = true;
                break 'search;
            }
            BlockOutcome::Interrupted => break 'search,
        }

        // Commit only a completely processed block to durable coverage.
        if let Err(error) = checkpoint.complete_block(
            block_index,
            runtime_before_session + active_runtime_session.as_secs_f64(),
        ) {
            set_fatal_error(&shared_state, error);
            terminal_state = true;
            break 'search;
        }
        *shared_state.total_keys_tested.lock().unwrap() = checkpoint.total_keys_tested();
        shared_state
            .total_blocks_tested
            .store(checkpoint.total_blocks_tested(), Ordering::SeqCst);
        shared_state
            .checkpoint_saved_timestamp
            .store(checkpoint.last_saved_timestamp(), Ordering::SeqCst);
        *shared_state.recheck_progress.lock().unwrap() = checkpoint.recheck_progress();

        // Render TUI periodically (every 1 second if enabled)
        if enable_tui && last_render_instant.elapsed() >= Duration::from_secs(1) {
            let avg_rate =
                total_keys_session as f64 / active_runtime_session.as_secs_f64().max(0.001);
            let current_metrics = governor.update();

            let stats = SolverStats {
                mode: governor.mode,
                keys_tested: checkpoint.total_keys_tested(),
                blocks_tested: checkpoint.total_blocks_tested(),
                elapsed_duration: Duration::from_secs_f64(
                    runtime_before_session + active_runtime_session.as_secs_f64(),
                ),
                current_keys_per_sec: *shared_state.current_keys_per_sec.lock().unwrap(),
                avg_keys_per_sec: avg_rate,
                system_metrics: current_metrics,
                electricity_eur_per_kwh: electricity_price,
            };

            stats.render();
            last_render_instant = Instant::now();
        }

        // Save checkpoint periodically (every 10 seconds)
        if last_save_instant.elapsed() >= Duration::from_secs(10) {
            if let Err(error) = persist_checkpoint(
                &mut checkpoint,
                runtime_before_session,
                active_runtime_session,
                &shared_state,
            ) {
                set_fatal_error(&shared_state, error);
                terminal_state = true;
                break 'search;
            }
            last_save_instant = Instant::now();
        }
    }

    shared_state.is_running.store(false, Ordering::SeqCst);
    *shared_state.current_keys_per_sec.lock().unwrap() = 0.0;
    // The verified hit is stored first, then the checkpoint, then the claim service starts.
    let final_checkpoint_saved = finalize_session(
        pending_hit,
        &mut MainFinalize {
            shared_state: &shared_state,
            checkpoint: &mut checkpoint,
            runtime_before_session,
            active_runtime_session,
        },
    );

    if terminal_state && !SHUTDOWN_SIGNAL.load(Ordering::SeqCst) {
        println!("Dashboard remains available for the final status. Press CTRL+C to exit.");
        while !SHUTDOWN_SIGNAL.load(Ordering::SeqCst) {
            thread::sleep(Duration::from_millis(250));
        }
    }

    if final_checkpoint_saved {
        println!("\nShutdown complete. Final checkpoint is synchronized.");
    } else {
        eprintln!(
            "\nShutdown complete with a checkpoint error; preserve the snapshot and journal for recovery."
        );
    }
}

fn resume_from_found_key(
    web_host: &str,
    web_port: u16,
    found_path: PathBuf,
    timestamp_unix: Option<u64>,
) {
    let shared_state = SharedSolverState::new();
    shared_state.is_running.store(false, Ordering::SeqCst);
    let timestamp_unix = timestamp_unix.unwrap_or(0);
    let saved_filename = found_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("FOUND_KEY.txt")
        .to_string();
    *shared_state.hit.lock().unwrap() = Some(PublicHitStatus {
        bitcoin_address: TARGET_ADDRESS.to_string(),
        saved_filename,
        timestamp_unix,
        storage_pending: false,
    });
    start_web_server(web_host, web_port, shared_state.clone()).unwrap_or_else(|e| {
        eprintln!(
            "CRITICAL: Could not start web server on {}:{}: {}",
            web_host, web_port, e
        );
        std::process::exit(1);
    });
    send_restart_reminder(found_path.parent());
    init_claim_service(&shared_state, found_path);
    println!("Dashboard remains available for the recovered claim. Press CTRL+C to exit.");
    while !SHUTDOWN_SIGNAL.load(Ordering::SeqCst) {
        thread::sleep(Duration::from_millis(250));
    }
    println!("\nShutdown complete.");
}

/// A graceful shutdown waits for the only verified candidate to become durable.
/// Forced process termination or permanently unavailable storage cannot be made lossless.
fn wait_for_hit_persistence(mut hit: VerifiedHit, shared_state: &SharedSolverState) -> PathBuf {
    let mut last_reported_error = None;
    loop {
        match hit.persist(Path::new(FOUND_KEY_FILENAME)) {
            Ok(path) => {
                let filename = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or(FOUND_KEY_FILENAME)
                    .to_string();
                *shared_state.hit.lock().unwrap() = Some(PublicHitStatus {
                    bitcoin_address: hit.bitcoin_address().to_string(),
                    saved_filename: filename.clone(),
                    timestamp_unix: hit.timestamp_unix(),
                    storage_pending: false,
                });
                *shared_state.last_error.lock().unwrap() = None;
                puzzle71_solver::safe_println!(
                    "Verified hit saved locally to {filename} (mode 0600)."
                );
                if let Some(alerter) = ALERTER.get() {
                    let _ = alerter.hit_saved();
                }
                return path;
            }
            Err(error) => {
                if last_reported_error.is_none()
                    && let Some(alerter) = ALERTER.get()
                {
                    // Only the first failure alerts; the retry loop below is unchanged.
                    let _ = alerter.hit_persist_failing();
                }
                if last_reported_error.as_ref() != Some(&error) {
                    puzzle71_solver::safe_eprintln!(
                        "Verified hit retained; secure storage will retry: {error}"
                    );
                    last_reported_error = Some(error.clone());
                }
                *shared_state.last_error.lock().unwrap() = Some(error);
                // Do not discard the only confirmed key on SIGTERM/SIGINT while storage fails.
                thread::sleep(Duration::from_secs(2));
            }
        }
    }
}

fn resume_from_staged_hit(web_host: &str, web_port: u16, hit: VerifiedHit) {
    let shared_state = SharedSolverState::new();
    shared_state.is_running.store(false, Ordering::SeqCst);
    *shared_state.hit.lock().unwrap() = Some(PublicHitStatus {
        bitcoin_address: hit.bitcoin_address().to_string(),
        saved_filename: String::new(),
        timestamp_unix: hit.timestamp_unix(),
        storage_pending: true,
    });
    start_web_server(web_host, web_port, shared_state.clone()).unwrap_or_else(|error| {
        eprintln!("Cannot start recovered-hit dashboard: {error}");
        std::process::exit(1);
    });
    send_restart_reminder(None);
    let path = wait_for_hit_persistence(hit, &shared_state);
    if !SHUTDOWN_SIGNAL.load(Ordering::SeqCst) {
        init_claim_service(&shared_state, path);
        while !SHUTDOWN_SIGNAL.load(Ordering::SeqCst) {
            thread::sleep(Duration::from_millis(250));
        }
    }
}

fn telegram_config_path() -> PathBuf {
    let home = env::var_os("HOME").unwrap_or_default();
    PathBuf::from(home).join("Library/Application Support/puzzle71/telegram.json")
}

fn init_claim_service(shared_state: &SharedSolverState, found_key_path: PathBuf) {
    let mut service = ClaimService::new(
        EsploraUtxoSource::new(CurlTransport),
        SlipstreamSubmitter::new(CurlTransport),
        FoundKeyFile::new(found_key_path),
        PathBuf::from("CLAIM_SUBMITTED.json"),
    );
    service.on_verified_hit();
    {
        let mut slot = shared_state.claim.lock().unwrap();
        *slot = Some(Box::new(service));
        if let Some(svc) = slot.as_ref() {
            *shared_state.claim_snapshot.lock().unwrap() =
                Some(PublicClaimSnapshot::from_service(svc.as_ref()));
        }
    }
    let claim = shared_state.claim.clone();
    let snapshot = shared_state.claim_snapshot.clone();
    thread::spawn(move || {
        loop {
            thread::sleep(Duration::from_secs(60));
            let mut slot = match claim.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            let Some(svc) = slot.as_mut() else {
                continue;
            };
            svc.poll();
            *snapshot.lock().unwrap() = Some(PublicClaimSnapshot::from_service(svc.as_ref()));
        }
    });
}

fn persist_checkpoint(
    checkpoint: &mut CheckpointStore,
    runtime_before_session: f64,
    active_runtime_session: Duration,
    shared_state: &SharedSolverState,
) -> Result<(), String> {
    checkpoint.persist_runtime(runtime_before_session + active_runtime_session.as_secs_f64())?;
    shared_state
        .checkpoint_saved_timestamp
        .store(checkpoint.last_saved_timestamp(), Ordering::SeqCst);
    Ok(())
}

fn acquire_search_lock(
    source: Option<&Path>,
    plan: Option<&RecheckPlan>,
) -> Result<CheckpointLock, String> {
    if let Some(plan) = plan {
        return CheckpointLock::acquire_recheck(DEFAULT_CHECKPOINT_FILE, plan);
    }
    // Even a malformed source must not be chmodded as the writer lock during hit
    // recovery. General lock acquisition independently rejects hardlinks/symlinks.
    if let Some(source) = source
        && source
            .canonicalize()
            .ok()
            .zip(
                Path::new(DEFAULT_CHECKPOINT_FILE)
                    .with_extension("lock")
                    .canonicalize()
                    .ok(),
            )
            .is_some_and(|(source, lock)| source == lock)
    {
        return Err("Refusing writer lock alias of recheck source".into());
    }
    CheckpointLock::acquire(DEFAULT_CHECKPOINT_FILE)
}

fn set_fatal_error(shared_state: &SharedSolverState, error: String) {
    puzzle71_solver::safe_eprintln!("CRITICAL: {}", error);
    shared_state.is_running.store(false, Ordering::SeqCst);
    *shared_state.last_error.lock().unwrap() = Some(error);
    if let Some(alerter) = ALERTER.get() {
        // At most one alert per process; the text never contains the error.
        let _ = alerter.search_halted();
    }
}

type TelegramAlerter = Alerter<TelegramNotifier<CurlTransport>>;
static ALERTER: OnceLock<TelegramAlerter> = OnceLock::new();

/// Arms the secret-free Telegram alerts. A missing or invalid configuration is a loud
/// warning, never an abort: the alerts retry on every event and pick up a repaired file.
fn init_alerter() {
    let notifier = TelegramNotifier::new(CurlTransport, telegram_config_path());
    match notifier.check_config() {
        Ok(()) => println!("Telegram alerts armed (hit, hit storage failure, search halted)."),
        Err(error) => eprintln!(
            "WARNING: Telegram alerts are NOT armed ({error}); hits and halts will go unreported \
             until {} is valid.",
            telegram_config_path().display()
        ),
    }
    let _ = ALERTER.set(Alerter::new(notifier, default_retry_schedule()));
}

/// Reminder after a restart with an existing hit, at most one per six hours, remembered in a
/// small 0600 file next to FOUND_KEY so a launchd restart loop cannot flood the chat.
fn send_restart_reminder(dir: Option<&Path>) {
    let Some(alerter) = ALERTER.get() else {
        return;
    };
    let dir = dir
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let _ = alerter.hit_reminder(&dir.join(REMINDER_MARKER_FILENAME), now);
}

/// Pause handling, power profile, metrics and periodic checkpoints around each dispatch.
struct MainHooks<'a> {
    shared_state: &'a SharedSolverState,
    governor: &'a mut PowerGovernor,
    checkpoint: &'a mut CheckpointStore,
    total_keys_session: &'a mut u128,
    active_runtime_session: &'a mut Duration,
    runtime_before_session: f64,
    last_save_instant: &'a mut Instant,
    pause_checkpoint_saved: &'a mut bool,
    requested_mode: PowerMode,
    cycle_started: Instant,
}

impl BlockHooks for MainHooks<'_> {
    fn next_shape(&mut self) -> NextShape {
        loop {
            if SHUTDOWN_SIGNAL.load(Ordering::SeqCst) {
                return NextShape::Shutdown;
            }
            if !self.shared_state.is_running.load(Ordering::SeqCst) {
                *self.shared_state.current_keys_per_sec.lock().unwrap() = 0.0;
                if !*self.pause_checkpoint_saved {
                    if let Err(error) = persist_checkpoint(
                        self.checkpoint,
                        self.runtime_before_session,
                        *self.active_runtime_session,
                        self.shared_state,
                    ) {
                        return NextShape::Fatal(error);
                    }
                    *self.pause_checkpoint_saved = true;
                }
                thread::sleep(Duration::from_millis(100));
                continue;
            }
            *self.pause_checkpoint_saved = false;

            self.requested_mode = *self.shared_state.mode.lock().unwrap();
            self.governor.set_mode(self.requested_mode);
            let profile = dispatch_profile(self.requested_mode);
            self.cycle_started = Instant::now();
            return NextShape::Shape(DispatchShape {
                steps: profile.steps,
                batch_keys: profile.batch_keys(),
            });
        }
    }

    fn sub_range_done(&mut self, sub_keys: u128, gpu_duration: Duration) -> Result<(), String> {
        let shared_state = self.shared_state;
        *self.total_keys_session += sub_keys;

        let metrics = self.governor.update();
        let throttle_sleep = self.governor.required_idle_duration(gpu_duration);
        let throttle_started = Instant::now();
        if throttle_sleep > Duration::ZERO {
            thread::sleep(throttle_sleep);
        }
        let actual_throttle_sleep = throttle_started.elapsed();

        let cycle_elapsed = self.cycle_started.elapsed();
        *self.active_runtime_session += cycle_elapsed;
        let current_rate = sub_keys as f64 / cycle_elapsed.as_secs_f64().max(0.001);
        let avg_rate =
            *self.total_keys_session as f64 / self.active_runtime_session.as_secs_f64().max(0.001);

        *shared_state.current_keys_per_sec.lock().unwrap() = current_rate;
        *shared_state.avg_keys_per_sec.lock().unwrap() = avg_rate;
        *shared_state.estimated_package_power_watts.lock().unwrap() = metrics.package_power_watts;
        *shared_state.estimated_soc_temp_celsius.lock().unwrap() = metrics.soc_temp_celsius;
        *shared_state.process_cpu_load_pct.lock().unwrap() = metrics.cpu_load_pct;
        *shared_state.runtime_secs.lock().unwrap() =
            self.runtime_before_session + self.active_runtime_session.as_secs_f64();
        shared_state.publish_governor_duty(self.requested_mode, self.governor.target_duty_cycle());
        *shared_state.last_gpu_active_ms.lock().unwrap() = gpu_duration.as_secs_f64() * 1000.0;
        *shared_state.last_throttle_sleep_ms.lock().unwrap() =
            actual_throttle_sleep.as_secs_f64() * 1000.0;

        if self.last_save_instant.elapsed() >= Duration::from_secs(10) {
            persist_checkpoint(
                self.checkpoint,
                self.runtime_before_session,
                *self.active_runtime_session,
                shared_state,
            )?;
            *self.last_save_instant = Instant::now();
        }
        Ok(())
    }
}

/// Production side of the end-of-search sequence.
struct MainFinalize<'a> {
    shared_state: &'a SharedSolverState,
    checkpoint: &'a mut CheckpointStore,
    runtime_before_session: f64,
    active_runtime_session: Duration,
}

impl FinalizeOps for MainFinalize<'_> {
    fn persist_hit(&mut self, hit: VerifiedHit) -> PathBuf {
        wait_for_hit_persistence(hit, self.shared_state)
    }

    fn persist_checkpoint(&mut self) -> bool {
        match persist_checkpoint(
            self.checkpoint,
            self.runtime_before_session,
            self.active_runtime_session,
            self.shared_state,
        ) {
            Ok(()) => true,
            Err(error) => {
                set_fatal_error(self.shared_state, error);
                false
            }
        }
    }

    fn shutdown_requested(&self) -> bool {
        SHUTDOWN_SIGNAL.load(Ordering::SeqCst)
    }

    fn start_claim(&mut self, found_key_path: PathBuf) {
        init_claim_service(self.shared_state, found_key_path);
    }
}

static SHUTDOWN_SIGNAL: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_sigint(_: libc::c_int) {
    SHUTDOWN_SIGNAL.store(true, Ordering::SeqCst);
}

fn run_self_test() {
    let result =
        run_mini_puzzle_test().expect("Mini-puzzle self-test failed! Solver cannot proceed.");
    println!(
        "Mini-puzzle self-test passed: Solved in {:.3}s ({:.1} keys/s). Derived address matched target.",
        result.elapsed_secs, result.keys_per_sec
    );
}

fn print_help() {
    println!("Bitcoin Puzzle #71 Local Lottery Solver & Web Control Center");
    println!("Usage: puzzle71_solver [OPTIONS]");
    println!();
    println!("Options:");
    println!("  --mode <eco|balanced|high|full|auto>   Operating power profile (default: auto)");
    println!("  --host <host>                     Loopback host only (default: 127.0.0.1)");
    println!("  --port <port>                     Local Web Dashboard port (default: 8080)");
    println!("  --no-tui                          Disable terminal ANSI rendering");
    println!("  --bench                           Run comprehensive CPU vs Metal power benchmark");
    println!("  --test-mini                       Run 24-bit Mini-Puzzle self-test verification");
    println!("  --telegram-test                   Send one Telegram test message and exit");
    println!("  --electricity-price <EUR/kWh>     Configure electricity cost (default: 0.34)");
    println!("  --block-size <keys>               Divisor of 2^70 yielding at most 2^64-1 blocks");
    println!("  --recheck-source <archive.json>    Resume a prepared, source-bound legacy recheck");
    println!(
        "  --prepare-recheck-from <copy.json> Initialize a fresh scope from a stopped history copy"
    );
    println!("  --help, -h                        Show this help message");
}
