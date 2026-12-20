//! Hit handling of the main search loop, separated from the GPU and the dashboard so it can be
//! tested with a fake dispatcher.
//!
//! Contract: a sub-range is booked as done only when its dispatch completed without a
//! candidate. A candidate, an error or a shutdown never books anything; a block counts only
//! when [`scan_block`] returns [`BlockOutcome::Completed`].

use crate::hit_handler::{CandidateEvidence, VerifiedHit, write_candidate_evidence};
use crate::metal_engine::metal_solver::{DispatchOutcome, MetalSolver};
use crate::search::block_progress::BlockProgress;
use crate::search::rescan::rescan_range;
use std::path::PathBuf;
use std::time::Duration;

/// One GPU dispatch over `valid_key_count` keys starting at `start_key`.
pub trait Dispatcher {
    fn dispatch(
        &self,
        start_key: u128,
        thread_count: usize,
        step_count: u32,
        valid_key_count: usize,
        target_hash160: &[u8; 20],
    ) -> Result<DispatchOutcome, String>;
}

impl Dispatcher for MetalSolver {
    fn dispatch(
        &self,
        start_key: u128,
        thread_count: usize,
        step_count: u32,
        valid_key_count: usize,
        target_hash160: &[u8; 20],
    ) -> Result<DispatchOutcome, String> {
        self.dispatch_exact(
            start_key,
            thread_count,
            step_count,
            valid_key_count,
            target_hash160,
        )
    }
}

/// Size of the next dispatch, decided by the caller (power profile).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DispatchShape {
    pub steps: u32,
    pub batch_keys: u128,
}

pub enum NextShape {
    Shape(DispatchShape),
    /// Graceful shutdown requested.
    Shutdown,
    /// Unrecoverable problem while waiting (for example a failed pause checkpoint).
    Fatal(String),
}

/// Everything around a dispatch that is not hit logic: pausing, power profile, metrics,
/// periodic checkpoints.
pub trait BlockHooks {
    /// Blocks while paused; returns the shape of the next dispatch.
    fn next_shape(&mut self) -> NextShape;
    /// Called after a sub-range was booked as done. An error is fatal.
    fn sub_range_done(&mut self, keys: u128, gpu_duration: Duration) -> Result<(), String>;
}

/// Where the block lies, for the evidence record.
#[derive(Debug, Clone, Copy)]
pub struct BlockSpec {
    pub index: u64,
    pub start: u128,
}

/// Checks a GPU candidate: verification, secret evidence, CPU re-computation.
pub struct CandidateChecker<'a> {
    pub target_hash160: [u8; 20],
    pub verify: &'a dyn Fn(u128) -> Result<VerifiedHit, String>,
    pub evidence_dir: PathBuf,
    pub rescan_workers: usize,
}

pub enum BlockOutcome {
    /// Every key of the block completed; the caller may book the block.
    Completed,
    /// A verified hit. Nothing of the current sub-range was booked.
    Hit(VerifiedHit),
    /// Shutdown before the block completed.
    Interrupted,
    /// Fatal error text; nothing of the current sub-range was booked.
    Fatal(String),
}

pub fn scan_block<D: Dispatcher, H: BlockHooks>(
    dispatcher: &D,
    checker: &CandidateChecker<'_>,
    spec: &BlockSpec,
    progress: &mut BlockProgress,
    hooks: &mut H,
) -> BlockOutcome {
    while !progress.is_complete() {
        let shape = match hooks.next_shape() {
            NextShape::Shape(shape) => shape,
            NextShape::Shutdown => return BlockOutcome::Interrupted,
            NextShape::Fatal(error) => return BlockOutcome::Fatal(error),
        };
        let sub_keys = progress.remaining_keys().min(shape.batch_keys);
        let thread_count = sub_keys.div_ceil(shape.steps as u128) as usize;
        let sub_start = spec.start + progress.completed_keys();

        let outcome = match dispatcher.dispatch(
            sub_start,
            thread_count,
            shape.steps,
            sub_keys as usize,
            &checker.target_hash160,
        ) {
            Ok(outcome) => outcome,
            Err(error) => return BlockOutcome::Fatal(format!("Metal dispatch failed: {error}")),
        };

        if let Some(candidate) = outcome.found_key {
            // A candidate is handled the same whether or not the GPU job completed.
            return handle_candidate(
                checker,
                spec,
                candidate,
                sub_start,
                sub_keys,
                thread_count,
                shape.steps,
            );
        }
        if !outcome.completed {
            // Defensive: an incomplete job without a candidate must never be booked.
            return BlockOutcome::Fatal(
                "Metal dispatch did not complete; sub-range not booked".to_string(),
            );
        }

        if let Err(error) = progress.record_completed(sub_keys) {
            return BlockOutcome::Fatal(error.to_string());
        }
        if let Err(error) = hooks.sub_range_done(sub_keys, outcome.gpu_duration) {
            return BlockOutcome::Fatal(error);
        }
    }
    BlockOutcome::Completed
}

fn handle_candidate(
    checker: &CandidateChecker<'_>,
    spec: &BlockSpec,
    candidate: u128,
    sub_start: u128,
    sub_keys: u128,
    thread_count: usize,
    steps: u32,
) -> BlockOutcome {
    crate::safe_println!(
        "\n\n=========================================================================================="
    );
    crate::safe_println!("  POTENTIAL MATCH DETECTED ON METAL GPU");
    crate::safe_println!(
        "  Halting search and initiating 100% independent pure-CPU re-verification..."
    );
    crate::safe_println!(
        "=========================================================================================="
    );

    let failure = match (checker.verify)(candidate) {
        Ok(hit) => return BlockOutcome::Hit(hit),
        Err(error) => error,
    };

    // Secure the unconfirmed candidate before anything slow or fallible runs.
    let evidence = CandidateEvidence {
        block_index: spec.index,
        sub_start,
        sub_keys,
        threads: thread_count,
        steps,
        gpu_candidate: candidate,
    };
    let secured = match write_candidate_evidence(&checker.evidence_dir, &evidence) {
        Ok(_) => {
            crate::safe_println!(
                "  An unconfirmed GPU candidate was secured in a protected evidence file (value not logged)."
            );
            true
        }
        Err(error) => {
            crate::safe_eprintln!(
                "CRITICAL: could not secure the unconfirmed GPU candidate: {error}"
            );
            false
        }
    };

    crate::safe_println!("  Re-computing the whole sub-range on the CPU...");
    if let Some(recomputed) = rescan_range(
        sub_start,
        sub_keys,
        &checker.target_hash160,
        checker.rescan_workers,
    ) && let Ok(hit) = (checker.verify)(recomputed)
    {
        return BlockOutcome::Hit(hit);
    }

    BlockOutcome::Fatal(format!(
        "CPU re-verification failed for GPU candidate: {failure}; unconfirmed candidate {}; \
         sub-range not booked",
        if secured {
            "secured in an evidence file"
        } else {
            "could NOT be secured"
        }
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hit_handler::verify_for_target;
    use std::cell::RefCell;

    const ADDRESS: &str = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH";
    /// HASH160 of the key 1, the toy target of these tests.
    const HASH: [u8; 20] = [
        0x75, 0x1e, 0x76, 0xe8, 0x19, 0x91, 0x96, 0xd4, 0x54, 0x94, 0x1c, 0x45, 0xd1, 0xb3, 0xa3,
        0x23, 0xf1, 0x43, 0x3b, 0xd6,
    ];
    /// Four sub-ranges of 100 keys, the block starts at key 1.
    const BLOCK: u128 = 400;
    /// A wrong GPU candidate whose hex and decimal forms are distinctive.
    const CANDIDATE: u128 = 0xabcde1;
    const SHAPE: DispatchShape = DispatchShape {
        steps: 10,
        batch_keys: 100,
    };

    /// Scripted dispatcher: answers the n-th call from a list.
    struct Fake {
        script: RefCell<Vec<Result<DispatchOutcome, String>>>,
        calls: RefCell<Vec<(u128, usize, u32, usize)>>,
    }
    impl Fake {
        fn new(script: Vec<Result<DispatchOutcome, String>>) -> Self {
            Self {
                script: RefCell::new(script),
                calls: RefCell::new(Vec::new()),
            }
        }
    }
    impl Dispatcher for Fake {
        fn dispatch(
            &self,
            start: u128,
            threads: usize,
            steps: u32,
            valid: usize,
            _target: &[u8; 20],
        ) -> Result<DispatchOutcome, String> {
            self.calls.borrow_mut().push((start, threads, steps, valid));
            let mut script = self.script.borrow_mut();
            if script.is_empty() {
                // An exhausted script is an error result, not a panic, so a mutant that
                // dispatches too often fails on an assertion about its outcome.
                return Err("fake dispatcher script exhausted".to_string());
            }
            script.remove(0)
        }
    }

    fn miss() -> Result<DispatchOutcome, String> {
        Ok(DispatchOutcome {
            found_key: None,
            gpu_duration: Duration::ZERO,
            completed: true,
        })
    }
    fn candidate(key: u128, completed: bool) -> Result<DispatchOutcome, String> {
        Ok(DispatchOutcome {
            found_key: Some(key),
            gpu_duration: Duration::ZERO,
            completed,
        })
    }

    struct Hooks {
        shapes_given: usize,
        shutdown_at_call: Option<usize>,
        done: Vec<u128>,
        done_error: bool,
    }
    impl Hooks {
        fn new() -> Self {
            Self {
                shapes_given: 0,
                shutdown_at_call: None,
                done: Vec::new(),
                done_error: false,
            }
        }
    }
    impl BlockHooks for Hooks {
        fn next_shape(&mut self) -> NextShape {
            self.shapes_given += 1;
            if Some(self.shapes_given) == self.shutdown_at_call {
                return NextShape::Shutdown;
            }
            NextShape::Shape(SHAPE)
        }
        fn sub_range_done(&mut self, keys: u128, _: Duration) -> Result<(), String> {
            self.done.push(keys);
            if self.done_error {
                return Err("checkpoint failed".into());
            }
            Ok(())
        }
    }

    fn temp_dir(label: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "puzzle71-scan-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&path).unwrap();
        path
    }

    fn verify_toy(key: u128) -> Result<VerifiedHit, String> {
        verify_for_target(key, ADDRESS, HASH, 1..=u128::MAX)
    }

    fn evidence_files(dir: &std::path::Path) -> usize {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("CANDIDATE_EVIDENCE")
            })
            .count()
    }

    fn run(
        fake: &Fake,
        verify: &dyn Fn(u128) -> Result<VerifiedHit, String>,
        dir: &std::path::Path,
        hooks: &mut Hooks,
        progress: &mut BlockProgress,
    ) -> BlockOutcome {
        let checker = CandidateChecker {
            target_hash160: HASH,
            verify,
            evidence_dir: dir.to_path_buf(),
            rescan_workers: 2,
        };
        scan_block(
            fake,
            &checker,
            &BlockSpec { index: 9, start: 1 },
            progress,
            hooks,
        )
    }

    #[test]
    fn clean_block_completes_all_sub_ranges_and_books_each_once() {
        let dir = temp_dir("clean");
        let fake = Fake::new(vec![miss(), miss(), miss(), miss()]);
        let mut hooks = Hooks::new();
        let mut progress = BlockProgress::new(BLOCK).unwrap();
        let outcome = run(&fake, &verify_toy, &dir, &mut hooks, &mut progress);
        assert!(matches!(outcome, BlockOutcome::Completed));
        assert!(progress.is_complete());
        assert_eq!(hooks.done, vec![100, 100, 100, 100]);
        assert_eq!(
            fake.calls.borrow().iter().map(|c| c.0).collect::<Vec<_>>(),
            vec![1, 101, 201, 301]
        );
        assert_eq!(fake.calls.borrow()[0], (1, 10, 10, 100));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn hit_in_third_dispatch_ends_as_hit_and_books_neither_block_nor_sub_range() {
        let dir = temp_dir("third");
        let fake = Fake::new(vec![miss(), miss(), candidate(1, true)]);
        let mut hooks = Hooks::new();
        let mut progress = BlockProgress::new(BLOCK).unwrap();
        let outcome = run(&fake, &verify_toy, &dir, &mut hooks, &mut progress);
        assert!(matches!(outcome, BlockOutcome::Hit(_)));
        assert_eq!(fake.calls.borrow().len(), 3, "search stops at the hit");
        assert_eq!(progress.completed_keys(), 200, "hit sub-range not done");
        assert!(!progress.is_complete());
        assert_eq!(hooks.done, vec![100, 100]);
        assert_eq!(evidence_files(&dir), 0, "a verified hit needs no evidence");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn dispatch_error_in_second_dispatch_books_no_block() {
        let dir = temp_dir("err");
        let fake = Fake::new(vec![miss(), Err("gpu lost".into())]);
        let mut hooks = Hooks::new();
        let mut progress = BlockProgress::new(BLOCK).unwrap();
        let outcome = run(&fake, &verify_toy, &dir, &mut hooks, &mut progress);
        match outcome {
            BlockOutcome::Fatal(text) => assert!(text.contains("gpu lost"), "{text}"),
            _ => panic!("expected Fatal"),
        }
        assert_eq!(progress.completed_keys(), 100);
        assert!(!progress.is_complete());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn shutdown_in_the_middle_of_a_block_books_no_block() {
        let dir = temp_dir("shutdown");
        let fake = Fake::new(vec![miss(), miss()]);
        let mut hooks = Hooks::new();
        hooks.shutdown_at_call = Some(3);
        let mut progress = BlockProgress::new(BLOCK).unwrap();
        let outcome = run(&fake, &verify_toy, &dir, &mut hooks, &mut progress);
        assert!(matches!(outcome, BlockOutcome::Interrupted));
        assert_eq!(progress.completed_keys(), 200);
        assert!(!progress.is_complete());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_verification_writes_evidence_and_books_no_block() {
        let dir = temp_dir("evidence");
        // The candidate is wrong, and the toy target (key 1) is not in the second sub-range.
        let fake = Fake::new(vec![miss(), candidate(CANDIDATE, true)]);
        let mut hooks = Hooks::new();
        let mut progress = BlockProgress::new(BLOCK).unwrap();
        let outcome = run(&fake, &verify_toy, &dir, &mut hooks, &mut progress);
        match outcome {
            BlockOutcome::Fatal(text) => {
                assert!(text.contains("evidence file"), "{text}");
                let lower = text.to_lowercase();
                assert!(
                    !lower.contains(&format!("{CANDIDATE:x}")),
                    "hex leaked: {text}"
                );
                assert!(
                    !lower.contains(&format!("{CANDIDATE:#x}")),
                    "hex leaked: {text}"
                );
                assert!(
                    !text.contains(&CANDIDATE.to_string()),
                    "decimal leaked: {text}"
                );
            }
            _ => panic!("expected Fatal"),
        }
        assert_eq!(evidence_files(&dir), 1);
        let file = std::fs::read_dir(&dir)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let text = std::fs::read_to_string(file).unwrap();
        assert!(text.contains("BLOCK INDEX:        9"), "{text}");
        assert!(text.contains("SUB-RANGE START:    0x65"), "{text}");
        assert!(text.contains("GPU CANDIDATE:      0xabcde1"), "{text}");
        assert_eq!(progress.completed_keys(), 100, "failed sub-range not done");
        assert!(!progress.is_complete());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cpu_rescan_finds_the_true_key_after_a_rejected_gpu_candidate() {
        let dir = temp_dir("rescan");
        // The GPU names key 50 (rejected); the real key 1 lies in the first sub-range
        // 1..=100 and is found by the CPU re-computation.
        let rejecting_50 = |key: u128| {
            if key == 50 {
                Err("rejected".to_string())
            } else {
                verify_toy(key)
            }
        };
        let fake = Fake::new(vec![candidate(50, true)]);
        let mut hooks = Hooks::new();
        let mut progress = BlockProgress::new(BLOCK).unwrap();
        let outcome = run(&fake, &rejecting_50, &dir, &mut hooks, &mut progress);
        assert!(matches!(outcome, BlockOutcome::Hit(_)));
        assert_eq!(evidence_files(&dir), 1, "evidence precedes the rescan");
        assert_eq!(progress.completed_keys(), 0);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn aborted_job_with_hit_flag_has_its_candidate_verified_and_is_never_booked() {
        let dir = temp_dir("aborted");
        let verified = RefCell::new(Vec::<u128>::new());
        let recording = |key: u128| {
            verified.borrow_mut().push(key);
            verify_toy(key)
        };
        let fake = Fake::new(vec![miss(), candidate(1, false)]);
        let mut hooks = Hooks::new();
        let mut progress = BlockProgress::new(BLOCK).unwrap();
        let outcome = run(&fake, &recording, &dir, &mut hooks, &mut progress);
        assert!(matches!(outcome, BlockOutcome::Hit(_)));
        assert_eq!(*verified.borrow(), vec![1]);
        assert_eq!(progress.completed_keys(), 100, "aborted sub-range not done");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn aborted_job_with_a_false_candidate_is_fatal_and_secured() {
        let dir = temp_dir("aborted-false");
        let fake = Fake::new(vec![miss(), candidate(7, false)]);
        let mut hooks = Hooks::new();
        let mut progress = BlockProgress::new(BLOCK).unwrap();
        let outcome = run(&fake, &verify_toy, &dir, &mut hooks, &mut progress);
        assert!(matches!(outcome, BlockOutcome::Fatal(_)));
        assert_eq!(evidence_files(&dir), 1);
        assert_eq!(progress.completed_keys(), 100);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn incomplete_job_without_candidate_is_never_booked() {
        let dir = temp_dir("incomplete");
        let fake = Fake::new(vec![Ok(DispatchOutcome {
            found_key: None,
            gpu_duration: Duration::ZERO,
            completed: false,
        })]);
        let mut hooks = Hooks::new();
        let mut progress = BlockProgress::new(BLOCK).unwrap();
        let outcome = run(&fake, &verify_toy, &dir, &mut hooks, &mut progress);
        assert!(matches!(outcome, BlockOutcome::Fatal(_)));
        assert_eq!(progress.completed_keys(), 0);
        assert!(hooks.done.is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failing_hook_after_a_sub_range_is_fatal() {
        let dir = temp_dir("hook");
        let fake = Fake::new(vec![miss()]);
        let mut hooks = Hooks::new();
        hooks.done_error = true;
        let mut progress = BlockProgress::new(BLOCK).unwrap();
        let outcome = run(&fake, &verify_toy, &dir, &mut hooks, &mut progress);
        match outcome {
            BlockOutcome::Fatal(text) => assert_eq!(text, "checkpoint failed"),
            _ => panic!("expected Fatal"),
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
