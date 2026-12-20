//! End-of-search sequence. The only copy of a verified hit goes to disk before the (large,
//! fallible) checkpoint snapshot, and a failed checkpoint blocks neither the hit nor the claim.

use crate::hit_handler::VerifiedHit;
use std::path::PathBuf;

pub trait FinalizeOps {
    /// Durably stores the hit; blocks until that succeeded.
    fn persist_hit(&mut self, hit: VerifiedHit) -> PathBuf;
    /// Writes the checkpoint; reports its own error. `true` when it is synchronized.
    fn persist_checkpoint(&mut self) -> bool;
    fn shutdown_requested(&self) -> bool;
    fn start_claim(&mut self, found_key_path: PathBuf);
}

/// Order: hit, then checkpoint, then claim service. Returns whether the checkpoint was saved.
pub fn finalize_session<O: FinalizeOps>(pending_hit: Option<VerifiedHit>, ops: &mut O) -> bool {
    let saved_path = pending_hit.map(|hit| ops.persist_hit(hit));
    let checkpoint_saved = ops.persist_checkpoint();
    if let Some(path) = saved_path
        && !ops.shutdown_requested()
    {
        ops.start_claim(path);
    }
    checkpoint_saved
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hit_handler::verify_for_target;

    const ADDRESS: &str = "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH";
    const HASH: [u8; 20] = [
        0x75, 0x1e, 0x76, 0xe8, 0x19, 0x91, 0x96, 0xd4, 0x54, 0x94, 0x1c, 0x45, 0xd1, 0xb3, 0xa3,
        0x23, 0xf1, 0x43, 0x3b, 0xd6,
    ];

    struct Recorder {
        log: Vec<&'static str>,
        checkpoint_ok: bool,
        shutdown: bool,
    }
    impl FinalizeOps for Recorder {
        fn persist_hit(&mut self, _hit: VerifiedHit) -> PathBuf {
            self.log.push("hit");
            PathBuf::from("FOUND_KEY.txt")
        }
        fn persist_checkpoint(&mut self) -> bool {
            self.log.push("checkpoint");
            self.checkpoint_ok
        }
        fn shutdown_requested(&self) -> bool {
            self.shutdown
        }
        fn start_claim(&mut self, path: PathBuf) {
            assert_eq!(path, PathBuf::from("FOUND_KEY.txt"));
            self.log.push("claim");
        }
    }

    fn hit() -> VerifiedHit {
        verify_for_target(1, ADDRESS, HASH, 1..=1).unwrap()
    }

    #[test]
    fn hit_is_stored_before_the_checkpoint_and_the_claim_starts_last() {
        let mut ops = Recorder {
            log: vec![],
            checkpoint_ok: true,
            shutdown: false,
        };
        assert!(finalize_session(Some(hit()), &mut ops));
        assert_eq!(ops.log, vec!["hit", "checkpoint", "claim"]);
    }

    #[test]
    fn failed_checkpoint_blocks_neither_hit_storage_nor_the_claim() {
        let mut ops = Recorder {
            log: vec![],
            checkpoint_ok: false,
            shutdown: false,
        };
        assert!(!finalize_session(Some(hit()), &mut ops));
        assert_eq!(ops.log, vec!["hit", "checkpoint", "claim"]);
    }

    #[test]
    fn without_a_hit_only_the_checkpoint_runs_and_shutdown_skips_the_claim() {
        let mut ops = Recorder {
            log: vec![],
            checkpoint_ok: true,
            shutdown: false,
        };
        assert!(finalize_session(None, &mut ops));
        assert_eq!(ops.log, vec!["checkpoint"]);
        let mut ops = Recorder {
            log: vec![],
            checkpoint_ok: true,
            shutdown: true,
        };
        finalize_session(Some(hit()), &mut ops);
        assert_eq!(ops.log, vec!["hit", "checkpoint"]);
    }
}
