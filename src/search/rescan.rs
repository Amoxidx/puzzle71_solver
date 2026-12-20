//! CPU re-computation of a sub-range after a GPU candidate failed verification.
//!
//! Uses libsecp256k1 (through the `bitcoin` crate) so the re-computation shares nothing with
//! the GPU kernel or this project's own CPU cryptography. Parallel over the cores.

use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

/// Finds a key in `start..start + count` whose compressed public key hashes to `target`.
/// Returns `None` when the whole sub-range was computed without a match.
pub fn rescan_range(start: u128, count: u128, target: &[u8; 20], workers: usize) -> Option<u128> {
    if count == 0 {
        return None;
    }
    let workers = (workers.max(1) as u128).min(count);
    let chunk = count.div_ceil(workers);
    let stop = AtomicBool::new(false);
    thread::scope(|scope| {
        let mut handles = Vec::new();
        let mut offset = 0u128;
        while offset < count {
            let len = chunk.min(count - offset);
            let chunk_start = start + offset;
            let stop = &stop;
            handles.push(scope.spawn(move || scan_chunk(chunk_start, len, target, stop)));
            offset += len;
        }
        handles
            .into_iter()
            .filter_map(|handle| handle.join().ok().flatten())
            .min()
    })
}

fn scan_chunk(start: u128, len: u128, target: &[u8; 20], stop: &AtomicBool) -> Option<u128> {
    let secp = Secp256k1::signing_only();
    let mut scalar = [0u8; 32];
    scalar[16..].copy_from_slice(&start.to_be_bytes());
    let secret = SecretKey::from_slice(&scalar);
    crate::claim::secure_zero(&mut scalar);
    let mut secret = secret.ok()?;
    let mut current = secret.public_key(&secp);
    secret.non_secure_erase();
    let mut one = [0u8; 32];
    one[31] = 1;
    let mut generator_secret = SecretKey::from_slice(&one).ok()?;
    let generator = generator_secret.public_key(&secp);
    generator_secret.non_secure_erase();

    for index in 0..len {
        if index % 4096 == 0 && stop.load(Ordering::Relaxed) {
            return None;
        }
        let hash = bitcoin::hashes::hash160::Hash::hash(&current.serialize()).to_byte_array();
        if &hash == target {
            stop.store(true, Ordering::Relaxed);
            return Some(start + index);
        }
        if index + 1 < len {
            current = PublicKey::combine_keys(&[&current, &generator]).ok()?;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hit_handler::reference_hash160;

    #[test]
    fn finds_a_key_anywhere_in_the_range_for_any_worker_count() {
        let start = 0x1_0000_0000u128;
        let count = 1000u128;
        for offset in [0u128, 1, 249, 250, 251, 499, 500, 998, 999] {
            let target = reference_hash160(start + offset).unwrap();
            for workers in [1, 3, 4, 10, 4000] {
                assert_eq!(
                    rescan_range(start, count, &target, workers),
                    Some(start + offset),
                    "offset {offset}, workers {workers}"
                );
            }
        }
    }

    #[test]
    fn returns_none_when_the_target_is_outside_or_range_is_empty() {
        let start = 5_000u128;
        let outside_before = reference_hash160(start - 1).unwrap();
        let outside_after = reference_hash160(start + 64).unwrap();
        assert_eq!(rescan_range(start, 64, &outside_before, 4), None);
        assert_eq!(rescan_range(start, 64, &outside_after, 4), None);
        assert_eq!(rescan_range(start, 0, &outside_before, 4), None);
    }
}
