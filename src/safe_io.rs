//! Output that never panics. `println!` and `eprintln!` panic when stdout or stderr cannot be
//! written (a full disk under launchd, a closed pipe). On the verified-hit path that must not
//! be able to stop key storage, so it uses these macros instead.

#[macro_export]
macro_rules! safe_println {
    ($($arg:tt)*) => {{
        use ::std::io::Write as _;
        let _ = writeln!(::std::io::stdout(), $($arg)*);
    }};
}

#[macro_export]
macro_rules! safe_eprintln {
    ($($arg:tt)*) => {{
        use ::std::io::Write as _;
        let _ = writeln!(::std::io::stderr(), $($arg)*);
    }};
}

#[cfg(test)]
mod tests {
    const CHILD: &str = "PUZZLE71_SAFE_IO_CHILD";

    /// With stdout and stderr pointing at a pipe nobody reads every write fails, like on a
    /// full disk. `println!` would panic here; the safe macros must not.
    #[test]
    fn safe_macros_survive_unwritable_stdout_and_stderr() {
        if std::env::var_os(CHILD).is_some() {
            // A pipe without a reader: every write fails with EPIPE (macOS has no /dev/full).
            let mut ends = [0 as libc::c_int; 2];
            // SAFETY: `ends` has room for the two descriptors pipe(2) writes.
            assert_eq!(unsafe { libc::pipe(ends.as_mut_ptr()) }, 0);
            // SAFETY: `ends[0]` was just created by pipe(2).
            unsafe { libc::close(ends[0]) };
            // SAFETY: all descriptors are valid; dup/dup2 only repoint fd 1 and 2, and the
            // originals are restored before the harness reports.
            unsafe {
                let saved_out = libc::dup(1);
                let saved_err = libc::dup(2);
                assert!(saved_out >= 0 && saved_err >= 0);
                assert!(libc::dup2(ends[1], 1) >= 0);
                assert!(libc::dup2(ends[1], 2) >= 0);
                let result = std::panic::catch_unwind(|| {
                    safe_println!("hit {}", 1);
                    safe_eprintln!("hit {}", 2);
                    safe_println!();
                });
                libc::dup2(saved_out, 1);
                libc::dup2(saved_err, 2);
                assert!(result.is_ok(), "safe macros panicked");
            }
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "safe_io::tests::safe_macros_survive_unwritable_stdout_and_stderr",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "child failed on an unwritable stdout/stderr: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
