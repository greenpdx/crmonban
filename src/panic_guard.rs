//! Process-wide panic accounting and containment helpers.
//!
//! The release profile unwinds on panic (see `Cargo.toml`), and the packet
//! path catches unwinds at its boundaries (pipeline per-packet call, capture
//! loop, DPI verdict loop), so one crafted packet can no longer abort the
//! daemon and leave the NFQUEUE bypass flag failing open (audit 4.2). This
//! module is the shared bookkeeping for that policy:
//!
//! - [`install`] puts a hook in front of the default panic hook that counts
//!   every panic and writes it to the log stream, so a panic in a tokio task
//!   or a detached thread is never silent.
//! - [`note_contained`] is called by each catch boundary after it swallows an
//!   unwind, so contained panics are counted and visible per path.
//! - Both log through a shared rate limiter: a storm of panicking packets
//!   reports once per second plus a suppressed count, instead of writing one
//!   error line per packet (the ISSUE-01 lesson).
//!
//! Everything here is std + tracing only, so every build (lite included)
//! compiles it.

use std::panic;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Every panic the process saw (hook count).
static PANICS_TOTAL: AtomicU64 = AtomicU64::new(0);
/// Panics a packet-path boundary caught and survived.
static CONTAINED_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Rate limiter state: time of the last emitted line, and how many reports
/// were suppressed since then.
static LAST_LOG: Mutex<Option<(Instant, u64)>> = Mutex::new(None);

const LOG_INTERVAL: Duration = Duration::from_secs(1);

/// Returns how many reports were suppressed before this one when a line
/// should be written now, or `None` while still inside the rate window.
fn rate_limit() -> Option<u64> {
    // A poisoned mutex here would mean a panic inside this module's tiny
    // critical section; fall back to logging unconditionally rather than
    // recursing or going quiet.
    let Ok(mut guard) = LAST_LOG.lock() else {
        return Some(0);
    };
    let now = Instant::now();
    match *guard {
        Some((last, suppressed)) if now.duration_since(last) < LOG_INTERVAL => {
            *guard = Some((last, suppressed + 1));
            None
        }
        Some((_, suppressed)) => {
            *guard = Some((now, 0));
            Some(suppressed)
        }
        None => {
            *guard = Some((now, 0));
            Some(0)
        }
    }
}

/// Install the counting panic hook in front of the default one. Call once at
/// process start, after logging is initialized. Idempotent enough in
/// practice: calling it twice only stacks another counting layer.
pub fn install() {
    let default_hook = panic::take_hook();
    panic::set_hook(Box::new(move |info| {
        PANICS_TOTAL.fetch_add(1, Ordering::Relaxed);
        if let Some(suppressed) = rate_limit() {
            let thread = std::thread::current();
            let location = info
                .location()
                .map(|l| l.to_string())
                .unwrap_or_else(|| "unknown".to_string());
            let message = payload_str(info.payload());
            tracing::error!(
                thread = thread.name().unwrap_or("unnamed"),
                %location,
                suppressed,
                "panic: {}",
                message
            );
            // Keep the default hook's stderr output (and RUST_BACKTRACE
            // handling) for foreground runs, under the same rate limit.
            default_hook(info);
        }
    }));
}

/// Record that a catch boundary contained an unwinding panic and the daemon
/// kept running. `path` names the boundary ("engine-pipeline", "dpi", ...).
pub fn note_contained(path: &str) {
    CONTAINED_TOTAL.fetch_add(1, Ordering::Relaxed);
    if let Some(suppressed) = rate_limit() {
        tracing::error!(
            path,
            suppressed,
            total_contained = CONTAINED_TOTAL.load(Ordering::Relaxed),
            "packet-path panic contained; packet dropped, inspection continues"
        );
    }
}

/// Every panic seen by the hook since process start.
pub fn total() -> u64 {
    PANICS_TOTAL.load(Ordering::Relaxed)
}

/// Panics contained at a packet-path boundary since process start.
pub fn contained() -> u64 {
    CONTAINED_TOTAL.load(Ordering::Relaxed)
}

fn payload_str(payload: &dyn std::any::Any) -> &str {
    if let Some(s) = payload.downcast_ref::<&'static str>() {
        s
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.as_str()
    } else {
        "non-string panic payload"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contained_counter_increments() {
        let before = contained();
        note_contained("test-path");
        assert_eq!(contained(), before + 1);
    }

    #[test]
    fn rate_limiter_suppresses_within_window() {
        // First call after a quiet period logs; immediate repeats are
        // suppressed until the window passes.
        let _ = rate_limit();
        assert!(rate_limit().is_none());
        assert!(rate_limit().is_none());
    }
}
