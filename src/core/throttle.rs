//! Process-wide probe pacing for `--rate-limit` (and a scope manifest's
//! `rate_limit_ms`). Every module calls [`pace`] before it opens a connection
//! or sends a request to the target, so the limit holds across modules and
//! across concurrent tasks.

use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

static NEXT_SLOT: OnceLock<Mutex<Option<Instant>>> = OnceLock::new();

/// The effective minimum interval between probes, if any.
pub fn interval() -> Option<Duration> {
    let cli = crate::core::config::RuntimeOverrides::global().rate_limit;
    let manifest = crate::core::scope::global().and_then(|m| m.rate_limit_ms);
    match cli.max(manifest) {
        Some(0) | None => None,
        Some(ms) => Some(Duration::from_millis(ms)),
    }
}

/// Wait until this caller may send its next probe.
pub async fn pace() {
    let Some(gap) = interval() else { return };
    let wait = {
        let mut next = NEXT_SLOT.get_or_init(|| Mutex::new(None)).lock().await;
        let now = Instant::now();
        let slot = match *next {
            Some(t) if t > now => t,
            _ => now,
        };
        *next = Some(slot + gap);
        slot.saturating_duration_since(now)
    };
    if !wait.is_zero() {
        tokio::time::sleep(wait).await;
    }
}

/// Clamp a module's default concurrency by `--threads` and the manifest's
/// `max_concurrency` (the smallest wins; never below 1).
pub fn concurrency(default: usize) -> usize {
    let mut n = default;
    // `--threads` may only lower a module's default, never raise it.
    if let Some(t) = crate::core::config::RuntimeOverrides::global().threads {
        n = n.min(t);
    }
    if let Some(m) = crate::core::scope::global().and_then(|m| m.max_concurrency) {
        n = n.min(m);
    }
    n.max(1)
}

/// Pacing handed to external tools (nmap, ffuf, gobuster, nikto, hydra), which
/// do their own networking and so are not covered by [`pace`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pacing {
    /// Minimum gap between probes in milliseconds, when a limit is set.
    pub delay_ms: Option<u64>,
    /// Maximum requests per second implied by `delay_ms` (at least 1).
    pub rate_per_sec: Option<u64>,
    /// Thread count: the tool's default, lowered by `--threads` / the manifest.
    pub threads: usize,
}

impl Pacing {
    /// Derive the pacing from the effective limits for a tool whose own
    /// default thread count is `default_threads`.
    pub fn current(default_threads: usize) -> Self {
        Self::from_parts(interval(), concurrency(default_threads))
    }

    pub fn from_parts(gap: Option<Duration>, threads: usize) -> Self {
        let delay_ms = gap.map(|g| g.as_millis().max(1) as u64);
        let rate_per_sec = delay_ms.map(|d| (1000 / d).max(1));
        // With a rate limit the tool must not run more workers than the
        // limiter can feed per second; one worker per allowed request/second.
        let threads = match rate_per_sec {
            Some(r) => threads.min(r as usize).max(1),
            None => threads.max(1),
        };
        Self { delay_ms, rate_per_sec, threads }
    }
}

#[cfg(test)]
mod pacing_tests {
    use super::*;

    #[test]
    fn rate_limit_becomes_rate_and_caps_threads() {
        let p = Pacing::from_parts(Some(Duration::from_millis(500)), 50);
        assert_eq!(p.delay_ms, Some(500));
        assert_eq!(p.rate_per_sec, Some(2));
        assert_eq!(p.threads, 2);
    }

    #[test]
    fn no_limit_keeps_thread_default() {
        let p = Pacing::from_parts(None, 30);
        assert_eq!((p.delay_ms, p.rate_per_sec, p.threads), (None, None, 30));
    }

    #[test]
    fn slower_than_one_per_second_still_allows_one() {
        let p = Pacing::from_parts(Some(Duration::from_millis(5000)), 10);
        assert_eq!((p.rate_per_sec, p.threads), (Some(1), 1));
    }
}
