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
    if let Some(t) = crate::core::config::RuntimeOverrides::global().threads {
        n = t;
    }
    if let Some(m) = crate::core::scope::global().and_then(|m| m.max_concurrency) {
        n = n.min(m);
    }
    n.max(1)
}
