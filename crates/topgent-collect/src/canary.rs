//! Self-test: a known process Topgent starts, which every view must report
//! (docs/plans/kernel-tamper-defence.md, layer 3).
//!
//! A sensor that has been blinded keeps saying it is healthy: a rootkit
//! filters what it delivers rather than stopping it. So the parent starts a
//! short canary process on a schedule and checks two views for it:
//!
//! - the kernel process feed (the eBPF or connector lifecycle events);
//! - the process listing (`/proc`).
//!
//! A feed that delivered other processes during the window but not the
//! canary is filtering, and so is a listing that never showed a canary the
//! feed saw start. A feed that delivered nothing at all is not judged: that
//! is a sensor that is off or idle, which its own health already reports.

/// How long the canary runs, in seconds: long enough for a listing taken at
/// any sweep interval to see it.
pub const LIFETIME_SECS: u64 = 6;
/// How long after starting a canary its result is judged.
pub const JUDGE_AFTER_MS: u64 = 10_000;
/// How often a canary is started.
pub const EVERY_MS: u64 = 60_000;

/// What one canary showed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Sightings {
    /// The kernel feed reported the canary.
    pub in_feed: bool,
    /// The kernel feed reported other processes in the window.
    pub feed_live: bool,
    /// The process listing showed the canary.
    pub in_listing: bool,
}

/// What a canary proved wrong, if anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Finding {
    /// The feed delivered others but not the canary.
    FeedFiltered,
    /// The feed saw the canary; the listing never showed it.
    ListingFiltered,
}

impl Finding {
    /// One sentence for a card.
    #[must_use]
    pub const fn describe(self) -> &'static str {
        match self {
            Self::FeedFiltered => {
                "Topgent's test process was missing from the kernel process feed while other processes were delivered: the feed is being filtered."
            }
            Self::ListingFiltered => {
                "Topgent's test process ran, as the kernel feed reported, but never appeared in the process list: the list is being filtered."
            }
        }
    }
}

/// The verdict on one canary.
#[must_use]
pub const fn judge(seen: Sightings) -> Option<Finding> {
    if seen.feed_live && !seen.in_feed {
        Some(Finding::FeedFiltered)
    } else if seen.in_feed && !seen.in_listing {
        Some(Finding::ListingFiltered)
    } else {
        None
    }
}

/// One canary in flight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Flight {
    pid: u32,
    started_ms: u64,
    seen: Sightings,
}

#[derive(Debug, Default)]
struct State {
    flight: Option<Flight>,
    last_start_ms: u64,
    findings: Vec<Finding>,
    judged: u64,
}

fn state() -> &'static std::sync::Mutex<State> {
    static STATE: std::sync::Mutex<State> = std::sync::Mutex::new(State {
        flight: None,
        last_start_ms: 0,
        findings: Vec::new(),
        judged: 0,
    });
    &STATE
}

/// Advances the self-test by one sweep: records what this sweep's feed
/// events and listing showed about the canary in flight, judges it once its
/// window has passed, and starts the next when one is due. `start` launches
/// a canary and returns its pid.
pub fn tick(now_ms: u64, feed_pids: &[u32], listing_pids: &[u32], start: &dyn Fn() -> Option<u32>) {
    let mut held = state()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(flight) = held.flight.as_mut() {
        flight.seen.in_feed |= feed_pids.contains(&flight.pid);
        flight.seen.feed_live |= feed_pids.iter().any(|p| *p != flight.pid);
        flight.seen.in_listing |= listing_pids.contains(&flight.pid);
        if now_ms.saturating_sub(flight.started_ms) >= JUDGE_AFTER_MS {
            let verdict = judge(flight.seen);
            held.flight = None;
            held.judged = held.judged.saturating_add(1);
            held.findings.clear();
            held.findings.extend(verdict);
        }
    }
    if held.flight.is_none() && now_ms.saturating_sub(held.last_start_ms) >= EVERY_MS {
        held.last_start_ms = now_ms;
        if let Some(pid) = start() {
            held.flight = Some(Flight {
                pid,
                started_ms: now_ms,
                seen: Sightings::default(),
            });
        }
    }
}

/// The latest canary's finding, and how many canaries have been judged.
#[must_use]
pub fn status() -> (Vec<Finding>, u64) {
    let held = state()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    (held.findings.clone(), held.judged)
}

/// Starts a canary: `sleep` for [`LIFETIME_SECS`], reaped in the background.
#[must_use]
pub fn launch() -> Option<u32> {
    let mut child = std::process::Command::new("sleep")
        .arg(LIFETIME_SECS.to_string())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let pid = child.id();
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Some(pid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_verdicts() {
        let seen = |in_feed, feed_live, in_listing| Sightings {
            in_feed,
            feed_live,
            in_listing,
        };
        assert_eq!(judge(seen(true, true, true)), None, "every view saw it");
        assert_eq!(judge(seen(false, true, true)), Some(Finding::FeedFiltered));
        assert_eq!(
            judge(seen(true, true, false)),
            Some(Finding::ListingFiltered)
        );
        assert_eq!(
            judge(seen(false, false, true)),
            None,
            "an idle feed is not judged"
        );
        assert_eq!(judge(seen(false, false, false)), None);
    }
}
