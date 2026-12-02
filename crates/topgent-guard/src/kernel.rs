//! Running the kernel guard beside the exec guard: started when the parent
//! asks for it, kept told the agent pids, its decisions written out as
//! `{"tamper": …}` lines, and dropped (detaching its programs) when the
//! parent stops asking.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use topgent_guard::State;

/// How often decisions are collected and the agent map refreshed.
const TICK: Duration = Duration::from_millis(250);
/// How long to wait before trying again to start a guard that would not.
const RETRY: Duration = Duration::from_secs(10);

/// The kernel guard's state for the health line: `off`, `enforcing` or
/// `unavailable`, and why when unavailable.
pub(crate) type Status = Arc<Mutex<(String, String)>>;

fn set(status: &Status, state: &str, detail: &str) {
    *status.lock().unwrap_or_else(PoisonError::into_inner) = (state.to_owned(), detail.to_owned());
}

/// Runs until the parent is gone.
pub(crate) fn run(state: &Mutex<Arc<State>>, closed: &AtomicBool, status: &Status) {
    let mut guard: Option<imp::Guard> = None;
    let mut last_attempt: Option<Instant> = None;
    let mut agents: Vec<u32> = Vec::new();
    while !closed.load(Ordering::Relaxed) {
        let snapshot = Arc::clone(&state.lock().unwrap_or_else(PoisonError::into_inner));
        if snapshot.kernel() {
            if guard.is_none() && last_attempt.is_none_or(|at| at.elapsed() >= RETRY) {
                last_attempt = Some(Instant::now());
                match imp::Guard::start() {
                    Ok(started) => {
                        guard = Some(started);
                        agents.clear();
                        set(status, "enforcing", "");
                    }
                    Err(why) => set(status, "unavailable", &why),
                }
            }
            if let Some(running) = guard.as_mut() {
                let wanted = snapshot.agents();
                if wanted != agents {
                    match running.set_agents(&wanted) {
                        Ok(()) => agents = wanted,
                        Err(why) => set(status, "unavailable", &why),
                    }
                }
                for line in running.drain() {
                    crate::emit(&serde_json::json!({ "tamper": line }));
                }
            }
        } else if guard.take().is_some() || status_is(status, "unavailable") {
            agents.clear();
            last_attempt = None;
            set(status, "off", "");
        }
        std::thread::sleep(TICK);
    }
}

fn status_is(status: &Status, state: &str) -> bool {
    status.lock().unwrap_or_else(PoisonError::into_inner).0 == state
}

#[cfg(feature = "kernel")]
mod imp {
    use topgent_guard::Tamper;

    pub(crate) struct Guard(topgent_ebpf::KernelGuard);

    impl Guard {
        pub(crate) fn start() -> Result<Self, String> {
            topgent_ebpf::KernelGuard::start(true)
                .map(Self)
                .map_err(|e| e.to_string())
        }

        pub(crate) fn set_agents(&mut self, agents: &[u32]) -> Result<(), String> {
            self.0.set_agents(agents).map_err(|e| e.to_string())
        }

        pub(crate) fn drain(&mut self) -> Vec<Tamper> {
            let mut records = Vec::new();
            self.0.drain(&mut records);
            records
                .into_iter()
                .filter_map(|r| {
                    Some(Tamper {
                        hook: r.hook()?.as_str().to_owned(),
                        refused: r.refused == 1,
                        pid: r.pid,
                        agent_pid: r.agent,
                        uid: r.uid,
                        comm: String::from_utf8_lossy(topgent_ebpf::text(&r.comm)).into_owned(),
                    })
                })
                .collect()
        }
    }
}

#[cfg(not(feature = "kernel"))]
mod imp {
    use topgent_guard::Tamper;

    /// Never constructed: this build has no kernel guard.
    pub(crate) enum Guard {}

    impl Guard {
        pub(crate) fn start() -> Result<Self, String> {
            Err("this build of topgent-guard has no kernel guard (built without the kernel feature)".to_owned())
        }

        pub(crate) fn set_agents(&mut self, _agents: &[u32]) -> Result<(), String> {
            match *self {}
        }

        pub(crate) fn drain(&mut self) -> Vec<Tamper> {
            match *self {}
        }
    }
}
