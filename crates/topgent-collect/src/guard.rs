//! Pre-execution blocking: starting `topgent-guard`, keeping it told which
//! agent runs exist and what to block, and collecting what it refused.
//!
//! The guard runs only while at least one rule is set to block. With none, it
//! is not started (and a running one is stopped), so a host that blocks
//! nothing pays nothing for it. The helper is found beside this binary and
//! checked the same way the capture and sensor helpers are.
//!
//! Linux only; elsewhere every call is a no-op and the health says so.

pub use topgent_guard::{BlockRule, Denial, Tamper};

/// What the guard last said about itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Health {
    /// `off`, `available`, `permission_required`, `unavailable` or
    /// `unsupported`.
    pub state: String,
    /// Why, in words, when it is not available.
    pub detail: String,
    /// Exec requests answered since it started.
    pub asked: u64,
    /// Execs refused since it started.
    pub denied: u64,
    /// The kernel guard: `off`, `enforcing` or `unavailable`.
    pub kernel: String,
    /// Why the kernel guard is unavailable, when it is.
    pub kernel_detail: String,
}

#[cfg(target_os = "linux")]
pub use running::{health, take_denials, take_tamper, update};

/// Tells the guard the current agent runs and rules. No-op off Linux.
#[cfg(not(target_os = "linux"))]
pub fn update(_agents: &[u32], _block: &[BlockRule], _kernel: bool) {}

/// Kernel guard decisions since the last call. Always empty off Linux.
#[cfg(not(target_os = "linux"))]
#[must_use]
pub fn take_tamper() -> Vec<Tamper> {
    Vec::new()
}

/// Execs refused since the last call. Always empty off Linux.
#[cfg(not(target_os = "linux"))]
#[must_use]
pub fn take_denials() -> Vec<Denial> {
    Vec::new()
}

/// The guard's state. Off Linux it is unsupported.
#[cfg(not(target_os = "linux"))]
#[must_use]
pub fn health() -> Health {
    Health {
        state: "unsupported".to_owned(),
        detail: "blocking a program before it runs needs Linux fanotify".to_owned(),
        ..Health::default()
    }
}

#[cfg(target_os = "linux")]
mod running {
    use std::io::{BufRead as _, Write as _};
    use std::process::{Child, ChildStdin, Command, Stdio};
    use std::sync::{Arc, Mutex, PoisonError};

    use super::{BlockRule, Denial, Health, Tamper};

    const HELPER: &str = "topgent-guard";
    /// Most denials held between two sweeps.
    const MAX_DENIALS: usize = 512;
    /// Seconds between attempts to start a guard that would not start.
    const RETRY_SECS: u64 = 10;

    #[derive(Default)]
    struct State {
        child: Option<Child>,
        stdin: Option<ChildStdin>,
        last_line: String,
        last_attempt: Option<std::time::Instant>,
        denials: Arc<Mutex<Vec<Denial>>>,
        tamper: Arc<Mutex<Vec<Tamper>>>,
        health: Arc<Mutex<Health>>,
    }

    fn state() -> &'static Mutex<State> {
        static STATE: std::sync::OnceLock<Mutex<State>> = std::sync::OnceLock::new();
        STATE.get_or_init(|| {
            Mutex::new(State {
                health: Arc::new(Mutex::new(Health {
                    state: "off".to_owned(),
                    detail: "no rule is set to block".to_owned(),
                    ..Health::default()
                })),
                ..State::default()
            })
        })
    }

    fn helper_path() -> Option<std::path::PathBuf> {
        // Where to look, not a reason to trust: the file is checked below.
        // nosemgrep: rust.lang.security.current-exe.current-exe
        let path = std::env::current_exe().ok()?.parent()?.join(HELPER);
        (path.is_file() && crate::capture::helper::safe_to_run(&path)).then_some(path)
    }

    fn set_health(state: &State, value: Health) {
        *state.health.lock().unwrap_or_else(PoisonError::into_inner) = value;
    }

    fn stop(state: &mut State) {
        // Closing its input is how the guard is told to leave; the kernel
        // then releases anything pending as allowed.
        state.stdin = None;
        if let Some(mut child) = state.child.take() {
            let _ = child.wait();
        }
        state.last_line.clear();
    }

    fn start(state: &mut State) {
        if state
            .last_attempt
            .is_some_and(|at| at.elapsed().as_secs() < RETRY_SECS)
        {
            return;
        }
        state.last_attempt = Some(std::time::Instant::now());
        let Some(path) = helper_path() else {
            set_health(
                state,
                Health {
                    state: "unavailable".to_owned(),
                    detail: format!(
                        "no {HELPER} is installed beside this binary, or it is writable by others"
                    ),
                    ..Health::default()
                },
            );
            return;
        };
        let Ok(mut child) = Command::new(&path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        else {
            set_health(
                state,
                Health {
                    state: "unavailable".to_owned(),
                    detail: format!("{} could not be started", path.display()),
                    ..Health::default()
                },
            );
            return;
        };
        let stdout = child.stdout.take();
        let (denials, tamper, health) = (
            Arc::clone(&state.denials),
            Arc::clone(&state.tamper),
            Arc::clone(&state.health),
        );
        let _ = std::thread::Builder::new()
            .name("topgent-guard-reader".to_owned())
            .spawn(move || {
                let Some(stdout) = stdout else { return };
                for line in std::io::BufReader::new(stdout).lines() {
                    let Ok(line) = line else { break };
                    if line.len() > 8_192 {
                        continue;
                    }
                    read_line(&line, &denials, &tamper, &health);
                }
                let mut held = health.lock().unwrap_or_else(PoisonError::into_inner);
                if held.state == "available" {
                    "unavailable".clone_into(&mut held.state);
                    "the guard stopped".clone_into(&mut held.detail);
                }
            });
        state.stdin = child.stdin.take();
        state.child = Some(child);
        state.last_line.clear();
    }

    /// One line from the guard, read as untrusted.
    fn read_line(
        line: &str,
        denials: &Mutex<Vec<Denial>>,
        tamper: &Mutex<Vec<Tamper>>,
        health: &Mutex<Health>,
    ) {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            return;
        };
        if let Some(denied) = value.get("denied") {
            if let Ok(denial) = serde_json::from_value::<Denial>(denied.clone()) {
                let mut held = denials.lock().unwrap_or_else(PoisonError::into_inner);
                if held.len() < MAX_DENIALS {
                    held.push(denial);
                }
            }
        } else if let Some(line) = value.get("tamper") {
            if let Ok(decision) = serde_json::from_value::<Tamper>(line.clone()) {
                let mut held = tamper.lock().unwrap_or_else(PoisonError::into_inner);
                if held.len() < MAX_DENIALS {
                    held.push(decision);
                }
            }
        } else if let Some(h) = value.get("health") {
            let text = |k: &str| {
                h.get(k)
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default()
                    .chars()
                    .take(400)
                    .collect::<String>()
            };
            let number = |k: &str| h.get(k).and_then(serde_json::Value::as_u64).unwrap_or(0);
            *health.lock().unwrap_or_else(PoisonError::into_inner) = Health {
                state: text("state"),
                detail: text("detail"),
                asked: number("asked"),
                denied: number("denied"),
                kernel: text("kernel"),
                kernel_detail: text("kernel_detail"),
            };
        }
    }

    /// Tells the guard the current agent runs and rules, starting it when a
    /// rule blocks and stopping it when none does.
    pub fn update(agents: &[u32], block: &[BlockRule], kernel: bool) {
        let mut guard = state().lock().unwrap_or_else(PoisonError::into_inner);
        let state = &mut *guard;
        if block.is_empty() && !kernel {
            stop(state);
            set_health(
                state,
                Health {
                    state: "off".to_owned(),
                    detail: "no rule is set to block".to_owned(),
                    ..Health::default()
                },
            );
            return;
        }
        if state
            .child
            .as_mut()
            .is_some_and(|c| c.try_wait().ok().flatten().is_some())
        {
            stop(state);
        }
        if state.child.is_none() {
            start(state);
        }
        let line = serde_json::json!({
            "version": topgent_guard::VERSION,
            "agents": agents,
            "block": block,
            "kernel": kernel,
        })
        .to_string();
        if line == state.last_line {
            return;
        }
        let written = state.stdin.as_mut().is_some_and(|stdin| {
            writeln!(stdin, "{line}")
                .and_then(|()| stdin.flush())
                .is_ok()
        });
        if written {
            state.last_line = line;
        } else {
            stop(state);
        }
    }

    /// Execs refused since the last call.
    #[must_use]
    pub fn take_denials() -> Vec<Denial> {
        let state = state().lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut *state.denials.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Kernel guard decisions since the last call.
    #[must_use]
    pub fn take_tamper() -> Vec<Tamper> {
        let state = state().lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut *state.tamper.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// What the guard last said about itself.
    #[must_use]
    pub fn health() -> Health {
        let state = state().lock().unwrap_or_else(PoisonError::into_inner);
        state
            .health
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    #[cfg(test)]
    mod tests {
        #![allow(clippy::unwrap_used)]

        use super::*;

        #[test]
        fn denials_and_health_are_read_and_garbage_ignored() {
            let denials = Mutex::new(Vec::new());
            let tamper = Mutex::new(Vec::new());
            let health = Mutex::new(Health::default());
            read_line(
                r#"{"denied":{"rule":"tunnel_started","pid":9,"path":"/x/ngrok","agent_pid":3,"at":5}}"#,
                &denials,
                &tamper,
                &health,
            );
            read_line(
                r#"{"health":{"state":"available","asked":4,"denied":1}}"#,
                &denials,
                &tamper,
                &health,
            );
            read_line("not json", &denials, &tamper, &health);
            read_line(r#"{"denied":{"rule":1}}"#, &denials, &tamper, &health);
            read_line(
                r#"{"tamper":{"hook":"module_file","refused":true,"pid":9,"agent_pid":3,"uid":0,"comm":"kmod"}}"#,
                &denials,
                &tamper,
                &health,
            );
            read_line(r#"{"tamper":{"hook":1}}"#, &denials, &tamper, &health);
            assert_eq!(tamper.lock().unwrap().len(), 1);
            assert_eq!(denials.lock().unwrap().len(), 1);
            assert_eq!(health.lock().unwrap().denied, 1);
        }
    }
}
