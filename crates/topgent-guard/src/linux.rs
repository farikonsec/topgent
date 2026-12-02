//! The fanotify loop. See the binary's docs for what it does and why it fails
//! open.

use std::io::{BufRead, Write};
use std::os::fd::AsFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nix::sys::fanotify::{
    EventFFlags, Fanotify, FanotifyResponse, InitFlags, MarkFlags, MaskFlags, Response,
};
use topgent_guard::{Denial, State, decide, parent_from_stat};

/// Directories whose filesystems are marked. Each filesystem is marked once,
/// so these name places programs live, not a list of mounts to keep in step.
const ROOTS: [&str; 8] = [
    "/", "/usr", "/home", "/tmp", "/opt", "/var", "/root", "/snap",
];

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

pub(crate) fn emit(line: &serde_json::Value) {
    let mut out = std::io::stdout().lock();
    // A closed stdout means the parent is gone; stdin will close too and the
    // guard will exit there. Nothing to do here.
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

fn parent_of(pid: u32) -> Option<u32> {
    parent_from_stat(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

/// Marks every filesystem holding one of [`ROOTS`], once each.
fn mark(fan: &Fanotify) -> Result<usize, String> {
    use std::os::unix::fs::MetadataExt as _;
    let mut seen = std::collections::BTreeSet::new();
    for root in ROOTS {
        let Ok(meta) = std::fs::metadata(root) else {
            continue;
        };
        if !seen.insert(meta.dev()) {
            continue;
        }
        fan.mark(
            MarkFlags::FAN_MARK_ADD | MarkFlags::FAN_MARK_FILESYSTEM,
            MaskFlags::FAN_OPEN_EXEC_PERM,
            None,
            Some(root),
        )
        .map_err(|e| format!("could not watch {root}: {e}"))?;
    }
    Ok(seen.len())
}

/// Reads instructions until stdin closes, then says so.
fn read_instructions(state: &Mutex<Arc<State>>, closed: &AtomicBool) {
    let stdin = std::io::stdin();
    let mut lines = stdin.lock();
    let mut line = String::new();
    loop {
        line.clear();
        match lines.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {
                if let Some(next) = topgent_guard::parse(line.trim_end()) {
                    *state.lock().unwrap_or_else(PoisonError::into_inner) = Arc::new(next);
                }
            }
        }
    }
    closed.store(true, Ordering::Relaxed);
}

/// Starts the kernel guard thread and the health thread. The health thread
/// exits the process once the parent's pipe closes.
fn spawn_helpers(
    state: &Arc<Mutex<Arc<State>>>,
    closed: &Arc<AtomicBool>,
    asked: &Arc<AtomicU64>,
    denied: &Arc<AtomicU64>,
    marked: usize,
) {
    let kernel_status: crate::kernel::Status =
        Arc::new(Mutex::new(("off".to_owned(), String::new())));
    {
        let (state, closed, status) = (
            Arc::clone(state),
            Arc::clone(closed),
            Arc::clone(&kernel_status),
        );
        std::thread::spawn(move || crate::kernel::run(&state, &closed, &status));
    }
    {
        let (asked, denied, closed, state, kernel) = (
            Arc::clone(asked),
            Arc::clone(denied),
            Arc::clone(closed),
            Arc::clone(state),
            Arc::clone(&kernel_status),
        );
        std::thread::spawn(move || {
            while !closed.load(Ordering::Relaxed) {
                let rules = !state.lock().unwrap_or_else(PoisonError::into_inner).idle();
                let (kernel_state, kernel_detail) = kernel
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                emit(&serde_json::json!({"health": {"state": "available",
                    "filesystems": marked, "blocking": rules,
                    "asked": asked.load(Ordering::Relaxed),
                    "denied": denied.load(Ordering::Relaxed),
                    "kernel": kernel_state, "kernel_detail": kernel_detail}}));
                std::thread::sleep(Duration::from_secs(1));
            }
            // The parent is gone: leave, and the kernel allows what was pending.
            std::process::exit(0);
        });
    }
}

pub(crate) fn run() -> i32 {
    let fan = match Fanotify::init(
        InitFlags::FAN_CLASS_CONTENT | InitFlags::FAN_CLOEXEC,
        EventFFlags::O_RDONLY | EventFFlags::O_LARGEFILE | EventFFlags::O_CLOEXEC,
    ) {
        Ok(fan) => fan,
        Err(e) => {
            emit(
                &serde_json::json!({"health": {"state": "permission_required",
                "detail": format!("the kernel refused exec permission events: {e}. topgent-guard needs cap_sys_admin")}}),
            );
            return 0;
        }
    };
    let marked = match mark(&fan) {
        Ok(n) => n,
        Err(detail) => {
            emit(&serde_json::json!({"health": {"state": "unavailable", "detail": detail}}));
            return 0;
        }
    };
    let state = Arc::new(Mutex::new(Arc::new(State::default())));
    let closed = Arc::new(AtomicBool::new(false));
    {
        let (state, closed) = (Arc::clone(&state), Arc::clone(&closed));
        std::thread::spawn(move || read_instructions(&state, &closed));
    }
    let (asked, denied) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    spawn_helpers(&state, &closed, &asked, &denied, marked);
    // Identity answers per file, so a program run a thousand times is read
    // once. Only this loop touches it.
    let mut cache = topgent_toolid::Cache::default();
    let catalog = topgent_toolid::Catalog::builtin();
    loop {
        let events = match fan.read_events() {
            Ok(events) => events,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => return 0,
        };
        for event in events {
            let Some(fd) = event.fd() else { continue };
            asked.fetch_add(1, Ordering::Relaxed);
            // An Arc, so the lock is held for one pointer copy per exec.
            let snapshot = Arc::clone(&state.lock().unwrap_or_else(PoisonError::into_inner));
            let verdict = if snapshot.idle() {
                None
            } else {
                let pid = u32::try_from(event.pid()).unwrap_or(0);
                let through = format!("/proc/self/fd/{}", {
                    use std::os::fd::AsRawFd as _;
                    fd.as_raw_fd()
                });
                let path = std::fs::read_link(&through)
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                // Read through the descriptor the kernel handed over: what is
                // judged is the file being executed.
                let mut identify = |logical: &str| {
                    let found = cache.identify_at(catalog?, logical, &through)?;
                    Some(format!("{} ({})", found.tool.id, found.evidence.describe()))
                };
                decide(&snapshot, pid, &path, &parent_of, &mut identify).map(|v| (v, pid, path))
            };
            let response = if verdict.is_some() {
                Response::FAN_DENY
            } else {
                Response::FAN_ALLOW
            };
            // An answer that cannot be written leaves the request with the
            // kernel; it is released as allowed when this fd closes.
            let _ = fan.write_response(FanotifyResponse::new(fd.as_fd(), response));
            if let Some((verdict, pid, path)) = verdict {
                denied.fetch_add(1, Ordering::Relaxed);
                let denial = Denial {
                    rule: verdict.rule,
                    pid,
                    path,
                    agent_pid: verdict.agent,
                    tool: verdict.tool,
                    at: now_ms(),
                };
                emit(&serde_json::json!({ "denied": denial }));
            }
        }
    }
}
