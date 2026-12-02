//! Kernel integrity: the views a kernel rootkit has to fake, taken together
//! (docs/plans/kernel-tamper-defence.md, layer 2).
//!
//! The sensor reads them (it holds `CAP_DAC_READ_SEARCH`, which tracefs
//! needs) and sends one [`Snapshot`] every few seconds. The parent keeps the
//! session's first as the baseline and reports each [`Change`] since:
//!
//! - **a module loaded** since the baseline (`/proc/modules`);
//! - **a module hidden**: present under `/sys/module` with an `initstate`
//!   (so loaded, not built in) but missing from `/proc/modules`, which is what
//!   unlinking a module from the kernel's list looks like;
//! - **a watched function hooked**: an ftrace callback on a function that
//!   lists processes, directories, sockets or packets
//!   (`/sys/kernel/tracing/enabled_functions`), the technique the Phrack 73
//!   rootkit uses;
//! - **the kernel taint flag changed** (`/proc/sys/kernel/tainted`), which an
//!   out-of-tree or unsigned module sets.
//!
//! Every parser here reads text from the kernel through a helper process and
//! is bounded; a view that could not be read is `None`, never empty, so
//! "unreadable" is not mistaken for "nothing there".

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// Most module names kept from one view.
pub const MAX_MODULES: usize = 4_096;
/// Most hooked function names kept.
pub const MAX_HOOKED: usize = 1_024;
/// Longest name kept.
pub const MAX_NAME: usize = 128;

/// Functions whose ftrace hooking hides something from user space, matched
/// as a suffix of the traced name (so `__x64_sys_getdents64` and
/// `__arm64_sys_getdents64` both match `sys_getdents64`).
pub const WATCHED: [&str; 16] = [
    "sys_getdents64",
    "sys_getdents",
    "filldir64",
    "filldir",
    "proc_pid_readdir",
    "proc_pid_lookup",
    "tcp4_seq_show",
    "tcp6_seq_show",
    "udp4_seq_show",
    "udp6_seq_show",
    "tpacket_rcv",
    "packet_rcv",
    "sys_kill",
    "sys_bpf",
    "bpf_ringbuf_output",
    "sys_openat",
];

/// One reading of the kernel's views. `None` where a view was unreadable.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    /// Milliseconds since the epoch.
    pub at: u64,
    /// `/proc/sys/kernel/tainted`.
    pub tainted: Option<u64>,
    /// Names from `/proc/modules`.
    pub modules: Option<Vec<String>>,
    /// Names under `/sys/module` with an `initstate` file.
    pub sysfs_modules: Option<Vec<String>>,
    /// Watched functions with a live ftrace callback.
    pub hooked: Option<Vec<String>>,
    /// All functions with a live ftrace callback, counted.
    pub hooks_total: Option<u64>,
}

/// One difference from the baseline.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
pub enum Change {
    /// A module present now that was not at the baseline.
    ModuleLoaded(String),
    /// A module loaded per sysfs but absent from `/proc/modules`.
    ModuleHidden(String),
    /// A watched function hooked now that was not at the baseline.
    FunctionHooked(String),
    /// The taint flag, from and to.
    Tainted {
        /// At the baseline.
        from: u64,
        /// Now.
        to: u64,
    },
}

impl Change {
    /// One sentence for a card.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::ModuleLoaded(name) => format!("Kernel module {name} was loaded."),
            Self::ModuleHidden(name) => format!(
                "Kernel module {name} is loaded but missing from the module list, which is how a rootkit hides itself."
            ),
            Self::FunctionHooked(name) => format!(
                "The kernel function {name} has been hooked; hooks there hide processes, files, connections or packets."
            ),
            Self::Tainted { from, to } => {
                format!("The kernel taint flag changed from {from} to {to}.")
            }
        }
    }

    /// `critical` for the signs of hiding, `high` otherwise.
    #[must_use]
    pub const fn severity(&self) -> &'static str {
        match self {
            Self::ModuleHidden(_) | Self::FunctionHooked(_) => "critical",
            Self::ModuleLoaded(_) | Self::Tainted { .. } => "high",
        }
    }
}

fn clean(name: &str) -> Option<String> {
    let name = name.trim();
    (!name.is_empty()
        && name.len() <= MAX_NAME
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')))
    .then(|| name.to_owned())
}

/// Module names from the text of `/proc/modules` (`name size refs deps state
/// address`).
#[must_use]
pub fn parse_modules(text: &str) -> Vec<String> {
    let mut out: Vec<String> = text
        .lines()
        .filter_map(|line| clean(line.split_whitespace().next()?))
        .take(MAX_MODULES)
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Watched hooked functions, and how many functions are hooked at all, from
/// the text of `enabled_functions` (`name (refs) flags…`, the name possibly
/// followed by `+0x…` or a `[module]` tag).
#[must_use]
pub fn parse_enabled_functions(text: &str) -> (Vec<String>, u64) {
    let mut total = 0_u64;
    let mut watched = BTreeSet::new();
    for line in text.lines() {
        let Some(first) = line.split_whitespace().next() else {
            continue;
        };
        total = total.saturating_add(1);
        let name = first.split('+').next().unwrap_or(first);
        if WATCHED.iter().any(|w| name.ends_with(w))
            && let Some(name) = clean(name)
            && watched.len() < MAX_HOOKED
        {
            watched.insert(name);
        }
    }
    (watched.into_iter().collect(), total)
}

/// The differences between `baseline` and `now`. A view unreadable in either
/// is not compared.
#[must_use]
pub fn compare(baseline: &Snapshot, now: &Snapshot) -> Vec<Change> {
    let mut out = BTreeSet::new();
    if let (Some(before), Some(after)) = (&baseline.modules, &now.modules) {
        let before: BTreeSet<&String> = before.iter().collect();
        for name in after.iter().filter(|m| !before.contains(m)) {
            out.insert(Change::ModuleLoaded(name.clone()));
        }
    }
    if let (Some(listed), Some(sysfs)) = (&now.modules, &now.sysfs_modules) {
        let listed: BTreeSet<&String> = listed.iter().collect();
        for name in sysfs.iter().filter(|m| !listed.contains(m)) {
            out.insert(Change::ModuleHidden(name.clone()));
        }
    }
    if let (Some(before), Some(after)) = (&baseline.hooked, &now.hooked) {
        let before: BTreeSet<&String> = before.iter().collect();
        for name in after.iter().filter(|m| !before.contains(m)) {
            out.insert(Change::FunctionHooked(name.clone()));
        }
    }
    if let (Some(from), Some(to)) = (baseline.tainted, now.tainted)
        && from != to
    {
        out.insert(Change::Tainted { from, to });
    }
    out.into_iter().collect()
}

/// Reads every view. Meant for the sensor, which can read tracefs.
#[must_use]
pub fn read(at: u64) -> Snapshot {
    let text = |path: &str| -> Option<String> {
        use std::io::Read as _;
        let mut out = String::new();
        std::fs::File::open(path)
            .ok()?
            .take(4 << 20)
            .read_to_string(&mut out)
            .ok()?;
        Some(out)
    };
    let sysfs_modules = std::fs::read_dir("/sys/module").ok().map(|dir| {
        let mut names: Vec<String> = dir
            .flatten()
            .filter(|entry| entry.path().join("initstate").exists())
            .filter_map(|entry| clean(&entry.file_name().to_string_lossy()))
            .take(MAX_MODULES)
            .collect();
        names.sort();
        names
    });
    let hooks = text("/sys/kernel/tracing/enabled_functions").map(|t| parse_enabled_functions(&t));
    Snapshot {
        at,
        tainted: text("/proc/sys/kernel/tainted").and_then(|t| t.trim().parse().ok()),
        modules: text("/proc/modules").map(|t| parse_modules(&t)),
        sysfs_modules,
        hooked: hooks.as_ref().map(|(names, _)| names.clone()),
        hooks_total: hooks.map(|(_, total)| total),
    }
}

/// `PF_KTHREAD` in the `flags` field of `/proc/<pid>/stat`
/// (include/linux/sched.h): set only on kernel threads.
const PF_KTHREAD: u64 = 0x0020_0000;

/// A process presenting itself as a kernel thread without being one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Masquerade {
    /// Its pid.
    pub pid: u32,
    /// The name it claims, such as `[kworker/0:1]`.
    pub claimed: String,
    /// Its real command name (`/proc/<pid>/comm`).
    pub comm: String,
}

/// Whether a first argument claims to be a kernel thread: `ps` shows kernel
/// threads, which have no arguments, as their name in brackets, and a
/// process that sets its own first argument to `[kworker/0:1]` (`exec -a`)
/// looks the same.
#[must_use]
pub fn claims_kernel_thread(argv0: &str) -> bool {
    argv0.len() > 2 && argv0.starts_with('[') && argv0.ends_with(']')
}

/// Whether the text of `/proc/<pid>/stat` marks a kernel thread. The command
/// name is in parentheses and may contain them, so fields are read after
/// the last `)`; `flags` is the seventh field after it.
#[must_use]
pub fn is_kernel_thread(stat: &str) -> Option<bool> {
    let rest = stat.get(stat.rfind(')')? + 1..)?;
    let flags: u64 = rest.split_whitespace().nth(6)?.parse().ok()?;
    Some(flags & PF_KTHREAD != 0)
}

/// The masquerade, if any, from one process's `cmdline`, `stat` and `comm`.
#[must_use]
pub fn masquerade(pid: u32, cmdline: &[u8], stat: &str, comm: &str) -> Option<Masquerade> {
    let argv0 = cmdline.split(|b| *b == 0).next()?;
    let argv0 = std::str::from_utf8(argv0).ok()?;
    if !claims_kernel_thread(argv0) || is_kernel_thread(stat)? {
        return None;
    }
    let printable = |s: &str| {
        s.chars()
            .filter(|c| !c.is_control())
            .take(64)
            .collect::<String>()
    };
    Some(Masquerade {
        pid,
        claimed: printable(argv0),
        comm: printable(comm.trim()),
    })
}

/// Reads the masquerade check for each of `pids` from `/proc`.
#[must_use]
pub fn masquerades(pids: &[u32]) -> Vec<Masquerade> {
    pids.iter()
        .filter_map(|pid| {
            let base = format!("/proc/{pid}");
            let cmdline = std::fs::read(format!("{base}/cmdline")).ok()?;
            let stat = std::fs::read_to_string(format!("{base}/stat")).ok()?;
            let comm = std::fs::read_to_string(format!("{base}/comm")).unwrap_or_default();
            masquerade(*pid, &cmdline, &stat, &comm)
        })
        .collect()
}

/// The session's first reading and its latest, kept by the parent.
fn store() -> &'static std::sync::Mutex<Option<(Snapshot, Snapshot)>> {
    static STORE: std::sync::Mutex<Option<(Snapshot, Snapshot)>> = std::sync::Mutex::new(None);
    &STORE
}

/// Keeps a reading: the first becomes the baseline.
pub fn observe(snapshot: Snapshot) {
    let mut held = store()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match held.as_mut() {
        Some((_, latest)) => *latest = snapshot,
        None => *held = Some((snapshot.clone(), snapshot)),
    }
}

/// Every change since the session's first reading, and when the latest
/// reading was taken. `None` before any reading arrived.
#[must_use]
pub fn changes() -> Option<(Vec<Change>, u64)> {
    let held = store()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let (baseline, latest) = held.as_ref()?;
    Some((compare(baseline, latest), latest.at))
}

/// Reads a snapshot back from the sensor's line, bounding every list.
#[must_use]
pub fn from_line(value: &serde_json::Value) -> Option<Snapshot> {
    let mut snapshot: Snapshot = serde_json::from_value(value.clone()).ok()?;
    let bound = |list: &mut Option<Vec<String>>, max: usize| {
        if let Some(names) = list {
            names.retain(|n| clean(n).is_some());
            names.truncate(max);
        }
    };
    bound(&mut snapshot.modules, MAX_MODULES);
    bound(&mut snapshot.sysfs_modules, MAX_MODULES);
    bound(&mut snapshot.hooked, MAX_HOOKED);
    Some(snapshot)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    const MODULES: &str = "nf_tables 389120 0 - Live 0x0000000000000000\n\
                           overlay 200704 0 - Live 0x0000000000000000\n\
                           bad$name 1 0 - Live 0x0\n";

    fn snap(modules: &[&str], sysfs: &[&str], hooked: &[&str], tainted: u64) -> Snapshot {
        let list = |v: &[&str]| Some(v.iter().map(|s| (*s).to_owned()).collect());
        Snapshot {
            at: 1,
            tainted: Some(tainted),
            modules: list(modules),
            sysfs_modules: list(sysfs),
            hooked: list(hooked),
            hooks_total: Some(hooked.len() as u64),
        }
    }

    #[test]
    fn modules_are_read_and_odd_names_dropped() {
        assert_eq!(parse_modules(MODULES), vec!["nf_tables", "overlay"]);
        assert!(parse_modules("").is_empty());
    }

    #[test]
    fn only_watched_functions_are_named_but_all_are_counted() {
        let text = "__arm64_sys_getdents64 (1) R I M\n\
                    tcp4_seq_show+0x4/0x80 (1)\n\
                    vfs_read (1)\n\
                    \n";
        let (watched, total) = parse_enabled_functions(text);
        assert_eq!(watched, vec!["__arm64_sys_getdents64", "tcp4_seq_show"]);
        assert_eq!(total, 3);
    }

    #[test]
    fn a_load_a_hidden_module_a_hook_and_taint_are_each_reported() {
        let baseline = snap(&["overlay"], &["overlay"], &[], 0);
        let now = snap(
            &["overlay", "evil"],
            &["overlay", "evil", "ghost"],
            &["__x64_sys_getdents64"],
            12_288,
        );
        let changes = compare(&baseline, &now);
        assert!(changes.contains(&Change::ModuleLoaded("evil".to_owned())));
        assert!(changes.contains(&Change::ModuleHidden("ghost".to_owned())));
        assert!(changes.contains(&Change::FunctionHooked("__x64_sys_getdents64".to_owned())));
        assert!(changes.contains(&Change::Tainted {
            from: 0,
            to: 12_288
        }));
        assert_eq!(
            Change::ModuleHidden("ghost".to_owned()).severity(),
            "critical"
        );
    }

    #[test]
    fn unreadable_views_and_unchanged_ones_report_nothing() {
        let same = snap(&["overlay"], &["overlay"], &[], 0);
        assert!(compare(&same, &same).is_empty());
        let unread = Snapshot::default();
        assert!(compare(&unread, &same).is_empty());
        assert!(compare(&same, &unread).is_empty());
    }

    #[test]
    fn a_line_round_trips_and_is_bounded() {
        let snapshot = snap(&["overlay"], &["overlay"], &["filldir64"], 0);
        let value = serde_json::to_value(&snapshot).unwrap();
        assert_eq!(from_line(&value), Some(snapshot));
        let mut hostile =
            serde_json::json!({"at": 1, "modules": ["ok", "bad name\n", "x".repeat(500)]});
        let back = from_line(&hostile).unwrap();
        assert_eq!(back.modules, Some(vec!["ok".to_owned()]));
        hostile["at"] = serde_json::json!("not a number");
        assert!(from_line(&hostile).is_none());
    }

    #[test]
    fn a_shell_named_like_a_kernel_thread_is_caught_and_real_ones_are_not() {
        let user = "4242 (bash) S 1 4242 4242 0 -1 4194560 100 0 0 0 0 0";
        let kthread = "57 (kworker/0:1) I 2 0 0 0 -1 69238880 0 0 0 0 0 0";
        let found = masquerade(4242, b"[kworker/0:1]\0-c\0", user, "bash\n").unwrap();
        assert_eq!(found.claimed, "[kworker/0:1]");
        assert_eq!(found.comm, "bash");
        assert!(
            masquerade(57, b"", kthread, "kworker/0:1").is_none(),
            "kernel threads have no argv"
        );
        assert!(masquerade(57, b"[kworker/0:1]\0", kthread, "kworker/0:1").is_none());
        assert!(masquerade(4242, b"bash\0", user, "bash").is_none());
        assert!(
            masquerade(4242, b"[kworker]\0", "garbage", "bash").is_none(),
            "unreadable stat"
        );
        assert_eq!(
            is_kernel_thread("1 (a) b) S 0 0 0 0 0 2097152 0"),
            Some(true)
        );
    }
}
