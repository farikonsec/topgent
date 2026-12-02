//! The Host Integrity card: signs that something in the kernel is hiding or
//! changing what Topgent sees (docs/plans/kernel-tamper-defence.md, layer 2).
//!
//! It is about the host, not one agent run: a rootkit hides from everything,
//! and the agent that installed it may be gone. Three sources:
//!
//! - integrity changes since the session began (`topgent_collect::integrity`):
//!   a module loaded or hidden, a listing function hooked, the taint flag;
//! - processes calling themselves kernel threads without being one;
//! - processes hidden from the listing: the kernel feed saw them start and
//!   never exit, the `/proc` listing stopped showing them, yet a direct read
//!   of `/proc/<pid>` still finds them under the same name. Only filtering of
//!   the listing produces that combination.

use serde_json::{Value, json};
use topgent_collect::integrity::{Change, Masquerade};

/// The card's kind and id.
pub(crate) const KIND: &str = "host_integrity";

/// A process the listing no longer shows but that still answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Hidden {
    pub pid: u32,
    pub name: String,
}

/// Processes hidden from the listing. `answers(pid, name)` says whether a
/// direct read of `/proc/<pid>` finds a process of that name.
pub(crate) fn hidden_from_listing(
    lineage: &topgent_core::lineage::Lineage,
    answers: &dyn Fn(u32, &str) -> bool,
) -> Vec<Hidden> {
    lineage
        .records()
        .filter(|r| r.from_event && r.exited_at.is_none() && r.gone_after.is_some())
        .filter(|r| !r.name.is_empty() && answers(r.key.pid, &r.name))
        .map(|r| Hidden {
            pid: r.key.pid,
            name: r.name.clone(),
        })
        .take(64)
        .collect()
}

/// Whether `/proc/<pid>/comm` reads as `name`.
pub(crate) fn proc_answers(pid: u32, name: &str) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/comm")).is_ok_and(|comm| comm.trim() == name)
}

/// The card, or `None` when every view agrees.
pub(crate) fn card(
    changes: &[Change],
    masquerades: &[Masquerade],
    hidden: &[Hidden],
    canary: &[topgent_collect::canary::Finding],
    at: u64,
) -> Option<Value> {
    if changes.is_empty() && masquerades.is_empty() && hidden.is_empty() && canary.is_empty() {
        return None;
    }
    let mut why: Vec<String> = canary.iter().map(|f| f.describe().to_owned()).collect();
    why.extend(changes.iter().map(Change::describe));
    why.extend(masquerades.iter().map(|m| {
        format!(
            "Process {} calls itself {} but is not a kernel thread (its command is {}).",
            m.pid, m.claimed, m.comm
        )
    }));
    why.extend(hidden.iter().map(|h| {
        format!(
            "Process {} ({}) is running but missing from the process list.",
            h.pid, h.name
        )
    }));
    let critical = !hidden.is_empty()
        || !canary.is_empty()
        || !masquerades.is_empty()
        || changes.iter().any(|c| c.severity() == "critical");
    let signs = why.len();
    let headline = if signs == 1 {
        why.first().cloned().unwrap_or_default()
    } else {
        format!("{signs} signs that the kernel is hiding or changing what Topgent sees")
    };
    let evidence: Vec<Value> = why
        .iter()
        .map(|line| json!({"rule": "Host Integrity", "summary": line, "target": "", "at": at, "count": 1, "source": "kernel views"}))
        .collect();
    Some(json!({
        "id": KIND,
        "rule": KIND,
        "kind": KIND,
        "name": "Host Integrity",
        "severity": if critical { "critical" } else { "high" },
        "headline": headline,
        "why": why,
        "actions": [
            {"label": "Do not trust this host's view of itself until it is checked from outside: boot trusted media or inspect the disk on another machine."},
            {"label": "List modules and eBPF programs from that trusted view, and compare them with what this host reports."},
            {"label": "Turn on Block for Kernel Tampering so agents cannot load kernel code."},
        ],
        "agent": {"pid": 0, "started_at": 0, "name": "this host", "recognised": false, "family": null},
        "numbers": {"findings": signs, "rules": 1, "duration_ms": 0, "duration": ""},
        "evidence": {"findings": evidence},
        "first_at": at,
        "last_at": at,
        "first_seen": at,
        "last_seen": at,
        "limits": [
            "A rootkit loaded before Topgent started is part of the baseline; only changes since then are reported.",
            "A rootkit that also hides from direct reads of /proc, and from the module directory, is not seen this way; the kernel guard's refusal of the load is the defence against it.",
        ],
    }))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn nothing_to_report_means_no_card() {
        assert!(card(&[], &[], &[], &[], 1).is_none());
    }

    #[test]
    fn a_hook_is_critical_and_a_load_alone_is_high() {
        let hook = card(
            &[Change::FunctionHooked("filldir64".to_owned())],
            &[],
            &[],
            &[],
            5,
        )
        .unwrap();
        assert_eq!(hook["severity"], "critical");
        assert!(hook["headline"].as_str().unwrap().contains("filldir64"));
        let load = card(&[Change::ModuleLoaded("evil".to_owned())], &[], &[], &[], 5).unwrap();
        assert_eq!(load["severity"], "high");
        assert_eq!(load["kind"], KIND);
    }

    #[test]
    fn masquerades_and_hidden_processes_are_named() {
        let fake = Masquerade {
            pid: 4242,
            claimed: "[kworker/0:1]".to_owned(),
            comm: "bash".to_owned(),
        };
        let hidden = Hidden {
            pid: 77,
            name: "implant".to_owned(),
        };
        let both = card(&[], &[fake], &[hidden], &[], 5).unwrap();
        assert_eq!(both["severity"], "critical");
        assert!(both["headline"].as_str().unwrap().starts_with("2 signs"));
        assert!(both["why"][0].as_str().unwrap().contains("[kworker/0:1]"));
        assert!(both["why"][1].as_str().unwrap().contains("implant"));
    }

    #[test]
    fn a_filtered_feed_leads_the_card() {
        let card = card(
            &[],
            &[],
            &[],
            &[topgent_collect::canary::Finding::FeedFiltered],
            5,
        )
        .unwrap();
        assert_eq!(card["severity"], "critical");
        assert!(
            card["headline"]
                .as_str()
                .unwrap()
                .contains("kernel process feed")
        );
    }
}
