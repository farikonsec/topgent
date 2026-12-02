//! Every incident rule, as one list a person can switch and tune.
//!
//! Incident rules come from several places: the behaviour-rule kinds in
//! `data/rule-incidents.json`, the threshold rules with their own data files,
//! and a few written in code. This is the one list of them, keyed by the
//! `kind` each incident row carries, so Settings can show every rule and the
//! report can mark the incidents of a switched-off rule as muted.
//!
//! A switched-off rule is still evaluated (see `topgent_policy::rules` for
//! why). Its incidents stay in the report with `"muted": true`, and front
//! ends list them apart and do not notify.

use serde_json::{Value, json};
use topgent_policy::Policy;

use crate::incidents::tuning::{self, Threshold};

/// One rule a person can switch or tune.
#[derive(Debug, Clone)]
struct Entry {
    id: String,
    name: String,
    severity: String,
    summary: String,
    /// Where the rule's definition lives, for the person reading Settings.
    source: &'static str,
}

/// Rules written in code, with the names and severities their cards use.
/// A test checks each id against the cards those modules produce.
const CODED: [(&str, &str, &str, &str); 5] = [
    (
        "host_integrity",
        "Host Integrity",
        "critical",
        "The kernel's views disagree or changed: a module loaded or hidden, a listing function hooked, a fake kernel thread, or a process hidden from the list.",
    ),
    (
        "credential_store_opened",
        "Credential Store Access",
        "high",
        "A program opened a credential store such as a browser password database or a cloud credentials file.",
    ),
    (
        "secret_exfiltration",
        "Credential Exfiltration",
        "critical",
        "A program read a secret and sent data to somewhere other than its own model service shortly after.",
    ),
    (
        "secret_to_model",
        "Credential Exposure",
        "high",
        "A program read a secret and then sent data to its own model service.",
    ),
    (
        "offensive_tool",
        "Offensive Tool",
        "high",
        "An agent started a known offensive security tool.",
    ),
];

fn data_entry(id: &str, data: &str, source: &'static str) -> Option<Entry> {
    let value: Value = serde_json::from_str(data).ok()?;
    let card = value.get("card");
    let text = |v: Option<&Value>, k: &str| {
        v.and_then(|v| v.get(k))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    Some(Entry {
        id: id.to_owned(),
        name: card.map_or_else(
            || "Workspace Exfiltration".to_owned(),
            |c| text(Some(c), "name"),
        ),
        severity: card.map_or_else(|| "critical".to_owned(), |c| text(Some(c), "severity")),
        summary: text(Some(&value), "summary"),
        source,
    })
}

fn entries() -> Vec<Entry> {
    // A tunable rule that is also a named behaviour incident is listed once,
    // under the incident; its thresholds are still found by id below.
    let mut out: Vec<Entry> = tuning::TUNABLE
        .iter()
        .filter(|(id, _)| !allowable(id))
        .filter_map(|(id, data)| data_entry(id, data, "threshold rule"))
        .collect();
    out.extend(data_entry(
        "honeytoken_accessed",
        crate::honeytoken::DATA,
        "honeytoken",
    ));
    out.extend(CODED.iter().map(|(id, name, severity, summary)| Entry {
        id: (*id).to_owned(),
        name: (*name).to_owned(),
        severity: (*severity).to_owned(),
        summary: (*summary).to_owned(),
        source: "built-in",
    }));
    out.extend(crate::rule_incidents::kinds().iter().map(|k| Entry {
        id: k.id.clone(),
        name: k.name.clone(),
        severity: k.severity.clone(),
        summary: k.summary().to_owned(),
        source: "behaviour rules",
    }));
    out
}

fn threshold_json(t: &Threshold) -> Value {
    json!({
        "name": t.name,
        "value": t.value,
        "default": t.default,
        "min": t.min,
        "max": t.max,
        "clamped_from": t.clamped_from,
        "explained": t.explained,
    })
}

/// The rule list for the report: each rule, whether it is on here, and its
/// thresholds as this host runs them.
pub(crate) fn catalogue_json(policy: &Policy) -> Value {
    let rows: Vec<Value> = entries()
        .into_iter()
        .map(|e| {
            let thresholds: Vec<Threshold> = tuning::TUNABLE
                .iter()
                .find(|(id, _)| *id == e.id)
                .and_then(|(_, data)| serde_json::from_str::<Value>(data).ok())
                .map(|data| tuning::thresholds(&data, &e.id, policy))
                .unwrap_or_default();
            let tuned = thresholds.iter().any(|t| t.value != t.default);
            // Allow entries are matched against a command line, which only
            // the behaviour rules see.
            let allowable = e.source == "behaviour rules";
            json!({
                "id": e.id,
                "name": e.name,
                "severity": e.severity,
                "summary": e.summary,
                "source": e.source,
                "enabled": policy.rule_enabled(&e.id),
                "tuned": tuned,
                "thresholds": thresholds.iter().map(threshold_json).collect::<Vec<_>>(),
                "allowable": allowable,
                "blockable": blockable(&e.id),
                "block": policy.rule_blocks(&e.id),
                "allow": policy.rule_allow(&e.id),
            })
        })
        .collect();
    let off = rows.iter().filter(|r| r["enabled"] == false).count();
    let tuned = rows
        .iter()
        .filter(|r| r["tuned"] == true || r["allow"].as_array().is_some_and(|a| !a.is_empty()))
        .count();
    json!({ "rules": rows, "switched_off": off, "tuned": tuned })
}

/// The rule list for the policy on disk, without a sweep.
#[must_use]
pub fn detection_rules() -> Value {
    let (policy, _) = Policy::load_checked(&Policy::path());
    catalogue_json(&policy)
}

/// Marks the incidents of switched-off rules as muted, in place.
pub(crate) fn mute(incidents: &mut Value, policy: &Policy) {
    for row in incidents.as_array_mut().into_iter().flatten() {
        let off = row
            .get("kind")
            .and_then(Value::as_str)
            .is_some_and(|kind| !policy.rule_enabled(kind));
        if let Some(object) = row.as_object_mut() {
            object.insert("muted".into(), json!(off));
        }
    }
}

/// Rules whose match is a program name, and the list in Topgent's rule file
/// that names those programs: the rules that can refuse an exec.
const BLOCKABLE: [(&str, &str); 2] = [
    ("tunnel_started", "topgent_tunnel_tools"),
    ("remote_access_started", "topgent_remote_access_tools"),
];

/// The rule that blocks by identity: whatever the offensive tool catalog
/// identifies (`topgent_toolid`), by content, install path or name.
const OFFENSIVE: &str = "offensive_tool";

/// The rule that refuses loading kernel code (modules, eBPF programs) by an
/// agent run, through the kernel guard (docs/plans/kernel-tamper-defence.md).
pub(crate) const KERNEL: &str = "kernel_tampering";

/// Finding names the kernel guard's decisions become, by hook and outcome.
pub(crate) const KERNEL_RULES: [&str; 4] = [
    "Kernel Module Load Refused",
    "eBPF Program Load Refused",
    "Kernel Module Load by Agent",
    "eBPF Program Load by Agent",
];

/// Whether `id` can block its programs before they run.
pub(crate) fn blockable(id: &str) -> bool {
    id == OFFENSIVE || id == KERNEL || BLOCKABLE.iter().any(|(rule, _)| *rule == id)
}

/// Whether the kernel guard should run: its rule set to block and on.
pub(crate) fn kernel_guard(policy: &Policy) -> bool {
    policy.rule_blocks(KERNEL) && policy.rule_enabled(KERNEL)
}

/// Each kernel guard decision about an agent run, as a finding for the
/// Kernel Tampering incident.
pub(crate) fn tamper_findings(
    decisions: &[topgent_collect::guard::Tamper],
    agents: &[topgent_core::lineage::ProcessKey],
) -> Vec<Value> {
    decisions
        .iter()
        .filter_map(|d| {
            let agent = agents.iter().find(|k| k.pid == d.agent_pid)?;
            let (what, rule) = match (d.hook.as_str(), d.refused) {
                ("module_file" | "module_data", true) => ("a kernel module", KERNEL_RULES[0]),
                ("bpf_program", true) => ("an eBPF program", KERNEL_RULES[1]),
                ("module_file" | "module_data", false) => ("a kernel module", KERNEL_RULES[2]),
                ("bpf_program", false) => ("an eBPF program", KERNEL_RULES[3]),
                _ => return None,
            };
            let comm: String = d.comm.chars().filter(|c| !c.is_control()).take(16).collect();
            Some(json!({
                "rule": rule,
                "maturity": "topgent",
                "priority": "CRITICAL",
                "tags": ["kernel", "mitre_persistence", "mitre_defense_evasion", "T1547.006", "T1014"],
                "source": "topgent-guard kernel",
                "record": "",
                "at": crate::scan::now_ms(),
                "lineage_at": crate::scan::now_ms(),
                "actor_pid": d.pid,
                "actor_name": comm,
                "summary": if d.refused { format!("Refused loading {what}.") } else { format!("Loaded {what}.") },
                "target": what,
                "container": "",
                "agent_pid": agent.pid,
                "agent_started_at": agent.started_at.0,
                "actor_started_at": 0,
                "chain": [d.pid],
                "blocked": d.refused,
            }))
        })
        .collect()
}

/// What the guard should refuse, from the rules set to block. A rule that is
/// switched off does not block.
pub(crate) fn block_rules(policy: &Policy) -> Vec<topgent_collect::guard::BlockRule> {
    let Ok(catalogue) = topgent_behaviour::catalogue::Catalogue::builtin() else {
        return Vec::new();
    };
    BLOCKABLE
        .iter()
        .filter(|(rule, _)| policy.rule_blocks(rule) && policy.rule_enabled(rule))
        .filter_map(|(rule, list)| {
            Some(topgent_collect::guard::BlockRule {
                rule: (*rule).to_owned(),
                names: catalogue.own_list(list)?.to_vec(),
                allow: policy.rule_allow(rule),
                identify: false,
            })
        })
        .chain(
            (policy.rule_blocks(OFFENSIVE) && policy.rule_enabled(OFFENSIVE)).then(|| {
                topgent_collect::guard::BlockRule {
                    rule: OFFENSIVE.to_owned(),
                    names: Vec::new(),
                    allow: policy.rule_allow(OFFENSIVE),
                    identify: true,
                }
            }),
        )
        .collect()
}

/// The finding a refused offensive tool becomes. It is kept with the other
/// behaviour findings, so it survives sweeps, and the offensive tool card is
/// rebuilt from it ([`blocked_tool_rows`]).
pub(crate) const OFFENSIVE_REFUSED: &str = "Offensive Tool Refused";

/// Each exec the guard refused under the offensive tool rule, as a finding.
pub(crate) fn offensive_findings(
    denials: &[topgent_collect::guard::Denial],
    agents: &[topgent_core::lineage::ProcessKey],
) -> Vec<Value> {
    denials
        .iter()
        .filter(|d| d.rule == OFFENSIVE)
        .filter_map(|d| {
            let agent = agents.iter().find(|k| k.pid == d.agent_pid)?;
            Some(json!({
                "rule": OFFENSIVE_REFUSED,
                "maturity": "topgent",
                "priority": "CRITICAL",
                "tags": ["blocked"],
                "source": "topgent-guard",
                "record": "",
                "at": d.at,
                "lineage_at": d.at,
                "actor_pid": d.pid,
                "actor_name": d.path.rsplit('/').next().unwrap_or(&d.path),
                "summary": d.tool.clone().unwrap_or_default(),
                "target": d.path,
                "container": "",
                "agent_pid": agent.pid,
                "agent_started_at": agent.started_at.0,
                "actor_started_at": 0,
                "chain": [d.pid],
                "blocked": true,
            }))
        })
        .collect()
}

/// Refused offensive tools, from the retained findings, as process-history
/// rows marked blocked, for the offensive tool card.
pub(crate) fn blocked_tool_rows(findings: &[Value]) -> Vec<Value> {
    findings
        .iter()
        .filter(|f| f.get("rule").and_then(Value::as_str) == Some(OFFENSIVE_REFUSED))
        .map(|f| {
            let target = f.get("target").and_then(Value::as_str).unwrap_or_default();
            json!({
                "pid": f.get("actor_pid"),
                "name": target.rsplit('/').next().unwrap_or(target),
                "exe": target,
                "started_at": f.get("at"),
                "agent_pid": f.get("agent_pid"),
                "agent_started_at": f.get("agent_started_at"),
                "depth": 0,
                "blocked": true,
            })
        })
        .collect()
}

/// Each exec the guard refused, as a finding for its rule's incident. The
/// program did not run, so the finding says so and nothing else is claimed.
pub(crate) fn denial_findings(
    denials: &[topgent_collect::guard::Denial],
    agents: &[topgent_core::lineage::ProcessKey],
) -> Vec<Value> {
    denials
        .iter()
        .filter_map(|d| {
            let kind = crate::rule_incidents::kinds().iter().find(|k| k.id == d.rule)?;
            let rule = kind.rules.first()?;
            let agent = agents.iter().find(|k| k.pid == d.agent_pid)?;
            let program = d.path.rsplit('/').next().unwrap_or(&d.path);
            Some(json!({
                "rule": rule,
                "maturity": "topgent",
                "priority": "CRITICAL",
                "tags": ["blocked"],
                "source": "topgent-guard",
                "record": "",
                "at": d.at,
                "lineage_at": d.at,
                "actor_pid": d.pid,
                "actor_name": program,
                "summary": "Refused before it ran.",
                "target": d.path,
                "container": "",
                "agent_pid": agent.pid,
                "agent_started_at": agent.started_at.0,
                "actor_started_at": 0,
                "chain": [d.pid],
                "blocked": true,
                "explanation": format!("{} was refused before it ran: the {} rule is set to block it when an agent starts it.", d.path, d.rule),
            }))
        })
        .collect()
}

/// Whether `id` names a rule that takes allow entries.
pub(crate) fn allowable(id: &str) -> bool {
    id != KERNEL && crate::rule_incidents::kinds().iter().any(|k| k.id == id)
}

/// Whether `id` names a rule in the list.
pub(crate) fn known(id: &str) -> bool {
    entries().iter().any(|e| e.id == id)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn rule_ids_are_unique_and_named() {
        let all = entries();
        let mut ids: Vec<&str> = all.iter().map(|e| e.id.as_str()).collect();
        ids.sort_unstable();
        let before = ids.len();
        ids.dedup();
        assert_eq!(before, ids.len(), "duplicate rule id");
        for e in &all {
            assert!(!e.name.is_empty(), "{} has a name", e.id);
            assert!(
                ["critical", "high", "medium", "low"].contains(&e.severity.as_str()),
                "{} severity {}",
                e.id,
                e.severity
            );
        }
        for id in [
            "workspace_exfiltration",
            "network_scanning",
            "files_destroyed",
            "honeytoken_accessed",
            "offensive_tool",
        ] {
            assert!(known(id), "{id} listed");
        }
    }

    #[test]
    fn coded_ids_match_the_cards_their_modules_write() {
        for (id, _, _, _) in CODED {
            let file = match id {
                "offensive_tool" => include_str!("tool_incidents.rs"),
                "host_integrity" => include_str!("host_integrity.rs"),
                _ => include_str!("incidents/secrets.rs"),
            };
            assert!(
                file.contains(&format!("\"kind\": \"{id}\"")) || file.contains("\"kind\": KIND"),
                "{id}"
            );
        }
    }

    #[test]
    fn a_switched_off_rule_mutes_its_incidents_only() {
        let mut policy = Policy::default();
        policy.set_rule_enabled("network_scanning", false);
        let mut rows = json!([{"kind": "network_scanning"}, {"kind": "files_destroyed"}, {}]);
        mute(&mut rows, &policy);
        assert_eq!(rows[0]["muted"], true);
        assert_eq!(rows[1]["muted"], false);
        assert_eq!(rows[2]["muted"], false);
        let list = catalogue_json(&policy);
        assert_eq!(list["switched_off"], 1);
    }

    #[test]
    fn only_rules_set_to_block_and_switched_on_reach_the_guard() {
        let mut policy = Policy::default();
        assert!(block_rules(&policy).is_empty());
        policy.set_rule_block("tunnel_started", true);
        let rules = block_rules(&policy);
        assert_eq!(rules.len(), 1);
        assert!(rules[0].names.iter().any(|n| n == "ngrok"));
        policy.set_rule_enabled("tunnel_started", false);
        assert!(block_rules(&policy).is_empty());
        assert!(!blockable("network_scanning"));
    }

    #[test]
    fn a_refused_exec_becomes_a_card_that_says_so() {
        let agent = topgent_core::lineage::ProcessKey {
            pid: 40,
            started_at: topgent_facts::UnixMillis(7),
        };
        let denial = topgent_collect::guard::Denial {
            rule: "tunnel_started".to_owned(),
            pid: 41,
            path: "/tmp/lab/ngrok".to_owned(),
            agent_pid: 40,
            tool: None,
            at: 1_000,
        };
        let findings = denial_findings(&[denial], &[agent]);
        assert_eq!(findings.len(), 1);
        let cards = crate::rule_incidents::derive(&findings, &|_, _| None);
        assert_eq!(cards.len(), 1);
        assert_eq!(cards[0]["blocked"], 1);
        assert!(
            cards[0]["headline"]
                .as_str()
                .unwrap()
                .contains("refused it before it ran")
        );
        let stranger = topgent_collect::guard::Denial {
            rule: "tunnel_started".to_owned(),
            pid: 41,
            path: "/x/ngrok".to_owned(),
            agent_pid: 99,
            tool: None,
            at: 1,
        };
        assert!(denial_findings(&[stranger], &[agent]).is_empty());
    }

    #[test]
    fn offensive_tool_blocks_by_identity_and_its_refusals_reach_the_tool_card() {
        let mut policy = Policy::default();
        policy.set_rule_block("offensive_tool", true);
        let rules = block_rules(&policy);
        let rule = rules.iter().find(|r| r.rule == "offensive_tool").unwrap();
        assert!(rule.identify && rule.names.is_empty());
        let agent = topgent_core::lineage::ProcessKey {
            pid: 40,
            started_at: topgent_facts::UnixMillis(7),
        };
        let denial = topgent_collect::guard::Denial {
            rule: "offensive_tool".to_owned(),
            pid: 41,
            path: "/tmp/lab/update".to_owned(),
            agent_pid: 40,
            tool: Some("nmap (the text \"https://nmap.org\" inside the program)".to_owned()),
            at: 1_000,
        };
        let findings = offensive_findings(std::slice::from_ref(&denial), &[agent]);
        assert_eq!(findings.len(), 1);
        let rows = blocked_tool_rows(&findings);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["blocked"], true);
        assert_eq!(rows[0]["exe"], "/tmp/lab/update");
        assert!(
            denial_findings(&[denial], &[agent]).is_empty(),
            "not a behaviour-rule card"
        );
    }

    #[test]
    fn kernel_decisions_become_a_kernel_tampering_card() {
        let mut policy = Policy::default();
        assert!(!kernel_guard(&policy), "off by default");
        policy.set_rule_block(KERNEL, true);
        assert!(kernel_guard(&policy));
        assert!(
            !allowable(KERNEL),
            "allow entries do not apply to kernel loads"
        );
        policy.set_rule_enabled(KERNEL, false);
        assert!(!kernel_guard(&policy), "a switched-off rule does not block");

        let agent = topgent_core::lineage::ProcessKey {
            pid: 40,
            started_at: topgent_facts::UnixMillis(7),
        };
        let decision = |hook: &str, refused: bool, agent_pid: u32| topgent_collect::guard::Tamper {
            hook: hook.to_owned(),
            refused,
            pid: 41,
            agent_pid,
            uid: 0,
            comm: "kmod\u{7}".to_owned(),
        };
        let findings = tamper_findings(
            &[
                decision("module_file", true, 40),
                decision("bpf_program", false, 40),
                decision("module_data", true, 99),
                decision("nonsense", true, 40),
            ],
            &[agent],
        );
        assert_eq!(
            findings.len(),
            2,
            "a stranger's and an unknown hook are dropped"
        );
        assert_eq!(findings[0]["rule"], "Kernel Module Load Refused");
        assert_eq!(
            findings[0]["actor_name"], "kmod",
            "control characters removed"
        );
        assert_eq!(findings[1]["rule"], "eBPF Program Load by Agent");
        let cards = crate::rule_incidents::derive(&findings[..1], &|_, _| None);
        assert_eq!(cards.len(), 1);
        assert_eq!(cards[0]["kind"], "kernel_tampering");
        assert_eq!(cards[0]["severity"], "critical");
        assert!(
            cards[0]["headline"]
                .as_str()
                .unwrap()
                .contains("refused it before it ran")
        );
    }
}
