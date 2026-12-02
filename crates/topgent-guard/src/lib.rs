//! What `topgent-guard` decides, and the lines it exchanges with its parent.
//!
//! The guard answers the kernel's exec permission requests. This library is
//! the part that can be tested anywhere: the decision, as a pure function of
//! the parent's last instructions and a process's ancestry, and the line
//! formats. The Linux binary wires it to fanotify.
//!
//! # The decision
//!
//! An exec is denied only when both hold:
//!
//! - the program's file name is on the list of a rule the operator set to
//!   block, and no allow entry for that rule appears in its path; and
//! - an agent run is the process itself or one of its ancestors.
//!
//! Everything else is allowed, including a blocked tool the operator starts
//! from their own shell. When in doubt (an unreadable ancestry, no
//! instructions yet) the answer is allow: a guard that blocks on its own
//! uncertainty would stall the host.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// The line format version, checked rather than assumed.
pub const VERSION: u32 = 1;
/// Most agent pids accepted from one line.
pub const MAX_AGENTS: usize = 4_096;
/// Most rules accepted from one line.
pub const MAX_RULES: usize = 64;
/// Most program names per rule.
pub const MAX_NAMES: usize = 512;
/// Longest program name or allow entry.
pub const MAX_TEXT: usize = 256;
/// Most ancestors walked from the process asking to exec.
pub const MAX_DEPTH: usize = 64;
/// Longest instruction line read from the parent.
pub const MAX_LINE: usize = 1 << 20;

/// One rule the operator set to block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockRule {
    /// The rule's id, such as `tunnel_started`.
    pub rule: String,
    /// Program file names that rule matches.
    pub names: Vec<String>,
    /// Text that, in the program's path, means the exec is expected.
    #[serde(default)]
    pub allow: Vec<String>,
    /// Whether the rule also refuses any program the offensive tool catalog
    /// identifies (by content, install path or name), whatever it is called.
    #[serde(default)]
    pub identify: bool,
}

/// The parent's instructions: replaced whole by every line.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Instructions {
    /// Format version.
    pub version: u32,
    /// Pids of the agent runs the parent knows of.
    pub agents: Vec<u32>,
    /// Rules set to block.
    pub block: Vec<BlockRule>,
    /// Whether to refuse kernel module and eBPF program loads by agent runs
    /// (the kernel guard). Absent from older parents.
    #[serde(default)]
    pub kernel: bool,
}

/// Instructions ready for the decision path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct State {
    agents: BTreeSet<u32>,
    rules: Vec<(String, BTreeSet<String>, Vec<String>)>,
    /// Rules that refuse whatever the catalog identifies, with their allow
    /// entries.
    identify: Vec<(String, Vec<String>)>,
    /// Whether the kernel guard should run.
    kernel: bool,
}

impl State {
    /// Whether any rule blocks anything. With none, every exec is allowed
    /// without reading the program's path.
    #[must_use]
    pub fn idle(&self) -> bool {
        (self.rules.is_empty() && self.identify.is_empty()) || self.agents.is_empty()
    }

    /// The agent pids, for the kernel guard's map.
    #[must_use]
    pub fn agents(&self) -> Vec<u32> {
        self.agents.iter().copied().collect()
    }

    /// Whether the kernel guard should run.
    #[must_use]
    pub const fn kernel(&self) -> bool {
        self.kernel
    }
}

/// Reads one instruction line. `None` for anything malformed, oversized or of
/// another version: the guard then keeps its previous state.
#[must_use]
pub fn parse(line: &str) -> Option<State> {
    if line.len() > MAX_LINE {
        return None;
    }
    let raw: Instructions = serde_json::from_str(line).ok()?;
    if raw.version != VERSION || raw.agents.len() > MAX_AGENTS || raw.block.len() > MAX_RULES {
        return None;
    }
    let fits = |t: &String| !t.is_empty() && t.len() <= MAX_TEXT;
    let mut rules = Vec::new();
    let mut identify = Vec::new();
    for rule in raw.block {
        if rule.names.len() > MAX_NAMES || !fits(&rule.rule) {
            return None;
        }
        let names: BTreeSet<String> = rule.names.into_iter().filter(fits).collect();
        let allow: Vec<String> = rule
            .allow
            .into_iter()
            .filter(|a| fits(a) && a.chars().count() >= 4)
            .map(|a| a.to_lowercase())
            .collect();
        if rule.identify {
            identify.push((rule.rule.clone(), allow.clone()));
        }
        if !names.is_empty() {
            rules.push((rule.rule, names, allow));
        }
    }
    Some(State {
        agents: raw.agents.into_iter().filter(|p| *p > 1).collect(),
        rules,
        identify,
        kernel: raw.kernel,
    })
}

/// One kernel guard decision, as the guard reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tamper {
    /// `module_file`, `module_data` or `bpf_program`.
    pub hook: String,
    /// Whether the load was refused.
    pub refused: bool,
    /// The calling process.
    pub pid: u32,
    /// The agent run above it.
    pub agent_pid: u32,
    /// The caller's user id.
    pub uid: u32,
    /// The caller's command name.
    pub comm: String,
}

/// A refused exec.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Denial {
    /// The rule that blocked it.
    pub rule: String,
    /// The process that asked to exec.
    pub pid: u32,
    /// The program it asked to run.
    pub path: String,
    /// The agent run above it.
    pub agent_pid: u32,
    /// What the catalog identified it as, and on what evidence, when the
    /// rule matched by identity rather than by name.
    #[serde(default)]
    pub tool: Option<String>,
    /// Milliseconds since the epoch.
    pub at: u64,
}

/// Why an exec is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// The rule.
    pub rule: String,
    /// The agent run above the caller.
    pub agent: u32,
    /// What the catalog identified the program as, for an identity match.
    pub tool: Option<String>,
}

/// The agent run among `pid` and its ancestors, if any. The walk stops at
/// pid 1, at an unreadable parent and after [`MAX_DEPTH`] steps.
fn agent_above(state: &State, pid: u32, parent_of: &dyn Fn(u32) -> Option<u32>) -> Option<u32> {
    let mut current = pid;
    for _ in 0..=MAX_DEPTH {
        if state.agents.contains(&current) {
            return Some(current);
        }
        match parent_of(current) {
            Some(parent) if parent > 1 && parent != current => current = parent,
            _ => return None,
        }
    }
    None
}

/// Why to refuse an exec, or `None` to allow.
///
/// A program-name rule is checked first. An identity rule asks
/// `identify(path)` only after an agent run is found above the caller, so a
/// host's ordinary execs never pay for reading a file. None of an unreadable
/// ancestry, an unreadable file or a dual-use program is a reason to refuse.
#[must_use]
pub fn decide(
    state: &State,
    pid: u32,
    path: &str,
    parent_of: &dyn Fn(u32) -> Option<u32>,
    identify: &mut dyn FnMut(&str) -> Option<String>,
) -> Option<Verdict> {
    if state.idle() {
        return None;
    }
    let name = path.rsplit('/').next().unwrap_or(path);
    let lower = path.to_lowercase();
    let allowed = |allow: &[String]| allow.iter().any(|a| lower.contains(a.as_str()));
    let named = state
        .rules
        .iter()
        .find(|(_, names, allow)| names.contains(name) && !allowed(allow));
    if named.is_none() && state.identify.is_empty() {
        return None;
    }
    let agent = agent_above(state, pid, parent_of)?;
    if let Some((rule, _, _)) = named {
        return Some(Verdict {
            rule: rule.clone(),
            agent,
            tool: None,
        });
    }
    let (rule, _) = state.identify.iter().find(|(_, allow)| !allowed(allow))?;
    let tool = identify(path)?;
    Some(Verdict {
        rule: rule.clone(),
        agent,
        tool: Some(tool),
    })
}

/// A process's parent from the text of `/proc/<pid>/stat`.
///
/// The command name sits in parentheses and may itself contain `)` or
/// spaces, so the fields are read after the last `)`.
#[must_use]
pub fn parent_from_stat(stat: &str) -> Option<u32> {
    let rest = stat.get(stat.rfind(')')? + 1..)?;
    rest.split_whitespace().nth(1)?.parse().ok()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use std::collections::BTreeMap;

    fn state(agents: &[u32], allow: &[&str]) -> State {
        let line = serde_json::json!({
            "version": VERSION,
            "agents": agents,
            "block": [{"rule": "tunnel_started", "names": ["ngrok", "chisel"], "allow": allow}],
        });
        parse(&line.to_string()).unwrap()
    }

    fn none(_: &str) -> Option<String> {
        None
    }

    fn tree(pairs: &[(u32, u32)]) -> impl Fn(u32) -> Option<u32> {
        let map: BTreeMap<u32, u32> = pairs.iter().copied().collect();
        move |pid| map.get(&pid).copied()
    }

    #[test]
    fn a_listed_program_under_an_agent_is_denied() {
        let parents = tree(&[(300, 200), (200, 100), (100, 1)]);
        assert_eq!(
            decide(
                &state(&[100], &[]),
                300,
                "/usr/local/bin/ngrok",
                &parents,
                &mut none
            )
            .map(|v| (v.rule, v.agent)),
            Some(("tunnel_started".to_owned(), 100))
        );
    }

    #[test]
    fn outside_an_agent_unlisted_allowed_or_idle_it_runs() {
        let parents = tree(&[(300, 200), (200, 1)]);
        assert_eq!(
            decide(
                &state(&[100], &[]),
                300,
                "/usr/bin/ngrok",
                &parents,
                &mut none
            ),
            None
        );
        let under = tree(&[(300, 100)]);
        assert_eq!(
            decide(&state(&[100], &[]), 300, "/usr/bin/curl", &under, &mut none),
            None
        );
        assert_eq!(
            decide(
                &state(&[100], &["/opt/approved/"]),
                300,
                "/opt/approved/ngrok",
                &under,
                &mut none
            ),
            None
        );
        assert_eq!(
            decide(&State::default(), 300, "/usr/bin/ngrok", &under, &mut none),
            None
        );
    }

    #[test]
    fn an_unreadable_or_looping_ancestry_allows() {
        let lost = tree(&[]);
        assert_eq!(
            decide(&state(&[100], &[]), 300, "/x/ngrok", &lost, &mut none),
            None
        );
        let looped = tree(&[(300, 301), (301, 300)]);
        assert_eq!(
            decide(&state(&[100], &[]), 300, "/x/ngrok", &looped, &mut none),
            None
        );
    }

    #[test]
    fn malformed_oversized_or_foreign_lines_are_refused() {
        assert!(parse("not json").is_none());
        assert!(parse(r#"{"version":2,"agents":[],"block":[]}"#).is_none());
        let many: Vec<u32> = (0..=u32::try_from(MAX_AGENTS).unwrap()).collect();
        let line = serde_json::json!({"version": VERSION, "agents": many, "block": []});
        assert!(parse(&line.to_string()).is_none());
        let pid_one =
            parse(r#"{"version":1,"agents":[1,0],"block":[{"rule":"r","names":["x"]}]}"#).unwrap();
        assert!(pid_one.idle(), "pid 1 and 0 are never agents");
    }

    #[test]
    fn the_parent_is_read_after_the_last_parenthesis() {
        assert_eq!(parent_from_stat("42 (a) b) S 7 42 42 0"), Some(7));
        assert_eq!(parent_from_stat("42 (bash) S 1 42"), Some(1));
        assert_eq!(parent_from_stat("garbage"), None);
    }

    #[test]
    fn an_identity_rule_reads_the_program_only_under_an_agent() {
        let line = serde_json::json!({
            "version": VERSION,
            "agents": [100],
            "block": [{"rule": "offensive_tool", "names": [], "identify": true}],
        });
        let st = parse(&line.to_string()).unwrap();
        let mut asked = 0;
        let mut identify = |path: &str| {
            asked += 1;
            path.ends_with("/update")
                .then(|| "nmap (its text https://nmap.org)".to_owned())
        };
        let under = tree(&[(300, 100)]);
        let verdict = decide(&st, 300, "/tmp/update", &under, &mut identify).unwrap();
        assert_eq!(verdict.rule, "offensive_tool");
        assert_eq!(
            verdict.tool.as_deref(),
            Some("nmap (its text https://nmap.org)")
        );
        assert_eq!(
            decide(&st, 300, "/usr/bin/curl", &under, &mut identify),
            None
        );
        let outside = tree(&[(300, 200), (200, 1)]);
        assert_eq!(
            decide(&st, 300, "/tmp/update", &outside, &mut identify),
            None
        );
        assert_eq!(
            asked, 2,
            "the file is read only for processes under an agent"
        );
    }

    #[test]
    fn the_kernel_flag_is_read_and_defaults_off() {
        let on = parse(r#"{"version":1,"agents":[42],"block":[],"kernel":true}"#).unwrap();
        assert!(on.kernel());
        assert_eq!(on.agents(), vec![42]);
        let older = parse(r#"{"version":1,"agents":[42],"block":[]}"#).unwrap();
        assert!(!older.kernel());
    }
}
