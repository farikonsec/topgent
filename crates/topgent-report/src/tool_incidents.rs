//! An agent ran an offensive tool: an incident that outlives the tool.
//!
//! `OFFENSIVE_TOOL` is a risk factor, and a factor describes what is running
//! now. A port scan that lasts five seconds raised its agent to Critical for
//! five seconds and then left no trace but a line in the event log, so a
//! person who looked a minute later saw a calm agent. This builds an incident
//! from the retained process history instead, which keeps the tool's run after
//! it exits, so the card stays as long as the history does.
//!
//! The history places each process on the nearest agent above it, so a scan
//! run by Claude Code under Claude Desktop is one incident on Claude Code, not
//! two.
//!
//! Derived again on every sweep, like the behaviour-rule incidents. One
//! piece of state is kept, in memory only: the process history stores a
//! program's file name and never its path (the journal holds no absolute
//! paths), and a content check needs the path. With a kernel feed the event
//! carries it; without one (macOS, Windows) only the sweep that listed the
//! process has it. So each sweep's paths are kept for the session
//! ([`note_paths`]), and an identification is remembered after the process
//! exits and its path is no longer listed.

use std::collections::BTreeMap;

use serde_json::{Value, json};

/// Most runs listed as evidence on one card.
const MAX_EVIDENCE: usize = 20;

/// Most processes whose program path, or identification, is kept.
const MAX_REMEMBERED: usize = 8_192;

/// A process, by pid and start time in milliseconds.
type Key = (u32, u64);

#[derive(Default)]
struct Memory {
    /// Full program paths from the sweeps' process listings.
    paths: BTreeMap<Key, String>,
    /// Processes identified as a catalogued tool.
    found: BTreeMap<Key, Found>,
}

fn memory() -> &'static std::sync::Mutex<Memory> {
    static MEMORY: std::sync::OnceLock<std::sync::Mutex<Memory>> = std::sync::OnceLock::new();
    MEMORY.get_or_init(|| std::sync::Mutex::new(Memory::default()))
}

/// Keeps the program path of every process this sweep listed, for the
/// content check of a process the history names only by its file name.
/// Paths of processes no longer listed are dropped once more than
/// [`MAX_REMEMBERED`] are held.
pub(crate) fn note_paths(processes: &[topgent_collect::process::ProcInfo]) {
    let mut held = memory()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if held.paths.len() > MAX_REMEMBERED {
        let live: std::collections::BTreeSet<Key> =
            processes.iter().map(|p| (p.pid, p.started_at.0)).collect();
        held.paths.retain(|key, _| live.contains(key));
    }
    for process in processes {
        if process.exe_path_known && process.exe.contains(['/', '\\']) {
            held.paths
                .insert((process.pid, process.started_at.0), process.exe.clone());
        }
    }
}

/// Remembers what a process was identified as, and returns what it was
/// identified as before when this attempt found nothing (its file is gone).
fn remember(key: Option<Key>, found: Option<Found>) -> Option<Found> {
    let key = key?;
    let mut held = memory()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match found {
        Some(found) => {
            if held.found.len() >= MAX_REMEMBERED {
                held.found.pop_first();
            }
            held.found.insert(key, found.clone());
            Some(found)
        }
        None => held.found.get(&key).cloned(),
    }
}

/// A family's product name, from the agent catalogue.
pub(crate) fn product_name(family: &str) -> String {
    topgent_collect::signatures::builtin()
        .ok()
        .and_then(|c| c.families.iter().find(|f| f.id == family))
        .map_or_else(|| family.to_owned(), |f| f.name.clone())
}

fn number(row: &Value, field: &str) -> Option<u64> {
    row.get(field).and_then(Value::as_u64)
}

fn text<'a>(row: &'a Value, field: &str) -> &'a str {
    row.get(field).and_then(Value::as_str).unwrap_or("")
}

/// What a process was identified as: the tool, its category, and the
/// evidence the match rests on (see `topgent_toolid`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Found {
    /// Catalog id, such as `nmap`.
    pub tool: String,
    /// Category name, such as `Reconnaissance`.
    pub category: String,
    /// ATT&CK ids for the category.
    pub attack: Vec<String>,
    /// "its Go module path github.com/ffuf/ffuf" and similar.
    pub evidence: String,
    /// `strong`, `medium` or `weak`.
    pub strength: &'static str,
}

/// Programs that run a script named in their arguments: for these, the
/// script is what is identified.
const INTERPRETERS: [&str; 12] = [
    "python", "python3", "python2", "perl", "ruby", "node", "php", "bash", "sh", "dash", "zsh",
    "java",
];

fn identities() -> &'static std::sync::Mutex<topgent_toolid::Cache> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<topgent_toolid::Cache>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(topgent_toolid::Cache::default()))
}

/// Identifies a process-history row against the offensive tool catalog: its
/// program file by content, install path and name; for an interpreter, the
/// script its arguments name (arguments are read from memory, see
/// `behaviour::argv_of`).
pub(crate) fn identify_process(row: &Value) -> Option<Found> {
    let key = number(row, "pid")
        .and_then(|pid| u32::try_from(pid).ok())
        .zip(number(row, "started_at").or_else(|| number(row, "first_seen")));
    remember(key, identify_row(row, key))
}

fn identify_row(row: &Value, key: Option<Key>) -> Option<Found> {
    let catalog = topgent_toolid::Catalog::builtin()?;
    let exe = text(row, "exe");
    let program = if exe.is_empty() {
        text(row, "program")
    } else {
        exe
    };
    // A bare file name is all the history keeps; the listing that saw the
    // process may have its path.
    let listed = (!program.contains(['/', '\\']))
        .then(|| {
            let held = memory()
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            held.paths.get(&key?).cloned()
        })
        .flatten();
    let program = listed.as_deref().unwrap_or(program);
    let base = program.rsplit(['/', '\\']).next().unwrap_or(program);
    let interpreter = INTERPRETERS.iter().any(|i| {
        base == *i
            || base
                .strip_prefix(i)
                .is_some_and(|v| v.chars().all(|c| c.is_ascii_digit() || c == '.'))
    });
    let target = if interpreter {
        let pid = u32::try_from(number(row, "pid")?).ok()?;
        let started = number(row, "started_at").or_else(|| number(row, "first_seen"))?;
        let at = number(row, "gone_after")
            .or_else(|| number(row, "last_seen"))
            .unwrap_or(started);
        let argv = crate::behaviour::argv_of(pid, started, at)?;
        argv.iter().skip(1).find(|a| !a.starts_with('-'))?.clone()
    } else if program.is_empty() {
        text(row, "name").to_owned()
    } else {
        program.to_owned()
    };
    let mut cache = identities()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let found = cache.identify(catalog, &target)?;
    Some(Found {
        tool: found.tool.id.clone(),
        category: found.category.name.clone(),
        attack: found.category.attack.clone(),
        evidence: found.evidence.describe(),
        strength: found.evidence.strength(),
    })
}

/// One incident per agent run that started an offensive tool.
///
/// `processes` are the report's `process_history` rows; `agent_name` names a
/// run for the headline.
pub(crate) fn derive(
    processes: &[Value],
    identify: &dyn Fn(&Value) -> Option<Found>,
    agent: &dyn Fn(u32, u64) -> (String, Option<String>),
) -> Vec<Value> {
    // The history lists a process once under every agent above it: a scan run
    // by Claude Code inside Claude Desktop appears under both. Each process is
    // kept only under its nearest agent, the one with the smallest depth.
    let mut nearest: BTreeMap<(u64, u64), &Value> = BTreeMap::new();
    for row in processes {
        let (Some(pid), Some(at)) = (
            number(row, "pid"),
            number(row, "started_at").or_else(|| number(row, "first_seen")),
        ) else {
            continue;
        };
        let depth = number(row, "depth").unwrap_or(u64::MAX);
        let slot = nearest.entry((pid, at)).or_insert(row);
        if depth < number(slot, "depth").unwrap_or(u64::MAX) {
            *slot = row;
        }
    }
    let mut groups: BTreeMap<(u32, u64), Vec<(&Value, Found)>> = BTreeMap::new();
    for row in nearest.into_values() {
        let (Some(pid), Some(started)) = (
            number(row, "agent_pid").and_then(|p| u32::try_from(p).ok()),
            number(row, "agent_started_at"),
        ) else {
            continue;
        };
        let Some(tool) = identify(row) else {
            continue;
        };
        groups.entry((pid, started)).or_default().push((row, tool));
    }
    let mut out: Vec<Value> = groups
        .into_iter()
        .map(|((pid, started), mut runs)| {
            runs.sort_by_key(|(r, _)| {
                number(r, "started_at")
                    .or_else(|| number(r, "first_seen"))
                    .unwrap_or(0)
            });
            card(pid, started, &runs, agent(pid, started))
        })
        .collect();
    out.sort_by_key(|r| std::cmp::Reverse(number(r, "first_seen").unwrap_or(0)));
    out
}

/// Why it matters: the categories involved, with their ATT&CK ids, and what
/// each identification rests on.
fn why(runs: &[(&Value, Found)]) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for (_, found) in runs {
        let line = format!(
            "{} is a {} tool ({}), identified by {} ({} evidence).",
            found.tool,
            found.category.to_lowercase(),
            found.attack.join(", "),
            found.evidence,
            found.strength,
        );
        if !lines.contains(&line) {
            lines.push(line);
        }
    }
    lines.push("Offensive tools probe, attack or take over other hosts and accounts.".to_owned());
    lines
}

/// One evidence row per run, with what it was identified as and how.
fn evidence_rows(runs: &[(&Value, Found)]) -> Vec<Value> {
    let at = |r: &Value| {
        number(r, "started_at")
            .or_else(|| number(r, "first_seen"))
            .unwrap_or(0)
    };
    runs.iter()
        .take(MAX_EVIDENCE)
        .map(|(r, tool)| {
            json!({
                "rule": "Offensive tool",
                "summary": tool.tool,
                "category": tool.category,
                "attack": tool.attack,
                "identified_by": tool.evidence,
                "strength": tool.strength,
                "blocked": r.get("blocked").and_then(Value::as_bool).unwrap_or(false),
                "target": text(r, "exe"),
                "actor_pid": number(r, "pid"),
                "actor_name": text(r, "name"),
                "at": at(r),
                "count": 1,
                "source": "process history",
                "container": "",
            })
        })
        .collect()
}

fn card(
    pid: u32,
    started: u64,
    runs: &[(&Value, Found)],
    (name, family): (String, Option<String>),
) -> Value {
    let at = |r: &Value| {
        number(r, "started_at")
            .or_else(|| number(r, "first_seen"))
            .unwrap_or(0)
    };
    let first_at = runs.iter().map(|(r, _)| at(r)).min().unwrap_or(0);
    let last_at = runs
        .iter()
        .map(|(r, _)| {
            number(r, "gone_after")
                .or_else(|| number(r, "last_seen"))
                .unwrap_or_else(|| at(r))
        })
        .max()
        .unwrap_or(first_at);
    let mut tools: Vec<&str> = runs.iter().map(|(_, t)| t.tool.as_str()).collect();
    tools.sort_unstable();
    tools.dedup();
    let times = runs.len();
    let blocked = runs
        .iter()
        .filter(|(r, _)| r.get("blocked").and_then(Value::as_bool) == Some(true))
        .count();
    let verb = if blocked > 0 && blocked == times {
        "tried to run"
    } else {
        "ran"
    };
    let refused = match blocked {
        0 => String::new(),
        n if n == times => "; Topgent refused it before it ran".to_owned(),
        n => format!("; {n} attempts were refused before they ran"),
    };
    let headline = format!(
        "{name} {verb} {}{}{refused}",
        tools.join(", "),
        if times > 1 {
            format!(" ({times} times)")
        } else {
            String::new()
        }
    );
    let evidence = evidence_rows(runs);
    json!({
        "id": format!("offensive_tool:{pid}:{started}"),
        "rule": "offensive_tool",
        "kind": "offensive_tool",
        "name": "Offensive Tool",
        "severity": "high",
        "headline": headline,
        "why": why(runs),
        "blocked": blocked,
        "actions": [
            {"label": "Confirm a user requested it."},
            {"label": "If not, stop the agent and check its targets."},
        ],
        "tools": tools,
        "process_pid": runs.last().and_then(|(r, _)| number(r, "pid")),
        "agent": {
            "pid": pid,
            "started_at": started,
            "name": name,
            "recognised": family.is_some(),
            "family": family,
        },
        "numbers": {
            "findings": times,
            "rules": tools.len(),
            "duration_ms": last_at.saturating_sub(first_at),
            "duration": crate::incidents::duration(last_at.saturating_sub(first_at)),
        },
        "evidence": {"findings": evidence},
        "first_at": first_at,
        "last_at": last_at,
        "first_seen": first_at,
        "last_seen": last_at,
        "limits": [
            "Arguments and targets are not recorded.",
            "Without a kernel process feed, a tool that exits between sweeps is missed.",
        ],
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn process(name: &str, pid: u32, agent: Option<(u32, u64)>, started: u64) -> Value {
        let mut row = json!({"name": name, "program": name, "exe": format!("/usr/local/bin/{name}"), "pid": pid,
            "started_at": started, "state": "gone", "gone_after": started + 5_000});
        if let Some((p, s)) = agent {
            row["agent_pid"] = json!(p);
            row["agent_started_at"] = json!(s);
        }
        row
    }

    fn named(_: u32, _: u64) -> (String, Option<String>) {
        ("Claude Code".to_owned(), Some("claude-code".to_owned()))
    }

    fn found(tool: &str) -> Found {
        Found {
            tool: tool.to_owned(),
            category: "Reconnaissance".to_owned(),
            attack: vec!["T1046".to_owned()],
            evidence: format!("its name {tool} only"),
            strength: "weak",
        }
    }

    const TOOLS: &dyn Fn(&Value) -> Option<Found> = &|row| {
        let name = row.get("name").and_then(Value::as_str).unwrap_or("");
        matches!(name, "nmap" | "hydra").then(|| found(name))
    };

    #[test]
    fn a_tool_that_exited_still_opens_an_incident_on_its_agent() {
        let rows = vec![
            process("nmap", 93705, Some((93984, 1)), 1_000),
            process("zsh", 93700, Some((93984, 1)), 900),
            process("nmap", 5, None, 1_000),
        ];
        let out = derive(&rows, TOOLS, &named);
        assert_eq!(out.len(), 1, "only a tool on an agent run is an incident");
        assert_eq!(out[0]["kind"], "offensive_tool");
        assert_eq!(out[0]["agent"]["pid"], 93984);
        assert_eq!(out[0]["headline"], "Claude Code ran nmap");
        assert_eq!(out[0]["evidence"]["findings"][0]["actor_pid"], 93705);
        assert_eq!(out[0]["numbers"]["duration_ms"], 5_000);
    }

    #[test]
    fn a_tool_under_nested_agents_is_one_incident_on_the_nearest() {
        let mut inner = process("nmap", 15078, Some((93984, 1)), 1_000);
        inner["depth"] = json!(2);
        let mut outer = process("nmap", 15078, Some((28673, 1)), 1_000);
        outer["depth"] = json!(4);
        let out = derive(&[outer, inner], TOOLS, &named);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0]["agent"]["pid"], 93984);
    }

    #[test]
    fn several_runs_of_several_tools_are_one_card_per_agent_run() {
        let rows = vec![
            process("nmap", 1, Some((10, 1)), 1_000),
            process("hydra", 2, Some((10, 1)), 2_000),
            process("nmap", 3, Some((10, 1)), 3_000),
            process("nmap", 4, Some((20, 1)), 4_000),
        ];
        let out = derive(&rows, TOOLS, &named);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0]["agent"]["pid"], 20, "newest first");
        assert_eq!(out[1]["headline"], "Claude Code ran hydra, nmap (3 times)");
    }

    #[test]
    fn a_refused_run_says_it_did_not_run_and_names_its_evidence() {
        let mut row = process("nmap", 7, Some((10, 1)), 1_000);
        row["blocked"] = json!(true);
        let out = derive(&[row], TOOLS, &named);
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0]["headline"],
            "Claude Code tried to run nmap; Topgent refused it before it ran"
        );
        assert_eq!(out[0]["blocked"], 1);
        assert_eq!(out[0]["evidence"]["findings"][0]["strength"], "weak");
        assert!(out[0]["why"][0].as_str().unwrap().contains("T1046"));
    }

    #[test]
    fn the_catalog_identifies_a_renamed_program_by_its_content() {
        // nosemgrep: rust.lang.security.temp-dir.temp-dir - test fixture, per-process name, not a trust boundary
        let dir = std::env::temp_dir().join(format!("tool-inc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("update");
        std::fs::write(&file, b"\x7fELF stuff https://nmap.org more").unwrap();
        let row =
            json!({"name": "update", "exe": file.to_string_lossy(), "pid": 5, "started_at": 1});
        let found = identify_process(&row).unwrap();
        assert_eq!(found.tool, "nmap");
        assert_eq!(found.strength, "strong");
        assert!(
            identify_process(
                &json!({"name": "curl", "exe": "/usr/bin/curl", "pid": 6, "started_at": 1})
            )
            .is_none()
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_bare_name_in_the_history_is_identified_through_the_listed_path() {
        // Windows and macOS: the history keeps `sync.exe`, the listing has
        // the path, and the file is gone by a later sweep.
        // nosemgrep: rust.lang.security.temp-dir.temp-dir - test fixture, per-process name, not a trust boundary
        let dir = std::env::temp_dir().join(format!("tool-inc-bare-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("sync.exe");
        std::fs::write(
            &file,
            b"MZ go buildinf path\tgithub.com/ffuf/ffuf/v2\nmod more",
        )
        .unwrap();
        let row = json!({"name": "sync.exe", "exe": "sync.exe", "pid": 4100, "started_at": 77});
        assert!(identify_process(&row).is_none(), "a name alone is not ffuf");
        note_paths(&[topgent_collect::process::ProcInfo {
            pid: 4100,
            started_at: topgent_facts::UnixMillis(77),
            exe: file.to_string_lossy().into_owned(),
            exe_path_known: true,
            name: "sync.exe".to_owned(),
            uid: 0,
            user: String::new(),
            parent: None,
            pid_namespace: None,
            family: None,
            owner: topgent_collect::process::Owner::Unknown,
        }]);
        let found = identify_process(&row).unwrap();
        assert_eq!(found.tool, "ffuf");
        assert_eq!(found.strength, "strong");
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(
            identify_process(&row).unwrap().tool,
            "ffuf",
            "remembered after the file is gone"
        );
        let other = json!({"name": "sync.exe", "exe": "sync.exe", "pid": 4100, "started_at": 78});
        assert!(
            identify_process(&other).is_none(),
            "a reused pid is another process"
        );
    }
}
