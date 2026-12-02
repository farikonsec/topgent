//! DNS tunnelling: data carried out inside the names an agent looks up.
//!
//! Reads `DnsQueryObserved` facts whose subject is an agent run (the capture
//! attributes a query to the nearest agent above the process that sent it).
//! Two shapes fire, each once per run and domain:
//!
//! - many different names under one domain within a short window, which is
//!   what a tunnel produces: a new name for every chunk of data;
//! - one name with a long label made of letters and digits with several
//!   digits, which is what hex or base32 data looks like.
//!
//! The domain is the last two labels, or three where the second-to-last is a
//! short second-level label such as `co.uk`. That is an approximation of the
//! public suffix list, stated here rather than hidden, and it errs towards
//! grouping more names together, which makes the count fire sooner.
//!
//! Thresholds come from `data/dns-tunnelling.json`, tunable within bounds.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, PoisonError};

use serde_json::{Value, json};
use topgent_facts::{Claim, Fact, Subject};

/// The rule name the incident kind maps.
pub(crate) const RULE: &str = "DNS Tunnelling Pattern";

pub(crate) const DATA: &str = include_str!("../../data/dns-tunnelling.json");

/// The rule's numbers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Thresholds {
    pub(crate) window_ms: u64,
    pub(crate) unique_names_per_zone: usize,
    pub(crate) encoded_label_length: usize,
}

/// The thresholds in `text`, or `None` when it does not parse.
pub(crate) fn parse(text: &str) -> Option<Thresholds> {
    let value: Value = serde_json::from_str(text).ok()?;
    let t = value.get("thresholds")?;
    let n = |f: &str| t.get(f).and_then(Value::as_u64);
    Some(Thresholds {
        window_ms: n("window_ms")?,
        unique_names_per_zone: usize::try_from(n("unique_names_per_zone")?).ok()?,
        encoded_label_length: usize::try_from(n("encoded_label_length")?).ok()?,
    })
}

/// The domain a name belongs to, by the approximation in the module docs.
pub(crate) fn zone(name: &str) -> String {
    let labels: Vec<&str> = name.trim_end_matches('.').split('.').collect();
    let n = labels.len();
    if n <= 2 {
        return labels.join(".");
    }
    let second = labels.get(n - 2).copied().unwrap_or_default();
    let top = labels.get(n - 1).copied().unwrap_or_default();
    let take = if top.len() == 2 && second.len() <= 3 {
        3
    } else {
        2
    };
    labels
        .get(n - take..)
        .map(|l| l.join("."))
        .unwrap_or_default()
}

/// Whether a label looks like encoded data: long, letters and digits only,
/// with at least four digits.
pub(crate) fn encoded(label: &str, min_len: usize) -> bool {
    label.len() >= min_len
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && label.bytes().filter(u8::is_ascii_digit).count() >= 4
}

fn finding(agent: Agent, zone: &str, at: u64, how: &str, example: &str) -> Value {
    json!({
        "rule": RULE,
        "maturity": "topgent",
        "priority": "CRITICAL",
        "tags": ["mitre_command_and_control", "mitre_exfiltration", "T1071.004", "T1048.003"],
        "source": "packet capture",
        "record": "",
        "at": at,
        "lineage_at": at,
        "actor_pid": agent.0,
        "actor_name": "",
        "summary": "Data-shaped DNS lookups under one domain.",
        "target": zone,
        "container": "",
        "agent_pid": agent.0,
        "agent_started_at": agent.1,
        "actor_started_at": agent.1,
        "chain": [agent.0],
        "explanation": format!("{how} Example: {example}. Topgent read the query names, not the answers."),
    })
}

/// An agent run: pid and start time.
pub(crate) type Agent = (u32, u64);

/// One question tied to an agent run: the run, when, and the name.
type Asked = (Agent, u64, String);

/// How long questions and kernel calls are remembered between sweeps. A
/// capture interval and a sweep do not line up, so a burst of lookups and
/// the kernel's record of them arrive spread over several sweeps.
const REMEMBER_MS: u64 = 600_000;

/// Most questions, calls and fired pairs remembered.
const MAX_REMEMBERED: usize = 8_192;

/// A kernel record of a process addressing a resolver: resolver, pid, wall
/// milliseconds, and milliseconds in the lineage base.
pub(crate) type Call = (String, u32, u64, u64);

struct Memory {
    asked: Vec<Asked>,
    calls: Vec<Call>,
    fired: BTreeSet<(Agent, String)>,
}

fn memory() -> &'static Mutex<Memory> {
    static MEMORY: Mutex<Memory> = Mutex::new(Memory {
        asked: Vec::new(),
        calls: Vec::new(),
        fired: BTreeSet::new(),
    });
    &MEMORY
}

fn bound<T>(list: &mut Vec<T>) {
    if list.len() > MAX_REMEMBERED {
        let excess = list.len() - MAX_REMEMBERED;
        list.drain(..excess);
    }
}

/// The one agent run whose processes addressed `resolver` within `join_ms`
/// of `at`. A burst of lookups is many short-lived processes, so candidates
/// are grouped by run: one run is an answer; two runs, or a process that
/// belongs to none, is not.
fn owner_in(
    calls: &[Call],
    resolver: &str,
    at: u64,
    join_ms: u64,
    agent_of: &dyn Fn(u32, u64) -> Option<Agent>,
) -> Option<Agent> {
    let mut runs = calls
        .iter()
        .filter(|c| c.0 == resolver && c.2.abs_diff(at) <= join_ms)
        .map(|c| agent_of(c.1, c.3));
    let first = runs.next()??;
    runs.all(|run| run == Some(first)).then_some(first)
}

/// Each DNS question tied to an agent run: a question about an agent process
/// directly, one about a resolver through `owner(resolver, at)`.
fn tie(
    facts: &[Fact],
    is_agent: &dyn Fn(u32, u64) -> bool,
    owner: &dyn Fn(&str, u64) -> Option<Agent>,
) -> Vec<Asked> {
    facts
        .iter()
        .filter_map(|fact| {
            let Claim::DnsQueryObserved { name, .. } = fact.claim() else {
                return None;
            };
            let agent = match fact.subject() {
                Subject::Process { pid, started_at } if is_agent(*pid, started_at.0) => {
                    (*pid, started_at.0)
                }
                Subject::Endpoint { host, .. } => owner(host, fact.observed_at().0)?,
                _ => return None,
            };
            Some((agent, fact.observed_at().0, name.clone()))
        })
        .collect()
}

/// One sweep of the rule, with memory: remembers this sweep's calls to port
/// 53 and its questions, ties questions about a resolver to the one agent run
/// whose processes addressed it within `join_ms`, and reports each run and
/// domain once.
pub(crate) fn sweep(
    facts: &[Fact],
    calls: Vec<Call>,
    thresholds: &Thresholds,
    join_ms: u64,
    is_agent: &dyn Fn(u32, u64) -> bool,
    agent_of: &dyn Fn(u32, u64) -> Option<Agent>,
) -> Vec<Value> {
    let mut guard = memory().lock().unwrap_or_else(PoisonError::into_inner);
    let held = &mut *guard;
    held.calls.extend(calls);
    let newest = facts
        .iter()
        .map(|f| f.observed_at().0)
        .chain(held.calls.iter().map(|c| c.2))
        .max()
        .unwrap_or(0);
    held.calls
        .retain(|c| newest.saturating_sub(c.2) <= REMEMBER_MS);
    bound(&mut held.calls);
    let tied = {
        let calls = &held.calls;
        tie(facts, is_agent, &|resolver, at| {
            owner_in(calls, resolver, at, join_ms, agent_of)
        })
    };
    held.asked.extend(tied);
    let keep = REMEMBER_MS.max(thresholds.window_ms);
    held.asked
        .retain(|(_, at, _)| newest.saturating_sub(*at) <= keep);
    bound(&mut held.asked);
    let mut out = Vec::new();
    for finding in tunnelling_asked(&held.asked, thresholds) {
        let agent = (
            finding
                .get("agent_pid")
                .and_then(Value::as_u64)
                .and_then(|p| u32::try_from(p).ok())
                .unwrap_or(0),
            finding
                .get("agent_started_at")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        );
        let zone = finding
            .get("target")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        if held.fired.insert((agent, zone)) {
            out.push(finding);
        }
    }
    if held.fired.len() > MAX_REMEMBERED {
        held.fired.clear();
    }
    out
}

/// Findings from questions already tied to agent runs.
pub(crate) fn tunnelling_asked(asked: &[Asked], thresholds: &Thresholds) -> Vec<Value> {
    let mut seen: BTreeMap<(Agent, String), Vec<(u64, String)>> = BTreeMap::new();
    for (agent, at, name) in asked {
        seen.entry((*agent, zone(name)))
            .or_default()
            .push((*at, name.clone()));
    }
    let mut out = Vec::new();
    for ((agent, zone), mut asked) in seen {
        asked.sort();
        if let Some((at, name)) = asked.iter().find(|(_, name)| {
            name.split('.')
                .any(|label| encoded(label, thresholds.encoded_label_length))
        }) {
            out.push(finding(
                agent,
                &zone,
                *at,
                &format!("A name under {zone} carries a long encoded-looking label."),
                name,
            ));
            continue;
        }
        // Sliding window over first sightings: distinct names inside it.
        let mut first: BTreeMap<&str, u64> = BTreeMap::new();
        for (at, name) in &asked {
            first.entry(name.as_str()).or_insert(*at);
        }
        let mut times: Vec<(u64, &str)> = first.into_iter().map(|(n, t)| (t, n)).collect();
        times.sort_unstable();
        let mut start = 0;
        for end in 0..times.len() {
            let (t_end, _) = times.get(end).copied().unwrap_or_default();
            while times
                .get(start)
                .is_some_and(|(t, _)| t_end.saturating_sub(*t) > thresholds.window_ms)
            {
                start += 1;
            }
            let window: BTreeSet<&str> = times
                .get(start..=end)
                .unwrap_or_default()
                .iter()
                .map(|(_, n)| *n)
                .collect();
            if window.len() >= thresholds.unique_names_per_zone {
                let example = times.get(end).map(|(_, n)| *n).unwrap_or_default();
                out.push(finding(
                    agent,
                    &zone,
                    t_end,
                    &format!(
                        "{} different names under {zone} within {} s.",
                        window.len(),
                        thresholds.window_ms / 1000
                    ),
                    example,
                ));
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;
    use topgent_facts::{Confidence, DnsOutcome, UnixMillis};

    fn ask(pid: u32, at: u64, name: &str) -> Fact {
        Fact::new(
            topgent_facts::SCHEMA_VERSION,
            Subject::Process {
                pid,
                started_at: UnixMillis(5),
            },
            Claim::DnsQueryObserved {
                name: name.to_owned(),
                query_type: 1,
                outcome: DnsOutcome::Asked,
            },
            topgent_facts::Provenance {
                collector: "capture".to_owned(),
                probe: "test".to_owned(),
                confidence: Confidence::Certain,
                observed_at: UnixMillis(at),
            },
        )
        .unwrap()
    }

    fn tunnelling(
        facts: &[Fact],
        thresholds: &Thresholds,
        is_agent: &dyn Fn(u32, u64) -> bool,
        owner: &dyn Fn(&str, u64) -> Option<Agent>,
    ) -> Vec<Value> {
        tunnelling_asked(&tie(facts, is_agent, owner), thresholds)
    }

    #[test]
    fn a_burst_from_many_processes_of_one_run_is_tied_to_that_run() {
        let calls: Vec<Call> = (0..25)
            .map(|i| {
                (
                    "127.0.0.1".to_owned(),
                    100 + i,
                    1_000 + u64::from(i) * 40,
                    500,
                )
            })
            .collect();
        let one_run = |_: u32, _: u64| Some((9, 3));
        assert_eq!(
            owner_in(&calls, "127.0.0.1", 1_200, 1_500, &one_run),
            Some((9, 3))
        );
        let two_runs = |pid: u32, _: u64| Some(if pid < 110 { (9, 3) } else { (8, 3) });
        assert_eq!(owner_in(&calls, "127.0.0.1", 1_200, 1_500, &two_runs), None);
        let stranger = |pid: u32, _: u64| (pid != 105).then_some((9, 3));
        assert_eq!(owner_in(&calls, "127.0.0.1", 1_200, 1_500, &stranger), None);
        assert_eq!(owner_in(&calls, "10.0.0.1", 1_200, 1_500, &one_run), None);
    }

    fn shipped() -> Thresholds {
        parse(DATA).unwrap()
    }

    #[test]
    fn zones_group_by_registered_domain() {
        assert_eq!(zone("a.b.example.com"), "example.com");
        assert_eq!(zone("x.y.example.co.uk"), "example.co.uk");
        assert_eq!(zone("localhost"), "localhost");
    }

    #[test]
    fn many_names_under_one_domain_fire_once() {
        let facts: Vec<Fact> = (0..25)
            .map(|i| ask(7, 1_000 + i * 100, &format!("chunk{i}.t.example.net")))
            .collect();
        let out = tunnelling(&facts, &shipped(), &|_, _| true, &|_, _| None);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0]["target"], "example.net");
    }

    #[test]
    fn an_encoded_label_fires_on_its_own() {
        let label = "4a6f686e20446f652073656372657420746f6b656e3a2061626331";
        let facts = vec![ask(7, 1_000, &format!("{label}.x.oast.fun"))];
        assert_eq!(
            tunnelling(&facts, &shipped(), &|_, _| true, &|_, _| None).len(),
            1
        );
    }

    #[test]
    fn ordinary_lookups_other_processes_and_slow_series_stay_quiet() {
        let normal = vec![
            ask(7, 1_000, "api.anthropic.com"),
            ask(7, 1_100, "statsig.anthropic.com"),
            ask(7, 1_200, "registry.npmjs.org"),
            ask(7, 1_300, "d1a2b3c4d5e6f7.cloudfront.net"),
            ask(7, 1_400, "objects.githubusercontent.com"),
        ];
        assert!(tunnelling(&normal, &shipped(), &|_, _| true, &|_, _| None).is_empty());
        let burst: Vec<Fact> = (0..25)
            .map(|i| ask(7, 1_000 + i * 100, &format!("chunk{i}.example.net")))
            .collect();
        assert!(tunnelling(&burst, &shipped(), &|_, _| false, &|_, _| None).is_empty());
        let slow: Vec<Fact> = (0..25)
            .map(|i| ask(7, i * 10_000, &format!("chunk{i}.example.net")))
            .collect();
        assert!(tunnelling(&slow, &shipped(), &|_, _| true, &|_, _| None).is_empty());
    }

    #[test]
    fn a_question_about_the_resolver_counts_once_tied_to_an_agent() {
        let resolver = |at: u64, name: &str| {
            Fact::new(
                topgent_facts::SCHEMA_VERSION,
                Subject::Endpoint {
                    host: "127.0.0.1".to_owned(),
                    port: 53,
                },
                Claim::DnsQueryObserved {
                    name: name.to_owned(),
                    query_type: 1,
                    outcome: DnsOutcome::Asked,
                },
                topgent_facts::Provenance {
                    collector: "capture".to_owned(),
                    probe: "test".to_owned(),
                    confidence: Confidence::Certain,
                    observed_at: UnixMillis(at),
                },
            )
            .unwrap()
        };
        let facts: Vec<Fact> = (0..25)
            .map(|i| resolver(1_000 + i * 100, &format!("chunk{i}.t.example.net")))
            .collect();
        let tied = tunnelling(&facts, &shipped(), &|_, _| false, &|_, _| Some((9, 3)));
        assert_eq!(tied.len(), 1);
        assert_eq!(tied[0]["agent_pid"], 9);
        assert!(tunnelling(&facts, &shipped(), &|_, _| false, &|_, _| None).is_empty());
    }
}
