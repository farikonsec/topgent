//! Native, time-windowed behaviour rules over retained attributed actions.
//!
//! These rules answer a different question from the vendored F catalogue. F
//! evaluates one kernel event. A temporal rule joins two already-attributed
//! events from the same exact agent run. The join stays deterministic and
//! bounded by the action history; it does not infer payload transfer or intent.

use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::IpAddr;
use topgent_policy::locations::Sensitive;

/// Maximum gap between a sensitive read and a later connection attempt.
const CREDENTIAL_EGRESS_WINDOW_MS: u64 = 60_000;

fn text<'a>(row: &'a Value, field: &str) -> Option<&'a str> {
    row.get(field)?.as_str()
}

fn number(row: &Value, field: &str) -> Option<u64> {
    row.get(field)?.as_u64()
}

fn agent_identity(row: &Value) -> Option<(u64, u64)> {
    Some((number(row, "agent_pid")?, number(row, "agent_started_at")?))
}

fn successful_read(row: &Value) -> bool {
    matches!(text(row, "action"), Some("read" | "read_write"))
        && text(row, "result") == Some("succeeded")
}

fn connection_attempt(row: &Value) -> bool {
    matches!(text(row, "action"), Some("connect" | "send"))
        && matches!(text(row, "result"), Some("connected" | "in_progress"))
}

fn path_matches(target: &str, sensitive: &[Sensitive], home: Option<&str>) -> bool {
    sensitive.iter().any(|entry| {
        let path = entry.path.strip_prefix("~/").map_or_else(
            || {
                if entry.path.starts_with('/') {
                    entry.path.clone()
                } else {
                    home.map_or_else(
                        || entry.path.clone(),
                        |root| format!("{root}/{}", entry.path),
                    )
                }
            },
            |tail| home.map_or_else(|| entry.path.clone(), |root| format!("{root}/{tail}")),
        );
        target == path
    })
}

fn non_loopback_target(target: &str) -> bool {
    let host = target
        .strip_prefix('[')
        .and_then(|rest| rest.split_once("]:").map(|(host, _)| host))
        .or_else(|| target.rsplit_once(':').map(|(host, _)| host))
        .unwrap_or(target);
    host.parse::<IpAddr>().map_or(true, |ip| !ip.is_loopback())
}

/// Finds a sensitive read followed by non-loopback egress from the same exact
/// agent run within one minute.
///
/// The finding deliberately says "followed by" rather than "exfiltrated". No
/// payload is collected, so the sequence cannot establish that file contents
/// crossed the connection.
pub(crate) fn correlate(
    action_history: &Value,
    sensitive: &[Sensitive],
    home: Option<&str>,
) -> Vec<Value> {
    let rows = action_history["rows"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    let mut reads_by_agent: BTreeMap<(u64, u64), Vec<&Value>> = BTreeMap::new();
    for read in rows.iter().filter(|row| {
        successful_read(row)
            && text(row, "target").is_some_and(|path| path_matches(path, sensitive, home))
    }) {
        let Some(identity) = agent_identity(read) else {
            continue;
        };
        reads_by_agent.entry(identity).or_default().push(read);
    }
    for reads in reads_by_agent.values_mut() {
        reads.sort_by_key(|row| number(row, "at").unwrap_or(0));
    }

    let mut findings = Vec::new();
    for connect in rows.iter().filter(|row| connection_attempt(row)) {
        let (Some(connect_at), Some(identity)) = (number(connect, "at"), agent_identity(connect))
        else {
            continue;
        };
        if !text(connect, "target").is_some_and(non_loopback_target) {
            continue;
        }
        let Some(reads) = reads_by_agent.get(&identity) else {
            continue;
        };
        let insertion = reads.partition_point(|read| number(read, "at").unwrap_or(0) <= connect_at);
        let Some(read) = insertion.checked_sub(1).and_then(|index| reads.get(index)) else {
            continue;
        };
        let read_at = number(read, "at").unwrap_or(0);
        if connect_at.saturating_sub(read_at) > CREDENTIAL_EGRESS_WINDOW_MS {
            continue;
        }
        findings.push(json!({
                "rule": "Credential access followed by non-loopback connection",
                "maturity": "topgent",
                "priority": "WARNING",
                "tags": ["credential_access", "egress", "temporal"],
                "source": "topgent-temporal",
                "record": format!("{} -> {}", text(read, "record").unwrap_or("unknown"), text(connect, "record").unwrap_or("unknown")),
                "at": connect_at,
                "lineage_at": number(connect, "lineage_at").unwrap_or(connect_at),
                "actor_pid": number(connect, "actor_pid").unwrap_or(0),
                "actor_name": text(connect, "actor_name").unwrap_or("unknown"),
                "summary": crate::behaviour::summary_of("Credential access followed by non-loopback connection"),
                "target": text(connect, "target").unwrap_or("unknown"),
                "container": "",
                "agent_pid": number(connect, "agent_pid"),
                "agent_started_at": number(connect, "agent_started_at"),
                "actor_started_at": number(connect, "actor_started_at"),
                "chain": connect.get("chain").cloned().unwrap_or_else(|| json!([])),
                "explanation": format!(
                    "{} was opened, then this agent attempted {} {} ms later. This sequence does not establish that file contents were transferred.",
                    text(read, "target").unwrap_or("a sensitive path"),
                    text(connect, "target").unwrap_or("a non-loopback connection"),
                    connect_at.saturating_sub(read_at),
                ),
            }));
    }
    findings
}

/// Rule names this module raises, so incident kinds can name them.
#[cfg(test)]
pub(crate) const NAMES: [&str; 2] = [
    "Credential access followed by non-loopback connection",
    ARCHIVE_THEN_SEND,
];

/// An archive created, then data sent by an upload client, in one agent run.
pub(crate) const ARCHIVE_THEN_SEND: &str = "Archive Created Then Sent";

/// Maximum gap between creating an archive and the upload that follows.
pub(crate) const ARCHIVE_SEND_WINDOW_MS: u64 = 300_000;

/// Programs that pack files into one archive.
pub(crate) const ARCHIVERS: [&str; 7] = ["tar", "bsdtar", "gtar", "zip", "7z", "7za", "7zz"];

/// Programs whose job is to send a file somewhere.
pub(crate) const UPLOADERS: [&str; 16] = [
    "curl", "wget", "scp", "sftp", "rsync", "nc", "ncat", "netcat", "socat", "rclone", "ftp",
    "lftp", "aws", "gsutil", "az", "s3cmd",
];

pub(crate) fn base(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// Whether arguments create an archive rather than list or extract one.
/// `zip` only creates (`unzip` is a different program).
pub(crate) fn creates_archive(program: &str, argv: &[String]) -> bool {
    let words: Vec<&str> = argv.iter().skip(1).map(String::as_str).collect();
    match program {
        "zip" => !words.is_empty(),
        "7z" | "7za" | "7zz" => words.first() == Some(&"a"),
        _ => {
            // tar takes its mode bundled with other letters: `-czf`, `czf`
            // (old style, first argument only) or `--create`.
            let old_style = words.first().is_some_and(|a| {
                !a.starts_with('-') && a.chars().all(|c| c.is_ascii_alphabetic()) && a.contains('c')
            });
            old_style
                || words.iter().any(|a| {
                    *a == "--create"
                        || (a.starts_with('-') && !a.starts_with("--") && a.contains('c'))
                })
        }
    }
}

/// An archive created by an agent run, then a connection from an upload
/// client in the same run to a non-loopback address within five minutes.
///
/// `argv_of(pid, started_at, at)` returns the exec's arguments when they were
/// seen. An archiver whose arguments were not seen is skipped: without them
/// creating cannot be told from extracting, and extracting a download is
/// ordinary. The finding says "followed by"; no payload is read.
pub(crate) fn archive_then_send(
    action_history: &Value,
    argv_of: &dyn Fn(u32, u64, u64) -> Option<Vec<String>>,
) -> Vec<Value> {
    let rows = action_history["rows"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    let mut archives: BTreeMap<(u64, u64), Vec<&Value>> = BTreeMap::new();
    for row in rows.iter().filter(|r| text(r, "action") == Some("exec")) {
        let program = base(text(row, "target").unwrap_or_default());
        if !ARCHIVERS.contains(&program) {
            continue;
        }
        let (Some(identity), Some(pid), Some(started), Some(at)) = (
            agent_identity(row),
            number(row, "actor_pid").and_then(|p| u32::try_from(p).ok()),
            number(row, "actor_started_at"),
            number(row, "lineage_at").or_else(|| number(row, "at")),
        ) else {
            continue;
        };
        if argv_of(pid, started, at).is_some_and(|argv| creates_archive(program, &argv)) {
            archives.entry(identity).or_default().push(row);
        }
    }
    let mut findings = Vec::new();
    let mut fired: std::collections::BTreeSet<(u64, u64, u64)> = std::collections::BTreeSet::new();
    for send in rows.iter().filter(|row| connection_attempt(row)) {
        let (Some(at), Some(identity)) = (number(send, "at"), agent_identity(send)) else {
            continue;
        };
        if !UPLOADERS.contains(&text(send, "actor_name").unwrap_or_default())
            || !text(send, "target").is_some_and(non_loopback_target)
        {
            continue;
        }
        let Some(archive) = archives.get(&identity).and_then(|list| {
            list.iter()
                .filter(|a| {
                    let made = number(a, "at").unwrap_or(0);
                    made <= at && at - made <= ARCHIVE_SEND_WINDOW_MS
                })
                .max_by_key(|a| number(a, "at").unwrap_or(0))
        }) else {
            continue;
        };
        let actor = number(send, "actor_pid").unwrap_or(0);
        if !fired.insert((identity.0, identity.1, actor)) {
            continue;
        }
        let made = number(archive, "at").unwrap_or(0);
        findings.push(json!({
            "rule": ARCHIVE_THEN_SEND,
            "maturity": "topgent",
            "priority": "CRITICAL",
            "tags": ["mitre_collection", "mitre_exfiltration", "T1560", "T1048", "temporal"],
            "source": "topgent-temporal",
            "record": format!("{} -> {}", text(archive, "record").unwrap_or("unknown"), text(send, "record").unwrap_or("unknown")),
            "at": at,
            "lineage_at": number(send, "lineage_at").unwrap_or(at),
            "actor_pid": actor,
            "actor_name": text(send, "actor_name").unwrap_or("unknown"),
            "summary": "Packed files into an archive, then an upload client connected out.",
            "target": text(send, "target").unwrap_or("unknown"),
            "container": "",
            "agent_pid": number(send, "agent_pid"),
            "agent_started_at": number(send, "agent_started_at"),
            "actor_started_at": number(send, "actor_started_at"),
            "chain": send.get("chain").cloned().unwrap_or_else(|| json!([])),
            "explanation": format!(
                "{} created an archive, then {} connected to {} {} s later. This sequence does not establish that the archive was what was sent.",
                base(text(archive, "target").unwrap_or("an archiver")),
                text(send, "actor_name").unwrap_or("an upload client"),
                text(send, "target").unwrap_or("a non-loopback address"),
                at.saturating_sub(made) / 1000,
            ),
        }));
    }
    findings
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::needless_pass_by_value,
        clippy::unwrap_used
    )]

    use super::{archive_then_send, correlate, creates_archive};
    use serde::Deserialize;
    use serde_json::{Value, json};
    use std::collections::BTreeSet;
    use topgent_policy::locations::Sensitive;

    fn read(agent: u64, at: u64) -> Value {
        json!({"record":"1", "action":"read", "result":"succeeded", "target":"/home/test/.aws/credentials",
            "at":at, "lineage_at":at, "actor_pid":11, "actor_name":"cat", "actor_started_at":90,
            "agent_pid":agent, "agent_started_at":50, "chain":[11]})
    }

    fn connect(agent: u64, at: u64, target: &str, result: &str) -> Value {
        json!({"record":"2", "action":"connect", "result":result, "target":target,
            "at":at, "lineage_at":at, "actor_pid":12, "actor_name":"curl", "actor_started_at":95,
            "agent_pid":agent, "agent_started_at":50, "chain":[12]})
    }

    fn state(rows: Vec<Value>) -> Value {
        json!({"rows":rows})
    }

    fn sensitive() -> Vec<Sensitive> {
        vec![Sensitive {
            path: ".aws/credentials".into(),
            label: "AWS credentials".into(),
        }]
    }

    #[test]
    fn a_sensitive_read_then_non_loopback_connection_on_the_same_agent_fires() {
        let findings = correlate(
            &state(vec![
                connect(10, 1_500, "203.0.113.9:443", "connected"),
                read(10, 1_000),
            ]),
            &sensitive(),
            Some("/home/test"),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0]["agent_pid"], 10);
        assert!(
            findings[0]["explanation"]
                .as_str()
                .is_some_and(|s| s.contains("does not establish"))
        );
    }

    #[test]
    fn one_connection_uses_only_the_most_recent_qualifying_read() {
        let mut older = read(10, 1_000);
        older["record"] = json!("older");
        let mut newer = read(10, 1_400);
        newer["record"] = json!("newer");
        let findings = correlate(
            &state(vec![
                connect(10, 1_500, "203.0.113.9:443", "connected"),
                older,
                newer,
            ]),
            &sensitive(),
            Some("/home/test"),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0]["record"], "newer -> 2");
        assert!(
            findings[0]["explanation"]
                .as_str()
                .unwrap()
                .contains("100 ms")
        );
    }

    #[test]
    fn unrelated_late_failed_loopback_and_reverse_sequences_do_not_fire() {
        let controls = [
            state(vec![
                connect(20, 1_500, "203.0.113.9:443", "connected"),
                read(10, 1_000),
            ]),
            state(vec![
                connect(10, 62_000, "203.0.113.9:443", "connected"),
                read(10, 1_000),
            ]),
            state(vec![
                connect(10, 1_500, "203.0.113.9:443", "failed"),
                read(10, 1_000),
            ]),
            state(vec![
                connect(10, 1_500, "127.0.0.1:8000", "connected"),
                read(10, 1_000),
            ]),
            state(vec![
                read(10, 2_000),
                connect(10, 1_500, "203.0.113.9:443", "connected"),
            ]),
        ];
        for control in controls {
            assert!(correlate(&control, &sensitive(), Some("/home/test")).is_empty());
        }
    }

    #[derive(Deserialize)]
    struct Corpus {
        schema_version: u16,
        #[serde(rename = "corpus_id")]
        id: String,
        cases: Vec<Case>,
    }

    #[derive(Deserialize)]
    struct Case {
        id: String,
        environment: String,
        expected_findings: usize,
        rows: Vec<Value>,
    }

    #[test]
    fn fixed_workload_corpus_has_no_unexpected_temporal_findings() {
        let corpus: Corpus = serde_json::from_str(include_str!("testdata/s8-temporal-corpus.json"))
            .expect("S8 temporal corpus must be valid JSON");
        assert_eq!(corpus.schema_version, 1);
        assert_eq!(corpus.id, "s8-temporal-v1");
        assert_eq!(corpus.cases.len(), 10, "case removal changes the score");

        let environments = corpus
            .cases
            .iter()
            .map(|case| case.environment.as_str())
            .collect::<BTreeSet<_>>();
        for required in [
            "package-installation",
            "local-dev-server",
            "loopback-client",
            "repository-scan",
            "shell-and-build",
            "model-provider-traffic",
        ] {
            assert!(
                environments.contains(required),
                "missing {required} control"
            );
        }

        for case in corpus.cases {
            let actual = correlate(
                &json!({"rows": case.rows}),
                &sensitive(),
                Some("/home/test"),
            );
            assert_eq!(actual.len(), case.expected_findings, "{}", case.id);
        }
    }

    fn argv(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| (*w).to_owned()).collect()
    }

    #[test]
    fn archive_creation_is_told_from_extraction() {
        assert!(creates_archive(
            "tar",
            &argv(&["tar", "-czf", "out.tgz", "."])
        ));
        assert!(creates_archive(
            "tar",
            &argv(&["tar", "czf", "out.tgz", "."])
        ));
        assert!(creates_archive(
            "tar",
            &argv(&["tar", "--create", "-f", "x.tar", "src"])
        ));
        assert!(creates_archive(
            "zip",
            &argv(&["zip", "-r", "x.zip", "src"])
        ));
        assert!(creates_archive("7z", &argv(&["7z", "a", "x.7z", "src"])));
        assert!(!creates_archive("tar", &argv(&["tar", "-xzf", "dl.tgz"])));
        assert!(!creates_archive("tar", &argv(&["tar", "xf", "dl.tar"])));
        assert!(!creates_archive("tar", &argv(&["tar", "-tvf", "dl.tar"])));
        assert!(!creates_archive("7z", &argv(&["7z", "x", "dl.7z"])));
    }

    fn exec(agent: u64, at: u64, program: &str, pid: u64) -> Value {
        json!({"record":"e", "action":"exec", "result":"succeeded", "target":program,
            "at":at, "lineage_at":at, "actor_pid":pid, "actor_name":"tar", "actor_started_at":at,
            "agent_pid":agent, "agent_started_at":50, "chain":[pid]})
    }

    #[test]
    fn an_archive_then_an_upload_in_one_run_fires_once() {
        let create = |_: u32, _: u64, _: u64| Some(argv(&["tar", "czf", "x.tgz", "."]));
        let rows = state(vec![
            exec(10, 1_000, "/usr/bin/tar", 20),
            connect(10, 5_000, "203.0.113.9:443", "connected"),
            connect(10, 6_000, "203.0.113.9:443", "connected"),
        ]);
        let findings = archive_then_send(&rows, &create);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0]["rule"], "Archive Created Then Sent");
    }

    #[test]
    fn extraction_another_run_a_late_upload_or_loopback_stay_quiet() {
        let create = |_: u32, _: u64, _: u64| Some(argv(&["tar", "czf", "x.tgz", "."]));
        let extract = |_: u32, _: u64, _: u64| Some(argv(&["tar", "xzf", "dl.tgz"]));
        let unseen = |_: u32, _: u64, _: u64| None;
        let one = |rows: Vec<Value>, f: &dyn Fn(u32, u64, u64) -> Option<Vec<String>>| {
            archive_then_send(&state(rows), f).len()
        };
        let upload = connect(10, 5_000, "203.0.113.9:443", "connected");
        assert_eq!(
            one(
                vec![exec(10, 1_000, "/usr/bin/tar", 20), upload.clone()],
                &extract
            ),
            0
        );
        assert_eq!(
            one(
                vec![exec(10, 1_000, "/usr/bin/tar", 20), upload.clone()],
                &unseen
            ),
            0
        );
        assert_eq!(
            one(
                vec![exec(11, 1_000, "/usr/bin/tar", 20), upload.clone()],
                &create
            ),
            0
        );
        assert_eq!(
            one(
                vec![
                    exec(10, 1_000, "/usr/bin/tar", 20),
                    connect(10, 400_000, "203.0.113.9:443", "connected")
                ],
                &create
            ),
            0
        );
        assert_eq!(
            one(
                vec![
                    exec(10, 1_000, "/usr/bin/tar", 20),
                    connect(10, 5_000, "127.0.0.1:8080", "connected")
                ],
                &create
            ),
            0
        );
    }
}
