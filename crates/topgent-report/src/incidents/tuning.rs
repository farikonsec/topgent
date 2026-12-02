//! The incident rules' thresholds as this host runs them.
//!
//! Each tunable rule ships its numbers in a data file with `thresholds` and a
//! `thresholds_bounds` range for each. The operator's values from the policy
//! file are clamped into that range and written over the shipped numbers
//! before the rule's own parser reads them, so every rule keeps one parser and
//! one source of truth for its shape.
//!
//! Clamping is the point. The policy file is in the home folder the watched
//! agent can write, so a value outside the range is treated as the nearest
//! bound, and the report shows it was clamped.

use serde_json::{Value, json};
use topgent_policy::Policy;

use super::config::{CONFIG_JSON, Config};
use super::destruction::{self, Destruction};
use super::scanning::{self, Scanning};

/// A rule id and the data file its thresholds live in.
pub(crate) const TUNABLE: [(&str, &str); 4] = [
    ("workspace_exfiltration", CONFIG_JSON),
    ("network_scanning", scanning::DATA),
    ("files_destroyed", destruction::DATA),
    ("c2_dns_tunnel", crate::behaviour::dns::DATA),
];

/// The three threshold-driven rules, parsed with this host's settings.
#[derive(Debug)]
pub(crate) struct Tuning {
    pub(crate) workspace: Config,
    pub(crate) scanning: Scanning,
    pub(crate) destruction: Destruction,
    pub(crate) dns: crate::behaviour::dns::Thresholds,
}

impl Tuning {
    /// The rules as `policy` tunes them. A rule whose tuned text does not
    /// parse falls back to its shipped form, which a test keeps parsing.
    pub(crate) fn from_policy(policy: &Policy) -> Self {
        let text = |id: &str, data: &str| tuned_text(data, id, policy);
        Self {
            workspace: super::config::parse(&text("workspace_exfiltration", CONFIG_JSON))
                .unwrap_or_else(|| super::config().clone()),
            scanning: scanning::parse(&text("network_scanning", scanning::DATA))
                .unwrap_or_else(|| scanning::scanning().clone()),
            destruction: destruction::parse(&text("files_destroyed", destruction::DATA))
                .unwrap_or_else(|| destruction::destroyed().clone()),
            // The shipped file is checked by a test; a parse failure falls back
            // to bars out of reach, so nothing fires rather than everything.
            dns: crate::behaviour::dns::parse(&text("c2_dns_tunnel", crate::behaviour::dns::DATA))
                .unwrap_or(crate::behaviour::dns::Thresholds {
                    window_ms: 0,
                    unique_names_per_zone: usize::MAX,
                    encoded_label_length: usize::MAX,
                }),
        }
    }

    /// The shipped thresholds, untouched.
    #[cfg(test)]
    pub(crate) fn shipped() -> Self {
        Self::from_policy(&Policy::default())
    }
}

/// `data` with each threshold the operator moved replaced by its clamped value.
pub(crate) fn tuned_text(data: &str, id: &str, policy: &Policy) -> String {
    let Ok(mut value) = serde_json::from_str::<Value>(data) else {
        return data.to_owned();
    };
    for row in thresholds(&value, id, policy) {
        if let Some(slot) = value.pointer_mut(&format!("/thresholds/{}", row.name)) {
            *slot = json!(row.value);
        }
    }
    value.to_string()
}

/// One threshold, as shipped and as this host runs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Threshold {
    pub(crate) name: String,
    pub(crate) value: u64,
    pub(crate) default: u64,
    pub(crate) min: u64,
    pub(crate) max: u64,
    /// The operator's stored value, when it differed from `value` because it
    /// was outside the bounds.
    pub(crate) clamped_from: Option<u64>,
    pub(crate) explained: String,
}

/// Every bounded threshold in a rule's data, with this host's values.
/// Thresholds without bounds are not offered for tuning.
pub(crate) fn thresholds(data: &Value, id: &str, policy: &Policy) -> Vec<Threshold> {
    let Some(bounds) = data.get("thresholds_bounds").and_then(Value::as_object) else {
        return Vec::new();
    };
    let shipped = data.get("thresholds");
    let explained = data.get("thresholds_explained");
    bounds
        .iter()
        .filter_map(|(name, range)| {
            let default = shipped?.get(name)?.as_u64()?;
            let min = range.get(0)?.as_u64()?;
            let max = range.get(1)?.as_u64()?;
            let stored = policy.rule_tunable(id, name);
            let value = stored.map_or(default, |v| v.clamp(min, max));
            Some(Threshold {
                name: name.clone(),
                value,
                default,
                min,
                max,
                clamped_from: stored.filter(|v| *v != value),
                explained: explained
                    .and_then(|e| e.get(name))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            })
        })
        .collect()
}

/// The bounds for one threshold of one rule, when it is tunable.
pub(crate) fn bounds(id: &str, name: &str) -> Option<(u64, u64)> {
    let (_, data) = TUNABLE.iter().find(|(rule, _)| *rule == id)?;
    let value: Value = serde_json::from_str(data).ok()?;
    let range = value.pointer(&format!("/thresholds_bounds/{name}"))?;
    Some((range.get(0)?.as_u64()?, range.get(1)?.as_u64()?))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn every_shipped_threshold_has_bounds_around_its_default() {
        for (id, data) in TUNABLE {
            let value: Value = serde_json::from_str(data).expect("shipped data parses");
            let shipped = value["thresholds"].as_object().expect("thresholds");
            let rows = thresholds(&value, id, &Policy::default());
            assert_eq!(
                rows.len(),
                shipped.len(),
                "{id}: every threshold is bounded"
            );
            for row in rows {
                assert!(
                    row.min <= row.default && row.default <= row.max,
                    "{id}.{}",
                    row.name
                );
                assert!(!row.explained.is_empty(), "{id}.{} is explained", row.name);
            }
        }
    }

    #[test]
    fn an_out_of_range_value_is_clamped_and_reported() {
        let mut policy = Policy::default();
        policy.set_rule_tunable("network_scanning", "hosts", Some(1_000_000));
        let value: Value = serde_json::from_str(scanning::DATA).unwrap();
        let hosts = thresholds(&value, "network_scanning", &policy)
            .into_iter()
            .find(|t| t.name == "hosts")
            .unwrap();
        assert_eq!(hosts.value, hosts.max);
        assert_eq!(hosts.clamped_from, Some(1_000_000));
        assert_eq!(Tuning::from_policy(&policy).scanning.hosts, 500);
    }

    #[test]
    fn a_tuned_value_reaches_the_rule() {
        let mut policy = Policy::default();
        policy.set_rule_tunable("workspace_exfiltration", "harvest_files", Some(800));
        policy.set_rule_tunable("files_destroyed", "destroyed_files", Some(20));
        let tuning = Tuning::from_policy(&policy);
        assert_eq!(tuning.workspace.thresholds.harvest_files, 800);
        assert_eq!(tuning.destruction.destroyed_files, 20);
        assert_eq!(Tuning::shipped().workspace.thresholds.harvest_files, 500);
    }

    #[test]
    fn bounds_are_found_by_rule_and_name() {
        assert_eq!(bounds("network_scanning", "hosts"), Some((5, 500)));
        assert_eq!(bounds("network_scanning", "nope"), None);
        assert_eq!(bounds("offensive_tool", "hosts"), None);
    }
}
