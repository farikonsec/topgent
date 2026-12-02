//! Per-host settings for detection rules: switched off, or tuned.
//!
//! Each incident rule ships with defaults in its data file. An operator can
//! switch a rule off on this host or move one of its thresholds. This module
//! stores only what differs from the shipped default, keyed by the rule's id,
//! so a rule nobody touched has no entry and picks up new defaults on upgrade.
//!
//! # Why switching off mutes instead of stopping
//!
//! The policy file sits in the home folder, which the watched agent can write.
//! If "off" stopped evaluation, an agent could blind the rule that would catch
//! it by editing one file. So the report keeps evaluating a switched-off rule
//! and marks its incidents as muted: no notification, listed apart, still
//! counted. Every change is also listed in the report, so a switch nobody
//! remembers flipping is visible.
//!
//! # Why tuning is bounded
//!
//! For the same reason, a threshold can only move inside the range the rule's
//! data file declares. The bounds are applied by the caller that knows them
//! (`topgent-report`); this module stores the number as given.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// What differs from the shipped default for one rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleSetting {
    /// `false` when the operator switched the rule off on this host.
    pub enabled: bool,
    /// Thresholds moved from their defaults, by threshold name.
    pub tunables: BTreeMap<String, u64>,
    /// Text that, found in a matching process's command line or path, means
    /// the match is expected here: it stays a finding and raises no incident.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub allow: Vec<String>,
    /// Whether the program this rule names is refused before it runs, when an
    /// agent run starts it (Linux, through `topgent-guard`).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub block: bool,
}

impl Default for RuleSetting {
    fn default() -> Self {
        Self {
            enabled: true,
            tunables: BTreeMap::new(),
            allow: Vec::new(),
            block: false,
        }
    }
}

impl RuleSetting {
    /// Whether this entry still says anything.
    #[must_use]
    pub fn is_default(&self) -> bool {
        self.enabled && self.tunables.is_empty() && self.allow.is_empty() && !self.block
    }
}

/// Shortest allow entry that counts. A one- or two-letter entry would match
/// almost every command line, which is switching the rule off without saying
/// so; such entries are ignored wherever they come from.
pub const MIN_ALLOW_LEN: usize = 4;

/// Every rule setting on this host, by rule id.
pub type RuleSettings = BTreeMap<String, RuleSetting>;

impl crate::Policy {
    /// Whether the rule runs unmuted. A rule with no entry is on.
    #[must_use]
    pub fn rule_enabled(&self, id: &str) -> bool {
        self.rules.get(id).is_none_or(|r| r.enabled)
    }

    /// The operator's value for one threshold, when it was moved.
    #[must_use]
    pub fn rule_tunable(&self, id: &str, name: &str) -> Option<u64> {
        self.rules.get(id)?.tunables.get(name).copied()
    }

    /// Switch a rule on or off on this host.
    pub fn set_rule_enabled(&mut self, id: &str, enabled: bool) {
        self.rules.entry(id.to_owned()).or_default().enabled = enabled;
        self.prune_rule(id);
    }

    /// Set one threshold. `None` returns it to the shipped default.
    pub fn set_rule_tunable(&mut self, id: &str, name: &str, value: Option<u64>) {
        let entry = self.rules.entry(id.to_owned()).or_default();
        match value {
            Some(value) => {
                entry.tunables.insert(name.to_owned(), value);
            }
            None => {
                entry.tunables.remove(name);
            }
        }
        self.prune_rule(id);
    }

    /// The allow entries for a rule that count: trimmed, at least
    /// [`MIN_ALLOW_LEN`] characters.
    #[must_use]
    pub fn rule_allow(&self, id: &str) -> Vec<String> {
        self.rules
            .get(id)
            .map(|r| {
                r.allow
                    .iter()
                    .map(|a| a.trim().to_owned())
                    .filter(|a| a.chars().count() >= MIN_ALLOW_LEN)
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Add an allow entry. Returns `false` when it is too short or already
    /// there.
    pub fn add_rule_allow(&mut self, id: &str, entry: &str) -> bool {
        let entry = entry.trim();
        if entry.chars().count() < MIN_ALLOW_LEN {
            return false;
        }
        let list = &mut self.rules.entry(id.to_owned()).or_default().allow;
        if list.iter().any(|a| a == entry) {
            return false;
        }
        list.push(entry.to_owned());
        true
    }

    /// Remove an allow entry. Returns whether it was there.
    pub fn remove_rule_allow(&mut self, id: &str, entry: &str) -> bool {
        let Some(rule) = self.rules.get_mut(id) else {
            return false;
        };
        let before = rule.allow.len();
        rule.allow.retain(|a| a != entry);
        let removed = rule.allow.len() != before;
        self.prune_rule(id);
        removed
    }

    /// Whether the rule blocks its programs before they run.
    #[must_use]
    pub fn rule_blocks(&self, id: &str) -> bool {
        self.rules.get(id).is_some_and(|r| r.block)
    }

    /// Set whether the rule blocks its programs before they run.
    pub fn set_rule_block(&mut self, id: &str, block: bool) {
        self.rules.entry(id.to_owned()).or_default().block = block;
        self.prune_rule(id);
    }

    /// Drop every setting for a rule, returning it to the shipped defaults.
    pub fn reset_rule(&mut self, id: &str) {
        self.rules.remove(id);
    }

    fn prune_rule(&mut self, id: &str) {
        if self.rules.get(id).is_some_and(RuleSetting::is_default) {
            self.rules.remove(id);
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used, clippy::indexing_slicing)]

    use crate::Policy;

    #[test]
    fn untouched_rules_are_on_and_stored_nowhere() {
        let policy = Policy::default();
        assert!(policy.rule_enabled("workspace_exfiltration"));
        assert_eq!(
            policy.rule_tunable("workspace_exfiltration", "egress_bytes"),
            None
        );
        assert!(policy.rules.is_empty());
    }

    #[test]
    fn switching_back_on_removes_the_entry() {
        let mut policy = Policy::default();
        policy.set_rule_enabled("network_scanning", false);
        assert!(!policy.rule_enabled("network_scanning"));
        policy.set_rule_enabled("network_scanning", true);
        assert!(policy.rules.is_empty());
    }

    #[test]
    fn a_tunable_set_and_cleared_leaves_nothing_behind() {
        let mut policy = Policy::default();
        policy.set_rule_tunable("workspace_exfiltration", "egress_bytes", Some(5));
        assert_eq!(
            policy.rule_tunable("workspace_exfiltration", "egress_bytes"),
            Some(5)
        );
        policy.set_rule_tunable("workspace_exfiltration", "egress_bytes", None);
        assert!(policy.rules.is_empty());
    }

    #[test]
    fn reset_drops_switch_and_thresholds_together() {
        let mut policy = Policy::default();
        policy.set_rule_enabled("x", false);
        policy.set_rule_tunable("x", "n", Some(1));
        policy.reset_rule("x");
        assert!(policy.rule_enabled("x"));
        assert!(policy.rules.is_empty());
    }

    #[test]
    fn allow_entries_are_bounded_and_removable() {
        let mut policy = Policy::default();
        assert!(!policy.add_rule_allow("exfil_webhook", "ab"));
        assert!(policy.add_rule_allow("exfil_webhook", "hooks.slack.com/services/T0ACME"));
        assert!(!policy.add_rule_allow("exfil_webhook", "hooks.slack.com/services/T0ACME"));
        assert_eq!(policy.rule_allow("exfil_webhook").len(), 1);
        assert!(policy.remove_rule_allow("exfil_webhook", "hooks.slack.com/services/T0ACME"));
        assert!(policy.rules.is_empty());
    }

    #[test]
    fn short_entries_written_by_hand_are_ignored() {
        let policy: Policy = serde_json::from_str(
            r#"{"rules":{"exfil_paste":{"allow":["x"," ab ","termbin.com"]}}}"#,
        )
        .expect("parses");
        assert_eq!(
            policy.rule_allow("exfil_paste"),
            vec!["termbin.com".to_owned()]
        );
    }

    #[test]
    fn block_is_off_by_default_and_prunes_when_cleared() {
        let mut policy = Policy::default();
        assert!(!policy.rule_blocks("tunnel_started"));
        policy.set_rule_block("tunnel_started", true);
        assert!(policy.rule_blocks("tunnel_started"));
        policy.set_rule_block("tunnel_started", false);
        assert!(policy.rules.is_empty());
    }

    #[test]
    fn a_policy_file_without_rules_still_loads() {
        let policy: Policy = serde_json::from_str("{}").expect("empty policy parses");
        assert!(policy.rules.is_empty());
        let round: Policy =
            serde_json::from_str(r#"{"rules":{"network_scanning":{"enabled":false}}}"#)
                .expect("partial rule entry parses");
        assert!(!round.rule_enabled("network_scanning"));
    }
}
