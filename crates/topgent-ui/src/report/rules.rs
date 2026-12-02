//! Detection rules: every incident rule, whether it is on here, and the
//! thresholds an operator may move. Read from the report's `detection_rules`.

use serde::Deserialize;

use super::nullable;

/// The rule list and its totals.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct DetectionRules {
    /// Every rule, in the order the core lists them.
    pub rules: Vec<DetectionRule>,
    /// How many are switched off on this host.
    #[serde(deserialize_with = "nullable")]
    pub switched_off: usize,
    /// How many have a threshold moved from its default.
    #[serde(deserialize_with = "nullable")]
    pub tuned: usize,
}

/// One rule.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
// Each flag mirrors one field of the report; they are independent facts.
#[allow(clippy::struct_excessive_bools)]
pub struct DetectionRule {
    /// The incident kind it raises, such as `network_scanning`.
    #[serde(deserialize_with = "nullable")]
    pub id: String,
    /// Its plain name.
    #[serde(deserialize_with = "nullable")]
    pub name: String,
    /// `critical`, `high`, `medium` or `low`.
    #[serde(deserialize_with = "nullable")]
    pub severity: String,
    /// One sentence on what it looks for.
    #[serde(deserialize_with = "nullable")]
    pub summary: String,
    /// Where it is defined.
    #[serde(deserialize_with = "nullable")]
    pub source: String,
    /// Whether it raises unmuted incidents here.
    pub enabled: bool,
    /// Whether any threshold differs from its default.
    #[serde(deserialize_with = "nullable")]
    pub tuned: bool,
    /// The thresholds an operator may move.
    #[serde(deserialize_with = "nullable")]
    pub thresholds: Vec<RuleThreshold>,
    /// Whether the rule takes allow entries (behaviour rules only).
    #[serde(deserialize_with = "nullable")]
    pub allowable: bool,
    /// Text that, in a match's command line or path, means it is expected.
    #[serde(deserialize_with = "nullable")]
    pub allow: Vec<String>,
    /// Whether the rule can refuse its programs before they run.
    #[serde(deserialize_with = "nullable")]
    pub blockable: bool,
    /// Whether it does.
    #[serde(deserialize_with = "nullable")]
    pub block: bool,
}

/// One tunable threshold.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct RuleThreshold {
    /// Its key, such as `egress_bytes`.
    #[serde(deserialize_with = "nullable")]
    pub name: String,
    /// The value in force here.
    #[serde(deserialize_with = "nullable")]
    pub value: u64,
    /// The shipped value.
    #[serde(deserialize_with = "nullable")]
    pub default: u64,
    /// Lowest allowed.
    #[serde(deserialize_with = "nullable")]
    pub min: u64,
    /// Highest allowed.
    #[serde(deserialize_with = "nullable")]
    pub max: u64,
    /// The stored value when it was outside the range and was clamped.
    pub clamped_from: Option<u64>,
    /// What it means, in words.
    #[serde(deserialize_with = "nullable")]
    pub explained: String,
}
