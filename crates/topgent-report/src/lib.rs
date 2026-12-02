//! One report, three front ends.
//!
//! The CLI, the development viewer and the desktop app must never disagree
//! about what Topgent found, so the sweep-fold-score-journal sequence and the
//! JSON shape it produces live here once. Each front end is a thin skin over
//! [`scan`] and the operations in `actions`.
//!
//! Everything sensitive stays out of the report. It carries the fact that a
//! credential is reachable, never its contents, because the fact vocabulary
//! cannot carry contents in the first place.
//!
//! # Layout
//!
//! `scan` runs one sweep and assembles the report. Every other module owns
//! one section of it and answers for what that section may honestly claim:
//!
//! | Module | Section |
//! |---|---|
//! | `agents` | one row per agent, and the evidence behind its identity |
//! | `activity` | the causal timeline |
//! | `network` | retained endpoint metadata and baselines |
//! | `events` | the event log, with severity decided by direction |
//! | `health` | what the sensors can see here, and what they cannot |
//! | `response` | what a rule would do, and what it is waiting on |
//! | `legend` | every risk factor, its cost and its ATLAS mapping |
//! | `context` | optional context an agent's own harness volunteered |
//! | `actions` | the operations that change the machine or the policy |

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub(crate) mod actions;
pub(crate) mod activity;
pub(crate) mod agent_history;
pub(crate) mod agents;
pub(crate) mod behaviour;
pub(crate) mod context;
pub(crate) mod egress_groups;
pub(crate) mod events;
pub mod evidence;
pub(crate) mod health;
pub mod honeytoken;
pub(crate) mod host_integrity;
pub mod identity;
pub(crate) mod incidents;
pub(crate) mod legend;
pub(crate) mod lineage;
pub(crate) mod network;
pub(crate) mod observed;
// Public for the `ownership` fuzz target, which parses the same addresses.
#[doc(hidden)]
pub mod ownership;
pub(crate) mod plain;
pub(crate) mod response;
pub(crate) mod rule_incidents;
pub(crate) mod rules;
pub use rules::detection_rules;
pub(crate) mod scan;
#[cfg(test)]
mod test_support;
pub(crate) mod tool_incidents;

pub use actions::{
    add_detection_allow, add_rule, clear_event_log, clear_semantic_context, export_session,
    remove_detection_allow, remove_rule, reset_detection_rule, reset_network_baseline,
    resolve_termination_approval, set_asset_disposition, set_detection_block, set_detection_rule,
    set_detection_threshold, set_rule_response, set_semantic_enabled, stop,
};
pub use evidence::{
    ProduceError, RULE_CATALOGUE_VERSION, attach_claims, bundle_from_sweep, coverage_for,
    limitations_for, redaction_gate,
};
pub use honeytoken::{list_honeytokens, plant_honeytokens, remove_honeytokens};
pub use identity::{BootBinding, IdentityError, default_state, origin_at, sensor_key};
pub use scan::{
    Observed, REPLAY_CONTRACT_VERSION, collector_version, cyclonedx_from_report, cyclonedx_scan,
    now_ms, observe, replay, report_from_sweep, scan, scan_with_evidence, simulate, version,
};
pub use topgent_journal::state_dir;
pub use topgent_journal::{
    SESSION_EXTENSION, SavedSession, begin_session, discard_session, list_saved, load_session,
    save_session, saved_sessions_dir, session_dir,
};
