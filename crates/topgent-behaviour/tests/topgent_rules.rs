//! Topgent's own rules: every command line that must fire does, and every
//! near miss stays quiet. Fixtures in `data/topgent/fixtures.json`.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use serde_json::Value;
use topgent_behaviour::catalogue::{Catalogue, Maturity};
use topgent_behaviour::eval::{Truth, evaluate};
use topgent_behaviour::event::MapEvent;

const FIXTURES: &str = include_str!("../data/topgent/fixtures.json");

fn exec(fields: &Value) -> MapEvent {
    let mut event = MapEvent::default();
    event.set("evt.type", "execve");
    for (name, value) in fields.as_object().expect("an object") {
        event.set(name, value.as_str().expect("a string"));
    }
    event
}

#[test]
fn every_topgent_rule_fires_on_its_cases_and_not_on_its_near_misses() {
    let rules = Catalogue::builtin().unwrap().compile().unwrap();
    let fixtures: Value = serde_json::from_str(FIXTURES).unwrap();
    let cases = fixtures["rules"].as_array().unwrap();
    let own: Vec<_> = rules
        .iter()
        .filter(|r| r.maturity == Maturity::Topgent)
        .collect();
    assert_eq!(cases.len(), own.len(), "one fixture entry per Topgent rule");
    for case in cases {
        let name = case["rule"].as_str().unwrap();
        let rule = own
            .iter()
            .find(|r| r.name == name)
            .unwrap_or_else(|| panic!("no Topgent rule named {name}"));
        let fire = case["fire"].as_array().unwrap();
        let quiet = case["quiet"].as_array().unwrap();
        assert!(
            fire.len() >= 2 && !quiet.is_empty(),
            "{name}: too few cases"
        );
        for fields in fire {
            assert_eq!(
                evaluate(&rule.condition, &exec(fields)),
                Truth::True,
                "{name} must fire on {fields}"
            );
        }
        for fields in quiet {
            assert_eq!(
                evaluate(&rule.condition, &exec(fields)),
                Truth::False,
                "{name} must stay quiet on {fields}"
            );
        }
    }
}

#[test]
fn every_topgent_rule_carries_an_attack_technique() {
    let rules = Catalogue::builtin().unwrap().compile().unwrap();
    for rule in rules.iter().filter(|r| r.maturity == Maturity::Topgent) {
        assert!(
            rule.tags
                .iter()
                .any(|t| t.starts_with('T') && t[1..2].chars().all(|c| c.is_ascii_digit())),
            "{} names no ATT&CK technique",
            rule.name
        );
    }
}
