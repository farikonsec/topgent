//! `topgent detection`: list, switch and tune the incident rules on this host.
//!
//! The same operations as Settings > Detection rules in the desktop app, for
//! hosts without one. Switching a rule off mutes its incidents; the rule still
//! runs.

use serde_json::Value;

const USAGE: &str = "topgent detection list [--json]
topgent detection off <rule>
topgent detection on <rule>
topgent detection set <rule> <threshold> <value>
topgent detection default <rule> <threshold>
topgent detection reset <rule>
topgent detection allow <rule> <text>
topgent detection unallow <rule> <text>
topgent detection block <rule>
topgent detection unblock <rule>";

/// Runs `topgent detection`.
pub(crate) fn detection_command(args: &[String]) -> i32 {
    let arg = |i: usize| args.get(i).map(String::as_str);
    let out = match (arg(1), arg(2), arg(3), arg(4)) {
        (Some("list") | None, flag, _, _) => return list(flag == Some("--json")),
        (Some("off"), Some(id), None, None) => topgent_report::set_detection_rule(id, false),
        (Some("on"), Some(id), None, None) => topgent_report::set_detection_rule(id, true),
        (Some("set"), Some(id), Some(name), Some(value)) => {
            let Ok(value) = value.parse::<u64>() else {
                eprintln!("{value} is not a whole number");
                return 2;
            };
            topgent_report::set_detection_threshold(id, name, Some(value))
        }
        (Some("default"), Some(id), Some(name), None) => {
            topgent_report::set_detection_threshold(id, name, None)
        }
        (Some("reset"), Some(id), None, None) => topgent_report::reset_detection_rule(id),
        (Some("block"), Some(id), None, None) => topgent_report::set_detection_block(id, true),
        (Some("unblock"), Some(id), None, None) => topgent_report::set_detection_block(id, false),
        (Some("allow"), Some(id), Some(entry), None) => {
            topgent_report::add_detection_allow(id, entry)
        }
        (Some("unallow"), Some(id), Some(entry), None) => {
            topgent_report::remove_detection_allow(id, entry)
        }
        _ => {
            eprintln!("{USAGE}");
            return 2;
        }
    };
    if out.get("ok") == Some(&Value::Bool(true)) {
        if let Some(value) = out.get("value").and_then(Value::as_u64) {
            println!("saved: {value} (clamped into the rule's range)");
        } else {
            println!("saved");
        }
        0
    } else {
        eprintln!(
            "{}",
            out.get("message")
                .and_then(Value::as_str)
                .unwrap_or("not saved")
        );
        1
    }
}

fn list(json: bool) -> i32 {
    let rules = topgent_report::detection_rules();
    if json {
        println!("{rules}");
        return 0;
    }
    let text = |v: &Value, k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    let num = |v: &Value, k: &str| v.get(k).and_then(Value::as_u64).unwrap_or_default();
    for rule in rules
        .get("rules")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let on = rule.get("enabled").and_then(Value::as_bool).unwrap_or(true);
        let refuses = rule.get("block").and_then(Value::as_bool).unwrap_or(false);
        println!(
            "{}  {:<26} {:<9} {}{}",
            if on { "on " } else { "off" },
            text(rule, "id"),
            text(rule, "severity"),
            text(rule, "name"),
            if refuses {
                "  [refuses it before it runs]"
            } else {
                ""
            },
        );
        for entry in rule
            .get("allow")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            println!("       allow  {}", entry.as_str().unwrap_or_default());
        }
        for t in rule
            .get("thresholds")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let changed = if num(t, "value") == num(t, "default") {
                ""
            } else {
                "  (changed)"
            };
            println!(
                "       {:<26} {} [default {}, range {}..{}]{changed}",
                text(t, "name"),
                num(t, "value"),
                num(t, "default"),
                num(t, "min"),
                num(t, "max"),
            );
        }
    }
    println!(
        "{} switched off, {} tuned. Switched-off rules still run; their incidents are muted.",
        num(&rules, "switched_off"),
        num(&rules, "tuned")
    );
    0
}
