//! Settings > Detection rules: switch an incident rule off on this host, or
//! move one of its thresholds within the range its data file allows.
//!
//! Switching off mutes: the rule still runs, its incidents are listed apart on
//! the Incidents page and raise no notification. The core decides all of it;
//! this file only draws the list and sends the change.

use std::fmt::Write as _;

use iced::widget::{Column, button, column, container, row, text};
use iced::{Element, Length};

use crate::Message;
use crate::overview::{Tone, pill};
use crate::report::{DetectionRule, DetectionRules, RuleThreshold};
use crate::theme::{self, Region, Style, size, space};

/// The section: totals, then one row per rule.
pub fn section<'a>(
    rules: &'a DetectionRules,
    open: Option<&'a str>,
    confirm: Option<&'a str>,
    draft: &'a str,
    s: Style,
) -> Element<'a, Message> {
    let p = s.palette;
    let mut list = Column::new().spacing(s.pad(space::SNUG));
    list = list.push(text(totals(rules)).size(s.type_size(size::MICRO)).color(
        if rules.switched_off > 0 {
            p.medium
        } else {
            p.faint
        },
    ));
    for rule in &rules.rules {
        list = list.push(rule_row(
            rule,
            open == Some(rule.id.as_str()),
            confirm == Some(rule.id.as_str()),
            draft,
            s,
        ));
    }
    list.into()
}

/// One line saying how many rules run as shipped.
fn totals(rules: &DetectionRules) -> String {
    let n = rules.rules.len();
    match (rules.switched_off, rules.tuned) {
        (0, 0) => format!("{n} rules, all on with default thresholds."),
        (off, 0) => format!(
            "{n} rules, {off} switched off. Switched-off rules still run; their incidents are muted."
        ),
        (0, tuned) => format!("{n} rules, {tuned} with changed thresholds."),
        (off, tuned) => format!(
            "{n} rules, {off} switched off, {tuned} with changed thresholds. Switched-off rules still run; their incidents are muted."
        ),
    }
}

fn tone(severity: &str) -> Tone {
    match severity {
        "critical" => Tone::Bad,
        "high" | "medium" => Tone::Warn,
        _ => Tone::Quiet,
    }
}

fn rule_row<'a>(
    rule: &'a DetectionRule,
    open: bool,
    confirming: bool,
    draft: &'a str,
    s: Style,
) -> Element<'a, Message> {
    let p = s.palette;
    let switch = crate::settings::choice(
        if rule.enabled { "On" } else { "Off" },
        rule.enabled,
        Message::SetDetectionRule(rule.id.clone(), !rule.enabled),
        s,
    );
    let mut head = row![
        switch,
        column![
            row![
                text(&rule.name)
                    .font(theme::STRONG)
                    .size(s.type_size(size::BODY))
                    .color(if rule.enabled { p.text } else { p.faint }),
                pill(rule.severity.to_uppercase(), tone(&rule.severity), s),
            ]
            .spacing(s.pad(space::SNUG))
            .align_y(iced::Alignment::Center),
            text(&rule.summary)
                .size(s.type_size(size::MICRO))
                .color(p.faint),
        ]
        .spacing(s.pad(space::HAIR))
        .width(Length::Fill),
    ]
    .spacing(s.pad(space::BASE))
    .align_y(iced::Alignment::Center);
    if !rule.thresholds.is_empty() || rule.allowable || rule.blockable {
        let changed = rule.tuned || !rule.allow.is_empty() || rule.block;
        let label = match (open, changed) {
            (true, _) => "Close",
            (false, true) => "Tuned",
            (false, false) => "Tune",
        };
        let target = if open { None } else { Some(rule.id.clone()) };
        head = head.push(crate::settings::choice(
            label,
            changed,
            Message::OpenDetectionRule(target),
            s,
        ));
    }
    let mut body = Column::new().spacing(s.pad(space::SNUG)).push(head);
    if open {
        for threshold in &rule.thresholds {
            body = body.push(threshold_row(&rule.id, threshold, s));
        }
        if rule.blockable {
            body = body.push(if confirming {
                confirm_block(rule, s)
            } else {
                block_row(rule, s)
            });
        }
        if rule.allowable {
            body = body.push(allow_block(rule, draft, s));
        }
        body = body.push(crate::settings::choice(
            "Reset rule to defaults",
            false,
            Message::ResetDetectionRule(rule.id.clone()),
            s,
        ));
    }
    container(body)
        .padding(s.pad(space::SNUG))
        .width(Length::Fill)
        .style(theme::region(Region::Panel, p))
        .into()
}

fn threshold_row<'a>(rule: &str, t: &'a RuleThreshold, s: Style) -> Element<'a, Message> {
    let p = s.palette;
    let set =
        |value: Option<u64>| Message::SetDetectionThreshold(rule.to_owned(), t.name.clone(), value);
    let step = |label: &'static str, to: u64, enabled: bool| {
        let b = button(text(label).size(s.type_size(size::BODY)))
            .padding([s.pad(space::HAIR), s.pad(space::BASE)]);
        if enabled {
            b.on_press(set(Some(to)))
        } else {
            b
        }
    };
    let mut note = format!(
        "Default {}. Range {} to {}.",
        format_value(&t.name, t.default),
        format_value(&t.name, t.min),
        format_value(&t.name, t.max)
    );
    if let Some(stored) = t.clamped_from {
        let _ = write!(
            note,
            " The settings file held {}, outside the range; {} is in force.",
            format_value(&t.name, stored),
            format_value(&t.name, t.value)
        );
    }
    let mut controls = row![
        step("-", down(t.value, t.min), t.value > t.min),
        text(format_value(&t.name, t.value))
            .font(theme::STRONG)
            .size(s.type_size(size::BODY))
            .color(if t.value == t.default {
                p.text
            } else {
                p.medium
            })
            .width(Length::Fixed(110.0)),
        step("+", up(t.value, t.max), t.value < t.max),
    ]
    .spacing(s.pad(space::SNUG))
    .align_y(iced::Alignment::Center);
    if t.value != t.default {
        controls = controls.push(crate::settings::choice("Default", false, set(None), s));
    }
    column![
        text(label(&t.name))
            .font(theme::STRONG)
            .size(s.type_size(size::MICRO))
            .color(p.muted),
        controls,
        text(&t.explained)
            .size(s.type_size(size::MICRO))
            .color(p.faint),
        text(note).size(s.type_size(size::MICRO)).color(p.faint),
    ]
    .spacing(s.pad(space::HAIR))
    .into()
}

/// The switch that makes a rule refuse its programs before they run.
fn block_row(rule: &DetectionRule, s: Style) -> Element<'_, Message> {
    let p = s.palette;
    column![
        row![
            crate::settings::choice(
                if rule.block { "Blocking" } else { "Block" },
                rule.block,
                if rule.block {
                    Message::SetDetectionBlock(rule.id.clone(), false)
                } else {
                    Message::AskDetectionBlock(rule.id.clone())
                },
                s,
            ),
            text(if rule.block {
                "Refuses these programs when an agent starts them."
            } else {
                "Detects only. Block refuses these programs when an agent starts them."
            })
            .size(s.type_size(size::MICRO))
            .color(p.muted),
        ]
        .spacing(s.pad(space::SNUG))
        .align_y(iced::Alignment::Center),
        text(
            "Linux only, through topgent-guard (needs cap_sys_admin). The same program \
             started from your own shell still runs. Allow entries below also exempt a path.",
        )
        .size(s.type_size(size::MICRO))
        .color(p.faint),
    ]
    .spacing(s.pad(space::HAIR))
    .into()
}

/// Asked before a rule starts refusing programs: what it will do, and what
/// it costs when the agent needed the program.
fn confirm_block(rule: &DetectionRule, s: Style) -> Element<'_, Message> {
    let p = s.palette;
    let (question, detail) = block_wording(rule);
    column![
        text(question)
            .font(theme::STRONG)
            .size(s.type_size(size::BODY))
            .color(p.text),
        text(detail).size(s.type_size(size::MICRO)).color(p.muted),
        row![
            crate::settings::choice(
                "Refuse them",
                true,
                Message::SetDetectionBlock(rule.id.clone(), true),
                s,
            ),
            crate::settings::choice("Cancel", false, Message::CancelDetectionBlock, s),
        ]
        .spacing(s.pad(space::SNUG)),
    ]
    .spacing(s.pad(space::HAIR))
    .into()
}

/// The confirmation's question and what it costs, for one rule.
fn block_wording(rule: &DetectionRule) -> (String, &'static str) {
    if rule.id == "kernel_tampering" {
        (
            "Refuse loading kernel modules and eBPF programs when an agent asks?".to_owned(),
            "The kernel refuses the load however it is asked for: insmod, modprobe, a renamed \
             copy or a direct system call. Loads from your own shell, and Topgent's own sensor, \
             are not affected. Needs a kernel with BPF-LSM active.",
        )
    } else {
        (
            format!("Refuse {} programs when an agent starts them?", rule.name),
            "The program will not run. An agent that needed it fails at that step and may try \
             something else. The same program started from your own shell still runs. Each \
             refusal is listed on the Incidents page.",
        )
    }
}

/// The allow list: each entry with Remove, then a box to add one.
fn allow_block<'a>(rule: &'a DetectionRule, draft: &'a str, s: Style) -> Element<'a, Message> {
    let p = s.palette;
    let mut col = Column::new().spacing(s.pad(space::HAIR)).push(
        text("Allowed")
            .font(theme::STRONG)
            .size(s.type_size(size::MICRO))
            .color(p.muted),
    );
    col = col.push(
        text(
            "A match whose command line or path contains one of these stays a finding and \
             raises no incident. At least 4 characters; be specific, such as a full webhook URL.",
        )
        .size(s.type_size(size::MICRO))
        .color(p.faint),
    );
    for entry in &rule.allow {
        col = col.push(
            row![
                text(entry)
                    .size(s.type_size(size::BODY))
                    .color(p.text)
                    .width(Length::Fill),
                crate::settings::choice(
                    "Remove",
                    false,
                    Message::RemoveDetectionAllow(rule.id.clone(), entry.clone()),
                    s,
                ),
            ]
            .spacing(s.pad(space::SNUG))
            .align_y(iced::Alignment::Center),
        );
    }
    let mut add = button(text("Add").size(s.type_size(size::BODY)))
        .padding([s.pad(space::HAIR), s.pad(space::BASE)]);
    if draft.trim().chars().count() >= 4 {
        add = add.on_press(Message::AddDetectionAllow(rule.id.clone()));
    }
    col.push(
        row![
            iced::widget::text_input("hooks.slack.com/services/T0ACME/...", draft)
                .on_input(Message::AllowDraft)
                .size(s.type_size(size::BODY))
                .width(Length::Fill),
            add,
        ]
        .spacing(s.pad(space::SNUG))
        .align_y(iced::Alignment::Center),
    )
    .into()
}

/// A threshold key as words: `ports_on_one_host` reads "Ports on one host".
fn label(name: &str) -> String {
    let words = name.strip_suffix("_bytes").map_or_else(
        || name.trim_end_matches("_ms").replace('_', " "),
        |head| format!("{} size", head.replace('_', " ")),
    );
    let mut chars = words.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

/// A threshold value in the unit its key names.
fn format_value(name: &str, value: u64) -> String {
    if name.ends_with("_ms") {
        let seconds = value / 1000;
        return if seconds >= 3600 && seconds.is_multiple_of(3600) {
            format!("{} h", seconds / 3600)
        } else if seconds >= 60 && seconds.is_multiple_of(60) {
            format!("{} min", seconds / 60)
        } else {
            format!("{seconds} s")
        };
    }
    if name.ends_with("_bytes") {
        const KB: u64 = 1024;
        return if value >= KB * KB * KB {
            tenths(value, KB * KB * KB, "GB")
        } else if value >= KB * KB {
            tenths(value, KB * KB, "MB")
        } else {
            format!("{} KB", value / KB)
        };
    }
    if name.contains("percent") {
        return format!("{value}%");
    }
    value.to_string()
}

/// The next value up: about a quarter more, at least one more, rounded to two
/// significant figures so repeated steps land on readable numbers.
fn up(value: u64, max: u64) -> u64 {
    let next = round(value.saturating_add(value / 4)).max(value.saturating_add(1));
    next.min(max)
}

/// The next value down, the inverse of [`up`].
fn down(value: u64, min: u64) -> u64 {
    let next = round(value.saturating_mul(4) / 5).min(value.saturating_sub(1));
    next.max(min)
}

/// `value / unit` to one decimal place, without a float.
fn tenths(value: u64, unit: u64, name: &str) -> String {
    let t = value.saturating_mul(10) / unit;
    format!("{}.{} {name}", t / 10, t % 10)
}

fn round(value: u64) -> u64 {
    let mut scale = 1;
    while value / scale >= 100 {
        scale *= 10;
    }
    value / scale * scale
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_stay_in_range_and_move() {
        assert_eq!(up(20, 200), 25);
        assert_eq!(down(25, 5), 20);
        assert_eq!(up(5, 5), 5);
        assert_eq!(down(5, 5), 5);
        assert_eq!(up(1, 10), 2);
        assert_eq!(down(2, 1), 1);
        assert!(up(10_485_760, u64::MAX) > 10_485_760);
        assert!(down(10_485_760, 0) < 10_485_760);
    }

    #[test]
    fn values_read_in_their_unit() {
        assert_eq!(format_value("window_ms", 300_000), "5 min");
        assert_eq!(format_value("window_ms", 7_200_000), "2 h");
        assert_eq!(format_value("egress_bytes", 10_485_760), "10.0 MB");
        assert_eq!(format_value("burst_percent_other", 20), "20%");
        assert_eq!(format_value("hosts", 20), "20");
    }

    #[test]
    fn keys_read_as_words() {
        assert_eq!(label("ports_on_one_host"), "Ports on one host");
        assert_eq!(label("egress_bytes"), "Egress size");
        assert_eq!(label("window_ms"), "Window");
    }
}
