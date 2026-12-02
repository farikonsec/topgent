//! `topgent doctor` — what each sensor can see on this machine, and what it cannot.

/// Probe sensor health using the same report contract as the dashboard.
pub(crate) fn doctor_command(args: &[String]) -> i32 {
    let report = topgent_report::scan();
    let platform = report.get("platform");
    let sensors = report.get("sensors").and_then(serde_json::Value::as_array);
    let coverage = report.get("coverage").and_then(serde_json::Value::as_array);
    let deployment = report.get("deployment");
    if args.iter().any(|argument| argument == "--json") {
        println!(
            "{}",
            serde_json::json!({
                "platform": platform,
                "sensors": sensors,
                "coverage": coverage,
                "deployment": deployment,
                // Every version that is part of the contract, in one place. A
                // reader holding an artefact and asking "can this build read
                // it" should not have to run four commands to find out.
                "versions": versions(),
                "contract_fingerprint": topgent_lab::contract::contract().fingerprint(),
            })
        );
    } else {
        let os = platform
            .and_then(|value| value.get("os"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown");
        let arch = platform
            .and_then(|value| value.get("arch"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown");
        println!("Topgent sensor health — {os}/{arch}\n");
        if let Some(deployment) = deployment {
            let mode = deployment
                .get("mode")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("unknown");
            let kernel = deployment
                .get("kernel")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("not reported");
            let helpers = deployment
                .get("helpers")
                .and_then(serde_json::Value::as_array);
            let ready = helpers.map_or(0, |rows| {
                rows.iter()
                    .filter(|row| {
                        row.get("state").and_then(serde_json::Value::as_str) == Some("ready")
                    })
                    .count()
            });
            let total = helpers.map_or(0, Vec::len);
            println!(
                "  install              {mode}; kernel {kernel}; helpers {ready}/{total} ready\n"
            );
        }
        for sensor in sensors.into_iter().flatten() {
            println!(
                "  {:<20} {:<20} {}",
                sensor
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("unknown"),
                sensor
                    .get("state")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("error")
                    .replace('_', " "),
                sensor
                    .get("detail")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
            );
        }
        print_guard(&report);
        print_self_test(&report);
        let covered = coverage.map_or(0, |items| {
            items
                .iter()
                .filter(|item| {
                    item.get("state").and_then(serde_json::Value::as_str) == Some("available")
                })
                .count()
        });
        let total = coverage.map_or(0, Vec::len);
        println!("\n  {covered}/{total} rules have their required current sensor.");
    }
    let essential = ["process", "socket", "config", "reach"];
    let unhealthy = sensors.is_none_or(|sensors| {
        essential.iter().any(|required| {
            !sensors.iter().any(|sensor| {
                sensor.get("id").and_then(serde_json::Value::as_str) == Some(*required)
                    && sensor.get("state").and_then(serde_json::Value::as_str) == Some("available")
            })
        })
    });
    i32::from(unhealthy)
}

/// Every version number this build's public surface depends on.
///
/// Read from the same constants the contract fingerprint is taken over, so
/// this can never say one thing while the fingerprint covers another.
fn versions() -> serde_json::Value {
    serde_json::json!({
        "topgent": env!("CARGO_PKG_VERSION"),
        "fact_schema": topgent_facts::SCHEMA_VERSION.0,
        "evidence_schema": topgent_evidence::EVIDENCE_SCHEMA,
        "report_contract": topgent_export::REPORT_CONTRACT_VERSION,
        "replay_contract": topgent_report::REPLAY_CONTRACT_VERSION,
        "rule_catalogue": topgent_report::RULE_CATALOGUE_VERSION,
        "risk_catalogue_schema": topgent_policy::catalogue::builtin()
            .map(|catalogue| catalogue.schema_version)
            .unwrap_or_default(),
        "cyclonedx_spec": topgent_export::CYCLONEDX_SPEC_VERSION,
    })
}

/// The exec guard's line: how many execs it refused, or why it is not running.
fn print_guard(report: &serde_json::Value) {
    let Some(guard) = report.get("guard") else {
        return;
    };
    let text = |k: &str| {
        guard
            .get(k)
            .and_then(serde_json::Value::as_str)
            .unwrap_or("")
    };
    let state = match text("state") {
        "" => "off",
        state => state,
    };
    let line = if state == "available" {
        let denied = guard
            .get("denied")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        format!("{denied} execs refused since it started")
    } else {
        text("detail").to_owned()
    };
    println!("  {:<20} {state:<20} {line}", "exec_guard");
    let kernel = match text("kernel") {
        "" => "off",
        kernel => kernel,
    };
    let why = match kernel {
        "enforcing" => "refusing kernel module and eBPF program loads by agent runs",
        "off" => "the kernel_tampering rule is not set to block",
        _ => text("kernel_detail"),
    };
    println!("  {:<20} {kernel:<20} {why}", "kernel_guard");
}

/// The self-test's line: how many canaries were checked, and what the latest
/// one found.
fn print_self_test(report: &serde_json::Value) {
    let Some(test) = report.get("self_test") else {
        return;
    };
    let judged = test
        .get("canaries_judged")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0);
    let finding = test
        .get("findings")
        .and_then(serde_json::Value::as_array)
        .and_then(|f| f.first())
        .and_then(serde_json::Value::as_str);
    let (state, line) = match (judged, finding) {
        (0, _) => (
            "pending",
            "the first test process is checked a minute after start".to_owned(),
        ),
        (_, Some(finding)) => ("failed", finding.to_owned()),
        (n, None) => (
            "passed",
            format!("every view reported Topgent's test process ({n} checked)"),
        ),
    };
    println!("  {:<20} {state:<20} {line}", "self_test");
}
