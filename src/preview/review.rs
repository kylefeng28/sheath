//! Both review commands render the same security evidence. The permission
//! preview and the script narrative are specific to their respective callers.
use super::Style;
use crate::analysis::{
    FindingKind, Severity as Risk,
    report::{
        Report,
        evidence::{Action, Kind},
    },
    review::excerpt,
};
use std::fmt::Write;

pub(crate) fn render(
    report: &Report,
    style: Style,
    inventory: bool,
    permissions: Option<&str>,
) -> String {
    let plan = &report.evidence.excerpts;
    let risk = report.severity;
    let mut out = String::new();
    if permissions.is_none() {
        writeln!(
            out,
            "  Host     {}/{}",
            report.platform.os.to_ascii_lowercase(),
            report.platform.arch
        )
        .unwrap();
    }
    writeln!(
        out,
        "  Risk     {}    {}",
        style.paint(risk.color(), &risk.label().to_uppercase()),
        style.paint("1", "REVIEW ONLY")
    )
    .unwrap();
    if report.incomplete {
        let reason = report
            .evidence
            .reasons
            .iter()
            .find(|item| item.kind == Kind::Incomplete)
            .map_or("some behavior could not be determined", |item| item.reason);
        writeln!(
            out,
            "  {} · {reason}",
            style.paint("1;33", "Analysis incomplete")
        )
        .unwrap();
    }
    let mut alerts = String::new();
    for kind in [
        FindingKind::ShellPipe,
        FindingKind::WrittenExecution,
        FindingKind::RuntimeExecution,
        FindingKind::HiddenCharacter,
        FindingKind::ObfuscatedCommand,
    ] {
        if let Some(finding) = report.findings.iter().find(|f| f.kind == kind) {
            let message = if kind == FindingKind::HiddenCharacter {
                "WARNING · Hidden or control characters may disguise the script."
            } else {
                &finding.evidence
            };
            writeln!(
                alerts,
                "\n{}",
                style.paint(finding.severity.color(), &format!(" {message} "))
            )
            .unwrap();
        }
    }
    out.push_str(&alerts);
    if !report.flow_findings.is_empty() {
        writeln!(out, "\n{}", style.heading("Information flow · review only")).unwrap();
        let (unresolved, conflicts): (Vec<_>, Vec<_>) = report
            .flow_findings
            .iter()
            .partition(|flow| flow.incomplete());
        for flow in conflicts.iter().take(100) {
            let severity = flow.severity();
            let badge = format!("[{}]", severity.label().to_uppercase());
            write!(out, "  {} ", style.paint(severity.color(), &badge)).unwrap();
            if let Some(line) = flow.line {
                write!(out, "line {line} · ").unwrap();
            }
            writeln!(out, "{}", flow.summary()).unwrap();
        }
        if conflicts.len() > 100 {
            writeln!(
                out,
                "  … {} more flow findings in --json",
                conflicts.len() - 100
            )
            .unwrap();
        }
        if !unresolved.is_empty() {
            let sinks = unresolved
                .iter()
                .map(|flow| flow.sink())
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>()
                .join(", ");
            writeln!(
                out,
                "  INCOMPLETE · {} unresolved flow(s) involving {sinks} · details in --json",
                unresolved.len()
            )
            .unwrap();
        }
    }
    // Show the invoking command in preference to a wall of intermediate
    // printf assignments. Standalone numeric decoding still warrants review.
    if !report.findings.has(FindingKind::ObfuscatedCommand) {
        for (original, decoded, conditional) in &plan.escapes {
            writeln!(
                out,
                "\n{}{}",
                style.paint(Risk::Medium.color(), "[MEDIUM] decoded numeric escapes:"),
                if *conditional { " [conditional]" } else { "" }
            )
            .unwrap();
            writeln!(out, "  obfuscated: {original}").unwrap();
            writeln!(out, "  deobfuscated: {decoded}").unwrap();
        }
    }
    for finding in report.findings.iter() {
        // The pipeline and assembly alerts already include their evidence.
        if matches!(
            finding.kind,
            FindingKind::ShellPipe
                | FindingKind::ObfuscatedCommand
                | FindingKind::WrittenExecution
                | FindingKind::RuntimeExecution
        ) {
            continue;
        }
        let label = format!(
            "[{}] {}",
            finding.severity.label().to_uppercase(),
            finding.kind.label()
        );
        writeln!(
            out,
            "  {} · {}",
            style.paint(finding.severity.color(), &label),
            finding.evidence
        )
        .unwrap();
    }
    if !plan.warnings.is_empty() {
        writeln!(out, "\n{}", style.paint("1;33", "Warnings")).unwrap();
        for warning in &plan.warnings {
            writeln!(out, "  {} {warning}", style.paint("1;33", "!")).unwrap();
        }
    }
    // Both views use the same ordered actions. The concrete review adds
    // the actual permission list from the frozen execution stages.
    if !plan.actions.is_empty() || permissions.is_none() {
        narrative(&mut out, report, style);
    } else if plan.escapes.is_empty() {
        for reason in &report.evidence.reasons {
            if matches!(
                reason.kind,
                Kind::Action | Kind::DecodedEscapes | Kind::Warning
            ) && reason.severity == risk
                && risk >= Risk::Medium
                && reason.severity > report.findings.highest().unwrap_or_default()
            {
                writeln!(out, "  Risk factor · {}", reason.reason).unwrap();
            }
        }
    }
    if let Some(permissions) = permissions {
        out.push_str(permissions);
    }
    inventory_summary(&mut out, report, style, inventory);
    if permissions.is_none() {
        writeln!(
            out,
            "\n{}",
            style.paint(
                "1",
                "No script commands executed. Static analysis may miss behavior."
            )
        )
        .unwrap();
    }
    out.push_str(&alerts);
    if report.findings.has(FindingKind::ObfuscatedCommand)
        || report.findings.has(FindingKind::WrittenExecution)
        || report.findings.has(FindingKind::RuntimeExecution)
    {
        writeln!(
            out,
            "{}",
            style.paint(
                Risk::Critical.color(),
                " Do not run this script. Review the findings above. "
            )
        )
        .unwrap();
    }
    if permissions.is_none() {
        out.push_str(&style.heading("────────────────────────────────────────────────────────"));
    }
    out
}

fn narrative(out: &mut String, report: &Report, style: Style) {
    let plan = &report.evidence.excerpts;
    if !plan.messages.is_empty() {
        writeln!(out, "\n{}", style.heading("Script messages (untrusted)")).unwrap();
        for msg in plan.messages.iter().take(8) {
            writeln!(out, "  {} {msg}", style.paint("36", "│")).unwrap();
        }
        if plan.messages.len() > 8 {
            writeln!(
                out,
                "  {}",
                style.paint("2", "… showing the first 8 messages")
            )
            .unwrap();
        }
    }
    writeln!(
        out,
        "\n{}  {}",
        style.heading("Possible actions"),
        style.paint("2", "Unresolved branches are conditional")
    )
    .unwrap();
    if plan.actions.is_empty() {
        out.push_str("  No actions identified.\n");
    }
    for (i, action) in plan.actions.iter().enumerate() {
        let (step, count) = match action {
            Action::Step(step, count) => (step, count),
            Action::Obfuscated { original, stages } => {
                writeln!(
                    out,
                    "  {:>3}. {}",
                    i + 1,
                    style.paint(
                        Risk::Critical.color(),
                        "[CRITICAL] found obfuscated/assembled command:"
                    )
                )
                .unwrap();
                writeln!(out, "       obfuscated: {original}").unwrap();
                for (decoded, conditional) in stages {
                    write!(out, "       deobfuscated: {decoded}").unwrap();
                    if *conditional {
                        write!(out, "  {}", style.paint("2", "[conditional]")).unwrap();
                    }
                    out.push('\n');
                }
                continue;
            }
        };
        let badge = format!("[{}]", step.risk.label());
        let badge = style.paint(step.risk.color(), &format!("{badge:<10}"));
        write!(
            out,
            "  {:>3}. {badge} {} · {}",
            i + 1,
            style.paint("1", step.label),
            step.text
        )
        .unwrap();
        if step.conditional {
            write!(out, "  {}", style.paint("2", "[conditional]")).unwrap();
        }
        if *count > 1 {
            write!(out, " {}", style.paint("36", &format!("(x{count})"))).unwrap();
        }
        out.push('\n');
        for line in &step.details {
            writeln!(out, "                  {line}").unwrap();
        }
    }
}

fn inventory_summary(out: &mut String, report: &Report, style: Style, inventory: bool) {
    if !report.inventory.requests.is_empty()
        || !report.inventory.reads.is_empty()
        || !report.inventory.writes.is_empty()
        || !report.inventory.modifies.is_empty()
        || !report.inventory.executes.is_empty()
        || !report.inventory.removes.is_empty()
        || !report.inventory.dirs.is_empty()
    {
        writeln!(out, "\n{}", style.heading("Inventory · files and network")).unwrap();
        writeln!(
            out,
            "  Reads {} · writes {} · modifies {} · executes {} · removes {} · directories {}",
            report.inventory.reads.len(),
            report.inventory.writes.len(),
            report.inventory.modifies.len(),
            report.inventory.executes.len(),
            report.inventory.removes.len(),
            report.inventory.dirs.len()
        )
        .unwrap();
        if inventory {
            for (operation, paths) in [
                ("read", &report.inventory.reads),
                ("write", &report.inventory.writes),
                ("modify", &report.inventory.modifies),
                ("remove", &report.inventory.removes),
                ("mkdir", &report.inventory.dirs),
            ] {
                for file in paths.iter().take(100) {
                    writeln!(out, "  {operation:<9} {}", excerpt(file)).unwrap();
                }
                if paths.len() > 100 {
                    writeln!(out, "  … {} more {operation} paths", paths.len() - 100).unwrap();
                }
            }
        } else {
            writeln!(
                out,
                "  {}",
                style.paint("2", "Use unpipe --inventory for paths")
            )
            .unwrap();
        }
        for (host, n) in &report.inventory.requests {
            writeln!(out, "  Network   {n} request(s) to {}", excerpt(host)).unwrap();
        }
        for exe in &report.inventory.executables {
            writeln!(out, "  chmod +x  {}", excerpt(exe)).unwrap();
        }
        let executed = &report.inventory.executes;
        let written = &report.inventory.write_then_execute;
        // Show the most consequential paths first, including in compact reviews.
        for path in written.iter().chain(executed.difference(written)).take(100) {
            if written.contains(path) {
                let line = format!("execute*  {} (write then execute)", excerpt(path));
                writeln!(out, "  {}", style.paint(Risk::Critical.color(), &line)).unwrap();
            } else {
                writeln!(out, "  execute   {}", excerpt(path)).unwrap();
            }
        }
        if executed.len() > 100 {
            writeln!(out, "  … {} more execute paths", executed.len() - 100).unwrap();
        }
    }
}
