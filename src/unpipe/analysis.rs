//! Walk syntax only. Never ask Brush to evaluate an installer word.
mod flow;
use super::{Style, visible};
use brush_core::Shell;
use std::collections::{BTreeMap, BTreeSet};

use crate::analysis::{Cap, FindingKind, Findings, Severity as Risk, detectors};

#[derive(PartialEq)]
struct Step {
    risk: Risk,
    label: &'static str,
    text: String,
    conditional: bool,
    details: Vec<String>,
}

enum Action {
    Step(Step, usize),
    Obfuscated {
        original: String,
        stages: Vec<(String, bool)>,
    },
}

#[derive(Default)]
struct PipelineFindings {
    position: usize,
    stages: Vec<(String, bool)>,
}

#[derive(Default)]
struct Plan {
    command_count: usize,
    escapes: Vec<(String, String, bool)>,
    messages: Vec<String>,
    actions: Vec<Action>,
    requests: BTreeMap<String, usize>,
    reads: BTreeSet<String>,
    writes: BTreeSet<String>,
    removes: BTreeSet<String>,
    dirs: BTreeSet<String>,
    modifies: BTreeSet<String>,
    executables: BTreeSet<String>,
    warnings: Vec<String>,
    risk: Option<Risk>,
    findings: Findings,
}

impl Plan {
    fn inspect_paths(&mut self, shell: &Shell) {
        let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
        for path in &self.reads {
            self.findings
                .path(Cap::ReadFile, path.as_str().as_ref(), home.as_deref());
        }
        let destinations = self
            .writes
            .iter()
            .chain(&self.modifies)
            .chain(&self.removes)
            .chain(&self.dirs)
            .collect::<BTreeSet<_>>();
        let mut binary_changes = Vec::new();
        for path in destinations {
            let raw = std::path::Path::new(path);
            let expanded =
                if let Ok(rest) = raw.strip_prefix("$HOME").or_else(|_| raw.strip_prefix("~")) {
                    home.as_ref()
                        .map(|dir| dir.join(rest))
                        .unwrap_or_else(|| raw.to_owned())
                } else if let Ok(rest) = raw.strip_prefix("$PWD") {
                    shell.working_dir().join(rest)
                } else {
                    raw.to_owned()
                };
            self.findings
                .path(Cap::WriteFile, &expanded, home.as_deref());
            if let Some(cap) = crate::analysis::binary_cap(&expanded, home.as_deref()) {
                binary_changes.push((cap, path.clone()));
            }
        }
        for (cap, path) in binary_changes {
            self.action(
                Risk::High,
                cap.binary_label().unwrap(),
                &path,
                path.contains('⟦'),
            );
        }
    }

    fn obfuscated(&mut self, group: &mut PipelineFindings, decoded: &str, conditional: bool) {
        self.risk = Some(Risk::Critical);
        if self.command_count >= 32 {
            self.warn("Obfuscated command display limited to 32 entries");
            return;
        }
        if group.stages.is_empty() {
            group.position = self.actions.len();
        }
        self.command_count += 1;
        group.stages.push((preview(decoded), conditional));
    }

    fn finish_pipeline(&mut self, group: PipelineFindings, original: &str) {
        if self.reserve_action(Risk::Critical) {
            self.actions.insert(
                group.position.min(self.actions.len()),
                Action::Obfuscated {
                    original: preview(original),
                    stages: group.stages,
                },
            );
        }
    }

    fn decoded(&mut self, original: &str, decoded: &str, conditional: bool) {
        self.risk = self.risk.max(Some(Risk::Medium));
        if self.escapes.len() < 8 {
            self.escapes
                .push((preview(original), preview(decoded), conditional));
        }
    }

    fn warn(&mut self, msg: impl Into<String>) {
        self.risk = self.risk.max(Some(Risk::High));
        let msg = msg.into();
        if self.warnings.len() < 30 && !self.warnings.contains(&msg) {
            self.warnings.push(msg);
        }
    }

    fn action(&mut self, risk: Risk, label: &'static str, text: &str, conditional: bool) {
        self.detailed(risk, label, text, conditional, vec![]);
    }

    fn detailed(
        &mut self,
        risk: Risk,
        label: &'static str,
        text: &str,
        conditional: bool,
        details: Vec<String>,
    ) {
        self.risk = self.risk.max(Some(risk));
        if !self.reserve_action(risk) {
            return;
        }
        let entry = Step {
            risk,
            label,
            text: excerpt(text),
            conditional,
            details,
        };
        if text.chars().count() <= 240
            && let Some(Action::Step(_, count)) = self
                .actions
                .iter_mut()
                .find(|a| matches!(a,Action::Step(previous,_) if *previous == entry))
        {
            *count += 1;
        } else {
            self.actions.push(Action::Step(entry, 1));
        }
    }

    fn reserve_action(&mut self, risk: Risk) -> bool {
        if self.actions.len() < 250 {
            return true;
        }
        self.warn("Action display truncated after 250 entries");
        // Never let a long preamble crowd out a critical finding.
        if risk == Risk::Critical
            && let Some(i) = self
                .actions
                .iter()
                .rposition(|a| matches!(a,Action::Step(step,_) if step.risk!=Risk::Critical))
        {
            self.actions.remove(i);
            return true;
        }
        false
    }
}

fn excerpt(s: &str) -> String {
    bounded(s, 240)
}

fn preview(s: &str) -> String {
    bounded(s, 1024)
}

fn bounded(s: &str, limit: usize) -> String {
    let mut text: String = s.chars().take(limit).collect();
    if text.len() < s.len() {
        text.push_str("...");
    }
    visible(&text)
        .replace("<U+27E6>", "⟦")
        .replace("<U+27E7>", "⟧")
}

pub fn report(shell: &Shell, text: &str, style: Style, inventory: bool) -> String {
    use std::fmt::Write;
    let mut plan = Plan::default();
    let unicode = detectors::unicode::scan(text, &mut plan.findings);
    if unicode.count > 0 {
        let examples = unicode
            .examples
            .into_iter()
            .map(|(line, col, c, source)| {
                format!(
                    "{line}:{col} U+{:04X} · {}",
                    c as u32,
                    excerpt(source.trim())
                )
            })
            .collect();
        plan.detailed(
            Risk::Low,
            "non-ASCII text",
            &format!("{} character(s)", unicode.count),
            false,
            examples,
        );
    }
    flow::analyze(shell, text, &mut plan);
    plan.inspect_paths(shell);
    let risk = plan.risk.max(plan.findings.highest()).unwrap_or(Risk::Low);
    let mut out = format!(
        "  Host     {}/{}\n  Risk     {}    {}\n",
        flow::os().to_ascii_lowercase(),
        flow::arch(),
        style.paint(risk.color(), &risk.label().to_uppercase()),
        style.paint("1", "REVIEW ONLY")
    );
    let mut alerts = String::new();
    for kind in [
        FindingKind::ShellPipe,
        FindingKind::HiddenCharacter,
        FindingKind::ObfuscatedCommand,
    ] {
        if let Some(finding) = plan.findings.iter().find(|f| f.kind == kind) {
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
    // Show the invoking command in preference to a wall of intermediate
    // printf assignments. Standalone numeric decoding still warrants review.
    if plan.command_count == 0 {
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
    for finding in plan.findings.iter() {
        // The pipeline and assembly alerts already include their evidence.
        if matches!(
            finding.kind,
            FindingKind::ShellPipe | FindingKind::ObfuscatedCommand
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
        for warning in plan.warnings {
            writeln!(out, "  {} {warning}", style.paint("1;33", "!")).unwrap();
        }
    }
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
    if !plan.requests.is_empty()
        || !plan.reads.is_empty()
        || !plan.writes.is_empty()
        || !plan.modifies.is_empty()
        || !plan.removes.is_empty()
        || !plan.dirs.is_empty()
    {
        writeln!(out, "\n{}", style.heading("Inventory · files and network")).unwrap();
        writeln!(
            out,
            "  Reads {} · writes {} · modifies {} · removes {} · directories {}",
            plan.reads.len(),
            plan.writes.len(),
            plan.modifies.len(),
            plan.removes.len(),
            plan.dirs.len()
        )
        .unwrap();
        if inventory {
            for (operation, paths) in [
                ("read", &plan.reads),
                ("write", &plan.writes),
                ("modify", &plan.modifies),
                ("remove", &plan.removes),
                ("mkdir", &plan.dirs),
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
        for (host, n) in &plan.requests {
            writeln!(out, "  Network   {n} request(s) to {}", excerpt(host)).unwrap();
        }
        for exe in &plan.executables {
            writeln!(out, "  chmod +x  {}", excerpt(exe)).unwrap();
        }
    }
    writeln!(
        out,
        "\n{}",
        style.paint(
            "1",
            "No script commands executed. Static analysis may miss behavior."
        )
    )
    .unwrap();
    out.push_str(&alerts);
    if plan.findings.has(FindingKind::ObfuscatedCommand) {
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
    out.push_str(&style.heading("────────────────────────────────────────────────────────"));
    out
}
