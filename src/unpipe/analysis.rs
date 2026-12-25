//! Walk syntax only. Never ask Brush to evaluate an installer word.
mod flow;
use super::{Style, visible};
use crate::{
    analysis::{
        report::{Operation, Report},
        value::Provenance,
    },
    policy::Stage,
};
use brush_core::Shell;
use std::collections::BTreeMap;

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
    operations: Vec<Operation>,
    provenance: Provenance,
    command_count: usize,
    escapes: Vec<(String, String, bool)>,
    messages: Vec<String>,
    actions: Vec<Action>,
    warnings: Vec<String>,
    risk: Option<Risk>,
    findings: Findings,
}

impl Plan {
    fn link_values(&mut self, ids: &[usize]) {
        if let Some(op) = self.operations.last_mut() {
            for id in ids {
                if !op.provenance.contains(id) {
                    if op.provenance.len() >= 32 {
                        self.provenance.incomplete = true;
                        break;
                    }
                    op.provenance.push(*id);
                }
            }
        }
    }

    fn inspect_paths(&mut self, shell: &Shell) {
        let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
        fn inspect(
            op: &mut Operation,
            shell: &Shell,
            home: Option<&std::path::Path>,
            all: &mut Findings,
            changes: &mut BTreeMap<String, Cap>,
        ) {
            let mut local = Findings::default();
            let mut extra = vec![];
            for e in &op.effects {
                if e.target_kind != "path" {
                    continue;
                }
                let Some(path) = e.target.as_deref() else {
                    continue;
                };
                let raw = std::path::Path::new(path);
                let expanded = if let Ok(rest) =
                    raw.strip_prefix("$HOME").or_else(|_| raw.strip_prefix("~"))
                {
                    home.map(|dir| dir.join(rest))
                        .unwrap_or_else(|| raw.to_owned())
                } else if let Ok(rest) = raw.strip_prefix("$PWD") {
                    shell.working_dir().join(rest)
                } else {
                    raw.to_owned()
                };
                local.path(e.cap, raw, home);
                local.path(e.cap, &expanded, home);
                if e.cap.changes_path()
                    && let Some(cap) = crate::analysis::binary_cap(&expanded, home)
                {
                    changes.insert(path.to_owned(), cap);
                    if !op
                        .effects
                        .iter()
                        .any(|other| other.cap == cap && other.target == e.target)
                    {
                        extra.push(crate::analysis::report::Effect { cap, ..e.clone() });
                    }
                }
            }
            op.effects.extend(extra);
            op.observe(&local);
            all.merge(&local);
            for child in &mut op.children {
                inspect(child, shell, home, all, changes);
            }
        }
        let mut changes = BTreeMap::new();
        for op in &mut self.operations {
            inspect(op, shell, home.as_deref(), &mut self.findings, &mut changes);
        }
        for (path, cap) in changes {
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
    let s = crate::preview::redact_request(s);
    let mut text: String = s.chars().take(limit).collect();
    if text.len() < s.len() {
        text.push_str("...");
    }
    visible(&text)
        .replace("<U+27E6>", "⟦")
        .replace("<U+27E7>", "⟧")
}

fn build(shell: &Shell, text: &str, stages: Option<&[Stage]>) -> (Report, Plan) {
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
    let mut report = if let Some(stages) = stages {
        let mut operations = crate::plan::operations(stages);
        plan.findings.merge(&crate::plan::findings(stages));
        if operations.len() != plan.operations.len() {
            plan.provenance.incomplete = true;
        } else {
            for (op, flow) in operations.iter_mut().zip(&mut plan.operations) {
                op.provenance = std::mem::take(&mut flow.provenance);
                for kind in &flow.findings {
                    if !op.findings.contains(kind) {
                        op.findings.push(*kind);
                    }
                }
            }
        }
        Report::new(
            "concrete",
            operations,
            std::mem::take(&mut plan.findings),
            std::mem::take(&mut plan.provenance),
        )
    } else {
        Report::new(
            "symbolic",
            std::mem::take(&mut plan.operations),
            std::mem::take(&mut plan.findings),
            std::mem::take(&mut plan.provenance),
        )
    };
    report.incomplete |= !plan.warnings.is_empty() || report.provenance.incomplete;
    report.severity = report.severity.max(plan.risk.unwrap_or(Risk::Low));
    (report, plan)
}

pub(super) fn json(shell: &Shell, text: &str, stages: Option<&[Stage]>) -> Result<String, String> {
    serde_json::to_string(&build(shell, text, stages).0).map_err(|e| e.to_string())
}

pub(crate) fn concrete(shell: &Shell, text: &str, stages: &[Stage]) -> (Report, Vec<String>) {
    let (report, plan) = build(shell, text, Some(stages));
    let mut details = vec![];
    if stages.iter().all(|s| s.sensitive.is_empty()) {
        for action in plan.actions {
            if let Action::Step(step, _) = action
                && step.label == "execute piped script"
            {
                details.extend(step.details);
            }
        }
    }
    (report, details)
}

pub fn report(shell: &Shell, text: &str, style: Style, inventory: bool) -> String {
    use std::fmt::Write;
    let (report, plan) = build(shell, text, None);
    let risk = report.severity;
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
    for finding in report.findings.iter() {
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
    if !report.inventory.requests.is_empty()
        || !report.inventory.reads.is_empty()
        || !report.inventory.writes.is_empty()
        || !report.inventory.modifies.is_empty()
        || !report.inventory.removes.is_empty()
        || !report.inventory.dirs.is_empty()
    {
        writeln!(out, "\n{}", style.heading("Inventory · files and network")).unwrap();
        writeln!(
            out,
            "  Reads {} · writes {} · modifies {} · removes {} · directories {}",
            report.inventory.reads.len(),
            report.inventory.writes.len(),
            report.inventory.modifies.len(),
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
    if report.findings.has(FindingKind::ObfuscatedCommand) {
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
