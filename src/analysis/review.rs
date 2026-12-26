//! Walk syntax only. Never ask Brush to evaluate an installer word.
mod flow;
mod resolution;
use super::report::escape::{redact_request, visible};
use crate::{
    analysis::{
        report::{
            Operation, Report,
            evidence::{Action, Evidence, Kind, Step},
        },
        value::Provenance,
    },
    policy::Stage,
};
use brush_core::Shell;
use resolution::Resolution;
pub(crate) use resolution::{Inputs, endpoint, identifier};

use std::collections::BTreeMap;

use crate::analysis::{Cap, Findings, Severity as Risk, detectors};

/// Per-review uname responses, shared by nested walks and the report header.
#[derive(Clone, Debug)]
pub(crate) struct Platform {
    pub os: String,
    pub arch: String,
}

impl Platform {
    pub fn new(os: Option<&str>, arch: Option<&str>) -> Self {
        let os = os.unwrap_or(std::env::consts::OS);
        let os = match os.to_ascii_lowercase().as_str() {
            "macos" | "darwin" => "Darwin",
            "linux" => "Linux",
            "freebsd" => "FreeBSD",
            "openbsd" => "OpenBSD",
            "netbsd" => "NetBSD",
            _ => os,
        };
        let arch = arch.unwrap_or(match (os, std::env::consts::ARCH) {
            ("Darwin", "aarch64") => "arm64",
            (_, native) => native,
        });
        Self {
            os: os.into(),
            arch: arch.into(),
        }
    }
}

impl Default for Platform {
    fn default() -> Self {
        Self::new(None, None)
    }
}

#[derive(Default)]
struct PipelineFindings {
    position: usize,
    stages: Vec<(String, bool)>,
}

#[derive(Default)]
struct Plan {
    resolution: Option<Resolution>,
    platform: Platform,
    operations: Vec<Operation>,
    provenance: Provenance,
    command_count: usize,
    evidence: Evidence,
    messages: Vec<String>,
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
                for kind in &child.findings {
                    if !op.findings.contains(kind) {
                        op.findings.push(*kind);
                    }
                }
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
        self.evidence.record(
            Kind::ObfuscatedCommand,
            Risk::Critical,
            "Obfuscated or assembled command",
        );
        if self.command_count >= 32 {
            self.warn("Obfuscated command display limited to 32 entries");
            return;
        }
        if group.stages.is_empty() {
            group.position = self.evidence.excerpts.actions.len();
        }
        self.command_count += 1;
        group.stages.push((preview(decoded), conditional));
    }

    fn finish_pipeline(&mut self, group: PipelineFindings, original: &str) {
        if self.reserve_action(Risk::Critical) {
            self.evidence.excerpts.actions.insert(
                group.position.min(self.evidence.excerpts.actions.len()),
                Action::Obfuscated {
                    original: preview(original),
                    stages: group.stages,
                },
            );
        }
    }

    fn decoded(&mut self, original: &str, decoded: &str, conditional: bool) {
        self.evidence.record(
            Kind::DecodedEscapes,
            Risk::Medium,
            "Decoded numeric escapes",
        );
        if self.evidence.excerpts.escapes.len() < 8 {
            self.evidence
                .excerpts
                .escapes
                .push((preview(original), preview(decoded), conditional));
        }
    }

    fn warn(&mut self, msg: impl Into<std::borrow::Cow<'static, str>>) {
        let msg = msg.into();
        let reason = match &msg {
            std::borrow::Cow::Borrowed(reason) => *reason,
            // A formatted message can include an untrusted endpoint.
            std::borrow::Cow::Owned(_) => "Runtime value cannot be resolved statically",
        };
        self.evidence.record(Kind::Warning, Risk::High, reason);
        let msg = msg.into_owned();
        if self.evidence.excerpts.warnings.len() < 30
            && !self.evidence.excerpts.warnings.contains(&msg)
        {
            self.evidence.excerpts.warnings.push(msg);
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
        self.evidence.record(Kind::Action, risk, label);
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
                .evidence
                .excerpts
                .actions
                .iter_mut()
                .find(|a| matches!(a,Action::Step(previous,_) if *previous == entry))
        {
            *count += 1;
        } else {
            self.evidence.excerpts.actions.push(Action::Step(entry, 1));
        }
    }

    fn reserve_action(&mut self, risk: Risk) -> bool {
        if self.evidence.excerpts.actions.len() < 250 {
            return true;
        }
        self.warn("Action display truncated after 250 entries");
        // Never let a long preamble crowd out a critical finding.
        if risk == Risk::Critical
            && let Some(i) = self
                .evidence
                .excerpts
                .actions
                .iter()
                .rposition(|a| matches!(a,Action::Step(step,_) if step.risk!=Risk::Critical))
        {
            self.evidence.excerpts.actions.remove(i);
            return true;
        }
        false
    }
}

pub(crate) fn excerpt(s: &str) -> String {
    bounded(s, 240)
}

fn preview(s: &str) -> String {
    bounded(s, 1024)
}

fn bounded(s: &str, limit: usize) -> String {
    let s = redact_request(s);
    let mut text: String = s.chars().take(limit).collect();
    if text.len() < s.len() {
        text.push_str("...");
    }
    visible(&text)
        .replace("<U+27E6>", "⟦")
        .replace("<U+27E7>", "⟧")
}

pub(crate) fn build(shell: &Shell, text: &str, stages: Option<&[Stage]>) -> Report {
    build_for(shell, text, stages, Platform::default(), None)
}

pub(crate) fn build_for(
    shell: &Shell,
    text: &str,
    stages: Option<&[Stage]>,
    platform: Platform,
    inputs: Option<Inputs>,
) -> Report {
    let mut plan = Plan {
        resolution: inputs.map(Resolution::new),
        platform,
        ..Default::default()
    };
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
    let mode = if let Some(stages) = stages {
        plan.findings.merge(&crate::plan::findings(stages));
        plan.operations = crate::analysis::report::reconcile(
            crate::plan::operations(stages),
            plan.operations,
            &mut plan.provenance,
        );
        if stages.iter().any(|s| !s.sensitive.is_empty()) {
            // Static reasons remain public. Even an escaped excerpt may expose
            // the value of a sensitive variable in an otherwise safe command.
            plan.evidence.excerpts = Default::default();
        }
        "concrete"
    } else {
        plan.evidence.excerpts.messages = plan.messages;
        "symbolic"
    };
    Report::new(
        plan.platform,
        mode,
        plan.operations,
        plan.findings,
        plan.provenance,
        plan.evidence,
    )
}

pub(crate) fn json(shell: &Shell, text: &str, stages: Option<&[Stage]>) -> Result<String, String> {
    serde_json::to_string(&build(shell, text, stages)).map_err(|e| e.to_string())
}
