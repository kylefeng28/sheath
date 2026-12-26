//! Owned review facts. No command buffers, executable plans or approval decisions.
mod reconcile;
use super::{
    Analysis, Cap, Certainty, FindingKind, Findings, Op, Reason, Severity, Target,
    detectors::{ExecutionObservation, ExecutionOrigin},
    flow_policy::FlowFinding,
    value::Provenance,
};
pub use reconcile::reconcile;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Serialize)]
pub struct Effect {
    pub cap: Cap,
    pub target: Option<String>,
    pub target_kind: &'static str,
    pub certainty: Certainty,
    pub redirect: bool,
}

impl Effect {
    pub fn redirect(cap: Cap, target: String) -> Self {
        Self {
            cap,
            target_kind: if target == "/dev/null" {
                "device"
            } else {
                "path"
            },
            target: Some(target),
            certainty: Certainty::Inferred,
            redirect: true,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Identity {
    pub invoked: String,
    pub origin: crate::policy::Origin,
    pub resolved: Option<String>,
    pub confidence: &'static str,
}

#[derive(Default, Clone, Debug, Serialize)]
pub struct Operation {
    // Snapshot the file's origin at execution, before subsequent writes or deletes.
    #[serde(skip)]
    pub(crate) executions: Vec<ExecutionObservation>,
    #[serde(skip)]
    pub(crate) scratch_target: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<Identity>,
    pub tool: String,
    pub severity: Severity,
    pub label: Option<String>,
    pub line: Option<usize>,
    pub column: Option<usize>,
    pub conditional: bool,
    pub effects: Vec<Effect>,
    pub children: Vec<Self>,
    pub uncertainty: Vec<Reason>,
    pub findings: Vec<FindingKind>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) flow_findings: Vec<FlowFinding>,
    pub provenance: Vec<usize>,
    pub executable: bool,
    pub host: Option<String>,
}

impl Operation {
    pub fn has_cap(&self, cap: Cap) -> bool {
        self.effects.iter().any(|e| e.cap == cap) || self.children.iter().any(|c| c.has_cap(cap))
    }

    pub fn locate(&mut self, word: Option<&brush_parser::ast::Word>) {
        if let Some(loc) = word.and_then(|w| w.loc.as_ref()) {
            self.line = Some(loc.start.line);
            self.column = Some(loc.start.column);
            for child in &mut self.children {
                child.locate(word);
            }
        }
    }

    pub fn decode(&mut self, result: &Analysis, path: &impl Fn(&str) -> String) {
        self.label = result.label().map(str::to_owned);
        self.executable = result.op.makes_executable();
        if let Op::Download {
            url: Some(url),
            upload,
            ..
        } = result.op
        {
            if upload {
                self.severity = Severity::High;
            }
            self.host = reqwest::Url::parse(url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned));
        }
        self.uncertainty.clone_from(&result.uncertainty);
        self.observe(&result.findings);
        self.effects.extend(result.effects.iter().map(|e| {
            let (target_kind, target) = match e.target {
                Target::None => ("none", None),
                Target::Stdin => ("stdin", None),
                Target::Service(name) => ("service", Some(name.to_owned())),
                Target::Process(p) => ("process", Some(p.to_owned())),
                target => ("path", target.path().as_deref().map(path)),
            };
            Effect {
                cap: e.cap,
                target,
                target_kind,
                certainty: e.certainty,
                redirect: false,
            }
        }));
        for child in &result.children {
            let mut op = Self {
                tool: child.tool.into(),
                conditional: self.conditional,
                line: self.line,
                column: self.column,
                ..Self::default()
            };
            op.decode(&child.result, path);
            if matches!(result.op, Op::Find) {
                op.mark_find_matches();
            }
            self.children.push(op);
        }
    }

    fn mark_find_matches(&mut self) {
        for e in &mut self.effects {
            if e.target.as_deref().is_some_and(|p| p.contains("{}")) {
                e.target = None;
                e.target_kind = "match";
                e.certainty = Certainty::Possible;
            }
        }
        for child in &mut self.children {
            child.mark_find_matches();
        }
    }

    // Approval uses flattened accesses. Reattach a derived capability to
    // its original command so wrappers never duplicate a child's write.
    pub fn attach_binary(&mut self, binary: &Effect) -> bool {
        if self.effects.iter().any(|e| {
            e.target == binary.target && e.cap.changes_path() && e.redirect == binary.redirect
        }) {
            if !self
                .effects
                .iter()
                .any(|e| e.cap == binary.cap && e.target == binary.target)
            {
                self.effects.push(binary.clone());
            }
            return true;
        }
        self.children
            .iter_mut()
            .any(|child| child.attach_binary(binary))
    }

    pub(crate) fn link_values(&mut self, ids: &[usize], graph: &mut Provenance) {
        for &id in ids {
            if self.provenance.contains(&id) {
                continue;
            }
            if self.provenance.len() >= 32 {
                graph.incomplete = true;
                break;
            }
            self.provenance.push(id);
        }
    }

    pub fn observe(&mut self, findings: &Findings) {
        for f in findings.iter() {
            if !self.findings.contains(&f.kind) {
                self.findings.push(f.kind);
            }
        }
    }

    pub(crate) fn extend_executions(&mut self, mut observations: Vec<ExecutionObservation>) {
        if self.tool == "[redacted]" {
            Self::hide_execution_paths(&mut observations);
        }
        self.executions.extend(observations);
    }

    fn hide_execution_paths(observations: &mut [ExecutionObservation]) {
        for observation in observations {
            observation.path = None;
        }
    }

    pub fn redact(&mut self) {
        self.tool = "[redacted]".into();
        Self::hide_execution_paths(&mut self.executions);
        self.host = None;
        self.identity = None;
        for effect in &mut self.effects {
            effect.target = None;
        }
        for child in &mut self.children {
            child.redact();
        }
    }

    fn collect(
        &mut self,
        inventory: &mut Inventory,
        findings: &Findings,
        flows: &mut BTreeSet<FlowFinding>,
        incomplete: &mut bool,
    ) {
        let mut severity = findings
            .iter()
            .filter(|f| self.findings.contains(&f.kind))
            .map(|f| f.severity)
            .max()
            .unwrap_or(Severity::Low)
            .max(self.severity);
        self.flow_findings.sort_unstable();
        self.flow_findings.dedup();
        for flow in &self.flow_findings {
            severity = severity.max(flow.severity());
            flows.insert(flow.clone());
        }
        // Keep the same wire order regardless of when a walker visits redirects.
        self.effects.sort_by_key(|e| e.redirect);
        if !self.uncertainty.is_empty() {
            *incomplete = true;
            severity = severity.max(Severity::High);
        }
        if let Some(host) = &self.host {
            *inventory.requests.entry(host.clone()).or_default() += 1;
        }
        for observation in &self.executions {
            let Some(path) = &observation.path else {
                continue;
            };
            inventory.executes.insert(path.clone());
            if observation.origin == ExecutionOrigin::PreviouslyWritten {
                inventory.write_then_execute.insert(path.clone());
            }
        }
        for effect in &self.effects {
            use Cap::*;
            if effect.target_kind == "device" {
                continue;
            }
            severity = severity.max(effect.cap.severity());
            let Some(p) = &effect.target else { continue };
            if effect.target_kind != "path" {
                continue;
            }
            if self.tool == "cd" && !effect.redirect {
                continue;
            }
            let set = match effect.cap {
                ReadFile | ReadDir | ReadMeta => &mut inventory.reads,
                WriteFile | AppendFile => &mut inventory.writes,
                ModifyMeta => &mut inventory.modifies,
                DeleteFile | DeleteDir => &mut inventory.removes,
                CreateDir => &mut inventory.dirs,
                _ => continue,
            };
            set.insert(p.clone());
            if self.executable && matches!(effect.cap, ModifyMeta | WriteFile) && !effect.redirect {
                inventory.executables.insert(p.clone());
            }
        }
        for child in &mut self.children {
            child.collect(inventory, findings, flows, incomplete);
            severity = severity.max(child.severity);
        }
        self.severity = severity;
    }
}

#[derive(Default, Debug, Serialize)]
pub struct Inventory {
    pub requests: BTreeMap<String, usize>,
    pub reads: BTreeSet<String>,
    pub writes: BTreeSet<String>,
    pub removes: BTreeSet<String>,
    pub dirs: BTreeSet<String>,
    pub modifies: BTreeSet<String>,
    pub executables: BTreeSet<String>,
    pub executes: BTreeSet<String>,
    pub write_then_execute: BTreeSet<String>,
}

pub mod escape;
pub mod evidence;
use evidence::{Evidence, Kind};

#[derive(Serialize)]
pub struct Report {
    #[serde(skip)]
    pub(crate) platform: super::review::Platform,
    pub evidence: Evidence,
    pub schema_version: u8,
    pub mode: &'static str,
    pub operations: Vec<Operation>,
    pub inventory: Inventory,
    pub findings: Findings,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) flow_findings: Vec<FlowFinding>,
    pub provenance: Provenance,
    pub severity: Severity,
    pub incomplete: bool,
}

impl Report {
    pub fn new(
        platform: super::review::Platform,
        mode: &'static str,
        mut operations: Vec<Operation>,
        findings: Findings,
        provenance: Provenance,
        mut evidence: Evidence,
    ) -> Self {
        let mut inventory = Inventory::default();
        let mut flows = BTreeSet::new();
        let mut severity = findings.highest().unwrap_or(Severity::Low);
        let mut incomplete = provenance.incomplete;
        for op in &mut operations {
            op.collect(&mut inventory, &findings, &mut flows, &mut incomplete);
            severity = severity.max(op.severity);
        }
        let mut flow_findings: Vec<_> = flows.into_iter().collect();
        flow_findings.sort_by_key(|flow| (std::cmp::Reverse(flow.severity()), flow.line));
        if incomplete {
            let reason = if provenance.incomplete {
                "Incomplete value or source tracking"
            } else {
                "Unresolved command or operands"
            };
            evidence.record(Kind::Incomplete, Severity::High, reason);
        }
        if let Some(flow) = flow_findings.iter().find(|f| f.incomplete()) {
            evidence.record(
                Kind::Incomplete,
                flow.severity(),
                "Incomplete information flow evidence",
            );
        }
        for item in &evidence.reasons {
            severity = severity.max(item.severity);
            incomplete |= matches!(item.kind, Kind::Warning | Kind::Incomplete);
        }
        Self {
            platform,
            evidence,
            schema_version: 1,
            mode,
            operations,
            inventory,
            findings,
            flow_findings,
            provenance,
            severity,
            incomplete,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::flow_policy::{Labels, network};

    #[test]
    fn nested_unknown_flow_makes_the_whole_review_incomplete() {
        let child = Operation {
            flow_findings: network(&Labels::unknown(), true, Some(8)),
            ..Default::default()
        };
        let parent = Operation {
            children: vec![child],
            ..Default::default()
        };
        let report = Report::new(
            Default::default(),
            "symbolic",
            vec![parent],
            Default::default(),
            Default::default(),
            Default::default(),
        );
        assert!(report.incomplete);
        let flow = report
            .flow_findings
            .iter()
            .find(|f| f.incomplete())
            .unwrap();
        assert_eq!(report.operations[0].severity, flow.severity());
        assert_eq!(report.severity, flow.severity());
    }
}
