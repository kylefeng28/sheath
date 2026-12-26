//! Bounded, data-only value flow for both review modes. Text is presentation
//! data; graph edges and the symbolic bit carry meaning independently.
mod filter;
pub(crate) mod printf;
mod recovery;
use super::{detectors, flow_policy::Labels};
use serde::Serialize;
use std::collections::BTreeMap;

const VALUE_LIMIT: usize = 4096;
const RECORD_LIMIT: usize = 8192;
const INPUT_LIMIT: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueKind {
    Literal,
    Symbolic,
    Derived,
    Unknown,
}

// No untrusted text, credentials, file contents or environment values enter
// the graph. Nodes are in topological order. IDs are local to one review.
#[derive(Clone, Debug, Serialize)]
pub struct Record {
    // Resource labels stay local to this review. The report exposes only
    // redacted policy witnesses, never the underlying value or private path.
    #[serde(skip)]
    labels: Labels,
    pub id: usize,
    pub operation: &'static str,
    pub inputs: Vec<usize>,
    pub kind: ValueKind,
    // A derived value may have a known transformation but unavailable bytes.
    pub unresolved: bool,
    pub possible: bool,
}

#[derive(Default, Clone, Debug, Serialize)]
pub struct Provenance {
    pub records: Vec<Record>,
    pub incomplete: bool,
    #[serde(skip)]
    recovery: recovery::Budget,
}

impl Provenance {
    fn add(
        &mut self,
        operation: &'static str,
        kind: ValueKind,
        value: &mut Value,
        inputs: impl IntoIterator<Item = usize>,
    ) -> Option<usize> {
        // Bound stored edges, but keep every known label even when an
        // input appears beyond that budget. Missing evidence stays unknown.
        let id = self.records.len();
        let mut parents = Vec::new();
        let mut possible = value.possible;
        for input in inputs {
            let Some(record) = self.records.get(input) else {
                self.incomplete = true;
                value.labels.join(&Labels::unknown());
                continue;
            };
            value.labels.join(&record.labels);
            possible |= record.possible;
            if parents.len() < INPUT_LIMIT {
                parents.push(input);
            } else {
                self.incomplete = true;
                value.labels.join(&Labels::unknown());
            }
        }
        if self.records.len() >= RECORD_LIMIT {
            self.incomplete = true;
            value.labels.join(&Labels::unknown());
            return None;
        }
        self.records.push(Record {
            labels: value.labels,
            id,
            operation,
            inputs: parents,
            kind,
            unresolved: value.symbolic && value.binary.is_none(),
            possible,
        });
        Some(id)
    }

    pub fn observe(&mut self, value: &mut Value) {
        value.bound();
        self.incomplete |= value.truncated;
        if value.origin.is_none() {
            let (kind, operation) = if !value.symbolic {
                (ValueKind::Literal, "literal")
            } else if value.reference {
                (ValueKind::Symbolic, "reference")
            } else {
                (ValueKind::Unknown, "unknown")
            };
            value.origin = self.add(operation, kind, value, []);
        }
    }

    pub fn transform(
        &mut self,
        value: &mut Value,
        operation: &'static str,
        inputs: impl IntoIterator<Item = usize>,
    ) {
        value.bound();
        self.incomplete |= value.truncated;
        value.origin = self.add(operation, ValueKind::Derived, value, inputs);
    }

    pub fn step(&mut self, value: &mut Value, operation: &'static str) {
        self.observe(value);
        // Shell variables cannot preserve arbitrary bytes through substitution.
        if matches!(operation, "substitution" | "assignment") {
            value.binary = None;
        }
        let input = value.origin;
        self.transform(value, operation, input);
    }
}

#[derive(Default, Clone, PartialEq)]
pub struct Value {
    pub labels: Labels,
    // Binary intermediates may flow through pipes and simulated files only.
    // They are never passed to the parser or serialized in the graph.
    pub binary: Option<std::sync::Arc<[u8]>>,
    pub recovery_depth: u8,
    pub expansion_limit: Option<usize>,
    pub sensitive: bool,
    pub from_write: bool,
    // Exact file supplying a stream. General transforms inherit sensitivity
    // and write provenance, but cannot claim to execute the original file.
    pub file_input: Option<String>,
    pub substituted: bool,
    pub symbolic: bool,
    pub possible: bool,
    pub reference: bool,
    pub truncated: bool,
    pub origin: Option<usize>,
    pub trace: detectors::Trace,
    pub text: String,
    pub source: Option<String>,
    pub digest: Option<String>,
}

impl AsRef<str> for Value {
    fn as_ref(&self) -> &str {
        &self.text
    }
}

impl Value {
    // Retain exact binary streams only for downstream bounded decoders.
    fn from_bytes(bytes: Vec<u8>) -> Self {
        let bytes = match String::from_utf8(bytes) {
            Ok(text) if !text.contains('\0') => return Self::literal(text),
            Ok(text) => text.into_bytes(),
            Err(err) => err.into_bytes(),
        };
        Self {
            binary: Some(bytes.into()),
            ..Self::derived("binary output")
        }
    }

    pub fn literal(text: impl Into<String>) -> Self {
        let mut value = Self {
            text: text.into(),
            ..Self::default()
        };
        value.bound();
        value
    }
    pub fn unknown(name: &str) -> Self {
        Self {
            labels: Labels::unknown(),
            ..Self::derived(name)
        }
    }
    // A transformation can have unavailable bytes and still have fully
    // modeled inputs. Its caller supplies their labels independently.
    pub fn derived(name: &str) -> Self {
        Self {
            symbolic: true,
            ..Self::literal(format!("⟦{name}⟧"))
        }
    }
    pub fn reference(name: &str) -> Self {
        Self {
            reference: true,
            ..Self::unknown(name)
        }
    }
    pub fn known(&self) -> bool {
        !self.symbolic
    }
    pub fn remote(&self) -> bool {
        self.source.as_deref().is_some_and(detectors::remote)
    }
    fn bound(&mut self) {
        if self.text.len() > VALUE_LIMIT {
            self.text
                .truncate(self.text.floor_char_boundary(VALUE_LIMIT - 32));
            self.text.push_str("⟦truncated⟧");
            self.truncated = true;
            self.labels.join(&Labels::unknown());
            self.symbolic = true;
            self.digest = None;
        }
    }
    pub fn inherit(&mut self, other: &Self) {
        self.labels.join(&other.labels);
        self.trace.merge(other.trace);
        self.sensitive |= other.sensitive;
        self.from_write |= other.from_write;
        self.substituted |= other.substituted;
        self.recovery_depth = self.recovery_depth.max(other.recovery_depth);
        if let Some(limit) = other.expansion_limit {
            self.expansion_limit = Some(self.expansion_limit.unwrap_or(limit).min(limit));
        }
        self.possible |= other.possible;
        self.truncated |= other.truncated;
        if self.source.is_none() || (!self.remote() && other.remote()) {
            self.source.clone_from(&other.source);
        }
    }
    pub fn append(&mut self, mut other: Self, graph: &mut Provenance) {
        graph.observe(&mut other);
        if self.text.is_empty() {
            other.labels.join(&self.labels);
            *self = other;
        } else if other.text.is_empty() {
            self.labels.join(&other.labels);
        } else {
            graph.observe(self);
            // Count splits inside a name, not a path separator or a list of flags.
            let joins = if other.text.contains('/') || self.text.ends_with('/') {
                other.trace.joins
            } else if !self.text.contains(char::is_whitespace)
                && self.text.ends_with(|c: char| c.is_ascii_alphanumeric())
                && other.text.starts_with(|c: char| c.is_ascii_alphanumeric())
            {
                self.trace
                    .joins
                    .saturating_add(other.trace.joins)
                    .saturating_add(1)
            } else {
                self.trace.joins.max(other.trace.joins)
            };
            self.inherit(&other);
            self.trace.joins = joins;
            self.symbolic |= other.symbolic;
            self.binary = None;
            self.file_input = None;
            self.text.push_str(&other.text);
            self.digest = None;
            let origin = self.origin;
            graph.transform(self, "concatenate", origin.into_iter().chain(other.origin));
        }
    }

    // Preserve each branch's origin, including an absent value. Identical
    // literals can still be folded when only the derivation differs.
    pub fn join(&mut self, other: Option<&Self>, name: &str, graph: &mut Provenance) {
        if Some(&*self) == other {
            return;
        }
        let origin = self.origin;
        if !other.is_some_and(|v| {
            v.text == self.text && v.symbolic == self.symbolic && v.binary == self.binary
        }) {
            self.binary = None;
            self.text = Self::unknown(name).text;
            self.symbolic = true;
        }
        if !other.is_some_and(|v| self.file_input == v.file_input) {
            self.file_input = None;
        }
        if !other.is_some_and(|v| self.digest == v.digest) {
            self.digest = None;
        }
        if other.is_none_or(|v| v.labels != self.labels) {
            self.labels.mark_possible();
        }
        if let Some(other) = other {
            self.inherit(other);
        } else {
            self.labels.join(&Labels::unknown());
        }
        self.possible = true;
        graph.transform(
            self,
            "branch",
            origin.into_iter().chain(other.and_then(|v| v.origin)),
        );
    }
}

// This table contains only simulated writes. A missing file never triggers
// a filesystem read. Relative paths have already been scoped by the caller.
#[derive(Default, Clone)]
pub struct Files(BTreeMap<String, Value>);

impl Files {
    pub fn get(&self, path: &str) -> Option<&Value> {
        self.0.get(path)
    }
    pub fn remove(&mut self, path: &str) {
        self.0.remove(path);
    }
    pub fn restore(&mut self, path: &str, value: Option<Value>) {
        if path == "/dev/null" {
            return;
        }
        if let Some(value) = value {
            self.0.insert(path.to_owned(), value);
        } else {
            self.remove(path);
        }
    }
    pub fn join(&mut self, other: &Self, graph: &mut Provenance) {
        for (path, value) in &mut self.0 {
            value.join(other.get(path), "file", graph);
        }
        for (path, value) in &other.0 {
            self.0.entry(path.clone()).or_insert_with(|| {
                let mut merged = Value::unknown("file");
                merged.join(Some(value), "file", graph);
                merged
            });
        }
    }
}

#[cfg(test)]
mod flow_tests {
    use super::*;

    fn private() -> Value {
        Value {
            labels: Labels::from_path("$HOME/.ssh/synthetic-key", None),
            ..Value::derived("file")
        }
    }

    #[test]
    fn transforms_keep_private_and_remote_labels_without_recording_payloads() {
        let mut graph = Provenance::default();
        let mut source = private();
        let mut remote = Value {
            labels: Labels::remote(),
            ..Value::derived("download")
        };
        graph.step(&mut source, "read_file");
        graph.step(&mut remote, "download");
        let mut combined = Value::literal("synthetic-private-data");
        graph.transform(
            &mut combined,
            "filter",
            source.origin.into_iter().chain(remote.origin),
        );
        graph.step(&mut combined, "substitution");
        graph.step(&mut combined, "assignment");
        assert!(combined.labels.has_secrets());
        assert!(combined.labels.is_remote());
        assert!(!combined.labels.is_unknown());
        assert_eq!(
            graph.records[combined.origin.unwrap()].labels,
            combined.labels
        );
        let wire = serde_json::to_string(&graph).unwrap();
        for hidden in ["labels", "synthetic-private-data", "synthetic-key"] {
            assert!(!wire.contains(hidden));
        }
    }

    #[test]
    fn appends_and_branch_merges_preserve_secrets_until_replacement() {
        let mut graph = Provenance::default();
        let mut files = Files::default();
        let mut secret = private();
        secret.text.clear();
        secret.append(Value::literal("public"), &mut graph);
        assert!(secret.labels.has_secrets());
        files.restore("stage", Some(secret));
        files.join(&Files::default(), &mut graph);
        let merged = files.get("stage").unwrap();
        assert!(merged.labels.has_secrets());
        assert!(merged.labels.is_unknown());
        let mut possible = Labels::unknown();
        possible.join(&private().labels);
        possible.mark_possible();
        assert_eq!(merged.labels, possible);
        files.restore("stage", Some(Value::literal("replacement")));
        assert_eq!(files.get("stage").unwrap().labels, Labels::default());
    }

    #[test]
    fn incomplete_graph_edges_do_not_erase_known_secrecy() {
        let mut graph = Provenance::default();
        let mut public = Value::literal("public");
        let mut secret = private();
        graph.observe(&mut public);
        graph.observe(&mut secret);
        let mut output = Value::derived("runtime");
        let inputs = std::iter::repeat_n(public.origin.unwrap(), INPUT_LIMIT)
            .chain(secret.origin)
            .chain([usize::MAX]);
        graph.transform(&mut output, "filter", inputs);
        assert!(graph.incomplete);
        assert_eq!(graph.records.last().unwrap().inputs.len(), INPUT_LIMIT);
        assert!(output.labels.has_secrets());
        assert!(output.labels.is_unknown());

        graph.records.resize(RECORD_LIMIT, graph.records[0].clone());
        let mut overflow = Value::derived("runtime");
        graph.transform(&mut overflow, "filter", secret.origin);
        assert!(overflow.origin.is_none());
        assert!(overflow.labels.has_secrets());
        assert!(overflow.labels.is_unknown());
    }
}
