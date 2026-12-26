//! Bounded, data-only value flow for both review modes. Text is presentation
//! data; graph edges and the symbolic bit carry meaning independently.
mod filter;
pub(crate) mod printf;
mod recovery;
use super::detectors;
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
        value: &Value,
        inputs: impl IntoIterator<Item = usize>,
    ) -> Option<usize> {
        if self.records.len() >= RECORD_LIMIT {
            self.incomplete = true;
            return None;
        }
        let mut inputs: Vec<_> = inputs.into_iter().take(INPUT_LIMIT + 1).collect();
        if inputs.len() > INPUT_LIMIT {
            self.incomplete = true;
            inputs.truncate(INPUT_LIMIT);
        }
        let id = self.records.len();
        let possible = value.possible || inputs.iter().any(|&i| self.records[i].possible);
        self.records.push(Record {
            id,
            operation,
            inputs,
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
    pub digest: Option<(super::Algorithm, String)>,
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
            ..Self::unknown("binary output")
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
            self.symbolic = true;
            self.digest = None;
        }
    }
    pub fn inherit(&mut self, other: &Self) {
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
            *self = other;
        } else if !other.text.is_empty() {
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
        if let Some(other) = other {
            self.inherit(other);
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
pub struct Files {
    entries: BTreeMap<String, Value>,
    // Mount provenance ID -> optional explicit mount point and image origin.
    pub(crate) mounts: BTreeMap<usize, (Option<String>, Value)>,
}

impl Files {
    pub fn get(&self, path: &str) -> Option<&Value> {
        self.entries.get(path)
    }
    pub fn remove(&mut self, path: &str) {
        self.entries.remove(path);
    }
    pub fn restore(&mut self, path: &str, value: Option<Value>) {
        if path == "/dev/null" {
            return;
        }
        if let Some(value) = value {
            self.entries.insert(path.to_owned(), value);
        } else {
            self.remove(path);
        }
    }
    pub fn join(&mut self, other: &Self, graph: &mut Provenance) {
        for (id, (mount, image)) in &other.mounts {
            self.mounts
                .entry(*id)
                .or_insert_with(|| (mount.clone(), image.clone()));
        }
        for (path, value) in &mut self.entries {
            value.join(other.get(path), "file", graph);
        }
        for (path, value) in &other.entries {
            self.entries.entry(path.clone()).or_insert_with(|| {
                let mut merged = Value::unknown("file");
                merged.join(Some(value), "file", graph);
                merged
            });
        }
    }
}
