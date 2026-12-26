//! Resolution is presentation data. Keep symbolic status and provenance intact
//! so that sampled text never becomes trusted code or rules out a branch.
use super::{Plan, Platform, flow};
use crate::analysis::value::{Provenance, Value};
use brush_core::Shell;
use reqwest::Url;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default, Clone)]
pub(crate) struct Inputs {
    pub manual: BTreeMap<String, String>,
    pub samples: BTreeMap<String, String>,
}

#[derive(Default)]
pub(super) struct Resolution {
    pub inputs: Inputs,
    candidates: BTreeSet<String>,
    captures: BTreeMap<usize, Capture>,
}

struct Capture {
    url: String,
    warning: Option<usize>,
    simple: bool,
}

impl Inputs {
    pub fn candidates(&self, shell: &Shell, source: &str, platform: &Platform) -> BTreeSet<String> {
        let mut plan = Plan {
            platform: platform.clone(),
            resolution: Some(Resolution::new(self.clone())),
            ..Default::default()
        };
        flow::analyze(shell, source, &mut plan);
        plan.resolution.unwrap().candidates
    }
}

impl Resolution {
    pub fn new(inputs: Inputs) -> Self {
        Self {
            inputs,
            ..Default::default()
        }
    }

    pub fn capture(&mut self, value: &Value, warning: Option<usize>) {
        if let (Some(id), Some(url)) = (value.origin, &value.source) {
            self.captures.insert(
                id,
                Capture {
                    url: url.clone(),
                    warning,
                    simple: false,
                },
            );
        }
    }

    pub fn eligible(&mut self, value: &Value) {
        if let Some(id) = value.origin
            && let Some(capture) = self.captures.get_mut(&id)
        {
            capture.simple = true;
        }
    }

    // A helper may choose between curl and wget when PATH is unknown. Only
    // join unmodified captures of the same URL with at least one eligible curl.
    fn assignment(&self, value: &Value, graph: &Provenance) -> Option<(Option<usize>, bool)> {
        let node = graph.records.get(value.origin?)?;
        if node.operation != "substitution" {
            return None;
        }
        let mut pending = node.inputs.clone();
        let mut warning = None;
        let mut simple = false;
        let mut transformed = false;
        let mut count = 0;
        while let Some(id) = pending.pop() {
            count += 1;
            if count > 64 {
                return None;
            }
            let node = graph.records.get(id)?;
            if node.operation == "branch" {
                pending.extend(&node.inputs);
            } else if matches!(node.operation, "pipe" | "filter") && node.inputs.len() == 1 {
                // Suggest the final variable offline, never fetch raw input
                // as a replacement for the output of a filter.
                transformed = true;
                pending.extend(&node.inputs);
            } else {
                let capture = self.captures.get(&id)?;
                if capture.url != *value.source.as_ref()? {
                    return None;
                }
                warning = warning.or(capture.warning);
                simple |= capture.simple;
            }
        }
        Some((warning, simple && !transformed))
    }
}

pub(crate) fn identifier(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

impl Plan {
    pub(super) fn override_value(&self, name: &str, value: &mut Value) {
        if value.symbolic
            && !value.sensitive
            && let Some(text) = self
                .resolution
                .as_ref()
                .and_then(|r| r.inputs.manual.get(name))
        {
            value.text.clone_from(text);
        }
    }

    pub(super) fn resolve_assignment(&mut self, name: &str, value: &mut Value) {
        self.override_value(name, value);
        let Some(state) = &mut self.resolution else {
            return;
        };
        if value.sensitive || !identifier(name) {
            return;
        }
        let Some((warning, simple)) = state.assignment(value, &self.provenance) else {
            return;
        };
        let Some(url) = value.source.as_deref() else {
            return;
        };
        let manual = state.inputs.manual.contains_key(name);
        let sample = state.inputs.samples.get(url).filter(|_| simple && !manual);
        if let Some(text) = sample {
            value.text.clone_from(text);
        } else if simple && !manual {
            state.candidates.insert(url.to_owned());
        }

        let Some(index) = warning else { return };
        let message = &mut self.evidence.excerpts.warnings[index];
        if manual {
            *message = format!("Using offline override for {name} (untrusted)");
        } else if sample.is_some() {
            *message = format!(
                "Live sample for {name}: {} -> {} (untrusted, may change)",
                super::excerpt(url),
                super::excerpt(&value.text)
            );
        } else if !message.contains("--resolve-value") {
            message.push_str(&format!("\n    Offline: --resolve-value '{name}=<value>'"));
            if simple && endpoint(url).is_ok() && !url.contains('\'') && super::excerpt(url) == url
            {
                message.push_str(&format!(
                    " · Trusted single-token endpoint only: --resolve-url '{url}'"
                ));
            }
        }
    }
}

pub(crate) fn endpoint(raw: &str) -> Result<Url, &'static str> {
    let invalid = "expected a canonical HTTPS URL without credentials, port, query or fragment";
    let url = Url::parse(raw).map_err(|_| invalid)?;
    let host = url.domain().ok_or(invalid)?;
    if raw.len() > 512
        || url.as_str() != raw
        || url.scheme() != "https"
        || url.port().is_some()
        || raw.contains(['@', '?', '#', '%'])
        || !host.contains('.')
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(invalid);
    }
    Ok(url)
}
