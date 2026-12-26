//! Additional risk reasons survive terminal truncation. Only fixed descriptions
//! belong on the wire. Even escaped excerpts can contain private script data.
use super::Severity;
use serde::Serialize;

#[derive(Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Action,
    DecodedEscapes,
    ObfuscatedCommand,
    Warning,
    Incomplete,
}

#[derive(PartialEq, Serialize)]
pub struct Reason {
    pub kind: Kind,
    pub severity: Severity,
    pub reason: &'static str,
}

#[derive(Default, Serialize)]
#[serde(transparent)]
pub struct Evidence {
    pub reasons: Vec<Reason>,
    #[serde(skip)]
    pub excerpts: Excerpts,
}

impl Evidence {
    pub fn record(&mut self, kind: Kind, severity: Severity, reason: &'static str) {
        // The vocabulary is bounded by the static action and warning labels.
        let item = Reason {
            kind,
            severity,
            reason,
        };
        if !self.reasons.contains(&item) {
            self.reasons.push(item);
        }
    }
}

#[derive(Default)]
pub struct Excerpts {
    pub escapes: Vec<(String, String, bool)>,
    pub messages: Vec<String>,
    pub actions: Vec<Action>,
    pub warnings: Vec<String>,
}

#[derive(PartialEq)]
pub struct Step {
    pub risk: Severity,
    pub label: &'static str,
    pub text: String,
    pub conditional: bool,
    pub details: Vec<String>,
}

pub enum Action {
    Step(Step, usize),
    Obfuscated {
        original: String,
        stages: Vec<(String, bool)>,
    },
}
