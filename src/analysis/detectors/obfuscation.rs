// Track how a value was built independently of its display text. Only use
// these signals for code or command positions, never to authorize execution.
#[derive(Default, Clone, Copy, PartialEq)]
pub struct Trace {
    layers: u8,
    pub joins: u8,
    pub numeric: bool,
    pub decoded: bool,
}

impl Trace {
    pub fn merge(&mut self, other: Self) {
        self.layers = self.layers.max(other.layers);
        self.joins = self.joins.max(other.joins);
        self.numeric |= other.numeric;
        self.decoded |= other.decoded;
    }

    pub fn assigned(&mut self) {
        self.layers = self.layers.saturating_add(1);
    }

    fn concealed(self, text: &str) -> bool {
        // Directory variables often have long chains of their own. Counting
        // those as executable aliases would flag ordinary installation paths.
        let path = text
            .split_whitespace()
            .next()
            .is_some_and(|s| s.contains('/'));
        self.numeric || self.decoded || self.joins >= 2 || (!path && self.layers >= 3)
    }
}

use super::{Finding, FindingKind, Severity};

pub fn execution(tool: (&str, Trace), code: Option<(&str, Trace)>) -> Option<Finding> {
    if tool.0.is_empty() || !(tool.1.concealed(tool.0) || code.is_some_and(|(s, t)| t.concealed(s)))
    {
        return None;
    }
    Some(Finding::new(
        FindingKind::ObfuscatedCommand,
        Severity::Critical,
        "DANGER: the script constructs command names from obfuscated or assembled inputs.",
    ))
}
