//! Security observations never grant permissions. Evidence is a fixed reason
//! or a generated location, never an expanded argv or an environment value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Default, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    #[default]
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    SensitivePath,
    SensitiveUpload,
    Persistence,
    HiddenCharacter,
    ObfuscatedCommand,
    ShellPipe,
    WrittenExecution,
    RuntimeExecution,
    DownloadExecution,
    BinaryChange,
    PackageChange,
    AttributeChange,
}

impl FindingKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::SensitiveUpload => "sensitive upload",
            Self::SensitivePath => "sensitive path",
            Self::Persistence => "persistence",
            Self::HiddenCharacter => "hidden character",
            Self::ObfuscatedCommand => "obfuscated command",
            Self::WrittenExecution => "write then execute",
            Self::RuntimeExecution => "runtime code execution",
            Self::ShellPipe => "shell pipe",
            Self::DownloadExecution => "download execution",
            Self::BinaryChange => "binary change",
            Self::PackageChange => "package change",
            Self::AttributeChange => "extended attribute change",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Finding {
    pub kind: FindingKind,
    pub severity: Severity,
    pub evidence: String,
}

impl Finding {
    pub fn new(kind: FindingKind, severity: Severity, evidence: impl Into<String>) -> Self {
        Self {
            kind,
            severity,
            evidence: evidence.into(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Findings(Vec<Finding>);

impl Findings {
    pub fn add(&mut self, finding: Finding) {
        // Bound each category independently. A preamble full of Unicode
        // controls must never crowd out a later execution warning.
        if !self.0.contains(&finding)
            && self.0.iter().filter(|f| f.kind == finding.kind).count() < 30
        {
            self.0.push(finding);
        }
    }

    pub fn merge(&mut self, other: &Self) {
        for finding in &other.0 {
            self.add(finding.clone());
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = &Finding> {
        self.0.iter()
    }

    pub fn highest(&self) -> Option<Severity> {
        self.iter().map(|f| f.severity).max()
    }

    pub fn has(&self, kind: FindingKind) -> bool {
        self.iter().any(|f| f.kind == kind)
    }
}
