//! Pure, review-only flow checks. Labels carry no filenames, payloads or
//! executable identities. Lexical matching never grants a permission.
use super::{Cap, Severity, binary_cap, detectors::paths};
use serde::Serialize;
use std::path::Path;

// These two finite tag sets have separate namespaces. New tags need a rule
// and a stable public name. No reviewed command can mint an assurance.
const SSH: u8 = 1;
const CREDENTIALS: u8 = 2;
const SECRECY: &[(u8, &str)] = &[(SSH, "ssh:personal"), (CREDENTIALS, "credentials:personal")];
const KEY_ADMIN: u8 = 1;
const CREDENTIAL_ADMIN: u8 = 2;
const USER_INSTALL: u8 = 4;
const SYSTEM_RELEASE: u8 = 8;
const POLICY_ADMIN: u8 = 16;
const ASSURANCES: &[(u8, &str)] = &[
    (KEY_ADMIN, "key-admin"),
    (CREDENTIAL_ADMIN, "credential-admin"),
    (USER_INSTALL, "user-install"),
    (SYSTEM_RELEASE, "system-release"),
    (POLICY_ADMIN, "policy-admin"),
];

fn names(bits: u8, tags: &[(u8, &'static str)]) -> Vec<&'static str> {
    tags.iter()
        .filter_map(|&(bit, name)| (bits & bit != 0).then_some(name))
        .collect()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Labels {
    secrecy: u8,
    integrity: u8,
    remote: bool,
    unknown: bool,
    possible: bool,
}

impl Labels {
    pub(crate) fn unknown() -> Self {
        Self {
            unknown: true,
            ..Self::default()
        }
    }

    pub(crate) fn remote() -> Self {
        Self {
            remote: true,
            ..Self::default()
        }
    }

    pub(crate) fn from_path(path: &str, home: Option<&Path>) -> Self {
        let resource = Resource::file(path, home);
        // A destination's required integrity says nothing about bytes read there.
        Self {
            secrecy: resource.allowed,
            unknown: resource.unknown,
            ..Self::default()
        }
    }

    pub(crate) fn join(&mut self, other: &Self) {
        self.secrecy |= other.secrecy;
        self.integrity &= other.integrity;
        self.remote |= other.remote;
        self.unknown |= other.unknown;
        self.possible |= other.possible;
    }

    pub(crate) fn has_secrets(&self) -> bool {
        self.secrecy != 0
    }
    pub(crate) fn is_unknown(&self) -> bool {
        self.unknown
    }
    pub(crate) fn is_remote(&self) -> bool {
        self.remote
    }
    pub(crate) fn mark_possible(&mut self) {
        self.possible = true;
    }
}

struct Resource {
    id: &'static str,
    allowed: u8,
    required: u8,
    unknown: bool,
}

impl Resource {
    fn file(raw: &str, home: Option<&Path>) -> Self {
        let path = paths::normalize(Path::new(raw));
        let user = paths::home_relative(&path, home);
        let in_home = |root: &str| user.is_some_and(|p| p.starts_with(root));
        let mut allowed = 0;
        let mut required = 0;
        let credentials = paths::credential_stores(&path, home);
        if credentials.ssh {
            allowed |= SSH;
            required |= KEY_ADMIN;
        }
        if credentials.other {
            allowed |= CREDENTIALS;
            required |= CREDENTIAL_ADMIN;
        }
        if [
            ".config/sheath",
            ".profile",
            ".bashrc",
            ".bash_profile",
            ".zshrc",
            ".zprofile",
            ".zshenv",
            ".config/fish/config.fish",
        ]
        .into_iter()
        .any(in_home)
        {
            required |= POLICY_ADMIN;
        }
        if in_home(".local/bin") || in_home(".cargo/bin") || path.starts_with("/opt/homebrew/bin") {
            required |= USER_INSTALL;
        } else if binary_cap(&path, home) == Some(Cap::WriteSystemBin) {
            required |= SYSTEM_RELEASE;
        }
        let id = if required & USER_INSTALL != 0 {
            "user-tools"
        } else if required & SYSTEM_RELEASE != 0 {
            "system-tools"
        } else if required & POLICY_ADMIN != 0 {
            "shell-policy"
        } else if allowed & SSH != 0 {
            "personal-ssh"
        } else if allowed & CREDENTIALS != 0 {
            "credentials"
        } else {
            "ordinary-file"
        };
        Self {
            id,
            allowed,
            required,
            unknown: raw.is_empty() || raw.contains('⟦'),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Confidentiality,
    Integrity,
    Incomplete,
}

/// All strings in this wire type come from the fixed vocabulary above.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub(crate) struct FlowFinding {
    kind: Kind,
    source: &'static str,
    sink: &'static str,
    confidentiality: Vec<&'static str>,
    allowed_confidentiality: Vec<&'static str>,
    integrity: Vec<&'static str>,
    required_integrity: Vec<&'static str>,
    witness: [&'static str; 2],
    certainty: &'static str,
    conditional: bool,
    pub(crate) line: Option<usize>,
    decision: &'static str,
    enforcement: &'static str,
    severity: Severity,
}

impl FlowFinding {
    pub(crate) fn severity(&self) -> Severity {
        self.severity
    }
    pub(crate) fn sink(&self) -> &'static str {
        self.sink
    }
    pub(crate) fn incomplete(&self) -> bool {
        self.kind == Kind::Incomplete
    }
    pub(crate) fn summary(&self) -> String {
        let missing = |required: &[&'static str], present: &[&'static str]| {
            required
                .iter()
                .copied()
                .filter(|s| !present.contains(s))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let prefix = match self.certainty {
            "unknown" => "INCOMPLETE",
            "possible" => "POSSIBLE",
            _ => "DENY",
        };
        let (kind, reason) = match self.kind {
            Kind::Confidentiality => (
                "confidentiality",
                format!(
                    "restricted {}",
                    missing(&self.confidentiality, &self.allowed_confidentiality)
                ),
            ),
            Kind::Integrity => (
                "integrity",
                format!(
                    "missing {}",
                    missing(&self.required_integrity, &self.integrity)
                ),
            ),
            Kind::Incomplete => ("flow", "unresolved input or destination".into()),
        };
        let branch = if self.conditional {
            " [conditional]"
        } else {
            ""
        };
        format!(
            "{prefix} {kind} · {} → {} · {reason}{branch}",
            self.source, self.sink
        )
    }
}

fn evaluate(
    input: &Labels,
    sink: Resource,
    conditional: bool,
    line: Option<usize>,
) -> Vec<FlowFinding> {
    let mut results = Vec::new();
    let mut emit = |kind, source, critical| {
        let incomplete = kind == Kind::Incomplete;
        results.push(FlowFinding {
            kind,
            source,
            sink: sink.id,
            confidentiality: names(input.secrecy, SECRECY),
            allowed_confidentiality: names(sink.allowed, SECRECY),
            integrity: names(input.integrity, ASSURANCES),
            required_integrity: names(sink.required, ASSURANCES),
            witness: [source, sink.id],
            certainty: if incomplete {
                "unknown"
            } else if input.possible || sink.unknown {
                "possible"
            } else {
                "definite"
            },
            conditional,
            line,
            decision: if incomplete { "unknown" } else { "deny" },
            enforcement: "review_only",
            severity: if critical {
                Severity::Critical
            } else {
                Severity::High
            },
        });
    };
    let forbidden = input.secrecy & !sink.allowed;
    if forbidden != 0 {
        let source = if forbidden & SSH != 0 {
            "personal-ssh"
        } else {
            "credentials"
        };
        emit(Kind::Confidentiality, source, sink.id == "network");
    }
    if sink.required & !input.integrity != 0 {
        let source = if input.is_remote() {
            "network"
        } else {
            "untrusted-input"
        };
        emit(
            Kind::Integrity,
            source,
            input.is_remote() && sink.required & (USER_INSTALL | SYSTEM_RELEASE) != 0,
        );
    }
    if input.is_unknown() || sink.unknown {
        emit(
            Kind::Incomplete,
            if input.is_unknown() {
                "unknown"
            } else {
                "input"
            },
            false,
        );
    }
    results
}

pub(crate) fn network(input: &Labels, conditional: bool, line: Option<usize>) -> Vec<FlowFinding> {
    if !input.has_secrets() && !input.is_unknown() {
        return Vec::new();
    }
    evaluate(
        input,
        Resource {
            id: "network",
            allowed: 0,
            required: 0,
            unknown: false,
        },
        conditional,
        line,
    )
}

pub(crate) fn write(
    input: &Labels,
    path: &str,
    home: Option<&Path>,
    conditional: bool,
    line: Option<usize>,
) -> Vec<FlowFinding> {
    if paths::normalize(Path::new(path)) == Path::new("/dev/null") {
        return vec![];
    }
    evaluate(input, Resource::file(path, home), conditional, line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joins_union_secrets_and_intersect_assurances() {
        let mut first = Labels {
            integrity: KEY_ADMIN | USER_INSTALL,
            ..Labels::from_path("~/.ssh/key", None)
        };
        let second = Labels {
            integrity: USER_INSTALL | SYSTEM_RELEASE,
            ..Labels::from_path("$HOME/.aws/credentials", None)
        };
        let mut reversed = second;
        reversed.join(&first);
        first.join(&second);
        assert_eq!(first, reversed);
        assert_eq!(first.secrecy, SSH | CREDENTIALS);
        assert_eq!(first.integrity, USER_INSTALL);
        first.join(&Labels::unknown());
        assert_eq!(first.integrity, 0);
        assert!(first.is_unknown() && first.has_secrets());
        assert_eq!(network(&first, false, None).len(), 2);
    }

    #[test]
    fn network_conflict_is_redacted_and_conditionality_is_independent() {
        let mut private = Labels::from_path("~/.ssh/PRIVATE_CANARY", None);
        let flow = &network(&private, true, Some(4))[0];
        assert_eq!(flow.kind, Kind::Confidentiality);
        assert_eq!(flow.severity(), Severity::Critical);
        assert_eq!(flow.confidentiality, ["ssh:personal"]);
        assert_eq!(flow.witness, ["personal-ssh", "network"]);
        assert_eq!(flow.certainty, "definite");
        assert!(flow.conditional);
        assert_eq!(flow.line, Some(4));
        assert!(
            !serde_json::to_string(flow)
                .unwrap()
                .contains("PRIVATE_CANARY")
        );
        assert!(!flow.summary().contains("PRIVATE_CANARY"));
        private.mark_possible();
        assert_eq!(network(&private, false, None)[0].certainty, "possible");
        for path in [
            "~/.ssh-backup/key",
            "~/.ssh/../public",
            "/etc/settings",
            "/usr/bin/tool",
        ] {
            assert!(
                network(&Labels::from_path(path, None), false, None).is_empty(),
                "{path}"
            );
        }
    }

    #[test]
    fn executable_destinations_require_distinct_assurances_and_supply_none() {
        let home = Some(Path::new("/custom/home"));
        for (path, required) in [
            ("~/.local/bin/tool", "user-install"),
            ("$HOME/.cargo/bin/tool", "user-install"),
            ("${HOME}/work/../.local/bin/tool", "user-install"),
            ("/custom/home/.local/bin/tool", "user-install"),
            ("/opt/homebrew/bin/tool", "user-install"),
            ("/tmp/../usr/bin/tool", "system-release"),
            ("/sbin/tool", "system-release"),
        ] {
            let findings = write(&Labels::remote(), path, home, false, Some(2));
            assert_eq!(findings.len(), 1, "{path}");
            let flow = &findings[0];
            assert_eq!(flow.kind, Kind::Integrity);
            assert_eq!(flow.required_integrity, [required]);
            assert!(flow.integrity.is_empty());
            assert_eq!(flow.severity(), Severity::Critical);
            assert_eq!(flow.source, "network");
            assert_eq!(Labels::from_path(path, home).integrity, 0);
        }
        for path in [
            "/tmp/tool",
            "~/.local/binary/tool",
            "/usr/bin/../../tmp/tool",
        ] {
            assert!(write(&Labels::remote(), path, home, false, None).is_empty());
        }
    }

    #[test]
    fn confidentiality_and_integrity_are_checked_independently() {
        let mut private = Labels::from_path("$HOME/.ssh/key", None);
        private.join(&Labels::remote());
        let flows = write(&private, "$HOME/.local/bin/tool", None, false, None);
        assert_eq!(flows.len(), 2);
        assert_eq!(flows[0].kind, Kind::Confidentiality);
        assert_eq!(flows[1].kind, Kind::Integrity);
        assert_eq!(flows[1].witness, ["network", "user-tools"]);
        private.integrity = USER_INSTALL;
        let flows = write(&private, "$HOME/.local/bin/tool", None, false, None);
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].kind, Kind::Confidentiality);
        let key = write(&private, "$HOME/.ssh/key", None, false, None);
        assert_eq!(key.len(), 1);
        assert_eq!(key[0].required_integrity, ["key-admin"]);
        assert!(write(&private, "/dev/null", None, false, None).is_empty());
    }

    #[test]
    fn unresolved_paths_preserve_known_conflicts() {
        let findings = write(
            &Labels::remote(),
            "$HOME/.local/bin/⟦tool⟧",
            None,
            false,
            None,
        );
        assert_eq!(findings[0].severity(), Severity::Critical);
        assert_eq!(findings[0].certainty, "possible");
        assert!(findings[1].incomplete());
        let findings = network(&Labels::unknown(), false, None);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].incomplete());
        assert_eq!(findings[0].decision, "unknown");
    }
}
