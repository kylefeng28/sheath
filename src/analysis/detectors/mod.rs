//! Pure detectors consume facts from either evaluator. No IO or policy decisions.
mod execution;
pub(crate) use execution::{ExecutionObservation, ExecutionOrigin};
mod obfuscation;
pub mod paths;
pub mod transfer;
pub mod unicode;
use super::{Analysis, Cap, Finding, FindingKind, Findings, Op, PackageScope, Severity};
pub use obfuscation::{Trace, execution};

fn basename(s: &str) -> &str {
    s.rsplit('/').next().unwrap_or(s)
}

pub fn is_shell(s: &str) -> bool {
    matches!(
        basename(s),
        "sh" | "bash" | "dash" | "ash" | "zsh" | "ksh" | "fish"
    )
}

fn shell_wrapper(s: &str) -> bool {
    matches!(
        basename(s),
        "sudo"
            | "setpriv"
            | "doas"
            | "env"
            | "command"
            | "nice"
            | "nohup"
            | "xargs"
            | "busybox"
            | "time"
            | "exec"
    )
}

// Used when the wrapper cannot be decoded, and as a conservative backstop
// before execution even when a shell-looking argument could be data.
pub fn possible_shell(tool: &str, args: &[impl AsRef<str>]) -> bool {
    is_shell(tool) || shell_wrapper(tool) && args.iter().any(|arg| is_shell(arg.as_ref()))
}

// Decoded wrapper children take precedence over argument spelling. A shell
// name used as data (for example, env echo sh) is not a shell invocation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PipeFacts {
    pub shell: bool,
    pub download: bool,
    pub passthrough: bool,
    pub single_file: bool,
}

// The child results already contain normalized effects and option handling.
// Keep wrapper traversal bounded by the classifier's existing recursion limit.
pub(super) fn commands(result: &mut Analysis<'_>, tool: &str, args: &[&str]) {
    result.pipe = PipeFacts {
        shell: if result.children.is_empty() {
            possible_shell(tool, args)
        } else {
            is_shell(tool)
        },
        download: matches!(result.op, Op::Download { output: None, url: Some(url), .. } if remote(url)),
        single_file: basename(tool) == "cat"
            && matches!(args, [file] | ["--", file] if *file != "-"),
        passthrough: basename(tool) == "cat" && matches!(args, [] | ["-"]),
    };
    if let Some(finding) = transfer::inspect(result, false, &transfer::sensitive, &|_| false) {
        result.findings.add(finding);
    }
    if let Op::Service(super::Service::Registration(reason)) = result.op {
        result.findings.add(Finding::new(
            FindingKind::Persistence,
            Severity::High,
            reason,
        ));
    }
    if let Op::Metadata(
        action @ (super::Metadata::Clear | super::Metadata::Delete(_) | super::Metadata::Set(_)),
    ) = result.op
    {
        result.findings.add(Finding::new(
            FindingKind::AttributeChange,
            Severity::High,
            action.label(),
        ));
    }
    if let Op::Package(scope) = result.op
        && scope != PackageScope::Query
    {
        result.findings.add(Finding::new(
            FindingKind::PackageChange,
            Severity::High,
            scope.label(),
        ));
    }
    for effect in &result.effects {
        if let super::Target::Path(path) = effect.target
            && std::path::Path::new(path).is_absolute()
        {
            result.findings.path(effect.cap, path.as_ref(), None);
        }
        if let Some(mut finding) = binary(effect.cap) {
            if effect.certainty == super::Certainty::Possible {
                finding.evidence.insert_str(0, "possibly ");
            }
            result.findings.add(finding);
        }
    }
    for child in &mut result.children {
        commands(&mut child.result, child.tool, &child.args);
        result.findings.merge(&child.result.findings);
        if matches!(result.op, Op::Wrapper(_) | Op::Execute) {
            result.pipe = child.result.pipe;
        }
    }
}

pub fn binary(cap: Cap) -> Option<Finding> {
    let reason = match cap {
        Cap::WriteSystemBin => "changes files in a system binary directory",
        Cap::WriteUserBin => "changes files in a user binary directory",
        _ => return None,
    };
    Some(Finding::new(
        FindingKind::BinaryChange,
        Severity::High,
        reason,
    ))
}

pub fn shell_pipe(findings: &mut Findings, downloaded: bool) {
    findings.add(Finding::new(
        FindingKind::ShellPipe,
        Severity::Critical,
        "DANGER · Text piped into a shell can execute arbitrary commands.",
    ));
    if downloaded {
        findings.add(download_execution(true));
    }
}

pub fn download_execution(interpreted: bool) -> Finding {
    if interpreted {
        Finding::new(
            FindingKind::DownloadExecution,
            Severity::Critical,
            "downloaded content reaches a command interpreter",
        )
    } else {
        Finding::new(
            FindingKind::DownloadExecution,
            Severity::High,
            "executes a downloaded file",
        )
    }
}

// Return the argument interpreted as shell code or an executable, if any.
pub fn code_input(name: &str, args: &[impl AsRef<str>]) -> (super::Script, Option<usize>) {
    super::program::input(basename(name), args)
}

impl Findings {
    pub fn path(&mut self, cap: Cap, path: &std::path::Path, home: Option<&std::path::Path>) {
        if let Some(finding) = paths::inspect(cap, path, home) {
            self.add(finding);
        }
        if cap.changes_path()
            && let Some(binary_cap) = super::binary_cap(path, home)
            && let Some(finding) = binary(binary_cap)
        {
            self.add(finding);
        }
    }
}

pub fn remote(source: &str) -> bool {
    source.starts_with("https://") || source.starts_with("http://")
}
