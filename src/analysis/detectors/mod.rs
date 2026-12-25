//! Pure detectors consume facts from either evaluator. No IO or policy decisions.
mod obfuscation;
pub mod paths;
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

pub fn shell_wrapper(s: &str) -> bool {
    matches!(
        basename(s),
        "sudo"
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

// The child results already contain normalized effects and option handling.
// Keep wrapper traversal bounded by the classifier's existing recursion limit.
pub(super) fn commands(result: &mut Analysis<'_>, tool: &str, args: &[&str]) {
    if let Some(finding) = paths::command(tool, args) {
        result.findings.add(finding);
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
        commands(&mut child.result, child.tool, child.args);
        result.findings.merge(&child.result.findings);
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
        findings.add(download_execution());
    }
}

pub fn download_execution() -> Finding {
    Finding::new(
        FindingKind::DownloadExecution,
        Severity::Critical,
        "downloaded content reaches an execution step",
    )
}

// Return the argument interpreted as shell code or an executable, if any.
pub fn code_index(name: &str, args: &[impl AsRef<str>]) -> Option<usize> {
    match basename(name) {
        "eval" | "exec" | "source" | "." | "trap" => Some(0),
        shell if is_shell(shell) => {
            for (i, arg) in args.iter().enumerate() {
                let flag = arg.as_ref();
                if flag == "--" {
                    return Some(i + 1);
                }
                if !flag.starts_with('-') {
                    return Some(i);
                }
                if flag.contains('c') {
                    return Some(i + 1);
                }
            }
            None
        }
        _ => None,
    }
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
