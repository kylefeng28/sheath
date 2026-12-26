pub(crate) mod review;
pub(crate) use crate::analysis::report::escape::{redact_request, visible};
use crate::analysis::{Findings, detectors};
use crate::policy::{Cap, Origin, Stage};
use std::io::{self, IsTerminal, Write};

impl crate::analysis::Severity {
    pub fn color(self) -> &'static str {
        match self {
            Self::Low => "32",
            Self::Medium => "33",
            Self::High => "1;31",
            Self::Critical => "1;97;41",
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Style(pub(crate) bool);

impl Style {
    pub(crate) fn output(stdout: bool) -> Self {
        let terminal = if stdout {
            io::stdout().is_terminal()
        } else {
            io::stderr().is_terminal()
        };
        Self(terminal && std::env::var_os("NO_COLOR").is_none())
    }

    pub(crate) fn paint(self, code: &'static str, text: &str) -> String {
        if self.0 {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    }

    pub(crate) fn heading(self, text: &str) -> String {
        self.paint("1;36", text)
    }
}
pub(crate) fn stdout(report: &str) -> Result<(), String> {
    match writeln!(io::stdout().lock(), "{report}") {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(e.to_string()),
        _ => Ok(()),
    }
}

pub fn preview(stages: &[Stage], sandbox: Option<&str>) {
    let _ = render(
        &mut io::stderr().lock(),
        stages,
        sandbox,
        None,
        io::stderr().is_terminal(),
    );
}

pub fn source(text: &str) -> Findings {
    let mut findings = Findings::default();
    detectors::unicode::scan(text, &mut findings);
    findings
}

pub fn warnings(out: &mut dyn Write, findings: &Findings, color: bool) -> io::Result<()> {
    for finding in findings.iter() {
        let (start, end) = if color {
            (finding.severity.color(), "\x1b[0m")
        } else {
            ("", "")
        };
        if color {
            write!(out, "\x1b[{start}m")?;
        }
        writeln!(
            out,
            "  [{}] {} · {}{end}",
            finding.severity.label().to_uppercase(),
            finding.kind.label(),
            finding.evidence
        )?;
    }
    Ok(())
}

pub fn analysis(
    stages: &[Stage],
    text: &str,
    cli: bool,
    shell: &brush_core::Shell,
) -> io::Result<()> {
    if cli {
        render(
            &mut io::stdout().lock(),
            stages,
            None,
            Some((shell, text)),
            io::stdout().is_terminal(),
        )
    } else {
        render(
            &mut io::stderr().lock(),
            stages,
            None,
            Some((shell, text)),
            io::stderr().is_terminal(),
        )
    }
}

fn render(
    out: &mut dyn Write,
    stages: &[Stage],
    sandbox: Option<&str>,
    source_text: Option<(&brush_core::Shell, &str)>,
    terminal: bool,
) -> io::Result<()> {
    let color = terminal && std::env::var_os("NO_COLOR").is_none();
    let (cyan, reset) = if color {
        ("\x1b[1;36m", "\x1b[0m")
    } else {
        ("", "")
    };
    writeln!(
        out,
        "{cyan}── Permissions ─────────────────────────────────{reset}"
    )?;
    match sandbox {
        _ if source_text.is_some() => writeln!(out, "  Review only · no commands executed")?,
        Some(label) => writeln!(out, "  {cyan}sandbox{reset} · {label}")?,
        None if stages[0].origin != Origin::Builtin => {
            writeln!(out, "  {cyan}nono launcher{reset} · direct (unsandboxed)")?
        }
        None => writeln!(out, "  {cyan}shell builtins{reset} · no sandbox")?,
    }
    if let Some((shell, text)) = source_text {
        let mut bytes = Vec::new();
        permissions(&mut bytes, stages, color)?;
        // The permission renderer writes Rust strings only.
        let list = std::str::from_utf8(&bytes).map_err(io::Error::other)?;
        write!(
            out,
            "{}",
            review::render(
                &crate::analysis::review::build(shell, text, Some(stages)),
                Style(color),
                true,
                Some(list)
            )
        )?;
    } else {
        warnings(out, &crate::plan::findings(stages), color)?;
        permissions(out, stages, color)?;
    }
    writeln!(
        out,
        "{cyan}────────────────────────────────────────────────{reset}"
    )?;
    Ok(())
}

fn permissions(out: &mut dyn Write, stages: &[Stage], color: bool) -> io::Result<()> {
    let (cyan, green, yellow, reset) = if color {
        ("\x1b[1;36m", "\x1b[32m", "\x1b[33m", "\x1b[0m")
    } else {
        ("", "", "", "")
    };
    for (index, stage) in stages.iter().enumerate() {
        let redact = !stage.sensitive.is_empty();
        let origin = match stage.origin {
            Origin::Missing => "not found in PATH · inferred by name",
            Origin::Builtin => "builtin",
            Origin::System => "system",
            Origin::User => "user",
            Origin::UserAlias => "user · alias",
            Origin::Untrusted => "WARNING: untrusted executable",
        };
        let role = stage
            .role
            .as_ref()
            .map(|r| format!(" · {r}"))
            .unwrap_or_default();
        let style = if matches!(stage.origin, Origin::Untrusted | Origin::UserAlias) {
            yellow
        } else {
            cyan
        };
        write!(
            out,
            "  {style}{origin}{role}{reset}  {:?}",
            if redact {
                std::path::Path::new("[redacted]")
            } else {
                stage.executable.as_path()
            }
        )?;
        if redact {
            writeln!(
                out,
                "  sensitive environment: {:?} (values hidden)",
                stage.sensitive
            )?;
        } else if stage.access.iter().any(|a| a.cap == Cap::SetEnv) {
            let keys: Vec<_> = stage
                .args
                .iter()
                .map(|arg| arg.split('=').next().unwrap())
                .collect();
            writeln!(out, " {keys:?} (values hidden)")?;
        } else {
            if !stage.args.is_empty() {
                if stage.access.iter().any(|a| a.cap == Cap::Network)
                    && let std::borrow::Cow::Owned(safe) =
                        redact_request(&format!("{} {}", stage.name, stage.args.join(" ")))
                {
                    write!(out, " {safe:?}")?;
                } else {
                    write!(out, " {:?}", stage.args)?;
                }
            }
            writeln!(out)?;
        }
        if index > 0 {
            writeln!(out, "    stdin <- pipe {index}")?;
        }
        for a in &stage.access {
            let style = if a.cap.read_only() && !a.protected {
                green
            } else {
                yellow
            };
            let label = match a.cap {
                Cap::ReadFile if a.redirect => "read_file · stdin <- read",
                Cap::WriteFile if a.redirect => "write_file · stdout -> create or truncate",
                Cap::AppendFile if a.redirect => "append_file · stdout >>",
                Cap::ReadFile => "read_file",
                Cap::ReadDir => "read_dir",
                Cap::ReadMeta => "read_meta",
                Cap::ModifyMeta => "modify_meta",
                Cap::ConfigureService => "configure_service",
                Cap::WriteFile => "write_file",
                Cap::WriteSystemBin | Cap::WriteUserBin => a.cap.binary_label().unwrap(),
                Cap::AppendFile => "append_file",
                Cap::DeleteFile => "delete_file (destructive)",
                Cap::CreateDir => "create_dir",
                Cap::DeleteDir => "delete_dir (destructive)",
                Cap::Network => "network",
                Cap::RunCommand => "run_command (child permissions unknown)",
                Cap::RunScript => "run_script (script permissions unknown)",
                Cap::SetClock => "possible system clock change",
                Cap::Signal => "send process signal",
                Cap::SetEnv => "set_env",
                Cap::Unknown => "unable to determine permissions",
            };
            let qualifier = if a.certainty == crate::analysis::Certainty::Possible {
                "possible "
            } else {
                ""
            };
            write!(out, "    {style}{qualifier}{label}")?;
            if let Some(target) = &a.target
                && !redact
            {
                write!(out, " {target:?}")?;
            }
            if a.protected {
                write!(out, " [protected]")?;
            }
            writeln!(out, "{reset}")?;
        }
        if index + 1 < stages.len() {
            writeln!(out, "    stdout -> pipe {}", index + 1)?;
        }
    }
    let network = if stages
        .iter()
        .any(|s| s.access.iter().any(|a| a.cap == Cap::Network))
    {
        "requested"
    } else if stages.iter().any(|s| {
        matches!(s.origin, Origin::Untrusted | Origin::UserAlias)
            || s.access
                .iter()
                .any(|a| matches!(a.cap, Cap::RunCommand | Cap::RunScript | Cap::Unknown))
    }) {
        "unknown"
    } else {
        "none inferred"
    };
    writeln!(out, "  network: {network}")?;
    Ok(())
}
