use crate::policy::{Cap, Origin, Stage};
use std::io::{self, IsTerminal, Write};

pub fn preview(stages: &[Stage], sandbox: Option<&str>) {
    let _ = render(
        &mut io::stderr().lock(),
        stages,
        sandbox,
        false,
        io::stderr().is_terminal(),
    );
}

pub fn analysis(stages: &[Stage], cli: bool) -> io::Result<()> {
    if cli {
        render(
            &mut io::stdout().lock(),
            stages,
            None,
            true,
            io::stdout().is_terminal(),
        )
    } else {
        render(
            &mut io::stderr().lock(),
            stages,
            None,
            true,
            io::stderr().is_terminal(),
        )
    }
}

fn render(
    out: &mut dyn Write,
    stages: &[Stage],
    sandbox: Option<&str>,
    analysis: bool,
    terminal: bool,
) -> io::Result<()> {
    let color = terminal && std::env::var_os("NO_COLOR").is_none();
    let (cyan, green, yellow, reset) = if color {
        ("\x1b[1;36m", "\x1b[32m", "\x1b[33m", "\x1b[0m")
    } else {
        ("", "", "", "")
    };
    writeln!(
        out,
        "{cyan}── Permissions ─────────────────────────────────{reset}"
    )?;
    match sandbox {
        _ if analysis => writeln!(out, "  Review only · no commands executed")?,
        Some(label) => writeln!(out, "  {cyan}sandbox{reset} · {label}")?,
        None if stages[0].origin != Origin::Builtin => {
            writeln!(out, "  {cyan}nono launcher{reset} · direct (unsandboxed)")?
        }
        None => writeln!(out, "  {cyan}shell builtins{reset} · no sandbox")?,
    }
    if analysis && stages.iter().skip(1).any(crate::unpipe::shell_sink) {
        writeln!(
            out,
            "  {yellow}DANGER · Text piped into a shell can execute arbitrary commands.{reset}"
        )?;
    }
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
            stage.executable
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
                write!(out, " {:?}", stage.args)?;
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
            let qualifier = if a.possible { "possible " } else { "" };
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
    writeln!(
        out,
        "{cyan}────────────────────────────────────────────────{reset}"
    )?;
    Ok(())
}
