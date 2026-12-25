use crate::policy::{Cap, Origin, Stage};
use std::io::IsTerminal;

pub fn preview(stages: &[Stage], sandbox: Option<&str>) {
    let color = std::io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let (cyan, green, yellow, reset) = if color {
        ("\x1b[1;36m", "\x1b[32m", "\x1b[33m", "\x1b[0m")
    } else {
        ("", "", "", "")
    };
    eprintln!("{cyan}── Permissions ─────────────────────────────────{reset}");
    match sandbox {
        Some(label) => eprintln!("  {cyan}sandbox{reset} · {label}"),
        None if stages[0].origin != Origin::Builtin => {
            eprintln!("  {cyan}nono launcher{reset} · direct (unsandboxed)")
        }
        None => eprintln!("  {cyan}shell builtins{reset} · no sandbox"),
    }
    for (index, stage) in stages.iter().enumerate() {
        let redact = !stage.sensitive.is_empty();
        let origin = match stage.origin {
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
        eprint!("  {style}{origin}{role}{reset}  {:?}", stage.executable);
        if redact {
            eprintln!(
                "  sensitive environment: {:?} (values hidden)",
                stage.sensitive
            );
        } else if stage.access.iter().any(|a| a.cap == Cap::SetEnv) {
            let keys: Vec<_> = stage
                .args
                .iter()
                .map(|arg| arg.split('=').next().unwrap())
                .collect();
            eprintln!(" {keys:?} (values hidden)");
        } else {
            if !stage.args.is_empty() {
                eprint!(" {:?}", stage.args);
            }
            eprintln!();
        }
        if index > 0 {
            eprintln!("    stdin <- pipe {index}");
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
            eprint!("    {style}{label}");
            if let Some(target) = &a.target
                && !redact
            {
                eprint!(" {target:?}");
            }
            if a.protected {
                eprint!(" [protected]");
            }
            eprintln!("{reset}");
        }
        if index + 1 < stages.len() {
            eprintln!("    stdout -> pipe {}", index + 1);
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
    eprintln!("  network: {network}");
    eprintln!("{cyan}────────────────────────────────────────────────{reset}");
}
