mod editor;
mod plan;
mod policy;

use brush_core::{ProfileLoadBehavior, RcLoadBehavior, Shell};
use policy::{Cap, Origin, Policy, Stage};
use rustyline::error::ReadlineError;
use std::io::IsTerminal;

fn preview(stages: &[Stage]) {
    let color = std::io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let (cyan, green, yellow, reset) = if color {
        ("\x1b[1;36m", "\x1b[32m", "\x1b[33m", "\x1b[0m")
    } else {
        ("", "", "", "")
    };
    eprintln!("{cyan}── Permissions ─────────────────────────────────{reset}");
    for (index, stage) in stages.iter().enumerate() {
        let redact = !stage.sensitive.is_empty();
        let origin = match stage.origin {
            Origin::Builtin => "builtin",
            Origin::System => "system",
            Origin::User => "user",
            Origin::Untrusted => "WARNING: untrusted executable",
        };
        let role = stage
            .role
            .as_ref()
            .map(|r| format!(" · {r}"))
            .unwrap_or_default();
        let style = if stage.origin == Origin::Untrusted {
            yellow
        } else {
            cyan
        };
        eprint!("  {style}{origin}{role}{reset}");
        if redact {
            eprintln!(
                "  sensitive environment: {:?} (values hidden)",
                stage.sensitive
            );
        } else {
            eprint!("  {:?}", stage.executable);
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
        s.origin == Origin::Untrusted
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

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let policy = Policy::load()?;
    let mut shell = Shell::builder()
        .disable_pathname_expansion(true)
        .profile(ProfileLoadBehavior::Skip)
        .rc(RcLoadBehavior::Skip)
        .build()
        .await?;
    eprintln!("sheath: permission previews only. Commands run without a sandbox.");
    let mut editor = editor::new()?;
    let mut status: u8 = 0;
    loop {
        let line = match editor.readline(&format!("sheath[{status}]> ")) {
            Ok(line) => line,
            Err(ReadlineError::Interrupted) => {
                status = 130;
                continue;
            }
            Err(ReadlineError::Eof) => break,
            Err(error) => return Err(error.into()),
        };
        match line.trim() {
            "" => continue,
            "exit" => break,
            _ => {}
        }
        editor.add_history_entry(line.as_str())?;
        let mut program = match shell.parse_string(line) {
            Ok(program) => program,
            Err(error) => {
                status = 2;
                eprintln!("sheath: {error}");
                continue;
            }
        };
        let stages = match plan::inspect(&policy, &mut shell, &mut program).await {
            Ok(stages) if stages.is_empty() => continue,
            Ok(stages) => stages,
            Err(error) => {
                status = 2;
                eprintln!("sheath: {error}");
                continue;
            }
        };
        preview(&stages);
        if stages.iter().any(Stage::needs_confirmation) {
            const CONFIRM: &str = "Run anyway? [y/N] ";
            // Rustyline suppresses prompts when stdin is piped.
            if !std::io::stdin().is_terminal() {
                eprint!("{CONFIRM}");
            }
            let answer = match editor.readline(CONFIRM) {
                Ok(answer) => answer,
                Err(ReadlineError::Interrupted) => {
                    status = 130;
                    continue;
                }
                Err(ReadlineError::Eof) => break,
                Err(error) => return Err(error.into()),
            };
            if !answer.trim().eq_ignore_ascii_case("y") {
                status = 130;
                eprintln!("sheath: cancelled");
                continue;
            }
        }

        // Execute the same AST only after every stage has passed review.
        let params = shell.default_exec_params();
        status = match shell.run_program(program, &params).await {
            Ok(result) => result.exit_code.into(),
            Err(error) => {
                eprintln!("sheath: {error}");
                1
            }
        };
    }
    Ok(())
}
