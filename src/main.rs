mod editor;
mod plan;
mod policy;

use brush_core::{ProfileLoadBehavior, RcLoadBehavior, Shell};
use policy::{Access, Stage};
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
    let mut network = "none inferred";
    for (index, stage) in stages.iter().enumerate() {
        eprintln!(
            "  {cyan}exec{reset} {:?} {:?}",
            stage.executable, stage.args
        );
        if index > 0 {
            eprintln!("    stdin <- pipe {index}");
        }
        if let Some(path) = &stage.input {
            eprintln!("    stdin <- read {path:?}");
        }
        for access in &stage.access {
            match access {
                Access::Read(path) => eprintln!("    {green}read {path:?}{reset}"),
                Access::Write(path) => eprintln!("    {yellow}write {path:?}{reset}"),
                Access::Network(host) => {
                    network = "requested";
                    eprintln!("    network {host:?}");
                }
                Access::Unknown => {
                    if network != "requested" {
                        network = "unknown";
                    }
                    eprintln!(
                        "    error: unable to determine permissions for this command or its options"
                    );
                }
            }
        }
        if let Some(path) = &stage.output {
            eprintln!("    {yellow}stdout -> create or truncate {path:?}{reset}");
        }
        if index + 1 < stages.len() {
            eprintln!("    stdout -> pipe {}", index + 1);
        }
    }
    eprintln!("  network: {network}");
    eprintln!("{cyan}────────────────────────────────────────────────{reset}");
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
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
        let stages = match plan::inspect(&mut shell, &mut program).await {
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
