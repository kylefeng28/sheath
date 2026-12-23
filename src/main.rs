mod plan;
mod policy;

use brush_core::{ProfileLoadBehavior, RcLoadBehavior, Shell};
use policy::{Access, Stage};
use std::io::{self, Write};

fn prompt(message: &str) -> io::Result<Option<String>> {
    eprint!("{message}");
    io::stderr().flush()?;
    let mut line = String::new();
    match io::stdin().read_line(&mut line)? {
        0 => Ok(None),
        _ => Ok(Some(line)),
    }
}

fn preview(stages: &[Stage]) {
    let mut network = "none inferred";
    for (index, stage) in stages.iter().enumerate() {
        eprintln!("  exec {:?} {:?}", stage.executable, stage.args);
        if index > 0 {
            eprintln!("    stdin <- pipe {index}");
        }
        if let Some(path) = &stage.input {
            eprintln!("    stdin <- read {path:?}");
        }
        for access in &stage.access {
            match access {
                Access::Read(path) => eprintln!("    read {path:?}"),
                Access::Write(path) => eprintln!("    write {path:?}"),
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
            eprintln!("    stdout -> create or truncate {path:?}");
        }
        if index + 1 < stages.len() {
            eprintln!("    stdout -> pipe {}", index + 1);
        }
    }
    eprintln!("  network: {network}");
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut shell = Shell::builder()
        .profile(ProfileLoadBehavior::Skip)
        .rc(RcLoadBehavior::Skip)
        .build()
        .await?;
    eprintln!("sheath: permission previews only. Commands run without a sandbox.");
    while let Some(line) = prompt("sheath$ ")? {
        match line.trim() {
            "" => continue,
            "exit" => break,
            _ => {}
        }
        let program = match shell.parse_string(line) {
            Ok(program) => program,
            Err(error) => {
                eprintln!("sheath: {error}");
                continue;
            }
        };
        let stages = match plan::inspect(&shell, &program) {
            Ok(stages) if stages.is_empty() => continue,
            Ok(stages) => stages,
            Err(error) => {
                eprintln!("sheath: {error}");
                continue;
            }
        };
        preview(&stages);
        if stages.iter().any(Stage::needs_confirmation) {
            let Some(answer) = prompt("Run anyway? [y/N] ")? else {
                break;
            };
            if !answer.trim().eq_ignore_ascii_case("y") {
                eprintln!("sheath: cancelled");
                continue;
            }
        }

        // Execute the same AST only after every stage has passed review.
        let params = shell.default_exec_params();
        if let Err(error) = shell.run_program(program, &params).await {
            eprintln!("sheath: {error}");
        }
    }
    Ok(())
}
