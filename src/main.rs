mod builtins;
mod editor;
mod plan;
mod policy;
mod preview;

use brush_core::{ProfileLoadBehavior, RcLoadBehavior, Shell};
use brush_parser::ast::{Command, CompoundCommand, CompoundList, Program};
use policy::{Policy, Stage};
use rustyline::error::ReadlineError;
use std::io::IsTerminal;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let policy = Policy::load()?;
    let mut builder = Shell::builder();
    for &name in builtins::NAMES {
        builder = builder.builtin(
            name,
            brush_core::builtins::Registration::of::<builtins::Local>(),
        );
    }
    let mut shell = builder
        .disable_pathname_expansion(true)
        .profile(ProfileLoadBehavior::Skip)
        .rc(RcLoadBehavior::Skip)
        .build()
        .await?;
    eprintln!("sheath: permission previews only. Commands run without a sandbox.");
    let mut editor = editor::new()?;
    let mut status: u8 = 0;
    loop {
        if let Some(helper) = editor.helper_mut() {
            helper.home = shell
                .env()
                .get_str("HOME", &shell)
                .map(|s| s.as_ref().into());
            helper.path = shell
                .env()
                .get_str("PATH", &shell)
                .unwrap_or_default()
                .into_owned();
        }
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
        let program = match shell.parse_string(line) {
            Ok(program) => program,
            Err(error) => {
                status = 2;
                eprintln!("sheath: {error}");
                continue;
            }
        };
        if program.complete_commands.is_empty() {
            continue;
        }
        status = match run(&policy, &mut shell, &mut editor, program).await {
            Ok(code) => code,
            Err((code, message)) => {
                eprintln!("sheath: {message}");
                code
            }
        };
        // Rustyline resolves relative filenames against the process directory.
        if std::env::current_dir().ok().as_deref() != Some(shell.working_dir()) {
            std::env::set_current_dir(shell.working_dir())?;
        }
    }
    Ok(())
}

// A declined condition aborts the whole statement. Only normal nonzero
// exit statuses select the next branch.
async fn run(
    policy: &Policy,
    shell: &mut Shell,
    editor: &mut editor::Editor,
    mut program: Program,
) -> Result<u8, (u8, String)> {
    let pipeline = plan::pipeline(&mut program).map_err(|e| (2, e))?;
    if let [Command::Compound(CompoundCommand::IfClause(branch), None)] = pipeline.seq.as_slice() {
        let sub = |list: &CompoundList| Program {
            complete_commands: vec![list.clone()],
        };
        eprintln!("  shell syntax · if");
        if Box::pin(run(policy, shell, editor, sub(&branch.condition))).await? == 0 {
            return Box::pin(run(policy, shell, editor, sub(&branch.then))).await;
        }
        for clause in branch.elses.iter().flatten() {
            if let Some(condition) = &clause.condition
                && Box::pin(run(policy, shell, editor, sub(condition))).await? != 0
            {
                continue;
            }
            return Box::pin(run(policy, shell, editor, sub(&clause.body))).await;
        }
        return Ok(0);
    }

    let stages = plan::inspect(policy, shell, pipeline)
        .await
        .map_err(|e| match e {
            plan::InspectError::Missing(message) => (127, message),
            plan::InspectError::Invalid(message) => (2, message),
        })?;
    preview::preview(&stages);
    if stages.iter().any(Stage::needs_confirmation) {
        const CONFIRM: &str = "Run anyway? [y/N] ";
        if !std::io::stdin().is_terminal() {
            eprint!("{CONFIRM}");
        }
        match editor.readline(CONFIRM) {
            Ok(answer) if answer.trim().eq_ignore_ascii_case("y") => {}
            Ok(_) | Err(ReadlineError::Interrupted | ReadlineError::Eof) => {
                return Err((130, "cancelled".into()));
            }
            Err(error) => return Err((1, error.to_string())),
        }
    }
    let params = shell.default_exec_params();
    let result = shell
        .run_program(program, &params)
        .await
        .map_err(|e| (1, e.to_string()))?;
    Ok(result.exit_code.into())
}
