use crate::{builtins, editor, plan, policy, preview, prompt, sandbox, selector, unpipe};
use brush_core::{ProfileLoadBehavior, RcLoadBehavior, Shell};
use brush_parser::ast::{Command, CompoundCommand, CompoundList, Program};
use policy::Policy;
use rustyline::error::ReadlineError;
use std::io::IsTerminal;

const ANALYZE_USAGE: &str = "analyze [--json] -- 'command'";

struct Analyze<'a> {
    text: &'a str,
    json: bool,
}

fn analyze_args(args: &[String]) -> Option<Analyze<'_>> {
    match args {
        [separator, text] if separator == "--" => Some(Analyze { text, json: false }),
        [format, separator, text] if format == "--json" && separator == "--" => {
            Some(Analyze { text, json: true })
        }
        _ => None,
    }
}

fn analyze_help() {
    println!(
        "usage: sheath {ANALYZE_USAGE}

Review one quoted shell command without running it.
  --json   Write a versioned JSON report to stdout without prompts

Use single quotes in the calling shell to prevent command substitution."
    );
}

pub fn run_sheath() -> Result<std::process::ExitCode, Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let first = args.next();
    if first.as_deref() == Some("--version".as_ref()) {
        println!("sheath {}", env!("CARGO_PKG_VERSION"));
        return Ok(std::process::ExitCode::SUCCESS);
    }
    if matches!(
        first.as_deref().and_then(|s| s.to_str()),
        Some("--help" | "-h")
    ) {
        println!("usage: sheath\n\nStart the interactive shell.\n");
        analyze_help();
        return Ok(std::process::ExitCode::SUCCESS);
    }
    let operands;
    let analyze = if first.as_deref() == Some("analyze".as_ref()) {
        operands = args
            .map(|arg| arg.into_string())
            .collect::<Result<Vec<_>, _>>();
        if matches!(operands.as_deref(), Ok([flag]) if matches!(flag.as_str(), "--help" | "-h")) {
            analyze_help();
            return Ok(std::process::ExitCode::SUCCESS);
        }
        let Some(request) = operands.as_deref().ok().and_then(analyze_args) else {
            eprintln!("usage: sheath {ANALYZE_USAGE}");
            return Ok(2.into());
        };
        Some(request)
    } else {
        None
    };
    let worker = if first.as_deref() == Some(sandbox::WORKER.as_ref()) {
        Some(sandbox::read_program()?)
    } else {
        None
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    Ok(runtime.block_on(start(worker, analyze))?.into())
}

async fn start(
    worker: Option<Program>,
    analyze: Option<Analyze<'_>>,
) -> Result<u8, Box<dyn std::error::Error>> {
    let mut builder = Shell::builder();
    for &name in builtins::NAMES {
        builder = builder.builtin(
            name,
            brush_core::builtins::Registration::of::<builtins::Local>(),
        );
    }
    let mut shell = builder
        // The worker receives the exact words already expanded for review.
        .disable_pathname_expansion(worker.is_some())
        .profile(ProfileLoadBehavior::Skip)
        .rc(RcLoadBehavior::Skip)
        .build()
        .await?;
    if let Some(program) = worker {
        if let Ok(oldpwd) = std::env::var("OLDPWD") {
            builtins::restore_oldpwd(&mut shell, oldpwd)?;
        }
        let params = shell.default_exec_params();
        return Ok(shell.run_program(program, &params).await?.exit_code.into());
    }
    let policy = Policy::load().map_err(|error| {
        if analyze.as_ref().is_some_and(|args| args.json) {
            "could not load Sheath policy".to_owned()
        } else {
            error
        }
    })?;
    if let Some(request) = analyze {
        if let Err(error) = describe(&policy, &mut shell, request, true).await {
            eprintln!("sheath: {}", preview::visible(&error));
            return Ok(2);
        }
        return Ok(0);
    }
    eprintln!(
        "sheath: Ctrl-X Ctrl-P selects a sandbox for one command. Builtins run in the shell."
    );
    let mut editor = editor::new()?;
    let history_path = editor::load_history(&mut editor);
    let mut approvals = rustyline::DefaultEditor::new()?;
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
        let (line, choice) = match selector::readline(
            &mut editor,
            &prompt::render(&shell, policy.ps1.as_deref(), status),
            &policy,
            &mut shell,
        )
        .await
        {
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
        let line = if line.trim() == "!!" {
            let Some(last) = editor.history().iter().next_back() else {
                eprintln!("sheath: no previous command");
                status = 1;
                continue;
            };
            eprintln!("{last}");
            last.to_owned()
        } else {
            line
        };
        if line.split_whitespace().next() != Some("export")
            && editor.add_history_entry(line.as_str())?
            && let Some(path) = &history_path
            && let Err(error) = editor.append_history(path)
        {
            eprintln!("sheath: history: {error}");
        }
        shell.set_last_exit_status(status);
        // Comments disappear from the AST. Report untrusted controls before
        // parsing, including on a line that does not produce a pipeline.
        preview::warnings(
            &mut std::io::stderr().lock(),
            &preview::source(&line),
            false,
        )?;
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
        status = match run(&policy, &mut shell, &mut approvals, &choice, false, program).await {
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
    Ok(0)
}

// This path never reaches run(), intercept(), launchers or Brush execution.
async fn describe(
    policy: &Policy,
    shell: &mut Shell,
    Analyze { text, json }: Analyze<'_>,
    cli: bool,
) -> Result<(), String> {
    // Parser diagnostics may include arbitrary source text.
    let mut program = shell.parse_string(text).map_err(|e| {
        if json {
            "invalid shell syntax".to_owned()
        } else {
            e.to_string()
        }
    })?;
    if program.complete_commands.is_empty() {
        return Err("expected a command to analyze".into());
    }
    let stages = match plan::pipeline(&mut program) {
        Ok(pipeline) => plan::describe(policy, shell, pipeline).await.ok(),
        Err(_) => None,
    };
    if json {
        return preview::stdout(&crate::analysis::review::json(
            shell,
            text,
            stages.as_deref(),
        )?);
    }
    if let Some(stages) = stages {
        return preview::analysis(&stages, text, cli, shell).map_err(|e| e.to_string());
    }
    // Compound syntax and substitutions need the symbolic script walker.
    let report = preview::review::render(
        &crate::analysis::review::build(shell, text, None),
        preview::Style::output(cli),
        true,
        None,
    );
    if cli {
        return preview::stdout(&report);
    }
    eprintln!("{report}");
    Ok(())
}

// A declined condition aborts the whole statement. Only normal nonzero
// exit statuses select the next branch.
async fn run(
    policy: &Policy,
    shell: &mut Shell,
    approvals: &mut rustyline::DefaultEditor,
    choice: &selector::Choice,
    condition: bool,
    mut program: Program,
) -> Result<u8, (u8, String)> {
    let pipeline = plan::pipeline(&mut program).map_err(|e| (2, e))?;
    if let [Command::Compound(CompoundCommand::IfClause(branch), None)] = pipeline.seq.as_slice() {
        let sub = |list: &CompoundList| Program {
            complete_commands: vec![list.clone()],
        };
        eprintln!("  shell syntax · if");
        let test = sub(&branch.condition);
        let status = Box::pin(run(policy, shell, approvals, choice, true, test)).await?;
        if status == 0 {
            let body = sub(&branch.then);
            return Box::pin(run(policy, shell, approvals, choice, condition, body)).await;
        }
        for clause in branch.elses.iter().flatten() {
            if let Some(expr) = &clause.condition {
                let test = sub(expr);
                if Box::pin(run(policy, shell, approvals, choice, true, test)).await? != 0 {
                    continue;
                }
            }
            let body = sub(&clause.body);
            return Box::pin(run(policy, shell, approvals, choice, condition, body)).await;
        }
        return Ok(0);
    }

    let stages = plan::inspect(policy, shell, pipeline)
        .await
        .map_err(|e| match e {
            plan::InspectError::Missing(message) => (127, message),
            plan::InspectError::Invalid(message) => (2, message),
        })?;
    if stages.iter().any(|s| s.name == "analyze") {
        if let [stage] = stages.as_slice()
            && stage.sensitive.is_empty()
            && !stage.access.iter().any(|a| a.redirect)
        {
            if matches!(stage.args.as_slice(), [flag] if matches!(flag.as_str(), "--help" | "-h")) {
                analyze_help();
                return Ok(0);
            }
            if let Some(request) = analyze_args(&stage.args) {
                describe(policy, shell, request, false)
                    .await
                    .map_err(|e| (2, preview::visible(&e)))?;
                return Ok(0);
            }
        }
        return Err((
            2,
            format!("usage: {ANALYZE_USAGE} (standalone, without redirects)"),
        ));
    }
    if let Some(request) = unpipe::intercept(&stages) {
        let request = request.map_err(|e| (126, e))?;
        unpipe::review(policy, shell, approvals, request)
            .await
            .map_err(|e| (1, format!("unpipe: {e}")))?;
        if stages.len() > 1 {
            return Err((126, "shell pipeline blocked after review".into()));
        }
        return Ok(0);
    }
    // Never extend the launcher's exemption to a redirect or another stage.
    let manual = stages
        .iter()
        .any(|s| s.executable.file_name().is_some_and(|name| name == "nono"));
    if manual {
        if stages.len() != 1 || stages[0].access.iter().any(|a| a.redirect) {
            return Err((
                2,
                "run nono standalone and put pipelines or redirects inside its sandbox".into(),
            ));
        }
        if !matches!(
            stages[0].origin,
            policy::Origin::System | policy::Origin::User
        ) {
            return Err((
                1,
                format!("untrusted nono launcher {:?}", stages[0].executable),
            ));
        }
    }
    let local = manual || stages.iter().all(builtins::runs_in_shell);
    let unsandboxed = !local && matches!(choice, selector::Choice::Unsandboxed);
    let mut launcher = match choice {
        selector::Choice::Sandbox(backend) if !local => Some(
            sandbox::Launcher::select(policy, shell, &stages, backend.as_ref())
                .map_err(|e| (1, e))?,
        ),
        _ => None,
    };
    let label = if unsandboxed {
        Some("UNSANDBOXED · full user access".to_owned())
    } else {
        launcher.as_ref().map(sandbox::Launcher::label)
    };
    preview::preview(&stages, label.as_deref());
    let confirm_required = if manual {
        stages[0].always_prompt
    } else {
        stages
            .iter()
            .any(|stage| stage.needs_confirmation(launcher.is_some()))
    };
    if confirm_required {
        let confirm = if unsandboxed {
            "Run? [N] no (default) / [U] unsandboxed > "
        } else if launcher.is_some() {
            "Run? [N] no (default) / [y] sandbox / [U] unsandboxed > "
        } else {
            "Run? [N] no (default) / [y] run in shell > "
        };
        if !std::io::stdin().is_terminal() {
            eprint!("{confirm}");
        }
        match approvals.readline(confirm) {
            Ok(answer) if !unsandboxed && answer.trim() == "y" => {}
            Ok(answer) if answer.trim() == "U" => launcher = None,
            Ok(_) | Err(ReadlineError::Interrupted | ReadlineError::Eof) => {
                return Err((130, "cancelled".into()));
            }
            Err(error) => return Err((1, error.to_string())),
        }
    }
    let Some(launcher) = launcher else {
        let params = shell.default_exec_params();
        let result = shell
            .run_program(program, &params)
            .await
            .map_err(|e| (1, e.to_string()))?;
        return check_status(result.exit_code.into(), manual);
    };
    let status = launcher
        .run(&policy.sandbox, shell, &stages, &program, condition)
        .map_err(|e| (1, format!("sandbox: {e}")))?;

    check_status(status, launcher.is_nono())?;

    // A worker can't change its parent's directory. Mirror only a successful
    // standalone builtin, never a pipeline stage or external program named cd.
    if status == 0
        && let [stage] = stages.as_slice()
        && stage.origin == policy::Origin::Builtin
        && stage.executable == std::path::Path::new("cd")
        && let Some(path) = builtins::cd_target(shell, &stage.args)
    {
        shell
            .set_working_dir(path)
            .map_err(|e| (1, e.to_string()))?;
    }
    Ok(status)
}

fn check_status(status: u8, nono: bool) -> Result<u8, (u8, String)> {
    if nono && status == 127 {
        return Err((
            127,
            "nono sandbox failed (exit 127). Check the profile, permissions and command path."
                .into(),
        ));
    }
    Ok(status)
}
