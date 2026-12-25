//! Minimal builtins registered with Brush so pipelines and redirects use its FDs.
use std::io::Write;

use brush_core::{
    Error, ExecutionContext, ExecutionResult,
    builtins::{Builtin, ContentOptions, ContentType, Invocation, ParseArgs, UsageError},
    commands::{ShellForCommand, SimpleCommand},
    env::{EnvironmentLookup, EnvironmentScope, valid_variable_name},
    extensions::DefaultShellExtensions,
    variables::ShellValueLiteral,
};

pub const NAMES: &[&str] = &[
    "analyze", "unpipe", "cd", "pwd", "echo", "export", "which", "command", "true", "false",
];

// Brush skips OLDPWD when importing the process environment. A worker is
// continuing the parent shell's session and needs its previous directory.
pub fn restore_oldpwd(shell: &mut brush_core::Shell, value: String) -> Result<(), Error> {
    shell.env_mut().update_or_add(
        "OLDPWD",
        ShellValueLiteral::Scalar(value),
        |v| {
            v.export();
            Ok(())
        },
        EnvironmentLookup::Anywhere,
        EnvironmentScope::Global,
    )
}

pub fn cd_target(shell: &brush_core::Shell, args: &[String]) -> Option<String> {
    let args = match args {
        [option, rest @ ..] if option == "--" => rest,
        _ => args,
    };
    match args {
        [] => shell.env().get_str("HOME", shell).map(|v| v.into_owned()),
        [s] if s == "-" => shell
            .env()
            .get_str("OLDPWD", shell)
            .filter(|v| !v.is_empty())
            .map(|v| v.into_owned()),
        [s] => Some(s.clone()),
        _ => None,
    }
}

fn command_runs_child(args: &[String]) -> bool {
    !args
        .first()
        .is_some_and(|s| matches!(s.as_str(), "-v" | "-V"))
}

pub fn runs_in_shell(stage: &crate::policy::Stage) -> bool {
    stage.origin == crate::policy::Origin::Builtin
        && !stage.access.iter().any(|access| access.redirect)
        && !(stage.name == "command" && command_runs_child(&stage.args))
}

pub struct Local(Vec<String>);

impl ParseArgs for Local {
    fn parse(invocation: Invocation<'_>) -> Result<Self, UsageError> {
        Ok(Self(
            invocation
                .into_args()
                .into_iter()
                .map(String::from)
                .collect(),
        ))
    }

    fn content(name: &str, _: ContentType, _: &ContentOptions) -> Result<String, Error> {
        Ok(format!("sheath builtin: {name}"))
    }
}

impl Builtin<DefaultShellExtensions> for Local {
    type Error = Error;

    async fn execute(self, ctx: ExecutionContext<'_>) -> Result<ExecutionResult, Error> {
        let mut out = ctx.stdout();
        let mut err = ctx.stderr();
        let shell = ctx.shell;
        let mut args = self.0.as_slice();
        let usage = || Ok(ExecutionResult::new(2));
        match ctx.command_name.as_str() {
            // Review is handled by the REPL, never inside a worker or wrapper.
            "unpipe" | "analyze" => return usage(),
            "true" => {}
            "false" => return Ok(ExecutionResult::new(1)),
            "echo" => {
                let newline = !args.first().is_some_and(|s| s == "-n");
                if !newline {
                    args = &args[1..];
                }
                write!(out, "{}", args.join(" "))?;
                if newline {
                    writeln!(out)?;
                }
            }
            "pwd" => {
                let path = shell.working_dir();
                match args {
                    [] => writeln!(out, "{}", path.display())?,
                    [flag] if flag == "-L" => writeln!(out, "{}", path.display())?,
                    [flag] if flag == "-P" => writeln!(out, "{}", path.canonicalize()?.display())?,
                    _ => return usage(),
                }
            }
            "cd" => {
                if args.len() > 1 + usize::from(args.first().is_some_and(|s| s == "--")) {
                    return usage();
                }
                let path = cd_target(shell, args);
                let Some(path) = path else {
                    writeln!(
                        err,
                        "cd: {} not set",
                        if args.last().is_some_and(|s| s == "-") {
                            "OLDPWD"
                        } else {
                            "HOME"
                        }
                    )?;
                    return Ok(ExecutionResult::general_error());
                };
                shell.set_working_dir(path)?;
                if args.last().is_some_and(|s| s == "-") {
                    writeln!(out, "{}", shell.working_dir().display())?;
                }
            }
            "export" => {
                if args.is_empty() {
                    return usage();
                }
                for arg in args {
                    let (key, value) = match arg.split_once('=') {
                        Some((k, v)) => (k, v.to_string()),
                        None => (
                            arg.as_str(),
                            shell
                                .env()
                                .get_str(arg, shell)
                                .unwrap_or_default()
                                .into_owned(),
                        ),
                    };
                    if !valid_variable_name(key) {
                        writeln!(err, "export: expected NAME or NAME=value")?;
                        return usage();
                    }
                    shell.env_mut().update_or_add(
                        key,
                        ShellValueLiteral::Scalar(value),
                        |v| {
                            v.export();
                            Ok(())
                        },
                        EnvironmentLookup::Anywhere,
                        EnvironmentScope::Global,
                    )?;
                }
            }
            "command" if command_runs_child(args) => {
                if args.first().is_some_and(|s| s == "--") {
                    args = &args[1..];
                }
                let Some(name) = args.first() else {
                    return usage();
                };
                let child = SimpleCommand::new(
                    ShellForCommand::ParentShell(shell),
                    ctx.params,
                    name.clone(),
                    args.iter().cloned().map(Into::into),
                );
                return Ok(child.execute().await?.wait().await?.into());
            }
            "which" | "command" => {
                if ctx.command_name == "command" {
                    args = &args[1..];
                }
                if args.is_empty() {
                    return usage();
                }
                let mut status = 0;
                for name in args {
                    if shell.builtins().get(name).is_some() {
                        writeln!(out, "{name} (builtin)")?;
                    } else if let Some(path) = crate::plan::lookup(shell, name) {
                        writeln!(out, "{}", path.display())?;
                    } else {
                        status = 1;
                    }
                }
                return Ok(ExecutionResult::new(status));
            }
            _ => unreachable!(),
        }
        Ok(ExecutionResult::success())
    }
}
