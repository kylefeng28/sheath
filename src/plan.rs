use brush_core::{Shell, escape::single_quote};
use brush_parser::ast::{
    Command, CommandPrefixOrSuffixItem as Item, IoFileRedirectKind as Kind,
    IoFileRedirectTarget as Target, IoRedirect, Pipeline, Program, SeparatorOperator, Word,
};
use brush_parser::word::{
    self, Parameter, ParameterExpr, SpecialParameter, TildeExpr, WordPiece, WordPieceWithSource,
};

use crate::policy::{Cap, Origin, Policy, Stage};
use std::{
    env, fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

pub fn lookup(shell: &Shell, name: &str) -> Option<PathBuf> {
    let path = shell.env().get_str("PATH", shell).unwrap_or_default();
    resolve(shell.working_dir(), &path, name)
}

pub fn resolve(cwd: &Path, path: &str, name: &str) -> Option<PathBuf> {
    let executable = |path: &PathBuf| {
        fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    };
    if name.contains('/') {
        let path = cwd.join(name);
        return executable(&path).then_some(path);
    }
    env::split_paths(path)
        .map(|dir| cwd.join(dir).join(name))
        .find(executable)
}

const UNSUPPORTED: &str =
    "expected one foreground pipeline of simple commands with optional <, > and >> redirects";

pub fn pipeline(program: &mut Program) -> Result<&mut Pipeline, String> {
    let [list] = program.complete_commands.as_mut_slice() else {
        return Err(UNSUPPORTED.into());
    };
    let [item] = list.0.as_mut_slice() else {
        return Err(UNSUPPORTED.into());
    };
    let pipeline = &mut item.0.first;
    if matches!(item.1, SeparatorOperator::Async)
        || !item.0.additional.is_empty()
        || pipeline.bang
        || pipeline.timed.is_some()
    {
        return Err(UNSUPPORTED.into());
    }

    Ok(pipeline)
}

pub enum InspectError {
    Invalid(String),
    Missing(String),
}

impl From<String> for InspectError {
    fn from(message: String) -> Self {
        Self::Invalid(message)
    }
}

impl From<&str> for InspectError {
    fn from(message: &str) -> Self {
        Self::Invalid(message.into())
    }
}

pub async fn inspect(
    policy: &Policy,
    shell: &mut Shell,
    pipeline: &mut Pipeline,
) -> Result<Vec<Stage>, InspectError> {
    inspect_pipeline(policy, shell, pipeline, false).await
}

pub async fn describe(
    policy: &Policy,
    shell: &mut Shell,
    pipeline: &mut Pipeline,
) -> Result<Vec<Stage>, InspectError> {
    inspect_pipeline(policy, shell, pipeline, true).await
}

async fn inspect_pipeline(
    policy: &Policy,
    shell: &mut Shell,
    pipeline: &mut Pipeline,
    allow_missing: bool,
) -> Result<Vec<Stage>, InspectError> {
    let mut stages = Vec::new();
    let count = pipeline.seq.len();
    for (index, command) in pipeline.seq.iter_mut().enumerate() {
        let Command::Simple(simple) = command else {
            return Err(UNSUPPORTED.into());
        };
        if simple
            .prefix
            .iter()
            .flat_map(|p| &p.0)
            .any(|item| !matches!(item, Item::IoRedirect(_)))
        {
            return Err("prefix assignments are unsupported".into());
        }
        let mut sensitive = Vec::new();
        let word = simple.word_or_name.as_mut().ok_or(UNSUPPORTED)?;
        let name = expand_one(shell, word, &mut sensitive).await?;
        let (executable, origin) = if shell.builtins().get(&name).is_some() {
            (PathBuf::from(&name), Origin::Builtin)
        } else if let Some(path) = lookup(shell, &name) {
            // Bypass Brush's name cache and execute the path that was checked.
            word.value =
                single_quote(path.to_str().ok_or("non-UTF8 executable path")?).into_owned();
            let origin = policy.origin(&path);
            (path, origin)
        } else if sensitive.iter().any(|v| !policy.safe_env.contains(v)) {
            return Err(InspectError::Missing(
                "command not found (sensitive name hidden)".into(),
            ));
        } else if allow_missing {
            (PathBuf::from(&name), Origin::Missing)
        } else {
            return Err(InspectError::Missing(format!(
                "{name:?}: command not found"
            )));
        };
        let mut args = Vec::new();
        let mut input = None;
        let mut output = None;
        let prefix = simple.prefix.iter_mut().flat_map(|p| &mut p.0);
        let suffix = simple.suffix.iter_mut().flat_map(|s| &mut s.0);
        for part in prefix.chain(suffix) {
            match part {
                Item::Word(word) | Item::AssignmentWord(_, word) => {
                    args.extend(expand(shell, word, &mut sensitive).await?)
                }
                Item::IoRedirect(IoRedirect::File(None, kind, Target::Filename(word))) => {
                    let path = expand_one(shell, word, &mut sensitive).await?;
                    if path.starts_with("/dev/tcp/") || path.starts_with("/dev/udp/") {
                        return Err("network redirects are unsupported".into());
                    }
                    match kind {
                        Kind::Read if input.is_none() && index == 0 => input = Some(path),
                        Kind::Write | Kind::Append if output.is_none() && index + 1 == count => {
                            output = Some((
                                if matches!(kind, Kind::Append) {
                                    Cap::AppendFile
                                } else {
                                    Cap::WriteFile
                                },
                                path,
                            ))
                        }
                        _ => return Err("unsupported or conflicting redirection".into()),
                    }
                }
                _ => return Err(UNSUPPORTED.into()),
            }
        }
        // Freeze the split fields so execution cannot re-expand a dynamic variable.
        if let Some(suffix) = &mut simple.suffix {
            suffix.0.retain(|part| matches!(part, Item::IoRedirect(_)));
            suffix.0.extend(
                args.iter()
                    .map(|arg| Item::Word(single_quote(arg).into_owned().into())),
            );
        }
        sensitive.retain(|var| !policy.safe_env.contains(var));
        sensitive.sort();
        sensitive.dedup();
        let cwd = shell.working_dir();
        let tool = executable
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        // Classify cd's effective target, including HOME and OLDPWD. The
        // original "-" still reaches the builtin so it prints the new path.
        let cd = if origin == Origin::Builtin && name == "cd" {
            let target = crate::builtins::cd_target(shell, &args).ok_or_else(|| {
                if args.last().is_some_and(|s| s == "-") {
                    "cd: OLDPWD not set"
                } else {
                    "cd: expected one directory or a valid HOME"
                }
            })?;
            Some(vec!["--".into(), target])
        } else {
            None
        };
        let crate::policy::Review {
            mut operation,
            mut findings,
            pipe,
            role,
            mut access,
            child_prompt,
        } = policy.classify(cwd, tool, cd.as_deref().unwrap_or(&args));
        if let Some(path) = input {
            let mut a = policy.access(cwd, Cap::ReadFile, Some(&path));
            a.redirect = true;
            access.push(a);
        }
        if let Some((cap, path)) = output {
            let mut a = policy.access(cwd, cap, Some(&path));
            a.redirect = true;
            policy.record(cwd, &mut access, a);
        }
        crate::policy::inspect_paths(cwd, &access, &mut findings);
        operation.locate(simple.word_or_name.as_ref());
        stages.push(Stage {
            operation,
            findings,
            pipe,
            backend: policy.backend(tool, &args),
            always_prompt: child_prompt || policy.always_prompt(tool, &args),
            name,
            executable,
            origin,
            args,
            role,
            access,
            sensitive,
        });
    }
    Ok(stages)
}

pub fn operations(stages: &[Stage]) -> Vec<crate::analysis::report::Operation> {
    use crate::analysis::{FindingKind, report::Effect};
    stages
        .iter()
        .enumerate()
        .map(|(i, stage)| {
            let mut op = stage.operation.clone();
            op.observe(&stage.findings);
            let untrusted = matches!(stage.origin, Origin::Untrusted | Origin::UserAlias)
                || (stage.origin == Origin::Missing && stage.name.contains('/'));
            op.identity = Some(crate::analysis::report::Identity {
                invoked: stage.name.clone(),
                origin: stage.origin,
                resolved: (!matches!(stage.origin, Origin::Missing | Origin::Builtin))
                    .then(|| stage.executable.to_string_lossy().into_owned()),
                confidence: if untrusted {
                    "untrusted"
                } else if stage.origin == Origin::Missing {
                    "name_only"
                } else {
                    "resolved"
                },
            });
            if untrusted {
                // A basename can suggest hazards but cannot establish a local binary's behavior.
                op.tool = stage.name.clone();
                op.mark_untrusted();
            }
            if i > 0 && stage.shell_sink() {
                op.findings.push(FindingKind::ShellPipe);
            }
            for a in stage.access.iter().filter(|a| a.redirect) {
                if let Some(path) = &a.target {
                    op.effects.push(Effect::redirect(a.cap, path.clone()));
                }
            }
            for a in stage
                .access
                .iter()
                .filter(|a| a.target.is_some() && a.cap.binary_label().is_some())
            {
                let redirect = stage
                    .access
                    .iter()
                    .any(|other| other.redirect && other.target == a.target);
                let binary = Effect {
                    cap: a.cap,
                    target: a.target.clone(),
                    target_kind: "path",
                    certainty: a.certainty,
                    redirect,
                };
                if !op.attach_binary(&binary) && !op.has_cap(a.cap) {
                    op.effects.push(binary);
                }
            }
            if !stage.sensitive.is_empty() {
                op.redact();
            }
            op
        })
        .collect()
}

pub fn findings(stages: &[Stage]) -> crate::analysis::Findings {
    let mut findings = crate::analysis::Findings::default();
    let mut downloaded = false;
    for (index, stage) in stages.iter().enumerate() {
        findings.merge(&stage.findings);
        if index > 0 && stage.shell_sink() {
            crate::analysis::detectors::shell_pipe(&mut findings, downloaded);
        }
        downloaded = stage.pipe.download || (stage.pipe.passthrough && downloaded);
    }
    findings
}

// Validate recursively before calling Brush. In particular, substitutions
// inside double quotes or parameter operators must never run during preview.
fn allowed(parts: &[WordPieceWithSource], quoted: bool, vars: &mut Vec<String>) -> bool {
    parts.iter().all(|part| match &part.piece {
        WordPiece::Text(text) => quoted || text == "{}" || !text.contains(['?', '[', '{']),
        WordPiece::SingleQuotedText(_)
        | WordPiece::EscapeSequence(_)
        | WordPiece::TildeExpansion(
            TildeExpr::Home | TildeExpr::WorkingDir | TildeExpr::OldWorkingDir,
        )
        | WordPiece::ParameterExpansion(ParameterExpr::Parameter {
            parameter: Parameter::Special(SpecialParameter::LastExitStatus),
            indirect: false,
        }) => true,
        WordPiece::DoubleQuotedSequence(inner) => allowed(inner, true, vars),
        WordPiece::ParameterExpansion(ParameterExpr::Parameter {
            parameter: Parameter::Named(name),
            indirect: false,
        }) => {
            vars.push(name.clone());
            true
        }
        _ => false,
    })
}

async fn expand(
    shell: &mut Shell,
    word: &Word,
    vars: &mut Vec<String>,
) -> Result<Vec<String>, String> {
    let pieces = word::parse(&word.value, &shell.parser_options()).map_err(|e| e.to_string())?;
    if !allowed(&pieces, false, vars) {
        return Err(format!("unsupported expansion in {:?}", word.value));
    }
    shell
        .full_expand_and_split_string(&shell.default_exec_params(), &word.value)
        .await
        .map_err(|e| e.to_string())
}

async fn expand_one(
    shell: &mut Shell,
    word: &mut Word,
    vars: &mut Vec<String>,
) -> Result<String, String> {
    let fields = expand(shell, word, vars).await?;
    let [value]: [String; 1] = fields
        .try_into()
        .map_err(|_| "expected exactly one command name or redirect path")?;
    word.value = single_quote(&value).into_owned();
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use brush_core::{ProfileLoadBehavior, RcLoadBehavior, builtins::Registration};

    #[tokio::test]
    async fn pipe_interception_uses_decoded_children_and_keeps_the_execution_backstop() {
        let mut shell = Shell::builder()
            .profile(ProfileLoadBehavior::Skip)
            .rc(RcLoadBehavior::Skip)
            .build()
            .await
            .unwrap();
        let policy = Policy::parse(include_str!("../policies/default.toml")).unwrap();
        for (source, detected, blocked) in [
            ("echo fixture | flock state.lock sh", true, true),
            ("echo fixture | lockf state.lock env bash", true, true),
            ("echo fixture | env echo sh", false, true),
            ("echo fixture | env cat", false, false),
        ] {
            let mut program = shell.parse_string(source).unwrap();
            let stages = describe(&policy, &mut shell, pipeline(&mut program).unwrap())
                .await
                .ok()
                .unwrap();
            assert_eq!(stages[1].shell_sink(), detected, "{source}");
            assert_eq!(
                crate::unpipe::intercept(&stages).is_some(),
                blocked,
                "{source}"
            );
        }
    }

    #[tokio::test]
    async fn cd_dash_reviews_previous_directory_and_supports_round_trips() {
        let mut shell = Shell::builder()
            .profile(ProfileLoadBehavior::Skip)
            .rc(RcLoadBehavior::Skip)
            .builtin("cd", Registration::of::<crate::builtins::Local>())
            .build()
            .await
            .unwrap();
        let original = shell.working_dir().to_owned();
        let policy = Policy::parse(include_str!("../policies/default.toml")).unwrap();
        let mut program = shell.parse_string("cd -").unwrap();
        assert!(matches!(
            inspect(&policy, &mut shell, pipeline(&mut program).unwrap()).await,
            Err(InspectError::Invalid(_))
        ));
        shell.set_working_dir("src").unwrap();
        let mut program = shell.parse_string("cd -").unwrap();
        let stages = inspect(&policy, &mut shell, pipeline(&mut program).unwrap())
            .await
            .ok()
            .unwrap();
        assert_eq!(stages[0].access[0].target.as_deref(), original.to_str());
        assert!(!stages[0].needs_confirmation(true));
        let mut worker = Shell::builder()
            .profile(ProfileLoadBehavior::Skip)
            .rc(RcLoadBehavior::Skip)
            .working_dir(shell.working_dir().to_owned())
            .builtin("cd", Registration::of::<crate::builtins::Local>())
            .build()
            .await
            .unwrap();
        crate::builtins::restore_oldpwd(&mut worker, original.to_string_lossy().into_owned())
            .unwrap();
        let params = worker.default_exec_params();
        assert!(
            worker
                .run_program(program, &params)
                .await
                .unwrap()
                .is_success()
        );
        assert_eq!(worker.working_dir(), original);
        assert_eq!(
            crate::builtins::cd_target(&worker, &["-".into()]).unwrap(),
            original.join("src").to_string_lossy()
        );
    }
}
