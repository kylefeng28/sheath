use brush_core::{Shell, escape::single_quote};
use brush_parser::ast::{
    Command, CommandPrefixOrSuffixItem as Item, IoFileRedirectKind as Kind,
    IoFileRedirectTarget as Target, IoRedirect, Program, SeparatorOperator, Word,
};
use brush_parser::word::{
    self, Parameter, ParameterExpr, TildeExpr, WordPiece, WordPieceWithSource,
};

use crate::policy::{Stage, classify};

const UNSUPPORTED: &str =
    "expected one foreground pipeline of simple commands with optional < and > redirects";

pub async fn inspect(shell: &mut Shell, program: &mut Program) -> Result<Vec<Stage>, String> {
    let [list] = program.complete_commands.as_mut_slice() else {
        return if program.complete_commands.is_empty() {
            Ok(vec![])
        } else {
            Err(UNSUPPORTED.into())
        };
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

    let mut stages = Vec::new();
    let count = pipeline.seq.len();
    for (index, command) in pipeline.seq.iter_mut().enumerate() {
        let Command::Simple(simple) = command else {
            return Err(UNSUPPORTED.into());
        };
        let name = expand_one(shell, simple.word_or_name.as_mut().ok_or(UNSUPPORTED)?).await?;
        if name.is_empty() || name.contains('/') || name.starts_with('~') {
            return Err("expected a command name in PATH".into());
        }
        let executable = shell
            .find_executables_in_path(&name)
            .next()
            .ok_or_else(|| format!("{name:?}: command not found"))?;

        let mut args = Vec::new();
        let mut input = None;
        let mut output = None;
        let prefix = simple.prefix.iter_mut().flat_map(|p| &mut p.0);
        let suffix = simple.suffix.iter_mut().flat_map(|s| &mut s.0);
        for part in prefix.chain(suffix) {
            match part {
                Item::Word(word) => args.extend(expand(shell, word).await?),
                Item::IoRedirect(IoRedirect::File(None, kind, Target::Filename(word))) => {
                    let path = expand_one(shell, word).await?;
                    if path.starts_with("/dev/tcp/") || path.starts_with("/dev/udp/") {
                        return Err("network redirects are unsupported".into());
                    }
                    match kind {
                        Kind::Read if input.is_none() && index == 0 => input = Some(path),
                        Kind::Write if output.is_none() && index + 1 == count => {
                            output = Some(path)
                        }
                        _ => return Err("unsupported or conflicting redirection".into()),
                    }
                }
                _ => return Err(UNSUPPORTED.into()),
            }
        }
        // Freeze the split fields so execution cannot re-expand a dynamic variable.
        if let Some(suffix) = &mut simple.suffix {
            suffix.0.retain(|part| !matches!(part, Item::Word(_)));
            suffix.0.extend(
                args.iter()
                    .map(|arg| Item::Word(single_quote(arg).into_owned().into())),
            );
        }
        stages.push(Stage {
            access: classify(&executable, &args),
            executable,
            args,
            input,
            output,
        });
    }
    Ok(stages)
}

// Validate recursively before calling Brush. In particular, substitutions
// inside double quotes or parameter operators must never run during preview.
fn allowed(parts: &[WordPieceWithSource], quoted: bool) -> bool {
    parts.iter().all(|part| match &part.piece {
        WordPiece::Text(text) => quoted || !text.contains(['*', '?', '[', '{']),
        WordPiece::SingleQuotedText(_)
        | WordPiece::EscapeSequence(_)
        | WordPiece::TildeExpansion(TildeExpr::Home) => true,
        WordPiece::DoubleQuotedSequence(inner) => allowed(inner, true),
        WordPiece::ParameterExpansion(ParameterExpr::Parameter {
            parameter: Parameter::Named(_),
            indirect: false,
        }) => true,
        _ => false,
    })
}

async fn expand(shell: &mut Shell, word: &Word) -> Result<Vec<String>, String> {
    let pieces = word::parse(&word.value, &shell.parser_options()).map_err(|e| e.to_string())?;
    if !allowed(&pieces, false) {
        return Err(format!("unsupported expansion in {:?}", word.value));
    }
    shell
        .full_expand_and_split_string(&shell.default_exec_params(), &word.value)
        .await
        .map_err(|e| e.to_string())
}

async fn expand_one(shell: &mut Shell, word: &mut Word) -> Result<String, String> {
    let fields = expand(shell, word).await?;
    let [value]: [String; 1] = fields
        .try_into()
        .map_err(|_| "expected exactly one command name or redirect path")?;
    word.value = single_quote(&value).into_owned();
    Ok(value)
}
