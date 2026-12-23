use brush_core::Shell;
use brush_parser::ast::{
    Command, CommandPrefixOrSuffixItem as Item, IoFileRedirectKind as Kind,
    IoFileRedirectTarget as Target, IoRedirect, Program, SeparatorOperator, Word,
};

use crate::policy::{Stage, classify};

const UNSUPPORTED: &str =
    "expected one foreground pipeline of simple commands with optional < and > redirects";

pub fn inspect(shell: &Shell, program: &Program) -> Result<Vec<Stage>, String> {
    let [list] = program.complete_commands.as_slice() else {
        return if program.complete_commands.is_empty() {
            Ok(vec![])
        } else {
            Err(UNSUPPORTED.into())
        };
    };
    let [item] = list.0.as_slice() else {
        return Err(UNSUPPORTED.into());
    };
    let pipeline = &item.0.first;
    if matches!(item.1, SeparatorOperator::Async)
        || !item.0.additional.is_empty()
        || pipeline.bang
        || pipeline.timed.is_some()
    {
        return Err(UNSUPPORTED.into());
    }

    let mut stages = Vec::new();
    for (index, command) in pipeline.seq.iter().enumerate() {
        let Command::Simple(simple) = command else {
            return Err(UNSUPPORTED.into());
        };
        let name = literal(simple.word_or_name.as_ref().ok_or(UNSUPPORTED)?)?;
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
        let prefix = simple.prefix.iter().flat_map(|p| &p.0);
        let suffix = simple.suffix.iter().flat_map(|s| &s.0);
        for part in prefix.chain(suffix) {
            match part {
                Item::Word(word) => args.push(literal(word)?),
                Item::IoRedirect(IoRedirect::File(None, kind, Target::Filename(word))) => {
                    let path = literal(word)?;
                    if path.starts_with("/dev/tcp/") || path.starts_with("/dev/udp/") {
                        return Err("network redirects are unsupported".into());
                    }
                    match kind {
                        Kind::Read if input.is_none() && index == 0 => input = Some(path),
                        Kind::Write if output.is_none() && index + 1 == pipeline.seq.len() => {
                            output = Some(path)
                        }
                        _ => return Err("unsupported or conflicting redirection".into()),
                    }
                }
                _ => return Err(UNSUPPORTED.into()),
            }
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

// Never evaluate a shell expansion while deciding whether to permit it.
// Keep ~/ paths in the user's spelling for display. Brush expands them at execution.
fn literal(word: &Word) -> Result<String, String> {
    let raw = word.value.as_str();
    let quoted = raw.len() >= 2
        && ((raw.starts_with('\'')
            && raw.ends_with('\'')
            && !raw[1..raw.len() - 1].contains('\''))
            || (raw.starts_with('"')
                && raw.ends_with('"')
                && !raw[1..raw.len() - 1].contains(['"', '$', '`', '\\'])));
    if quoted {
        return Ok(brush_parser::unquote_str(raw));
    }
    if raw.contains(['$', '`', '\\', '"', '\'', '*', '?', '[', '{', '(', ')'])
        || (raw.starts_with('~') && raw != "~" && !raw.starts_with("~/"))
    {
        return Err(format!("unsupported expansion or quoting in {raw:?}"));
    }
    Ok(raw.to_owned())
}
