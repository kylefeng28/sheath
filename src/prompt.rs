//! Expand display-only PS1 escapes. Never evaluate shell commands in the REPL.
use brush_core::Shell;
use brush_parser::prompt::{self, PromptPiece as Piece};
use std::{env, path::Path};

pub fn render(shell: &Shell, configured: Option<&str>, status: u8) -> String {
    let ps1 = shell.env().get_str("PS1", shell);
    let template = ps1.as_deref().or(configured).unwrap_or("sheath[$?]> ");
    let user = shell.env().get_str("USER", shell).unwrap_or_default();
    let cwd = shell.tilde_shorten(shell.working_dir().to_string_lossy().into_owned());
    format_prompt(
        template,
        &user,
        &shell.env().get_str("HOSTNAME", shell).unwrap_or_default(),
        &cwd,
        status,
        env::var_os("NO_COLOR").is_none(),
    )
}

fn format_prompt(
    template: &str,
    user: &str,
    host: &str,
    cwd: &str,
    status: u8,
    color: bool,
) -> String {
    let Ok(pieces) = prompt::parse(template) else {
        return format!("sheath[{status}]> ");
    };
    let mut result = String::new();
    for piece in pieces {
        match piece {
            Piece::Literal(s) => result.push_str(&s.replace("$?", &status.to_string())),
            Piece::ShellBaseName => result.push_str("sheath"),
            Piece::Hostname {
                only_up_to_first_dot,
            } => {
                let hostname = if only_up_to_first_dot {
                    host.split('.').next().unwrap_or(host)
                } else {
                    host
                };
                result.extend(hostname.chars().filter(|c| !c.is_control()));
            }
            Piece::CurrentUser => result.extend(user.chars().filter(|c| !c.is_control())),
            Piece::CurrentWorkingDirectory { basename, .. } => {
                let path = if basename {
                    Path::new(cwd)
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or(cwd)
                } else {
                    cwd
                };
                result.extend(path.chars().filter(|c| !c.is_control()));
            }
            Piece::DollarOrPound => result.push(if user == "root" { '#' } else { '$' }),
            Piece::Newline => result.push('\n'),
            Piece::Backslash => result.push('\\'),
            Piece::EscapeCharacter | Piece::AsciiCharacter(27) => result.push('\x1b'),
            Piece::StartNonPrintingSequence | Piece::EndNonPrintingSequence => {}
            Piece::EscapedSequence(s) => result.push_str(&s),
            _ => {}
        }
    }
    // Pass only SGR color/style sequences through to the terminal.
    let mut rendered = String::new();
    for (index, part) in result.split('\x1b').enumerate() {
        if index > 0
            && let Some((code, tail)) = part.strip_prefix('[').and_then(|s| s.split_once('m'))
            && code.chars().all(|c| c.is_ascii_digit() || c == ';')
        {
            if color {
                rendered.push_str(&format!("\x1b[{code}m"));
            }
            rendered.push_str(tail);
        } else {
            rendered.push_str(part);
        }
    }
    rendered
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn user_directory_status_and_color() {
        let ps1 = r"\[\e[36m\]\u@\h \w\[\e[0m\] [$?]\$ ";
        assert_eq!(
            format_prompt(ps1, "dev", "mac.local", "~/src", 7, true),
            "\x1b[36mdev@mac ~/src\x1b[0m [7]$ "
        );
        assert_eq!(
            format_prompt(ps1, "dev", "mac.local", "~/src", 7, false),
            "dev@mac ~/src [7]$ "
        );
        assert_eq!(
            format_prompt(r"\W $(echo nope)", "dev", "mac.local", "~/src", 0, true),
            "src $(echo nope)"
        );
    }
}
