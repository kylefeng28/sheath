use std::{
    borrow::Cow, collections::BTreeSet, env, fs, io::IsTerminal, os::unix::fs::PermissionsExt,
    path::PathBuf,
};

use rustyline::{
    Config, Context, EditMode, Helper, Result,
    completion::{Completer, FilenameCompleter, Pair, Quote, escape, extract_word, unescape},
    highlight::{CmdKind, Highlighter},
    hint::{Hinter, HistoryHinter},
    history::DefaultHistory,
    validate::Validator,
};

pub struct Completion {
    files: FilenameCompleter,
    pub path: String,
    pub home: Option<PathBuf>,
}

impl Helper for Completion {}
impl Highlighter for Completion {
    fn highlight<'l>(&self, line: &'l str, _: usize) -> Cow<'l, str> {
        let input = line.trim_start();
        let end = input.find(boundary).unwrap_or(input.len());
        let name = &input[..end];
        if name.is_empty() || name.starts_with('#') {
            return Cow::Borrowed(line);
        }
        let valid = self.valid_command(name);
        let color = if valid { 32 } else { 31 };
        Cow::Owned(format!(
            "{}\x1b[{color}m{name}\x1b[0m{}",
            &line[..line.len() - input.len()],
            &input[end..]
        ))
    }

    fn highlight_char(&self, _: &str, _: usize, _: CmdKind) -> bool {
        true
    }

    fn highlight_hint<'h>(&self, hint: &'h str) -> Cow<'h, str> {
        Cow::Owned(format!("\x1b[90m{hint}\x1b[0m"))
    }
}
impl Validator for Completion {}
impl Hinter for Completion {
    type Hint = String;
    fn hint(&self, line: &str, pos: usize, ctx: &Context<'_>) -> Option<String> {
        HistoryHinter::new().hint(line, pos, ctx)
    }
}

fn boundary(c: char) -> bool {
    c.is_whitespace() || "|&;<>".contains(c)
}

impl Completion {
    fn valid_command(&self, word: &str) -> bool {
        if crate::builtins::NAMES.contains(&word) || matches!(word, "exit" | "if" | "!!") {
            return true;
        }
        let expanded = word
            .strip_prefix("~/")
            .and_then(|s| self.home.as_ref().map(|home| home.join(s)));
        let name = expanded.as_deref().and_then(|p| p.to_str()).unwrap_or(word);
        crate::plan::resolve(std::path::Path::new("."), &self.path, name).is_some()
    }

    fn paths(&self, line: &str, pos: usize) -> Result<(usize, Vec<Pair>)> {
        let (start, token) = extract_word(line, pos, Some('\\'), boundary);
        let Some((directory, fragment)) = token.rsplit_once('/') else {
            return self.files.complete_path(line, pos);
        };
        if line[..pos].contains(['\'', '"']) {
            return self.files.complete_path(line, pos);
        }
        let raw = unescape(directory, Some('\\'));
        let dir = match raw.as_ref() {
            "" => PathBuf::from("/"),
            "~" => self.home.clone().unwrap_or_else(|| PathBuf::from("~")),
            s if s.starts_with("~/") => self
                .home
                .clone()
                .unwrap_or_else(|| PathBuf::from("~"))
                .join(&s[2..]),
            s => PathBuf::from(s),
        };
        // Only replace the last component, retaining the user's ~/ or ../ prefix.
        let offset = start + directory.len() + 1;
        let prefix = unescape(fragment, Some('\\'));
        let mut choices = Vec::new();
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let Ok(mut name) = entry.file_name().into_string() else {
                    continue;
                };
                if !name.starts_with(prefix.as_ref()) || name.chars().any(char::is_control) {
                    continue;
                }
                if entry.path().is_dir() {
                    name.push('/');
                }
                choices.push(Pair {
                    replacement: escape(
                        name.clone(),
                        Some('\\'),
                        |c| boundary(c) || r#"'"`$\\*?[]{}()"#.contains(c),
                        Quote::None,
                    ),
                    display: name,
                });
            }
        }
        choices.sort_by(|a, b| a.display.cmp(&b.display));
        Ok((offset, choices))
    }
}

impl Completer for Completion {
    type Candidate = Pair;

    fn complete(&self, line: &str, pos: usize, _: &Context<'_>) -> Result<(usize, Vec<Pair>)> {
        let stage = line[..pos].rsplit('|').next().unwrap().trim_start();
        if stage.contains(char::is_whitespace) || stage.contains(['/', '\'', '"', '<', '>', '~']) {
            return self.paths(line, pos);
        }

        let mut names = BTreeSet::from(["exit".to_string()]);
        names.extend(crate::builtins::NAMES.iter().map(|s| s.to_string()));
        for dir in env::split_paths(&self.path) {
            let Ok(entries) = fs::read_dir(dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let Ok(name) = entry.file_name().into_string() else {
                    continue;
                };
                if name.starts_with(stage)
                    && name
                        .chars()
                        .all(|c| c.is_alphanumeric() || "-_+.".contains(c))
                    && fs::metadata(entry.path())
                        .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
                {
                    names.insert(name);
                }
            }
        }
        let matches = names
            .into_iter()
            .filter(|name| name.starts_with(stage))
            .map(|name| Pair {
                display: name.clone(),
                replacement: name,
            })
            .collect();
        Ok((pos - stage.len(), matches))
    }
}

pub type Editor = rustyline::Editor<Completion, DefaultHistory>;

pub fn load_history(editor: &mut Editor) -> Option<PathBuf> {
    if !std::io::stdin().is_terminal() {
        return None;
    }
    let file = PathBuf::from(env::var_os("HOME")?).join(".sheath_history");
    if !file.is_absolute() {
        return None;
    }
    match file.symlink_metadata() {
        Ok(meta) if !meta.is_file() => {
            eprintln!("sheath: refusing non-regular history file {file:?}");
            return None;
        }
        Ok(_) => {
            if let Err(error) = editor.load_history(&file) {
                eprintln!("sheath: history: {error}");
                return None;
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            eprintln!("sheath: history: {error}");
            return None;
        }
    }
    Some(file)
}

pub fn new() -> Result<Editor> {
    let config = Config::builder()
        .edit_mode(EditMode::Emacs)
        .max_history_size(5000)?
        .history_ignore_space(true)
        .history_ignore_dups(true)?
        .build();
    let mut editor = Editor::with_config(config)?;
    editor.set_helper(Some(Completion {
        files: FilenameCompleter::new(),
        home: env::var_os("HOME").map(PathBuf::from),
        path: env::var("PATH").unwrap_or_default(),
    }));
    Ok(editor)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_commands_and_paths() {
        let helper = Completion {
            files: FilenameCompleter::new(),
            home: env::var_os("HOME").map(PathBuf::from),
            path: env::var("PATH").unwrap_or_default(),
        };
        let history = DefaultHistory::new();
        let ctx = Context::new(&history);
        for (line, expected) in [
            ("exi", "exit"),
            ("ls | gre", "grep"),
            ("cat Cargo.to", "Cargo.toml"),
        ] {
            let (start, choices) = helper.complete(line, line.len(), &ctx).unwrap();
            assert!(choices.iter().any(|p| p.replacement == expected));
            assert!(expected.starts_with(&line[start..]));
        }
    }

    #[test]
    fn complete_inside_the_requested_directory() {
        let root = env::current_dir().unwrap();
        let helper = Completion {
            files: FilenameCompleter::new(),
            path: String::new(),
            home: Some(root.clone()),
        };
        let history = DefaultHistory::new();
        for prefix in [
            "~/src/".into(),
            "ls ./src/".into(),
            "cat src/../src/".into(),
            format!("{}/src/", root.display()),
        ] {
            let (offset, choices) = helper
                .complete(&prefix, prefix.len(), &Context::new(&history))
                .unwrap();
            assert_eq!(offset, prefix.len());
            assert!(choices.iter().any(|c| c.replacement == "editor.rs"));
            assert!(!choices.iter().any(|c| c.replacement == "Cargo.toml"));
        }
    }

    #[test]
    fn hints_and_first_word_colors() {
        let mut editor = new().unwrap();
        editor.add_history_entry("echo remembered").unwrap();
        let helper = editor.helper().unwrap();
        let ctx = Context::new(editor.history());
        let hint = helper.hint("echo r", 6, &ctx).unwrap();
        assert_eq!(hint, "emembered");
        assert_eq!(helper.highlight_hint(&hint), "\x1b[90memembered\x1b[0m");
        assert!(helper.hint("echo r", 1, &ctx).is_none());
        for name in ["cd", "ls", "/bin/ls"] {
            assert!(helper.valid_command(name));
        }
        assert_eq!(
            helper.highlight("  echo arg", 4),
            "  \x1b[32mecho\x1b[0m arg"
        );
        assert_eq!(
            helper.highlight("./Cargo.toml", 4),
            "\x1b[31m./Cargo.toml\x1b[0m"
        );
    }

    #[test]
    fn history_round_trip_ignores_private_lines() {
        let dir = env::temp_dir().join(format!("sheath-history-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join(".sheath_history");
        let mut editor = new().unwrap();
        assert!(editor.add_history_entry("ls -la").unwrap());
        assert!(!editor.add_history_entry("ls -la").unwrap());
        assert!(!editor.add_history_entry(" hidden").unwrap());
        editor.append_history(&path).unwrap();
        let mut next = new().unwrap();
        next.load_history(&path).unwrap();
        assert_eq!(next.history().iter().next_back().unwrap(), "ls -la");
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
