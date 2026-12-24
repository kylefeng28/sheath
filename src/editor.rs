use std::{collections::BTreeSet, env, fs, os::unix::fs::PermissionsExt, path::PathBuf};

use rustyline::{
    Config, Context, EditMode, Helper, Result,
    completion::{Completer, FilenameCompleter, Pair, Quote, escape, extract_word, unescape},
    highlight::Highlighter,
    hint::Hinter,
    history::DefaultHistory,
    validate::Validator,
};

pub struct Completion {
    files: FilenameCompleter,
    pub path: String,
    pub home: Option<PathBuf>,
}

impl Helper for Completion {}
impl Highlighter for Completion {}
impl Validator for Completion {}
impl Hinter for Completion {
    type Hint = String;
}

fn boundary(c: char) -> bool {
    c.is_whitespace() || "|&;<>".contains(c)
}

impl Completion {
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

pub fn new() -> Result<Editor> {
    let config = Config::builder().edit_mode(EditMode::Emacs).build();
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
}
