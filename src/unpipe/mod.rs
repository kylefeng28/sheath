//! Review downloaded scripts as data. Never dispatch the original pipeline.
pub(crate) mod analysis;
pub(crate) mod cli;
mod clipboard;

use crate::policy::{Cap, Policy, Stage};
use aws_lc_rs::digest::{self, SHA1_FOR_LEGACY_USE_ONLY, SHA256};
use brush_core::Shell;
use reqwest::Url;
use rustyline::DefaultEditor;
use std::{
    fs,
    io::{self, IsTerminal, Read, Write},
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

const LIMIT: usize = 1024 * 1024;

#[derive(Clone, Copy)]
pub(crate) struct Style(bool);

impl Style {
    fn output(stdout: bool) -> Self {
        let terminal = if stdout {
            io::stdout().is_terminal()
        } else {
            io::stderr().is_terminal()
        };
        Self(terminal && std::env::var_os("NO_COLOR").is_none())
    }

    fn paint(self, code: &'static str, text: &str) -> String {
        if self.0 {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    }

    fn heading(self, text: &str) -> String {
        self.paint("1;36", text)
    }

    fn diff_line(self, line: &str) -> String {
        let safe = visible(&line.chars().take(500).collect::<String>());
        match line.as_bytes().first() {
            Some(b'+') => self.paint("32", &safe),
            Some(b'-') => self.paint("31", &safe),
            Some(b'@') => self.heading(&safe),
            _ => safe,
        }
    }
}

pub(crate) fn visible(s: &str) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_graphic() || c == ' ' {
            out.push(c);
        } else {
            write!(out, "<U+{:04X}>", c as u32).unwrap();
        }
    }
    out
}

fn hash(algorithm: &'static digest::Algorithm, data: &[u8]) -> String {
    digest::digest(algorithm, data)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn read_file(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    if !fs::metadata(path)?.is_file() {
        return Err(io::Error::other("expected a regular file"));
    }
    read_bounded(fs::File::open(path)?, limit)
}

fn read_bounded(reader: impl Read, limit: usize) -> io::Result<Vec<u8>> {
    let mut data = vec![];
    reader.take(limit as u64 + 1).read_to_end(&mut data)?;
    if data.len() > limit {
        return Err(io::Error::other("script exceeds size limit"));
    }
    Ok(data)
}

// Each private snapshot contains the fingerprint and the original bytes.
// Compare bytes directly. SHA-1 is a display identifier, never a trust check.
fn snapshot(key: &str, sha1: &str, text: &str) -> io::Result<Option<String>> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| io::Error::other("absolute HOME required for unpipe cache"))?;
    let dir = home.join(".cache/sheath/unpipe");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)?;
    let meta = dir.symlink_metadata()?;
    if !meta.is_dir() || meta.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::other(
            "unpipe cache must be a private directory (0700)",
        ));
    }
    let path = dir.join(hash(&SHA256, key.as_bytes()));
    let previous = match path.symlink_metadata() {
        Ok(meta) if meta.is_file() => {
            let bytes = read_file(&path, LIMIT + 41)?;
            let invalid = || io::Error::other("invalid unpipe snapshot");
            let (id, old) = std::str::from_utf8(&bytes)
                .map_err(|_| invalid())?
                .split_once('\n')
                .ok_or_else(invalid)?;
            if hash(&SHA1_FOR_LEGACY_USE_ONLY, old.as_bytes()) != id {
                return Err(invalid());
            }
            Some(old.to_owned())
        }
        Ok(_) => return Err(io::Error::other("unsafe unpipe snapshot path")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    if previous.as_deref() != Some(text) {
        let mut file = tempfile::NamedTempFile::new_in(&dir)?;
        write!(file, "{sha1}\n{text}")?;
        file.persist(path)?;
    }
    Ok(previous)
}

fn compare(editor: Option<&mut DefaultEditor>, key: &str, text: &str, style: Style) {
    let sha1 = hash(&SHA1_FOR_LEGACY_USE_ONLY, text.as_bytes());
    eprintln!("  Script   SHA-1 {sha1}");
    match snapshot(key, &sha1, text) {
        Err(e) => eprintln!("  ! cache unavailable: {e}"),
        Ok(None) => {
            eprintln!(
                "  History  {}",
                style.paint("36", "First review · no previous snapshot")
            );
            if let Some(editor) = editor
                && io::stdin().is_terminal()
                && io::stderr().is_terminal()
            {
                let prompt = format!(
                    "Show the script ({} lines) before going on? [y/N] ",
                    text.lines().count()
                );
                if matches!(editor.readline(&prompt), Ok(answer) if matches!(answer.trim(), "y" | "yes"))
                {
                    for (index, line) in text.split_terminator('\n').enumerate() {
                        let number = style.paint("2", &format!("{:>5} │", index + 1));
                        eprintln!("{number} {}", visible(line));
                    }
                }
            }
        }
        Ok(Some(old)) if old == text => eprintln!(
            "  History  {}",
            style.paint("32", "Unchanged since last review")
        ),
        Ok(Some(old)) => {
            eprintln!(
                "  History  {} · previous SHA-1 {}",
                style.paint("1;33", "Changed"),
                hash(&SHA1_FOR_LEGACY_USE_ONLY, old.as_bytes())
            );
            let Some(editor) = editor else { return };
            let prompt = "Show script diff? [y/N] ";
            if !io::stdin().is_terminal() {
                eprint!("{prompt}");
            }
            if matches!(editor.readline(prompt), Ok(answer) if matches!(answer.trim(), "y" | "yes"))
            {
                let changes = similar::TextDiff::configure()
                    .timeout(Duration::from_secs(1))
                    .diff_lines(old.as_str(), text);
                let diff = changes
                    .unified_diff()
                    .header("previous", "current")
                    .to_string();
                for line in diff.split_terminator('\n').take(300) {
                    eprintln!("{}", style.diff_line(line));
                }
                if diff.lines().count() > 300 || diff.lines().any(|line| line.len() > 500) {
                    eprintln!("  ! diff truncated");
                }
            }
        }
    }
}

async fn download(url: Url) -> Result<Vec<u8>, String> {
    let client = reqwest::Client::builder()
        .https_only(true)
        .referer(false)
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
        .map_err(|e| e.to_string())?;
    let error = |e: reqwest::Error| {
        if e.is_timeout() {
            "download timed out".to_owned()
        } else if e.is_connect() {
            "could not connect to HTTPS server. Check network access and TLS certificates"
                .to_owned()
        } else {
            e.without_url().to_string()
        }
    };
    let mut response = client.get(url).send().await.map_err(error)?;
    if !response.status().is_success() {
        return Err(format!("download failed ({})", response.status()));
    }
    let mut data = vec![];
    while let Some(chunk) = response.chunk().await.map_err(error)? {
        if data.len() + chunk.len() > LIMIT {
            return Err("script exceeds 1 MiB".into());
        }
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}

fn basename(s: &str) -> &str {
    s.rsplit('/').next().unwrap_or(s)
}

use crate::analysis::detectors::{is_shell, shell_wrapper};

// The execution guard intentionally also blocks ambiguous wrappers.
fn shell_sink(stage: &Stage) -> bool {
    is_shell(&stage.name)
        || stage.resolves_to_shell()
        || shell_wrapper(&stage.name) && stage.args.iter().any(|arg| is_shell(arg))
}

fn curl_url(stage: &Stage) -> Option<&str> {
    let mut url = None;
    let mut args = stage.args.iter();
    while let Some(arg) = args.next() {
        if arg == "--proto" && args.next().map(String::as_str) == Some("=https") {
            continue;
        }
        if arg.starts_with("https://") && url.is_none() {
            url = Some(arg.as_str());
        } else if !(matches!(
            arg.as_str(),
            "--silent" | "--show-error" | "--location" | "--fail" | "--tlsv1.2" | "--"
        ) || arg
            .strip_prefix('-')
            .is_some_and(|flags| !flags.is_empty() && flags.chars().all(|c| "fsSL".contains(c))))
        {
            return None;
        }
    }
    url
}

enum Source<'a> {
    Named(&'a str),
    Clipboard,
    Stdin,
}

pub struct Request<'a> {
    source: Source<'a>,
    inventory: bool,
    json: bool,
}

fn request(mut args: &[String], standalone: bool) -> Result<Request<'_>, String> {
    let (mut inventory, mut json) = (false, false);
    while let Some((flag, rest)) = args.split_first() {
        match flag.as_str() {
            "--inventory" if !inventory => inventory = true,
            "--json" if !json => json = true,
            _ => break,
        }
        args = rest;
    }
    let source = match args {
        [] if standalone && !io::stdin().is_terminal() => Source::Stdin,
        [s] if s == "-" && standalone => Source::Stdin,
        [s] if s == "--clipboard" => Source::Clipboard,
        [s] if !s.starts_with('-') => Source::Named(s),
        [flag, s] if flag == "--" => Source::Named(s),
        _ => {
            return Err(if standalone {
                cli::USAGE
            } else {
                "usage: unpipe [--json] [--inventory] URL_OR_FILE | --clipboard"
            }
            .into());
        }
    };
    Ok(Request {
        source,
        inventory,
        json,
    })
}

pub fn intercept(stages: &[Stage]) -> Option<Result<Request<'_>, String>> {
    let redirected = stages.iter().any(|s| s.access.iter().any(|a| a.redirect));
    if stages.iter().any(|s| s.name == "unpipe") {
        return Some(match stages {
            [stage] if !stage.sensitive.is_empty() => {
                Err("unpipe refuses sensitive variable expansion".into())
            }
            [stage] if !redirected => request(&stage.args, false),
            _ => Err("unpipe requires a standalone command".into()),
        });
    }
    if !stages.iter().skip(1).any(shell_sink) {
        return None;
    }
    eprintln!("sheath: blocked pipe into shell · review only");
    if let [source, _] = stages
        && !redirected
        && source.sensitive.is_empty()
        && basename(&source.name) == "curl"
        && let Some(url) = curl_url(source)
    {
        return Some(Ok(Request {
            source: Source::Named(url),
            inventory: false,
            json: false,
        }));
    }
    Some(Err(
        "producer was not run. Review the source with unpipe URL or unpipe FILE".into(),
    ))
}

pub(crate) fn analyze_text(shell: &Shell, text: &str, cli: bool) -> String {
    analysis::report(shell, text, Style::output(cli), true)
}

pub(crate) fn json(shell: &Shell, text: &str, stages: Option<&[Stage]>) -> Result<String, String> {
    analysis::json(shell, text, stages)
}

pub(crate) fn stdout(report: &str) -> Result<(), String> {
    match writeln!(io::stdout().lock(), "{report}") {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(e.to_string()),
        _ => Ok(()),
    }
}

pub async fn review(
    policy: &Policy,
    shell: &Shell,
    editor: &mut DefaultEditor,
    request: Request<'_>,
) -> Result<(), String> {
    let json = request.json;
    let report = render(shell, request, Some((policy, editor))).await?;
    if json {
        return stdout(&report);
    }
    eprintln!("{report}");
    Ok(())
}

async fn render(
    shell: &Shell,
    Request {
        source,
        inventory,
        json,
    }: Request<'_>,
    repl: Option<(&Policy, &mut DefaultEditor)>,
) -> Result<String, String> {
    let (label, key, bytes) = match source {
        Source::Stdin => (
            "stdin".into(),
            None,
            read_bounded(io::stdin().lock(), LIMIT).map_err(|e| e.to_string())?,
        ),
        Source::Clipboard => ("clipboard".into(), None, clipboard::read()?),
        Source::Named(source) if source.contains("://") => {
            let mut url = Url::parse(source).map_err(|_| "invalid URL")?;
            if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
                return Err("unpipe requires HTTPS without embedded credentials".into());
            }
            url.set_fragment(None);
            let mut display = url.clone();
            display.set_query(None);
            (
                visible(display.as_str()),
                Some(url.to_string()),
                download(url).await?,
            )
        }
        Source::Named(source) => {
            let loaded;
            let policy = match &repl {
                Some((policy, _)) => *policy,
                None => {
                    loaded = Policy::load().map_err(|error| {
                        if json {
                            "could not load Sheath policy".to_owned()
                        } else {
                            error
                        }
                    })?;
                    &loaded
                }
            };
            if policy
                .access(shell.working_dir(), Cap::ReadFile, Some(source))
                .protected
            {
                return Err("refusing to cache a protected file".into());
            }
            let path = shell.working_dir().join(source);
            let path = path.canonicalize().map_err(|e| e.to_string())?;
            (
                visible(&path.to_string_lossy()),
                Some(path.to_string_lossy().into_owned()),
                read_file(&path, LIMIT).map_err(|e| e.to_string())?,
            )
        }
    };
    if bytes.is_empty() && key.is_none() {
        return Err(format!("empty {label} input"));
    }
    if bytes.contains(&0) {
        return Err("NUL in script · refusing binary input".into());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| "script is not UTF-8")?;
    if json {
        // JSON keeps the same named-source baseline without prompts, diffs,
        // terminal colors, source labels or cache chatter on either stream.
        if let Some(key) = key {
            let sha1 = hash(&SHA1_FOR_LEGACY_USE_ONLY, text.as_bytes());
            if let Err(e) = snapshot(&key, &sha1, text) {
                eprintln!("unpipe: cache unavailable: {}", e.kind());
            }
        }
        return analysis::json(shell, text, None);
    }
    let style = Style::output(repl.is_none());
    let header = format!(
        "{}\n  Source   {label}",
        style.heading("── unpipe · Script review ───────────────────────────────")
    );
    let standalone = repl.is_none();
    if !standalone {
        eprintln!("{header}");
    }
    if let Some(key) = key {
        let mut interactive;
        let editor = match repl {
            Some((_, editor)) => Some(editor),
            None if io::stdin().is_terminal()
                && io::stdout().is_terminal()
                && io::stderr().is_terminal() =>
            {
                interactive = DefaultEditor::new().map_err(|e| e.to_string())?;
                Some(&mut interactive)
            }
            None => None,
        };
        compare(editor, &key, text, Style::output(false));
    }
    let report = analysis::report(shell, text, style, inventory);
    Ok(if standalone {
        format!("{header}\n{report}")
    } else {
        report
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clipboard_request_accepts_json_without_reading_the_clipboard() {
        for standalone in [false, true] {
            let args = ["--json".to_owned(), "--clipboard".to_owned()];
            let request = request(&args, standalone).unwrap();
            assert!(request.json && matches!(request.source, Source::Clipboard));
        }
    }

    #[test]
    fn diff_escapes_untrusted_controls_before_adding_terminal_colors() {
        let line = "+ok\x1b[2J\u{202e}";
        let plain = "+ok<U+001B>[2J<U+202E>";
        assert_eq!(Style(false).diff_line(line), plain);
        assert_eq!(
            Style(true).diff_line(line),
            format!("\x1b[32m{plain}\x1b[0m")
        );
        assert_eq!(Style(true).diff_line("-old"), "\x1b[31m-old\x1b[0m");
    }
}
