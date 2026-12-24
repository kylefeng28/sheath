//! Review downloaded scripts as data. Never dispatch the original pipeline.
mod analysis;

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

fn visible(s: &str) -> String {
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
    let mut data = vec![];
    fs::File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut data)?;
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

fn compare(editor: &mut DefaultEditor, key: &str, text: &str) {
    let sha1 = hash(&SHA1_FOR_LEGACY_USE_ONLY, text.as_bytes());
    eprintln!("  SHA-1 {sha1}");
    match snapshot(key, &sha1, text) {
        Err(e) => eprintln!("  ! cache unavailable: {e}"),
        Ok(None) => eprintln!("  First review · no previous snapshot"),
        Ok(Some(old)) if old == text => eprintln!("  Unchanged since last review"),
        Ok(Some(old)) => {
            eprintln!(
                "  Changed · previous SHA-1 {}",
                hash(&SHA1_FOR_LEGACY_USE_ONLY, old.as_bytes())
            );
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
                    eprintln!("{}", visible(&line.chars().take(500).collect::<String>()));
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
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
        .map_err(|e| e.to_string())?;
    let error = |e: reqwest::Error| e.without_url().to_string();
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

fn shell_sink(stage: &Stage) -> bool {
    let is_shell = |s: &str| {
        matches!(
            basename(s),
            "sh" | "bash" | "dash" | "ash" | "zsh" | "ksh" | "fish"
        )
    };
    is_shell(&stage.name)
        || matches!(
            basename(&stage.name),
            "sudo" | "doas" | "env" | "command" | "nice" | "nohup" | "xargs" | "busybox" | "time"
        ) && stage.args.iter().any(|arg| is_shell(arg))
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

pub fn intercept(stages: &[Stage]) -> Option<Result<&str, String>> {
    let redirected = stages.iter().any(|s| s.access.iter().any(|a| a.redirect));
    if stages.iter().any(|s| s.name == "unpipe") {
        return Some(match stages {
            [stage] if !stage.sensitive.is_empty() => {
                Err("unpipe refuses sensitive variable expansion".into())
            }
            [stage] if stage.args.len() == 1 && !redirected => Ok(&stage.args[0]),
            _ => Err("usage: unpipe URL_OR_FILE (standalone only)".into()),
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
        return Some(Ok(url));
    }
    Some(Err(
        "producer was not run. Review the source with unpipe URL or unpipe FILE".into(),
    ))
}

pub async fn review(
    policy: &Policy,
    shell: &Shell,
    editor: &mut DefaultEditor,
    source: &str,
) -> Result<(), String> {
    let (key, bytes) = if source.contains("://") {
        let mut url = Url::parse(source).map_err(|_| "invalid URL")?;
        if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
            return Err("unpipe requires HTTPS without embedded credentials".into());
        }
        url.set_fragment(None);
        eprintln!(
            "unpipe · fetching from {}",
            visible(url.host_str().unwrap_or_default())
        );
        (url.to_string(), download(url).await?)
    } else {
        if policy
            .access(shell.working_dir(), Cap::ReadFile, Some(source))
            .protected
        {
            return Err("refusing to cache a protected file".into());
        }
        let path = shell.working_dir().join(source);
        let path = path.canonicalize().map_err(|e| e.to_string())?;
        eprintln!("unpipe · {}", visible(&path.to_string_lossy()));
        (
            path.to_string_lossy().into_owned(),
            read_file(&path, LIMIT).map_err(|e| e.to_string())?,
        )
    };
    if bytes.contains(&0) {
        return Err("NUL in script · refusing binary input".into());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| "script is not UTF-8")?;
    compare(editor, &key, text);
    eprintln!("{}", analysis::report(shell, text));
    Ok(())
}
