use std::process::{Command, Stdio};

// Never resolve helpers through the reviewed directory or interpolate clipboard
// bytes into arguments. The helper is a producer, not a shell.
pub(super) fn read() -> Result<Vec<u8>, String> {
    #[cfg(target_os = "macos")]
    {
        read_from("/usr/bin/pbpaste", &["-Prefer", "txt"])
    }
    #[cfg(not(target_os = "macos"))]
    {
        if std::env::var_os("WAYLAND_DISPLAY").is_some()
            && std::path::Path::new("/usr/bin/wl-paste").is_file()
        {
            return read_from("/usr/bin/wl-paste", &["--no-newline", "--type", "text"]);
        }
        if std::env::var_os("DISPLAY").is_some() {
            if std::path::Path::new("/usr/bin/xclip").is_file() {
                return read_from("/usr/bin/xclip", &["-selection", "clipboard", "-out"]);
            }
            if std::path::Path::new("/usr/bin/xsel").is_file() {
                return read_from("/usr/bin/xsel", &["--clipboard", "--output"]);
            }
        }
        Err("no clipboard reader available. Use wl-paste (Wayland), xclip or xsel (X11), or pipe text to unpipe".into())
    }
}

fn read_from(program: &str, args: &[&str]) -> Result<Vec<u8>, String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("cannot start {program}: {e}"))?;
    let bytes = super::read_bounded(child.stdout.take().unwrap(), super::LIMIT);
    if bytes.is_err() {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|e| e.to_string())?;
    let bytes = bytes.map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(format!("cannot read clipboard via {program} ({status})"));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_literal_helper_output_and_rejects_failed_helpers() {
        // Exercise the process boundary without accessing the system clipboard.
        let text = "echo hello | sh\n";
        assert_eq!(
            read_from("/usr/bin/printf", &["%s", text]).unwrap(),
            text.as_bytes()
        );
        assert!(read_from("/usr/bin/false", &[]).is_err());
    }

    #[test]
    fn clipboard_is_an_explicit_source_in_both_interfaces() {
        for standalone in [true, false] {
            let args = ["--inventory".into(), "--clipboard".into()];
            let req = super::super::request(&args, standalone).unwrap();
            assert!(req.inventory && matches!(req.source, super::super::Source::Clipboard));
        }
    }
}
