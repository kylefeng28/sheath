//! A separate Brush process opens redirects and launches the entire approved
//! pipeline after sandbox-exec applies the profile. Never retry outside it.
use crate::policy::{Sandbox, resolved};
use brush_core::{Shell, ShellValue};
use brush_parser::ast::Program;
use command_fds::{CommandFdExt, FdMapping};
use std::{
    collections::BTreeSet,
    env,
    fs::File,
    io::{self, Read, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
    os::unix::process::ExitStatusExt,
    process::Command,
};

pub const WORKER: &str = "--sandbox-worker";
const PROGRAM_FD: i32 = 3;

impl Sandbox {
    fn profile(&self) -> io::Result<String> {
        let mut profile = String::from("(version 1)\n(allow default)\n");
        for (operations, paths) in [
            ("file-read* file-write*", &self.deny_read_write),
            ("file-write*", &self.deny_write),
        ] {
            if paths.is_empty() {
                continue;
            }
            profile.push_str(&format!("(deny {operations}\n"));
            // Include both spellings for symlinks and macOS aliases like /var.
            let names: BTreeSet<_> = paths
                .iter()
                .flat_map(|p| [p.clone(), resolved(p)])
                .collect();
            for name in names {
                let path = name
                    .to_str()
                    .filter(|p| p.starts_with('/') && !p.chars().any(char::is_control))
                    .ok_or_else(|| io::Error::other("invalid sandbox path"))?;
                let literal = path.replace('\\', "\\\\").replace('"', "\\\"");
                profile.push_str(&format!("  (subpath \"{literal}\")\n"));
            }
            profile.push_str(")\n");
        }
        Ok(profile)
    }

    pub fn run(&self, shell: &Shell, program: &Program) -> io::Result<u8> {
        if !cfg!(target_os = "macos") {
            return Err(io::Error::other("Seatbelt requires macOS"));
        }
        let mut command = Command::new("/usr/bin/sandbox-exec");
        command
            .arg("-p")
            .arg(self.profile()?)
            .arg(env::current_exe()?)
            .arg(WORKER)
            .current_dir(shell.working_dir())
            .env_clear();
        for (name, variable) in shell.env().iter_exported() {
            if let ShellValue::String(value) = variable.resolve_value(shell) {
                command.env(name, value);
            }
        }

        // Keep both stdin and command-line arguments free of the serialized AST.
        let bytes = serde_json::to_vec(program)?;
        let (reader, mut writer) = UnixStream::pair()?;
        command
            .fd_mappings(vec![FdMapping {
                parent_fd: reader.into(),
                child_fd: PROGRAM_FD,
            }])
            .map_err(io::Error::other)?;
        let mut child = command.spawn()?;
        drop(command);
        // A launcher failure must abort an if statement, not select its else branch.
        let ready = writer
            .write_all(&bytes)
            .and_then(|_| writer.shutdown(Shutdown::Write))
            .and_then(|_| writer.read_exact(&mut [0]));
        drop(writer);
        let status = child.wait()?;
        ready.map_err(|e| io::Error::other(format!("worker failed to start: {e}")))?;
        Ok(status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)) as u8)
    }
}

pub fn read_program() -> Result<Program, Box<dyn std::error::Error>> {
    use command_fds::inherited::{init_inherited_fds, take_fd_ownership};
    // SAFETY: called at process entry before creating Tokio or opening any files.
    unsafe { init_inherited_fds()? };
    let mut file = File::from(take_fd_ownership(PROGRAM_FD)?);
    let program = serde_json::from_reader(io::BufReader::new(&file))?;
    file.write_all(&[1])?;
    Ok(program)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_escapes_strings_and_preserves_access_modes() {
        let mut rules = Sandbox {
            deny_read_write: vec!["/private/test/with \"quotes\"".into()],
            deny_write: vec!["/private/test/back\\slash".into()],
        };
        let profile = rules.profile().unwrap();
        assert!(profile.starts_with("(version 1)\n(allow default)\n"));
        let (both, write) = profile.split_once("(deny file-write*\n").unwrap();
        assert!(both.contains("(deny file-read* file-write*"));
        assert!(both.contains(r#"with \"quotes\""#));
        assert!(write.contains(r#"back\\slash"#));
        rules.deny_write.push("/bad\nname".into());
        assert!(rules.profile().is_err());
    }
}
