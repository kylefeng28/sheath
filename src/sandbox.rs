//! Delegate policy enforcement to nono. The Seatbelt worker remains available
//! as a fallback. Never retry a failed launch with a different policy.
use crate::policy::{Origin, Policy, Sandbox, Stage, resolved};
use brush_core::{Shell, ShellValue};
use brush_parser::ast::Program;
use command_fds::{CommandFdExt, FdMapping};
use serde::Deserialize;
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
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum Backend {
    Nono {
        #[serde(default)]
        profile: Option<String>,
        #[serde(default)]
        args: Vec<String>,
    },
    Seatbelt,
}

impl Backend {
    pub fn validate(&self) -> Result<(), String> {
        if let Self::Nono { profile, args } = self {
            if profile.as_ref().is_some_and(|s| {
                s.trim().is_empty() || s.starts_with('-') || s.contains(char::is_control)
            }) {
                return Err("invalid nono profile name".into());
            }
            if args
                .iter()
                .any(|s| s == "--" || s.contains(char::is_control))
                || args.first().is_some_and(|s| !s.starts_with('-'))
            {
                return Err("expected nono flags without a command or -- separator".into());
            }
        }
        Ok(())
    }

    pub fn label(&self) -> String {
        match self {
            Self::Seatbelt => "Seatbelt".into(),
            Self::Nono { profile, args } => {
                let mut label = "nono".to_owned();
                if let Some(p) = profile {
                    label.push_str(&format!(" · {p}"));
                }
                if !args.is_empty() {
                    label.push_str(" · custom flags");
                }
                label
            }
        }
    }

    pub fn select<'a>(
        policy: &'a Policy,
        stages: &'a [Stage],
        choice: Option<&'a Self>,
    ) -> Result<Option<&'a Self>, String> {
        if choice.is_some() {
            return Ok(choice);
        }
        let mut routes = stages.iter().filter_map(|stage| stage.backend.as_ref());
        let route = routes.next();
        if routes.any(|r| Some(r) != route) {
            return Err(
                "conflicting sandbox profiles in pipeline. Use Ctrl-X Ctrl-P to choose one".into(),
            );
        }
        Ok(route.or(policy.default_sandbox.as_ref()))
    }
}

// The picker and launcher must agree on option order and the argument boundary.
pub fn nono_args<'a>(profile: Option<&'a str>, args: &'a [String]) -> Vec<&'a str> {
    let mut result = vec!["run", "--silent"];
    if let Some(profile) = profile {
        result.extend(["-p", profile]);
    }
    result.push("--allow-cwd");
    result.extend(
        args.iter()
            .map(String::as_str)
            .filter(|arg| *arg != "--allow-cwd"),
    );
    result.push("--");
    result
}

pub struct Launcher {
    executable: std::path::PathBuf,
    backend: Backend,
}

impl Launcher {
    pub fn select(
        policy: &Policy,
        shell: &Shell,
        stages: &[Stage],
        choice: Option<&Backend>,
    ) -> Result<Self, String> {
        let route = Backend::select(policy, stages, choice)?;
        let seatbelt = || Self {
            executable: "/usr/bin/sandbox-exec".into(),
            backend: Backend::Seatbelt,
        };
        if route == Some(&Backend::Seatbelt) {
            return Ok(seatbelt());
        }
        let Some(executable) = crate::plan::lookup(shell, "nono") else {
            if route.is_none() && cfg!(target_os = "macos") {
                eprintln!("sheath: nono missing from PATH, using Seatbelt");
                return Ok(seatbelt());
            }
            return Err("nono missing from PATH. Use Ctrl-X Ctrl-P to select Seatbelt".into());
        };
        if !matches!(policy.origin(&executable), Origin::System | Origin::User) {
            return Err(format!("untrusted nono launcher {executable:?}"));
        }
        Ok(Self {
            executable,
            backend: route.cloned().unwrap_or(Backend::Nono {
                profile: None,
                args: vec![],
            }),
        })
    }

    pub fn is_nono(&self) -> bool {
        matches!(self.backend, Backend::Nono { .. })
    }

    pub fn label(&self) -> String {
        self.backend.label()
    }

    pub fn run(
        &self,
        sandbox: &Sandbox,
        shell: &Shell,
        stages: &[Stage],
        program: &Program,
        condition: bool,
    ) -> io::Result<u8> {
        let mut command = Command::new(&self.executable);
        match &self.backend {
            Backend::Seatbelt => {
                if !cfg!(target_os = "macos") {
                    return Err(io::Error::other("Seatbelt requires macOS"));
                }
                command.arg("-p").arg(sandbox.profile()?);
            }
            Backend::Nono { profile, args } => {
                command.args(nono_args(profile.as_deref(), args));
            }
        }
        command.current_dir(shell.working_dir()).env_clear();
        for (name, variable) in shell.env().iter_exported() {
            if let ShellValue::String(value) = variable.resolve_value(shell) {
                command.env(name, value);
            }
        }
        // Give nono the actual tool whenever Brush does not need to open files
        // or coordinate stages. Always pass argv directly without shell parsing.
        // Conditions need the worker handshake to distinguish sandbox startup
        // failure from a normal false result.
        if !condition
            && self.is_nono()
            && let [stage] = stages
            && stage.origin != Origin::Builtin
            && !stage.access.iter().any(|a| a.redirect)
        {
            let status = command.arg(&stage.name).args(&stage.args).status()?;
            return Ok(exit_code(status));
        }
        command.arg(env::current_exe()?).arg(WORKER);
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
        // nono can fail before the worker acknowledges the program.
        if self.is_nono() && status.code() == Some(127) {
            return Ok(127);
        }
        ready.map_err(|e| io::Error::other(format!("worker failed to start: {e}")))?;
        Ok(exit_code(status))
    }
}

fn exit_code(status: std::process::ExitStatus) -> u8 {
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)) as u8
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
