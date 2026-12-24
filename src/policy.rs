use serde::Deserialize;
use std::{
    collections::BTreeMap,
    env, fs,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Cap {
    ReadFile,
    ReadDir,
    ReadMeta,
    WriteFile,
    AppendFile,
    DeleteFile,
    CreateDir,
    DeleteDir,
    Network,
    RunCommand,
    RunScript,
    SetEnv,
    Unknown,
}

impl Cap {
    pub fn read_only(self) -> bool {
        matches!(self, Self::ReadFile | Self::ReadDir | Self::ReadMeta)
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Origin {
    Builtin,
    System,
    User,
    Untrusted,
}

#[derive(Debug)]
pub struct Access {
    pub cap: Cap,
    pub target: Option<String>,
    pub protected: bool,
    pub redirect: bool,
}

#[derive(Debug)]
pub struct Stage {
    pub executable: PathBuf,
    pub origin: Origin,
    pub args: Vec<String>,
    pub role: Option<String>,
    pub access: Vec<Access>,
    pub sensitive: Vec<String>,
}

impl Stage {
    pub fn needs_confirmation(&self) -> bool {
        self.origin == Origin::Untrusted
            || !self.sensitive.is_empty()
            || self
                .access
                .iter()
                .any(|a| a.protected || !a.cap.read_only())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    system_dirs: Vec<PathBuf>,
    user_dirs: Vec<PathBuf>,
    #[serde(default)]
    user_link_roots: Vec<PathBuf>,
    protected: Vec<PathBuf>,
    pub safe_env: Vec<String>,
    roles: BTreeMap<String, Vec<Cap>>,
    when: Vec<Rule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    tool: Vec<String>,
    role: Option<String>,
    caps: Option<Vec<Cap>>,
    #[serde(default)]
    any_arg: Vec<String>,
    #[serde(default)]
    first_only: bool,
    flags: Option<String>,
    #[serde(default)]
    long_flags: Vec<String>,
    #[serde(default)]
    skip: usize,
    default_path: Option<String>,
    destination: Option<Vec<Cap>>,
}

impl Rule {
    fn matches(&self, name: &str, args: &[String]) -> bool {
        self.tool.iter().any(|n| n == name)
            && (self.any_arg.is_empty()
                || args
                    .iter()
                    .take(if self.first_only { 1 } else { args.len() })
                    .take_while(|a| self.flags.is_none() || *a != "--")
                    .any(|a| self.any_arg.contains(a)))
    }

    fn operands<'a>(&self, mut args: &'a [String]) -> Result<&'a [String], ()> {
        let Some(flags) = &self.flags else {
            return Ok(&[]);
        };
        while let [arg, rest @ ..] = args {
            if arg == "--" {
                return Ok(rest.get(self.skip..).unwrap_or_default());
            }
            if !arg.starts_with('-') || arg == "-" {
                break;
            }
            if !self.long_flags.contains(arg) && !arg[1..].chars().all(|c| flags.contains(c)) {
                return Err(());
            }
            args = rest;
        }
        if args.iter().any(|s| s.starts_with('-') && s != "-") {
            return Err(());
        }
        Ok(args.get(self.skip..).unwrap_or_default())
    }
}

fn home(path: &Path) -> PathBuf {
    if let Ok(rest) = path.strip_prefix("~")
        && let Some(dir) = env::var_os("HOME")
    {
        return PathBuf::from(dir).join(rest);
    }
    path.to_owned()
}

// Resolve existing parents even for a redirect to a new file.
fn resolved(path: &Path) -> PathBuf {
    for ancestor in path.ancestors() {
        if let Ok(base) = ancestor.canonicalize() {
            let rest = path.strip_prefix(ancestor).unwrap();
            return if rest.as_os_str().is_empty() {
                base
            } else {
                base.join(rest)
            };
        }
    }
    path.to_owned()
}

impl Policy {
    pub fn load() -> Result<Self, String> {
        match env::var_os("SHEATH_POLICY") {
            Some(path) => {
                Self::parse(&fs::read_to_string(&path).map_err(|e| format!("{path:?}: {e}"))?)
            }
            None => Self::parse(include_str!("../policies/default.toml")),
        }
    }

    fn parse(text: &str) -> Result<Self, String> {
        let mut policy: Self = toml::from_str(text).map_err(|e| e.to_string())?;
        for rule in &policy.when {
            match (&rule.role, &rule.caps) {
                (Some(role), None)
                    if policy.roles.get(role).is_some_and(|caps| !caps.is_empty()) => {}
                (None, Some(_)) => {}
                _ => {
                    return Err(format!(
                        "expected one known role or caps for {:?}",
                        rule.tool
                    ));
                }
            }
        }
        for dir in policy
            .system_dirs
            .iter_mut()
            .chain(&mut policy.user_dirs)
            .chain(&mut policy.user_link_roots)
            .chain(&mut policy.protected)
        {
            *dir = home(dir);
            if !dir.is_absolute() {
                return Err(format!("expected absolute policy path: {dir:?}"));
            }
        }
        // Match both configured names and their physical locations.
        let aliases = policy
            .protected
            .iter()
            .map(|root| resolved(root))
            .collect::<Vec<_>>();
        policy.protected.extend(aliases);
        policy.protected.sort();
        policy.protected.dedup();
        Ok(policy)
    }

    pub fn origin(&self, executable: &Path) -> Origin {
        let Ok(real) = executable.canonicalize() else {
            return Origin::Untrusted;
        };
        let Some(parent) = executable.parent() else {
            return Origin::Untrusted;
        };
        if self.user_dirs.iter().any(|dir| parent == dir)
            && self.user_link_roots.iter().any(|dir| real.starts_with(dir))
        {
            return Origin::User;
        }
        if real.file_name() != executable.file_name() {
            return Origin::Untrusted;
        }
        for (dirs, kind) in [
            (&self.system_dirs, Origin::System),
            (&self.user_dirs, Origin::User),
        ] {
            if dirs
                .iter()
                .any(|dir| parent == dir && real.parent() == Some(resolved(dir).as_path()))
            {
                return kind;
            }
        }
        Origin::Untrusted
    }

    pub fn access(&self, cwd: &Path, cap: Cap, target: Option<&str>) -> Access {
        let protected = target.is_some_and(|s| {
            let path = cwd.join(s);
            if self.protected.iter().any(|root| path.starts_with(root)) {
                return true;
            }
            let real = resolved(&path);
            self.protected.iter().any(|root| real.starts_with(root))
        });
        Access {
            cap,
            redirect: false,
            target: target.map(str::to_owned),
            protected,
        }
    }

    pub fn classify(
        &self,
        cwd: &Path,
        name: &str,
        args: &[String],
    ) -> (Option<String>, Vec<Access>) {
        let unknown = || (None, vec![self.access(cwd, Cap::Unknown, None)]);
        let Some(rule) = self.when.iter().find(|r| r.matches(name, args)) else {
            return unknown();
        };
        let caps = match &rule.role {
            Some(role) => &self.roles[role],
            None => rule.caps.as_ref().unwrap(),
        };
        let Ok(mut paths) = rule.operands(args) else {
            return unknown();
        };
        let mut access = vec![];
        if let Some(dest) = &rule.destination {
            let Some((last, sources)) = paths.split_last() else {
                return unknown();
            };
            access.extend(dest.iter().map(|&cap| self.access(cwd, cap, Some(last))));
            paths = sources;
        }
        for &cap in caps {
            if paths.is_empty() {
                let default = rule
                    .default_path
                    .as_ref()
                    .map(|p| home(Path::new(p)).to_string_lossy().into_owned());
                access.push(self.access(cwd, cap, default.as_deref()));
            } else {
                access.extend(paths.iter().map(|path| self.access(cwd, cap, Some(path))));
            }
        }
        (rule.role.clone(), access)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Cap::*;

    const DEFAULT: &str = include_str!("../policies/default.toml");

    fn classify(name: &str, args: &[&str]) -> Vec<Cap> {
        let policy = Policy::parse(DEFAULT).unwrap();
        policy
            .classify(
                Path::new("/"),
                name,
                &args.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            )
            .1
            .into_iter()
            .map(|a| a.cap)
            .collect()
    }

    #[test]
    fn roles_and_specific_flags() {
        assert_eq!(classify("find", &["."]), [ReadDir, ReadMeta]);
        assert_eq!(classify("find", &[".", "-exec", "echo"]), [RunCommand]);
        assert_eq!(classify("find", &[".", "-delete"]), [DeleteFile]);
        assert_eq!(classify("python3", &["-c", "pass"]), [RunScript]);
        assert_eq!(classify("ping", &["example.org"]), [Network]);
        assert_eq!(classify("grep", &["-f", "pattern"]), [Unknown]);
    }

    #[test]
    fn capabilities_distinguish_file_operations() {
        assert_eq!(classify("tee", &["-a", "log"]), [AppendFile]);
        assert_eq!(classify("tee", &["--append", "log"]), [AppendFile]);
        assert_eq!(classify("tee", &["--", "-a"]), [WriteFile]);
        assert_eq!(classify("rm", &["a"]), [DeleteFile]);
        assert_eq!(classify("cp", &["a", "b"]), [WriteFile, ReadFile]);
        assert_eq!(classify("stat", &["a"]), [ReadMeta]);
        assert_eq!(classify("mkdir", &["-p", "dir"]), [CreateDir]);
    }

    #[test]
    fn custom_role_changes_the_review() {
        let p = Policy::parse(&DEFAULT.replace(
            "read = [\"read_file\"]",
            "read = [\"read_meta\", \"write_file\"]",
        ))
        .unwrap();
        let (_, access) = p.classify(Path::new("/"), "cat", &["file".into()]);
        assert_eq!(
            access.iter().map(|a| a.cap).collect::<Vec<_>>(),
            [ReadMeta, WriteFile]
        );
    }

    #[test]
    fn invalid_roles_and_caps_fail_closed() {
        assert!(Policy::parse(&DEFAULT.replace("role = \"list\"", "role = \"missing\"")).is_err());
        assert!(Policy::parse(&DEFAULT.replace("delete_file", "delte_file")).is_err());
    }

    #[test]
    fn operand_and_protection_boundaries() {
        let p = Policy::parse(DEFAULT).unwrap();
        let cwd = Path::new("/");
        let (_, requests) = p.classify(
            cwd,
            "grep",
            &["-i".into(), "term".into(), "/etc/example".into()],
        );
        assert_eq!(requests.len(), 1);
        assert!(requests[0].protected);
        assert!(!p.access(cwd, ReadFile, Some("/etcetera")).protected);
        assert_eq!(p.origin(Path::new("/bin/ls")), Origin::System);
    }
}
