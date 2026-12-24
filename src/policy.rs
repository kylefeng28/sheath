use crate::sandbox::Backend;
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
    UserAlias,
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
    pub name: String,
    pub backend: Option<Backend>,
    pub always_prompt: bool,
    pub executable: PathBuf,
    pub origin: Origin,
    pub args: Vec<String>,
    pub role: Option<String>,
    pub access: Vec<Access>,
    pub sensitive: Vec<String>,
}

impl Stage {
    pub fn needs_confirmation(&self, sandboxed: bool) -> bool {
        if self.always_prompt || (sandboxed && self.backend.is_some()) {
            return self.always_prompt;
        }
        matches!(self.origin, Origin::Untrusted | Origin::UserAlias)
            || !self.sensitive.is_empty()
            || self
                .access
                .iter()
                .any(|a| a.protected || !a.cap.read_only())
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Sandbox {
    pub deny_read_write: Vec<PathBuf>,
    pub deny_write: Vec<PathBuf>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub ps1: Option<String>,
    pub sandbox: Sandbox,
    pub default_sandbox: Option<Backend>,
    system_dirs: Vec<PathBuf>,
    user_dirs: Vec<PathBuf>,
    user_link_roots: Vec<PathBuf>,
    protected: Vec<PathBuf>,
    pub safe_env: Vec<String>,
    roles: BTreeMap<String, Vec<Cap>>,
    when: Vec<Rule>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Prompt {
    Always,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    #[serde(deserialize_with = "tools")]
    tool: Vec<String>,
    sandbox: Option<Backend>,
    prompt: Option<Prompt>,
    role: Option<String>,
    caps: Option<Vec<Cap>>,
    #[serde(default)]
    any_arg: Vec<String>,
    #[serde(default)]
    first_only: bool,
    syntax: Option<crate::operands::Syntax>,
    flags: Option<String>,
    #[serde(default)]
    value_flags: String,
    #[serde(default)]
    long_flags: Vec<String>,
    #[serde(default)]
    skip: usize,
    default_path: Option<String>,
    destination: Option<Vec<Cap>>,
}

fn tools<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Tools {
        One(String),
        Many(Vec<String>),
    }
    Ok(match Tools::deserialize(d)? {
        Tools::One(name) => vec![name],
        Tools::Many(names) => names,
    })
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
            args = rest;
            if self.long_flags.contains(arg) {
                continue;
            }
            let mut options = arg[1..].chars();
            while let Some(c) = options.next() {
                if !flags.contains(c) {
                    return Err(());
                }
                if self.value_flags.contains(c) {
                    if options.as_str().is_empty() {
                        args = args.get(1..).ok_or(())?;
                    }
                    break;
                }
            }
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
pub(crate) fn resolved(path: &Path) -> PathBuf {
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
        let default = include_str!("../policies/default.toml");
        if let Some(path) = env::var_os("SHEATH_POLICY") {
            let text = fs::read_to_string(&path).map_err(|e| format!("{path:?}: {e}"))?;
            return Self::parse(&text);
        }
        let path = home(Path::new("~/.config/sheath/config.toml"));
        if !path.is_absolute() {
            return Err("HOME must be absolute".into());
        }
        match fs::read_to_string(&path) {
            Ok(text) => Self::merge(default, &text).map_err(|e| format!("{path:?}: {e}")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::parse(default),
            Err(e) => Err(format!("{path:?}: {e}")),
        }
    }

    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        Self::merge(text, "")
    }

    fn merge(base: &str, extra: &str) -> Result<Self, String> {
        let mut policy: Self = toml::from_str(base).map_err(|e| e.to_string())?;
        let mut user: Self = toml::from_str(extra).map_err(|e| e.to_string())?;
        if policy.sandbox.deny_read_write.is_empty() && policy.sandbox.deny_write.is_empty() {
            // Preserve protection for older full profiles without a sandbox section.
            policy.sandbox = toml::from_str::<Self>(include_str!("../policies/default.toml"))
                .map_err(|e| e.to_string())?
                .sandbox;
        }
        policy.ps1 = user.ps1.or(policy.ps1);
        policy.default_sandbox = user.default_sandbox.or(policy.default_sandbox);
        if let Some(backend) = &policy.default_sandbox {
            backend.validate()?;
        }
        policy.system_dirs.extend(user.system_dirs);
        policy.user_dirs.extend(user.user_dirs);
        policy.user_link_roots.extend(user.user_link_roots);
        policy.safe_env.extend(user.safe_env);
        policy.protected.extend(user.protected);
        policy
            .sandbox
            .deny_read_write
            .extend(user.sandbox.deny_read_write);
        policy.sandbox.deny_write.extend(user.sandbox.deny_write);
        policy
            .protected
            .extend(policy.sandbox.deny_read_write.iter().cloned());
        policy.roles.extend(user.roles);
        user.when.append(&mut policy.when);
        policy.when = user.when;
        for rule in &policy.when {
            if let Some(backend) = &rule.sandbox {
                backend.validate()?;
            }
            match (&rule.role, &rule.caps) {
                (None, None) if rule.sandbox.is_some() || rule.prompt.is_some() => {}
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
            .chain(&mut policy.sandbox.deny_read_write)
            .chain(&mut policy.sandbox.deny_write)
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
            // Rustup and similar tools dispatch by argv[0]. Trust the directory
            // but require review before relying on an alias's capabilities.
            if self
                .user_dirs
                .iter()
                .any(|dir| parent == dir && real.parent() == Some(resolved(dir).as_path()))
            {
                return Origin::UserAlias;
            }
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

    // A sandbox override must not hide an existing mandatory review.
    pub fn always_prompt(&self, name: &str, args: &[String]) -> bool {
        self.when
            .iter()
            .any(|r| matches!(r.prompt, Some(Prompt::Always)) && r.matches(name, args))
    }

    pub fn backend(&self, name: &str, args: &[String]) -> Option<Backend> {
        self.when
            .iter()
            .find(|r| r.sandbox.is_some() && r.matches(name, args))
            .and_then(|r| r.sandbox.clone())
    }

    pub fn classify(
        &self,
        cwd: &Path,
        name: &str,
        args: &[String],
    ) -> (Option<String>, Vec<Access>) {
        let unknown = || (None, vec![self.access(cwd, Cap::Unknown, None)]);
        let Some(rule) = self
            .when
            .iter()
            .find(|r| (r.role.is_some() || r.caps.is_some()) && r.matches(name, args))
        else {
            return unknown();
        };
        let caps = match &rule.role {
            Some(role) => &self.roles[role],
            None => rule.caps.as_ref().unwrap(),
        };
        let parsed = match rule.syntax {
            Some(syntax) => syntax.parse(args),
            None => rule.operands(args).map(|paths| (paths, None)),
        };
        let Ok((mut paths, extra)) = parsed else {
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
        for cap in caps.iter().copied().chain(extra) {
            if cap == Cap::ReadFile
                && paths.is_empty()
                && (rule.flags.is_some() || rule.syntax.is_some())
            {
                continue;
            }
            if cap == Cap::RunScript {
                access.push(self.access(cwd, cap, None));
            } else if paths.is_empty() {
                let default = rule
                    .default_path
                    .as_ref()
                    .map(|p| home(Path::new(p)).to_string_lossy().into_owned());
                access.push(self.access(cwd, cap, default.as_deref()));
            } else {
                access.extend(
                    paths
                        .iter()
                        .filter(|path| cap != Cap::ReadFile || *path != "-")
                        .map(|path| self.access(cwd, cap, Some(path))),
                );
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

    #[test]
    fn user_policy_is_additive_and_specific_rules_win() {
        let extra = r#"
user_dirs = ["~/.cargo/bin"]
[roles]
local = ["read_meta"]
[[when]]
tool = ["cat"]
role = "local"
[sandbox]
deny_read_write = ["~/private"]
deny_write = ["/sample"]
"#;
        let p = Policy::merge(DEFAULT, extra).unwrap();
        let cargo = home(Path::new("~/.cargo/bin"));
        assert!(!Policy::parse(DEFAULT).unwrap().user_dirs.contains(&cargo));
        assert!(p.user_dirs.contains(&cargo));
        assert!(p.user_dirs.contains(&PathBuf::from("/opt/homebrew/bin")));
        assert!(p.sandbox.deny_write.contains(&PathBuf::from("/sample")));
        assert!(
            p.sandbox
                .deny_write
                .contains(&home(Path::new("~/Documents")))
        );
        assert!(
            p.sandbox
                .deny_read_write
                .contains(&home(Path::new("~/private")))
        );
        assert_eq!(p.classify(Path::new("/"), "cat", &[]).1[0].cap, ReadMeta);
        assert!(Policy::merge(DEFAULT, "[sandbox]\ndeny_writes = []").is_err());
    }

    #[test]
    fn common_reads_and_find_predicates() {
        assert_eq!(classify("less", &[]), []);
        assert_eq!(classify("less", &["-R", "log"]), [ReadFile]);
        assert_eq!(classify("df", &["-h"]), [ReadMeta]);
        assert_eq!(classify("man", &["3", "printf"]), [ReadFile]);
        assert_eq!(classify("head", &["-n", "10", "log"]), [ReadFile]);
        assert_eq!(classify("date", &["010112002025"]), [Unknown]);
        let args = ["-L", "src", "-name", "*.rs", "-type", "f", "-print"].map(String::from);
        let (_, access) = Policy::parse(DEFAULT)
            .unwrap()
            .classify(Path::new("/"), "find", &args);
        assert_eq!(access.len(), 2);
        assert!(
            access
                .iter()
                .all(|a| a.cap.read_only() && a.target.as_deref() == Some("src"))
        );
        assert_eq!(classify("find", &[".", "-okdir", "echo"]), [RunCommand]);
        assert_eq!(classify("find", &[".", "-fprint", "out"]), [WriteFile]);
    }

    #[test]
    fn filters_distinguish_expressions_from_files() {
        assert_eq!(classify("sed", &["-n", "1p"]), []);
        assert_eq!(classify("awk", &["-F:", "{print $1}", "input"]), [ReadFile]);
        assert_eq!(
            classify("sed", &["-E", "-e", "s/x/y/g", "file"]),
            [ReadFile]
        );
        for args in [
            vec!["-i", "", "s/x/y/", "file"],
            vec!["-i.bak", "s/x/y/", "file"],
            vec!["--in-place", "s/x/y/", "file"],
        ] {
            assert_eq!(classify("sed", &args), [ReadFile, WriteFile]);
        }
        assert_eq!(
            classify("awk", &["-i", "inplace", "{print}", "file"]),
            [ReadFile, WriteFile]
        );
        assert_eq!(classify("awk", &["{system($1)}"]), [RunScript]);
        assert_eq!(classify("sed", &["w output"]), [RunScript]);
    }
}
