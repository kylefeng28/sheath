use crate::sandbox::Backend;
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    env, fs,
    path::{Path, PathBuf},
};

pub use crate::analysis::Cap;
use crate::analysis::{self, Call, Certainty, Effect, Findings, Rule, Rules, Target};

#[derive(Debug, PartialEq, Eq, Clone, Copy, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    Missing,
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
    pub certainty: Certainty,
    pub redirect: bool,
}

#[derive(Default)]
pub struct Review {
    pub operation: analysis::report::Operation,
    pub findings: Findings,
    pub pipe: analysis::detectors::PipeFacts,
    pub review_url: Option<usize>,
    pub role: Option<String>,
    pub access: Vec<Access>,
    pub child_prompt: bool,
}

#[derive(Debug)]
pub struct Stage {
    pub operation: analysis::report::Operation,
    pub findings: Findings,
    pub pipe: analysis::detectors::PipeFacts,
    pub review_url: Option<usize>,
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
    pub fn shell_sink(&self) -> bool {
        self.pipe.shell
            || self.origin != Origin::Builtin
                && self
                    .executable
                    .canonicalize()
                    .is_ok_and(|path| analysis::detectors::is_shell(&path.to_string_lossy()))
    }

    pub fn needs_confirmation(&self, sandboxed: bool) -> bool {
        if self.always_prompt || (sandboxed && self.backend.is_some()) {
            return self.always_prompt;
        }
        self.operation.require_sandbox
            || matches!(self.origin, Origin::Untrusted | Origin::UserAlias)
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
    #[serde(skip)]
    custom_classification: bool,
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

pub fn inspect_paths(cwd: &Path, access: &[Access], findings: &mut Findings) {
    let home = env::var_os("HOME").map(PathBuf::from);
    for item in access {
        if let Some(target) = &item.target
            && (item.cap.changes_path() || item.cap.read_only())
        {
            let path = cwd.join(target);
            findings.path(item.cap, &path, home.as_deref());
            let real = resolved(&path);
            if real != path {
                findings.path(item.cap, &real, home.as_deref());
            }
        }
    }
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
        policy.custom_classification = base != include_str!("../policies/default.toml")
            || !user.roles.is_empty()
            || user
                .when
                .iter()
                .any(|rule| rule.caps.is_some() || rule.role.is_some());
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
            certainty: Certainty::Inferred,
            redirect: false,
            target: target.map(str::to_owned),
            protected,
        }
    }

    pub fn record(&self, cwd: &Path, access: &mut Vec<Access>, item: Access) {
        if item.cap.changes_path()
            && let Some(target) = item.target.as_deref()
        {
            let path = cwd.join(target);
            let home = env::var_os("HOME").map(PathBuf::from);
            for candidate in [&path, &resolved(&path)] {
                if let Some(cap) = analysis::binary_cap(candidate, home.as_deref())
                    && !access
                        .iter()
                        .any(|a| a.cap == cap && a.target == item.target)
                {
                    let mut binary = self.access(cwd, cap, Some(target));
                    binary.certainty = item.certainty;
                    access.push(binary);
                }
            }
        }
        access.push(item);
    }

    // A sandbox override must not hide an existing mandatory review.
    pub fn always_prompt(&self, name: &str, args: &[impl AsRef<str>]) -> bool {
        let words = args.iter().map(AsRef::as_ref).collect::<Vec<_>>();
        let mut matching = self.when.iter().filter(|r| r.matches(name, args));
        matching.clone().any(|r| r.prompt.is_some())
            || matching
                .find(|r| r.role.is_some() || r.caps.is_some())
                .is_some_and(|r| r.exceeds_flags(&words))
    }

    pub fn backend(&self, name: &str, args: &[String]) -> Option<Backend> {
        self.when
            .iter()
            .find(|r| r.sandbox.is_some() && r.matches(name, args))
            .and_then(|r| r.sandbox.clone())
    }

    pub fn classify(&self, cwd: &Path, name: &str, args: &[String]) -> Review {
        let words = args.iter().map(String::as_str).collect::<Vec<_>>();
        let result = analysis::analyze(self.rules(), Call::concrete(name, &words));
        let mut review = Review {
            pipe: result.pipe,
            review_url: result.review_url,
            role: result.label().map(str::to_owned),
            ..Review::default()
        };
        review.operation.tool = name.to_owned();
        review.operation.decode(&result, &str::to_owned);
        review.findings.merge(&result.findings);
        self.collect_access(cwd, result, &mut review);
        // User policy owns the concrete permissions. Keep the built-in
        // detector evidence even if the policy replaced a command decoder.
        if self.custom_classification {
            let baseline = analysis::analyze(Self::installer_rules(), Call::concrete(name, &words));
            review.findings.merge(&baseline.findings);
            review.pipe = baseline.pipe;
            review.review_url = baseline.review_url;
            let mut embedded = Review::default();
            self.collect_access(cwd, baseline, &mut embedded);

            inspect_paths(cwd, &embedded.access, &mut review.findings);
        }
        review
    }

    fn collect_access(&self, cwd: &Path, result: analysis::Analysis<'_>, review: &mut Review) {
        for Effect {
            cap,
            target,
            certainty,
        } in result.effects
        {
            let expanded;
            let generated = result.op.effect_path(target);
            let target = match target {
                Target::Stdin => continue,
                Target::Process(name) | Target::Service(name) | Target::Account(_, name) => {
                    review.access.push(Access {
                        cap,
                        target: Some(name.into()),
                        protected: false,
                        certainty,
                        redirect: false,
                    });
                    continue;
                }
                Target::None => None,
                Target::Path(_) | Target::Suffixed(..) => generated.as_deref(),
                Target::Default(path) => {
                    expanded = home(Path::new(path));
                    Some(expanded.to_str().unwrap_or(path))
                }
            };
            let mut item = self.access(cwd, cap, target);
            item.certainty = certainty;
            self.record(cwd, &mut review.access, item);
        }
        if !result.uncertainty.is_empty() {
            review.access.push(self.access(cwd, Cap::Unknown, None));
        }
        for child in result.children {
            // An outer route cannot silence mandatory review of a decoded child.
            let name = child.tool.rsplit('/').next().unwrap_or(child.tool);
            review.child_prompt |= self.always_prompt(name, &child.args);
            self.collect_access(cwd, child.result, review);
        }
    }

    fn rules(&self) -> Rules<'_> {
        Rules {
            system_dirs: &self.system_dirs,
            roles: &self.roles,
            when: &self.when,
        }
    }

    // Parse only the embedded data. Never resolve HOME, protected paths or local overrides.
    pub fn installer_rules() -> Rules<'static> {
        static DEFAULT: std::sync::LazyLock<Policy> = std::sync::LazyLock::new(|| {
            toml::from_str(include_str!("../policies/default.toml")).expect("embedded policy")
        });
        DEFAULT.rules()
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
            .access
            .into_iter()
            .map(|a| a.cap)
            .collect()
    }

    #[test]
    fn roles_and_specific_flags() {
        assert_eq!(classify("find", &["."]), [ReadDir, ReadMeta]);
        assert_eq!(
            classify("find", &[".", "-exec", "echo"]),
            [ReadDir, ReadMeta, RunCommand, Unknown]
        );
        assert_eq!(
            classify("find", &[".", "-delete"]),
            [ReadDir, ReadMeta, DeleteFile]
        );
        assert_eq!(classify("python3", &["-c", "pass"]), [RunScript]);
        assert_eq!(classify("ping", &["example.org"]), [Network]);
        assert_eq!(classify("grep", &["-f", "pattern"]), [ReadFile]);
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
        let Review { access, .. } = p.classify(Path::new("/"), "cat", &["file".into()]);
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
        let Review {
            access: requests, ..
        } = p.classify(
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
        assert_eq!(
            p.classify(Path::new("/"), "cat", &[]).access[0].cap,
            ReadMeta
        );
        assert!(Policy::merge(DEFAULT, "[sandbox]\ndeny_writes = []").is_err());
    }

    #[test]
    fn common_reads_and_find_predicates() {
        assert_eq!(classify("less", &[]), []);
        assert_eq!(classify("less", &["-R", "log"]), [ReadFile]);
        assert_eq!(classify("df", &["-h"]), [ReadMeta]);
        assert_eq!(classify("man", &["3", "printf"]), [ReadFile]);
        assert_eq!(classify("head", &["-n", "10", "log"]), [ReadFile]);
        assert_eq!(classify("date", &["010112002025"]), [SetClock]);
        let args = ["-L", "src", "-name", "*.rs", "-type", "f", "-print"].map(String::from);
        let Review { access, .. } =
            Policy::parse(DEFAULT)
                .unwrap()
                .classify(Path::new("/"), "find", &args);
        assert_eq!(access.len(), 2);
        assert!(
            access
                .iter()
                .all(|a| a.cap.read_only() && a.target.as_deref() == Some("src"))
        );
        assert_eq!(
            classify("find", &[".", "-okdir", "echo", ";"]),
            [ReadDir, ReadMeta, RunCommand]
        );
        assert_eq!(
            classify("find", &[".", "-fprint", "out"]),
            [ReadDir, ReadMeta, WriteFile]
        );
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
