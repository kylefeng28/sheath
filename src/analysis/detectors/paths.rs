//! Lexical checks for filesystem effects and service registration. Neither
//! the script's filesystem nor the reviewer's environment is queried here.
use crate::analysis::{Cap, Finding, FindingKind, Severity};
use std::path::{Component, Path, PathBuf};

pub(crate) fn normalize(path: &Path) -> PathBuf {
    let mut result = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir if result.file_name().is_some() => {
                result.pop();
            }
            Component::ParentDir if result.has_root() => {}
            _ => result.push(part),
        }
    }
    result
}

pub(crate) fn home_relative<'a>(path: &'a Path, home: Option<&Path>) -> Option<&'a Path> {
    if let Some(home) = home
        && let Ok(rest) = path.strip_prefix(home)
    {
        return Some(rest);
    }
    // The symbolic working directory can be the user's home.
    for alias in ["$HOME", "${HOME}", "~", "$PWD", "/root"] {
        if let Ok(rest) = path.strip_prefix(alias) {
            return Some(rest);
        }
    }
    // A privileged installer may modify another account.
    for prefix in ["/home", "/Users"] {
        if let Ok(rest) = path.strip_prefix(prefix) {
            let mut components = rest.components();
            components.next()?;
            return Some(components.as_path());
        }
    }
    None
}

fn under(path: &Path, roots: &[&str]) -> bool {
    roots.iter().any(|root| path.starts_with(root))
}

pub(crate) struct CredentialStores {
    pub ssh: bool,
    pub other: bool,
}

// Callers supply a lexically normalized path. A path can match both rules.
pub(crate) fn credential_stores(path: &Path, home: Option<&Path>) -> CredentialStores {
    CredentialStores {
        ssh: path.iter().any(|part| part == ".ssh"),
        other: path
            .iter()
            .any(|part| matches!(part.to_str(), Some(".aws" | ".gnupg" | ".gpg")))
            || home_relative(path, home).is_some_and(|p| {
                under(
                    p,
                    &[
                        ".password-store",
                        ".netrc",
                        ".git-credentials",
                        ".azure",
                        ".config/gh",
                        ".config/gcloud",
                        ".cargo/credentials",
                        ".cargo/credentials.toml",
                        "Library/Keychains",
                        ".local/share/keyrings",
                    ],
                )
            }),
    }
}

pub fn inspect(cap: Cap, path: &Path, home: Option<&Path>) -> Option<Finding> {
    let change = cap.changes_path();
    if !change && !cap.read_only() {
        return None;
    }
    let normalized = normalize(path);
    let etc;
    let path = if let Ok(rest) = normalized.strip_prefix("/private/etc") {
        // macOS may supply either spelling of this directory.
        etc = Path::new("/etc").join(rest);
        etc.as_path()
    } else {
        normalized.as_path()
    };
    let user = home_relative(path, home);
    let in_home = |roots: &[&str]| user.is_some_and(|p| under(p, roots));

    // Test specific startup locations before the broader /etc and SSH rules.
    let startup =
        if path.ends_with(".ssh/authorized_keys") || path.ends_with(".ssh/authorized_keys2") {
            Some("modifies SSH authorization")
        } else if under(
            path,
            &[
                "/etc/systemd",
                "/usr/lib/systemd",
                "/lib/systemd",
                "/usr/local/lib/systemd",
                "/run/systemd/system",
            ],
        ) || in_home(&[".config/systemd", ".local/share/systemd"])
        {
            Some("modifies systemd configuration")
        } else if under(
            path,
            &[
                "/etc/crontab",
                "/etc/cron.d",
                "/etc/cron.hourly",
                "/etc/cron.daily",
                "/etc/cron.weekly",
                "/etc/cron.monthly",
                "/var/spool/cron",
                "/usr/lib/cron/tabs",
            ],
        ) {
            Some("modifies scheduled cron jobs")
        } else if under(
            path,
            &[
                "/Library/LaunchAgents",
                "/Library/LaunchDaemons",
                "/System/Library/LaunchAgents",
                "/System/Library/LaunchDaemons",
            ],
        ) || in_home(&["Library/LaunchAgents"])
        {
            Some("modifies launchd startup configuration")
        } else if under(
            path,
            &["/etc/xdg/autostart", "/etc/init.d", "/etc/rc.local"],
        ) || in_home(&[".config/autostart"])
        {
            Some("modifies automatic startup configuration")
        } else if under(
            path,
            &[
                "/etc/profile",
                "/etc/profile.d",
                "/etc/bash.bashrc",
                "/etc/bashrc",
                "/etc/zshrc",
                "/etc/zprofile",
                "/etc/zshenv",
                "/etc/zsh",
            ],
        ) || in_home(&[
            ".profile",
            ".bash_profile",
            ".bash_login",
            ".bashrc",
            ".zprofile",
            ".zshrc",
            ".zlogin",
            ".zshenv",
            ".config/fish/config.fish",
            ".config/fish/conf.d",
        ]) {
            Some("modifies shell startup configuration")
        } else {
            None
        };
    if let Some(reason) = startup {
        return Some(if change {
            Finding::new(FindingKind::Persistence, Severity::High, reason)
        } else {
            Finding::new(
                FindingKind::SensitivePath,
                Severity::High,
                "reads startup or authorization settings",
            )
        });
    }

    let credentials = credential_stores(path, home);
    let reason = if path.starts_with("/etc") {
        "accesses system configuration"
    } else if credentials.ssh || credentials.other {
        "accesses credentials or key storage"
    } else if in_home(&[
        ".gitconfig",
        ".config/sheath",
        ".sheath_history",
        ".zsh_history",
        ".bash_history",
        ".local/share/fish/fish_history",
    ]) {
        "accesses private configuration or command history"
    } else {
        return None;
    };
    Some(Finding::new(
        FindingKind::SensitivePath,
        Severity::High,
        reason,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use FindingKind::{Persistence, SensitivePath};

    fn command(tool: &str, args: &[&str]) -> Option<Finding> {
        use crate::{
            analysis::{Call, analyze},
            policy::Policy,
        };
        let rules = Policy::installer_rules();
        let result = analyze(rules, Call::concrete(rules.tool_name(tool)?, args));
        result
            .findings
            .iter()
            .find(|f| f.kind == Persistence)
            .cloned()
    }

    #[test]
    fn startup_reads_are_sensitive_and_changes_are_persistence() {
        for path in [
            "$HOME/.ssh/authorized_keys",
            "~/.config/systemd/user/agent.service",
            "${HOME}/.profile",
            "/custom/home/.bashrc",
            "/Users/other/Library/LaunchAgents/job.plist",
            "/Library/LaunchDaemons/job.plist",
            "/etc/cron.d/job",
            "/private/etc/profile.d/job",
            "/usr/lib/../lib/systemd/system/job.service",
        ] {
            let finding =
                |cap| inspect(cap, Path::new(path), Some(Path::new("/custom/home"))).unwrap();
            assert_eq!(finding(Cap::AppendFile).kind, Persistence, "{path}");
            assert_eq!(finding(Cap::ReadFile).kind, SensitivePath, "{path}");
        }
    }

    #[test]
    fn matches_whole_components_after_lexical_normalization() {
        for path in [
            "$PWD/.ssh/key",
            "/etc/hosts",
            "~/.gnupg",
            "$HOME/.aws/credentials",
        ] {
            assert_eq!(
                inspect(Cap::ReadFile, Path::new(path), None).unwrap().kind,
                SensitivePath,
                "{path}"
            );
        }
        for path in [
            "$HOME/.ssh-backup/key",
            "~/.profile.bak",
            "/etc-example",
            "~/.aws/../public",
            "/tmp/LaunchAgents/foo",
        ] {
            assert!(
                inspect(Cap::WriteFile, Path::new(path), None).is_none(),
                "{path}"
            );
        }
    }

    #[test]
    fn distinguishes_registration_from_listing_or_echoing() {
        for (tool, args) in [
            ("/bin/systemctl", &["--user", "enable", "job"][..]),
            ("launchctl", &["bootstrap", "system", "job.plist"]),
            ("crontab", &["-"]),
        ] {
            assert_eq!(command(tool, args).unwrap().kind, Persistence);
        }
        assert!(command("echo", &["~/.ssh/authorized_keys"]).is_none());
        assert!(command("systemctl", &["status", "enable"]).is_none());
        assert!(command("launchctl", &["print", "system"]).is_none());
        assert!(command("crontab", &["-u", "name", "-l"]).is_none());
    }
}
