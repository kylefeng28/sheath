//! Linux command effects. Runtime operands retain possible certainty, and
//! option values are never recycled as paths or account names.
use super::{Analysis, Call, Cap, Op, Reason, Severity, Target};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admin {
    Query(&'static str),
    Change(&'static str),
}

impl Admin {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Query(label) | Self::Change(label) => label,
        }
    }
    pub(super) fn risk(self) -> Severity {
        match self {
            Self::Query(_) => Severity::Low,
            Self::Change(_) => Severity::High,
        }
    }
}

impl<'a> Analysis<'a> {
    pub(super) fn linux_admin(&mut self, call: Call<'a, '_>) {
        use Admin::*;
        let args = call.args;
        self.op = Op::LinuxAdmin(match call.tool {
            "ip" => self.ip(call),
            "useradd" | "usermod" | "groupadd" => self.account(call),
            "setcap" => {
                let words = args.strip_prefix(&["-q"]).unwrap_or(args);
                match words {
                    [mode, path]
                        if call.known(args.len() - 2)
                            && (*mode == "-r" || !mode.starts_with('-'))
                            && !path.starts_with('-') =>
                    {
                        self.effect(Cap::ModifyMeta, Target::Path(path));
                        if *mode == "-r" {
                            Change("remove file capabilities")
                        } else {
                            Change("set executable file capabilities")
                        }
                    }
                    _ => {
                        self.unsure(Reason::Unsupported);
                        self.effect(Cap::ModifyMeta, Target::None);
                        Change("file capability operation")
                    }
                }
            }
            "ldconfig" if args == ["-p"] && call.known(0) => {
                self.effect(Cap::ReadFile, Target::Path("/etc/ld.so.cache"));
                Query("inspect dynamic linker cache")
            }
            "ldconfig" if args.is_empty() => {
                self.effect(Cap::WriteFile, Target::Path("/etc/ld.so.cache"));
                self.effect(Cap::WriteSystemBin, Target::None);
                Change("rebuild dynamic linker cache and library links")
            }
            "dpkg-query" => {
                let mut words = args.iter().copied();
                let mut show = false;
                while let Some(arg) = words.next() {
                    match arg {
                        "-W" | "--show" => show = true,
                        "-f" | "--showformat" => {
                            if words.next().is_none() {
                                self.unsure(Reason::Ambiguous);
                            }
                        }
                        s if s.starts_with("-f") || s.starts_with("--showformat=") => {}
                        s if s.starts_with('-') => self.unsure(Reason::Unsupported),
                        _ => {}
                    }
                }
                if !show {
                    self.unsure(Reason::Unsupported);
                }
                self.effect(Cap::ReadFile, Target::Path("/var/lib/dpkg/status"));
                Query("query installed package database")
            }
            "dpkg-deb" => self.deb(call),
            "rpmbuild" => self.rpm(call),
            _ => {
                self.unsure(Reason::Unsupported);
                Change("system operation requires review")
            }
        });
    }

    fn ip(&mut self, call: Call<'a, '_>) -> Admin {
        let mut args = call.args;
        while let Some((option, rest)) = args.split_first() {
            args = match *option {
                "-4" | "-6" | "-o" | "-oneline" | "--oneline" => rest,
                "-f" | "-family" | "--family"
                    if matches!(rest, ["inet" | "inet6" | "link", ..]) =>
                {
                    &rest[1..]
                }
                _ => break,
            };
        }
        let i = call.args.len() - args.len();
        let key_known = (0..(i + 2).min(call.args.len())).all(|n| call.known(n));
        if key_known {
            match args {
                ["link" | "address" | "addr" | "route"]
                | ["link" | "address" | "addr" | "route", "show" | "list"]
                | ["link" | "address" | "addr", "show" | "list", "up"]
                | ["link" | "address" | "addr", "show" | "list", "dev", _]
                | ["route", "get", _] => {
                    self.effect(Cap::ReadMeta, Target::None);
                    return Admin::Query("inspect network interfaces or routes");
                }
                [
                    "link" | "address" | "addr" | "route",
                    "add" | "delete" | "del" | "set" | "change" | "replace" | "flush",
                    _,
                    ..,
                ] => {
                    self.effect(Cap::ConfigureNetwork, Target::None);
                    return Admin::Change("change network interfaces or routes");
                }
                _ => {}
            }
        }
        self.unsure(Reason::Unsupported);
        Admin::Change("network configuration requires review")
    }

    fn account(&mut self, call: Call<'a, '_>) -> Admin {
        let group = call.tool == "groupadd";
        let mut args = call.args.iter().copied();
        let mut system = false;
        let mut home = None;
        let mut create = None;
        let mut account = None;
        while let Some(arg) = args.next() {
            let (flag, inline) = if arg.starts_with("--") {
                arg.split_once('=')
                    .map_or((arg, None), |(k, v)| (k, Some(v)))
            } else if arg.len() > 2
                && ["-p", "-g", "-G", "-s", "-d", "-u"]
                    .iter()
                    .any(|s| arg.starts_with(s))
            {
                (&arg[..2], Some(&arg[2..]))
            } else {
                (arg, None)
            };
            match flag {
                "-r" | "--system" if call.tool != "usermod" && inline.is_none() => system = true,
                "-m" | "--create-home" | "-M" | "--no-create-home"
                    if call.tool == "useradd" && inline.is_none() =>
                {
                    if create
                        .replace(matches!(flag, "-m" | "--create-home"))
                        .is_some()
                    {
                        self.unsure(Reason::Ambiguous);
                    }
                }
                "-N" | "--no-user-group" if call.tool == "useradd" && inline.is_none() => {}
                "-a" | "--append" if call.tool == "usermod" && inline.is_none() => {}
                "-aG" if call.tool == "usermod" => {
                    let Some(groups) = args.next() else {
                        self.unsure(Reason::Ambiguous);
                        break;
                    };
                    self.supplementary_groups(groups);
                }
                "-p" | "--password" | "-u" | "--uid" | "-g" | "--gid" | "-G" | "--groups"
                | "-s" | "--shell" | "-d" | "--home-dir" | "--home" => {
                    let Some(value) = inline.or_else(|| args.next()) else {
                        self.unsure(Reason::Ambiguous);
                        break;
                    };
                    match flag {
                        "-p" | "--password" => {} // Never expose a credential as an effect target.
                        "-g" | "--gid" => {
                            self.effect(Cap::ModifyAccounts, Target::Account("group", value))
                        }
                        _ if group => self.unsure(Reason::Unsupported),
                        "-G" | "--groups" => self.supplementary_groups(value),
                        "-u" | "--uid" => {
                            self.effect(Cap::ModifyAccounts, Target::Account("uid", value))
                        }
                        "-s" | "--shell" => {
                            self.effect(Cap::ModifyAccounts, Target::Account("login_shell", value))
                        }
                        _ => home = Some(value),
                    }
                }
                arg if arg.starts_with('-') => {
                    self.unsure(Reason::Unsupported);
                    break;
                }
                _ => {
                    if account.replace(arg).is_some() {
                        self.unsure(Reason::Ambiguous);
                    }
                }
            }
        }
        let kind = if group { "group" } else { "user" };
        if let Some(name) = account {
            self.effect(Cap::ModifyAccounts, Target::Account(kind, name));
        } else {
            self.unsure(Reason::Ambiguous);
            self.effect(Cap::ModifyAccounts, Target::None);
        }
        if call.tool == "useradd" && create != Some(false) && (!system || create == Some(true)) {
            let target = home.map_or(Target::None, Target::Path);
            if create == Some(true) {
                self.effect(Cap::CreateDir, target);
            } else {
                self.effects
                    .push(super::Effect::possible(Cap::CreateDir, target));
            }
        }
        Admin::Change(match (call.tool, system) {
            ("useradd", true) => "create system user",
            ("useradd", _) => "create user account",
            ("groupadd", true) => "create system group",
            ("groupadd", _) => "create group",
            _ => "modify user account",
        })
    }

    fn supplementary_groups(&mut self, groups: &'a str) {
        for (i, name) in groups.split(',').enumerate() {
            if i == 64 {
                self.unsure(Reason::Unsupported);
                break;
            }
            if !name.is_empty() {
                self.effect(
                    Cap::ModifyAccounts,
                    Target::Account("supplementary_group", name),
                );
            }
        }
    }

    fn deb(&mut self, call: Call<'a, '_>) -> Admin {
        let mut mode = None;
        let mut root = false;
        let mut paths = Vec::new();
        for (i, &arg) in call.args.iter().enumerate() {
            match arg {
                "--root-owner-group" if call.known(i) => root = true,
                s if s.starts_with('-') && call.known(i) => {
                    if mode.replace(s).is_some() {
                        self.unsure(Reason::Ambiguous);
                    }
                }
                _ => paths.push(arg),
            }
        }
        match (mode, paths.as_slice()) {
            (Some("-b" | "--build"), [tree] | [tree, _]) => {
                self.effect(Cap::ReadDir, Target::Path(tree));
                self.effect(Cap::ReadFile, Target::Path(tree));
                self.effect(
                    Cap::WriteFile,
                    paths
                        .get(1)
                        .map_or(Target::Suffixed(tree, ".deb"), |p| Target::Path(p)),
                );
                Admin::Change("build Debian package archive")
            }
            (Some("-x" | "--extract"), [archive, dir]) if !root => {
                self.effect(Cap::ReadFile, Target::Path(archive));
                self.effect(Cap::WriteFile, Target::Path(dir));
                Admin::Change("extract Debian package archive")
            }
            (Some("-I" | "--info" | "-c" | "--contents" | "-f" | "--field"), [archive])
                if !root =>
            {
                self.effect(Cap::ReadFile, Target::Path(archive));
                Admin::Query("inspect Debian package archive")
            }
            _ => {
                self.unsure(Reason::Unsupported);
                Admin::Change("Debian archive operation requires review")
            }
        }
    }

    fn rpm(&mut self, call: Call<'a, '_>) -> Admin {
        let mut args = call.args.iter().copied().enumerate();
        let mut spec = None;
        let mut build = false;
        let mut top = None;
        while let Some((i, arg)) = args.next() {
            match arg {
                "-bb" if call.known(i) => build = true,
                "--define" | "-D" if call.known(i) => {
                    let Some((_, def)) = args.next() else {
                        self.unsure(Reason::Ambiguous);
                        break;
                    };
                    if let Some(dir) = def
                        .strip_prefix("_topdir ")
                        .filter(|s| !s.is_empty() && !s.contains('%'))
                    {
                        top = Some(dir);
                    } else {
                        self.unsure(Reason::Unsupported);
                    }
                }
                s if s.starts_with('-') => self.unsure(Reason::Unsupported),
                _ => {
                    if spec.replace(arg).is_some() {
                        self.unsure(Reason::Ambiguous);
                    }
                }
            }
        }
        self.effect(Cap::RunScript, Target::None);
        if !build || spec.is_none() {
            self.unsure(Reason::Unsupported);
        }
        if let Some(file) = spec {
            self.effect(Cap::ReadFile, Target::Path(file));
        }
        self.effect(Cap::WriteFile, top.map_or(Target::None, Target::Path));
        Admin::Change("build RPM and run spec scripts")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::{Effect, FindingKind, analyze};
    use crate::policy::Policy;

    fn parse<'a>(tool: &'a str, args: &[&'a str]) -> Analysis<'a> {
        analyze(Policy::installer_rules(), Call::concrete(tool, args))
    }

    #[test]
    fn account_identifiers_are_not_file_paths_or_credentials() {
        let account = parse(
            "useradd",
            &[
                "-r",
                "--no-user-group",
                "-g",
                "group",
                "-s",
                "/bin/false",
                "demo",
            ],
        );
        assert_eq!(account.label(), Some("create system user"));
        assert!(account.effects.contains(&Effect::new(
            Cap::ModifyAccounts,
            Target::Account("login_shell", "/bin/false")
        )));
        assert!(!account.has(Cap::CreateDir));
        let create = parse("useradd", &["-m", "-d", "/home/demo", "demo"]);
        assert!(
            create
                .effects
                .contains(&Effect::new(Cap::CreateDir, Target::Path("/home/demo")))
        );
        let modify = parse("usermod", &["-a", "-G", "a,b", "--password=secret", "demo"]);
        assert!(modify.effects.contains(&Effect::new(
            Cap::ModifyAccounts,
            Target::Account("supplementary_group", "b")
        )));
        assert!(!format!("{modify:?}").contains("secret"));
        assert!(parse("groupadd", &["demo"]).has(Cap::ModifyAccounts));
        assert!(
            !parse("useradd", &["-m", "-M", "demo"])
                .uncertainty
                .is_empty()
        );
    }

    #[test]
    fn persistence_is_distinct_from_service_state_and_queries() {
        for (tool, args) in [
            ("rc-update", &["add", "test", "default"][..]),
            ("rc-update", &["del", "test"]),
            ("update-rc.d", &["test", "defaults"]),
            ("update-rc.d", &["test", "disable"]),
            ("update-rc.d", &["-f", "test", "remove"]),
            ("lighty-disable-mod", &["demo"]),
        ] {
            let result = parse(tool, args);
            assert!(result.has(Cap::ConfigureService));
            assert!(
                result
                    .findings
                    .iter()
                    .any(|f| f.kind == FindingKind::Persistence)
            );
        }
        let status = parse("service", &["demo", "status"]);
        assert!(status.has(Cap::RunScript) && !status.has(Cap::ConfigureService));
        let restart = parse("service", &["demo", "restart"]);
        assert!(restart.has(Cap::ConfigureService));
        assert!(
            !restart
                .findings
                .iter()
                .any(|f| f.kind == FindingKind::Persistence)
        );
        assert!(parse("rc-status", &["default", "boot"]).has(Cap::ReadMeta));
        assert!(
            !parse("service", &["demo", "mystery"])
                .uncertainty
                .is_empty()
        );
        assert!(parse("systemctl", &["reload-or-restart", "demo"]).has(Cap::ConfigureService));
    }

    #[test]
    fn queries_differ_from_configuration_and_builds() {
        for (tool, args) in [
            ("ip", &["--oneline", "link", "show", "up"][..]),
            ("ip", &["route", "get", "8.8.8.8"]),
            ("ip", &["-oneline", "-family", "inet", "address", "show"]),
            ("ip", &["-6", "address"]),
            ("ldconfig", &["-p"]),
            ("dpkg-query", &["-W", "-f=${Version}", "demo"]),
            ("dpkg-deb", &["-I", "demo.deb"]),
        ] {
            let result = parse(tool, args);
            assert!(
                result.uncertainty.is_empty() && result.effects.iter().all(|e| e.cap.read_only()),
                "{result:?}"
            );
        }
        assert!(parse("ip", &["link", "set", "eth0", "up"]).has(Cap::ConfigureNetwork));
        assert!(
            !parse("ip", &["netns", "exec", "other", "sh"])
                .uncertainty
                .is_empty()
        );
        assert!(parse("ldconfig", &[]).has(Cap::WriteSystemBin));
        let build = parse(
            "dpkg-deb",
            &["--build", "--root-owner-group", "tree", "out.deb"],
        );
        assert!(
            build
                .effects
                .contains(&Effect::new(Cap::WriteFile, Target::Path("out.deb")))
        );
        assert!(!build.has(Cap::WriteSystemBin));
        assert!(parse("dpkg-deb", &["-x", "pkg.deb", "out"]).has(Cap::WriteFile));
        let rpm = parse(
            "rpmbuild",
            &["-bb", "pkg.spec", "--define", "_topdir /tmp/demo"],
        );
        assert!(rpm.has(Cap::RunScript) && rpm.has(Cap::WriteFile));
        assert!(
            !parse("rpmbuild", &["-bb", "pkg.spec", "--define"])
                .uncertainty
                .is_empty()
        );
        assert_ne!(
            parse("setcap", &["-r", "demo"]).label(),
            parse("setcap", &["cap_net_raw=ep", "demo"]).label()
        );
    }

    #[test]
    fn setpriv_never_guesses_a_child_from_missing_or_dynamic_options() {
        for args in [
            &["--reuid", "--", "echo"][..],
            &["--regid=demo", "--", "echo"],
            &["--init-groups", "--clear-groups", "--", "echo"],
            &["--unknown", "echo"],
        ] {
            let wrapper = parse("setpriv", args);
            assert!(wrapper.children.is_empty() && !wrapper.uncertainty.is_empty());
        }
        for flags in [
            [true, false, false],
            [false, true, false],
            [false, false, true],
        ] {
            let call = Call {
                tool: "setpriv",
                args: &["--reuid=demo", "--", "mkdir"],
                symbolic: &flags,
            };
            assert!(analyze(Policy::installer_rules(), call).children.is_empty());
        }
    }
}
