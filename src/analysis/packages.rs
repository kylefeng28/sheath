//! Infer the default installation scope without running a package manager or
//! reading arbitrary project/user configuration.
use super::{Analysis, Call, Cap, Effect, Op, Reason, Target};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackageScope {
    Query,
    System,
    User,
    Workspace,
    Configured,
    Unknown,
}

impl PackageScope {
    pub fn label(self) -> &'static str {
        match self {
            Self::Query => "package manager · query",
            Self::System => "package manager · system",
            Self::User => "package manager · user",
            Self::Workspace => "package manager · workspace",
            Self::Configured => {
                "package manager · global (system or user depending on configuration)"
            }
            Self::Unknown => "package manager · scope unknown",
        }
    }
}

fn query(tool: &str, args: &[&str]) -> bool {
    match (tool, args) {
        ("pacman", ["-Q" | "-Qi" | "-Qs" | "-Si" | "-Ss" | "--query", ..])
        | ("dpkg", ["-s" | "-l" | "-L" | "--status" | "--list", ..])
        | ("rpm", ["-q" | "-qa" | "-qi", ..]) => true,
        (
            _,
            [
                "search" | "info" | "list" | "show" | "--version" | "--help",
                ..,
            ],
        ) => !matches!(tool, "pacman" | "dpkg" | "rpm"),
        _ => false,
    }
}

impl Analysis<'_> {
    pub(super) fn package(&mut self, call: Call<'_, '_>, system: bool) {
        use PackageScope::*;
        let args = call
            .args
            .split(|arg| *arg == "--")
            .next()
            .unwrap_or_default();
        let flag = |names: &[&str]| args.iter().any(|arg| names.contains(arg));
        let command = args.iter().copied().find(|s| !s.starts_with('-'));
        let scope = if query(call.tool, args) && !call.symbolic.contains(&true) {
            Query
        } else if system {
            System
        } else if args.iter().any(|arg| {
            ["--prefix", "--root", "--install-dir"].contains(arg)
                || arg.starts_with("--prefix=")
                || arg.starts_with("--root=")
                || (call.tool != "cargo" && (*arg == "--target" || arg.starts_with("--target=")))
        }) {
            Unknown
        } else {
            match (call.tool, command) {
                ("npm", _)
                    if flag(&["-g", "--global", "--global=true", "--location=global"])
                        || args.iter().any(|a| {
                            a.starts_with('-') && !a.starts_with("--") && a.contains('g')
                        }) =>
                {
                    Configured
                }
                (
                    "npm",
                    Some(
                        "install" | "i" | "ci" | "add" | "uninstall" | "update" | "run" | "start"
                        | "test",
                    ),
                ) => Workspace,
                ("pip" | "pip3", Some("install" | "uninstall")) if flag(&["--user"]) => User,
                ("pip" | "pip3", Some("install" | "uninstall")) => Configured,
                ("uv", Some("tool")) => User,
                ("uv", Some("pip" | "sync" | "add" | "run" | "build" | "remove"))
                    if flag(&["--system"]) =>
                {
                    System
                }
                ("uv", Some("pip" | "sync" | "add" | "run" | "build" | "remove")) => Workspace,
                ("cargo", Some("install" | "uninstall")) => User,
                (
                    "cargo",
                    Some(
                        "add" | "check" | "run" | "build" | "test" | "remove" | "update" | "fetch",
                    ),
                ) => Workspace,
                _ => Unknown,
            }
        };
        self.op = Op::Package(scope);
        let remote = !matches!(call.tool, "dpkg" | "rpm");
        if scope != Query {
            if remote {
                self.effect(Cap::Network, Target::None);
            }
            self.effect(Cap::RunScript, Target::None);
        }
        match scope {
            Query => {
                self.effect(Cap::ReadMeta, Target::None);
                if remote && !matches!(args, ["--version" | "--help", ..]) {
                    self.effect(Cap::Network, Target::None);
                }
            }
            System => self.effect(Cap::WriteSystemBin, Target::None),
            User => self.effect(Cap::WriteUserBin, Target::None),
            Configured => {
                for cap in [Cap::WriteSystemBin, Cap::WriteUserBin] {
                    self.effects.push(Effect::possible(cap, Target::None));
                }
            }
            Workspace => self.effect(Cap::WriteFile, Target::Default(".")),
            Unknown => self.unsure(Reason::Unsupported),
        }
    }
}
