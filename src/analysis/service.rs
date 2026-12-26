//! Service names and launchd domains are identifiers. A configuration
//! file referenced by a registration operation is also a filesystem read.
use super::{Analysis, Call, Cap, Op, Reason, Target};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service {
    Query,
    ScriptStatus,
    Control,
    Registration(&'static str),
    Unknown,
}

impl Service {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Query => "inspect service configuration",
            Self::ScriptStatus => "query service status (may run init script)",
            Self::Control => "control service",
            Self::Registration(reason) => reason,
            Self::Unknown => "service operation",
        }
    }
}

impl<'a> Analysis<'a> {
    pub(super) fn service(&mut self, call: Call<'a, '_>) {
        use Service::*;
        let mut args = call.args.iter().copied();
        let mut targets = Vec::new();
        let action = if matches!(
            call.tool,
            "service" | "update-rc.d" | "rc-update" | "rc-status" | "lighty-disable-mod"
        ) {
            self.linux_service(call, &mut targets)
        } else if call.tool == "crontab" {
            let mut op = Registration("changes scheduled cron jobs");
            while let Some(word) = args.next() {
                match word {
                    "-u" => {
                        if let Some(user) = args.next() {
                            targets.push(user);
                        } else {
                            self.unsure(Reason::Ambiguous);
                        }
                    }
                    "-l" | "-V" | "--help" | "--version" => op = Query,
                    "-T" => {
                        op = Query;
                        if args.len() == 0 {
                            self.unsure(Reason::Ambiguous);
                        }
                    }
                    "-e" | "-r" | "-i" => {
                        if op == Query {
                            self.unsure(Reason::Ambiguous);
                        }
                        op = Registration("changes scheduled cron jobs");
                    }
                    "-" => self.effect(Cap::ReadFile, Target::Stdin),
                    s if s.starts_with('-') => self.unsure(Reason::Unsupported),
                    path => self.effect(Cap::ReadFile, Target::Path(path)),
                }
            }
            op
        } else {
            let verb = args.find(|s| {
                if !s.starts_with('-') {
                    return true;
                }
                if !matches!(
                    *s,
                    "--user"
                        | "--system"
                        | "--now"
                        | "--global"
                        | "--runtime"
                        | "--no-pager"
                        | "--quiet"
                        | "--force"
                        | "-f"
                        | "-q"
                        | "--"
                ) {
                    self.unsure(Reason::Unsupported);
                }
                false
            });
            let op = match (call.tool, verb) {
                (
                    "systemctl",
                    Some(
                        "enable" | "disable" | "reenable" | "mask" | "unmask" | "link" | "preset"
                        | "preset-all" | "edit" | "set-default",
                    ),
                ) => Registration("changes systemd service configuration"),
                (
                    "launchctl",
                    Some(
                        "load" | "unload" | "bootstrap" | "bootout" | "enable" | "disable"
                        | "submit",
                    ),
                ) => Registration("changes launchd service registration"),
                (
                    "systemctl",
                    Some(
                        "status" | "show" | "is-active" | "is-enabled" | "list-units"
                        | "list-unit-files" | "cat",
                    ),
                )
                | ("launchctl", Some("list" | "print" | "print-disabled")) => Query,
                (
                    _,
                    Some(
                        "start" | "stop" | "restart" | "reload" | "daemon-reload" | "kickstart"
                        | "reload-or-restart",
                    ),
                ) => Control,
                _ => Unknown,
            };
            for arg in args {
                if arg.starts_with('-') {
                    if !matches!(
                        arg,
                        "--now"
                            | "-w"
                            | "-F"
                            | "--force"
                            | "--user"
                            | "--system"
                            | "--runtime"
                            | "--no-pager"
                    ) {
                        self.unsure(Reason::Unsupported);
                    }
                } else {
                    targets.push(arg);
                    if matches!(
                        verb,
                        Some("load" | "unload" | "bootstrap" | "bootout" | "link" | "enable")
                    ) && (arg.ends_with(".plist")
                        || arg.starts_with('/')
                        || arg.starts_with("./"))
                    {
                        self.effect(Cap::ReadFile, Target::Path(arg));
                    }
                }
            }
            op
        };
        self.op = Op::Service(action);
        let cap = match action {
            Unknown => {
                self.unsure(Reason::Unsupported);
                return;
            }
            Query | ScriptStatus => Cap::ReadMeta,
            Control | Registration(_) => Cap::ConfigureService,
        };
        if targets.is_empty() {
            self.effect(cap, Target::None);
        }
        for name in targets {
            self.effect(cap, Target::Service(name));
        }
    }

    fn linux_service(&mut self, call: Call<'a, '_>, targets: &mut Vec<&'a str>) -> Service {
        use Service::*;
        let args = call.args;
        if call.tool == "service" {
            self.effects
                .push(super::Effect::possible(Cap::RunScript, Target::None));
        }
        let action = match (call.tool, args) {
            ("service", [name, verb]) if call.known(1) => {
                targets.push(*name);
                match *verb {
                    "status" => ScriptStatus,
                    "stop" | "start" | "restart" | "reload" | "force-reload" => Control,
                    _ => Unknown,
                }
            }
            ("update-rc.d", ["-f", name, "remove"]) if call.known(0) && call.known(2) => {
                targets.push(*name);
                Registration("remove SysV boot links")
            }
            ("update-rc.d", [name, verb]) if call.known(1) => {
                targets.push(*name);
                match *verb {
                    "defaults" | "defaults-disabled" => Registration("create SysV boot links"),
                    "remove" => Registration("remove SysV boot links"),
                    "enable" => Registration("enable service at boot"),
                    "disable" => Registration("disable service at boot"),
                    _ => Unknown,
                }
            }
            ("rc-update", [verb, name, levels @ ..]) if call.known(0) => {
                targets.push(*name);
                if levels.iter().any(|s| s.starts_with('-')) {
                    self.unsure(Reason::Unsupported);
                }
                match *verb {
                    "add" => Registration("add service to OpenRC runlevel"),
                    "del" => Registration("remove service from OpenRC runlevel"),
                    _ => Unknown,
                }
            }
            ("rc-status", levels) if levels.iter().all(|s| !s.starts_with('-')) => {
                targets.extend_from_slice(levels);
                Query
            }
            ("lighty-disable-mod", [name]) => {
                targets.push(*name);
                Registration("disable lighttpd module")
            }
            _ => Unknown,
        };
        if targets
            .iter()
            .any(|name| name.starts_with('-') || name.is_empty())
        {
            self.unsure(Reason::Unsupported);
        }
        action
    }
}
