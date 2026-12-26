//! Installer maintenance actions. Targets are tree scopes when the exact
//! generated cache file depends on the implementation.
use super::{Analysis, Call, Cap, Effect, Op, Reason, Target};

impl<'a> Analysis<'a> {
    pub(super) fn integration(&mut self, call: Call<'a, '_>) {
        let mut paths = Vec::new();
        let mut system = None;
        let mut signal = None;
        let mut destination = None;
        let mut flags = true;
        if call.tool == "pihole" {
            if call.known(0) && call.args.first() == Some(&"setpassword") {
                self.op = Op::Integration("change Pi-hole administrator password");
                self.effect(Cap::ConfigureService, Target::Service("pihole"));
                if call.args.len() > 2 {
                    self.unsure(Reason::Unsupported);
                }
            } else {
                self.unsure(Reason::UnknownTool);
            }
            return;
        }
        for (i, &arg) in call.args.iter().enumerate() {
            if !flags || !call.known(i) || !arg.starts_with('-') {
                paths.push(arg);
                continue;
            }
            match (call.tool, arg) {
                (_, "--") => flags = false,
                ("mandb" | "update-desktop-database", "-q" | "--quiet") => {}
                ("gtk-update-icon-cache", "-f" | "--force" | "-t" | "--ignore-theme-index") => {}
                ("dbus-send", "--system" | "--session") if system.is_none() => {
                    system = Some(arg == "--system")
                }
                ("dbus-send", "--type=signal" | "--type=method_call") if signal.is_none() => {
                    signal = Some(arg == "--type=signal")
                }
                ("dbus-send", opt) if opt.starts_with("--dest=") && destination.is_none() => {
                    destination = opt.strip_prefix("--dest=")
                }
                _ => self.unsure(Reason::Unsupported),
            }
        }
        if call.tool == "dbus-send" {
            if paths.len() < 2 || !paths[0].starts_with('/') || !paths[1].contains('.') {
                self.unsure(Reason::Ambiguous);
            }
            self.op = Op::Integration(match (system.unwrap_or(false), signal.unwrap_or(true)) {
                (true, true) => "send system D-Bus signal (receiver effects unknown)",
                (true, false) => "call system D-Bus method (receiver effects unknown)",
                (false, true) => "send session D-Bus signal (receiver effects unknown)",
                (false, false) => "call session D-Bus method (receiver effects unknown)",
            });
            self.effects.push(Effect::possible(
                Cap::Unknown,
                destination.map_or(Target::None, Target::Service),
            ));
            return;
        }
        let cache = match call.tool {
            "gtk-update-icon-cache" => {
                if paths.len() != 1 {
                    self.unsure(Reason::Ambiguous);
                }
                self.op = Op::Integration("refresh icon theme cache");
                "/icon-theme.cache"
            }
            "update-desktop-database" => {
                self.op = Op::Integration("refresh desktop entry cache");
                "/mimeinfo.cache"
            }
            "mandb" => {
                self.op = Op::Integration("rebuild manual page index");
                if paths.len() > 1 {
                    self.unsure(Reason::Ambiguous);
                }
                self.effects.push(Effect::possible(
                    Cap::WriteFile,
                    Target::Path("/var/cache/man"),
                ));
                if paths.is_empty() {
                    self.effect(Cap::ReadDir, Target::None);
                }
                for path in paths {
                    self.effect(Cap::ReadDir, Target::Path(path));
                }
                return;
            }
            _ => {
                self.unsure(Reason::UnknownTool);
                return;
            }
        };
        if paths.is_empty() {
            self.effect(Cap::ReadDir, Target::None);
            self.effect(Cap::WriteFile, Target::None);
        }
        for path in paths {
            self.effect(Cap::ReadDir, Target::Path(path));
            self.effect(Cap::WriteFile, Target::Suffixed(path, cache));
        }
    }
}
