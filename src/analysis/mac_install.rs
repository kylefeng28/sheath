//! Conservative macOS installer argument layouts. Inspection never establishes
//! that a signature is valid or that a package is safe.
use super::{Analysis, Call, Cap, Effect, Op, Reason, Severity, Target};
use Cap::*;
use Severity::*;
use Target::Path;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum MacInstall<'a> {
    Attach {
        image: &'a str,
        point: Option<&'a str>,
        readonly: bool,
    },
    Detach(usize),
    Copy {
        source: usize,
        dest: &'a str,
    },
    Launch(Option<usize>),
    Other(Severity, &'static str),
}

impl MacInstall<'_> {
    pub fn label(self) -> &'static str {
        match self {
            Self::Attach { readonly: true, .. } => "mount read-only disk image",
            Self::Attach { .. } => "mount disk image",
            Self::Detach(_) => "detach disk image",
            Self::Copy { .. } => "copy tree and preserve metadata",
            Self::Launch(_) => "launch application",
            Self::Other(_, label) => label,
        }
    }

    pub fn risk(self) -> Severity {
        match self {
            Self::Other(risk, _) => risk,
            Self::Copy { .. } => Medium,
            _ => High,
        }
    }
}

impl<'a> Analysis<'a> {
    pub(super) fn mac_install(&mut self, call: Call<'a, '_>) {
        let action = match call.tool {
            "hdiutil" => self.image(call),
            "ditto" => self.ditto(call),
            "open" => self.open(call),
            "installer" => self.installer(call),
            "pkgutil" => self.package_receipt(call),
            "codesign" => self.codesign(call),
            "xcode-select" => self.xcode_select(call),
            _ => None,
        };
        self.op = Op::MacInstall(action.unwrap_or_else(|| {
            self.unsure(Reason::Unsupported);
            self.effect(Unknown, Target::None);
            MacInstall::Other(High, "unresolved macOS operation")
        }));
    }

    fn image(&mut self, call: Call<'a, '_>) -> Option<MacInstall<'a>> {
        let mut args = call.args.iter().copied().enumerate();
        let (_, mode) = args.next()?;
        if !call.known(0) || !matches!(mode, "attach" | "detach") {
            return None;
        }
        let attach = mode == "attach";
        let (mut operand, mut point, mut readonly) = (None, None, false);
        while let Some((i, arg)) = args.next() {
            match arg {
                "-quiet" if call.known(i) => {}
                "-force" if !attach && call.known(i) => {}
                "-nobrowse" | "-noautoopen" if attach && call.known(i) => {}
                "-readonly" if attach && call.known(i) => readonly = true,
                "-owners" if attach && call.known(i) => {
                    let (index, mode) = args.next()?;
                    if !call.known(index) || !matches!(mode, "on" | "off") {
                        return None;
                    }
                }
                "-mountpoint" if attach && point.is_none() && call.known(i) => {
                    let (index, mount) = args.next()?;
                    if !call.known(index) || !path(mount) {
                        return None;
                    }
                    point = Some(mount);
                }
                _ if operand.is_none() && path(arg) => operand = Some((i, arg)),
                _ => return None,
            }
        }
        let (index, file) = operand?;
        if attach {
            self.effect(ReadFile, Path(file));
            if !readonly {
                self.effects.push(Effect::possible(WriteFile, Path(file)));
            }
            self.effect(MountFilesystem, point.map_or(Target::None, Path));
            Some(MacInstall::Attach {
                image: file,
                point,
                readonly,
            })
        } else {
            self.effect(MountFilesystem, Path(file));
            Some(MacInstall::Detach(index))
        }
    }

    fn ditto(&mut self, call: Call<'a, '_>) -> Option<MacInstall<'a>> {
        let [opts @ .., from, dest] = call.args else {
            return None;
        };
        if !path(from) || !path(dest) || opts.iter().enumerate().any(|(i, _)| !call.known(i)) {
            return None;
        }
        let action = match opts {
            [] => {
                self.effect(ReadDir, Path(from));
                self.effect(ModifyMeta, Path(dest));
                MacInstall::Copy { source: 0, dest }
            }
            ["-x", "-k"] | ["-xk"] => MacInstall::Other(Medium, "extract ZIP archive"),
            ["-c", "-k"] | ["-ck"] => MacInstall::Other(Medium, "create ZIP archive"),
            _ => return None,
        };
        self.effect(ReadFile, Path(from));
        self.effect(WriteFile, Path(dest));
        Some(action)
    }

    fn open(&mut self, call: Call<'a, '_>) -> Option<MacInstall<'a>> {
        let mut args = call.args.iter().copied().enumerate();
        let (mut app, mut docs, mut urls) = (None, false, false);
        while let Some((i, arg)) = args.next() {
            match arg {
                "-g" | "-n" | "-W" | "-j" if call.known(i) => {}
                "-a" if app.is_none() && call.known(i) => {
                    let (index, target) = args.next()?;
                    if !path(target) {
                        return None;
                    }
                    app = Some((index, target));
                }
                "--args" if call.known(i) && app.is_some() => break,
                arg if arg.starts_with("https://") || arg.starts_with("http://") => {
                    urls = true;
                    self.effects.push(Effect::possible(Network, Target::None));
                }
                arg if app.is_none()
                    && path(arg)
                    && arg.ends_with(".app")
                    && !arg.contains(':') =>
                {
                    app = Some((i, arg));
                }
                arg if path(arg) && !arg.contains(':') => {
                    docs = true;
                    self.effect(ReadFile, Path(arg));
                }
                _ => return None,
            }
        }
        self.effect(RunCommand, Target::None);
        if let Some((index, target)) = app {
            let explicit = target.contains('/') || (index == 0 || call.args[index - 1] != "-a");
            if explicit {
                self.effect(ReadMeta, Path(target));
            }
            Some(MacInstall::Launch(explicit.then_some(index)))
        } else if urls {
            Some(MacInstall::Other(High, "open URL with default handler"))
        } else if docs {
            Some(MacInstall::Other(
                High,
                "open document with default handler",
            ))
        } else {
            None
        }
    }

    fn installer(&mut self, call: Call<'a, '_>) -> Option<MacInstall<'a>> {
        let (mut package, mut target, mut choices) = (None, None, None);
        let mut args = call.args.iter().copied().enumerate();
        while let Some((index, option)) = args.next() {
            if !call.known(index) {
                return None;
            }
            let (_, value) = args.next()?;
            if !path(value) {
                return None;
            }
            match option {
                "-pkg" | "-package" if package.is_none() => package = Some(value),
                "-target" if target.is_none() => target = Some(value),
                "-applyChoiceChangesXML" if choices.is_none() => choices = Some(value),
                _ => return None,
            }
        }
        self.effect(ReadFile, Path(package?));
        if let Some(file) = choices {
            self.effect(ReadFile, Path(file));
        }
        let (scope, cap, label) = match target? {
            "/" => (
                "/",
                WriteSystemBin,
                "install system package (may run package scripts)",
            ),
            "CurrentUserHomeDirectory" => (
                "$HOME",
                WriteUserBin,
                "install user package (may run package scripts)",
            ),
            _ => return None,
        };
        self.effects.push(Effect::possible(WriteFile, Path(scope)));
        self.effects.push(Effect::possible(cap, Target::None));
        self.effects.push(Effect::possible(RunScript, Target::None));
        Some(MacInstall::Other(High, label))
    }

    fn package_receipt(&mut self, call: Call<'a, '_>) -> Option<MacInstall<'a>> {
        if !call.known(0) {
            return None;
        }
        Some(match call.args {
            ["--check-signature", pkg] if path(pkg) => {
                self.effect(ReadFile, Path(pkg));
                MacInstall::Other(Low, "check package signature")
            }
            ["--forget", id] if path(id) => {
                self.effect(DeleteFile, Target::None);
                MacInstall::Other(High, "remove package receipt")
            }
            _ => return None,
        })
    }

    fn codesign(&mut self, call: Call<'a, '_>) -> Option<MacInstall<'a>> {
        let [flags @ .., target] = call.args else {
            return None;
        };
        if flags.is_empty()
            || !path(target)
            || flags.iter().enumerate().any(|(i, _)| !call.known(i))
        {
            return None;
        }
        let action = match flags {
            ["-d" | "-dv" | "-dvv" | "-dvvv" | "-dvvvv" | "--display"] => {
                MacInstall::Other(Low, "inspect code signature")
            }
            ["--verify", opts @ ..]
                if opts
                    .iter()
                    .all(|o| matches!(*o, "--strict" | "--deep" | "--verbose")) =>
            {
                MacInstall::Other(Low, "verify code signature")
            }
            ["--force", "--sign", "-"] | ["--sign", "-"] => {
                self.effect(WriteFile, Path(target));
                self.effect(ModifyMeta, Path(target));
                MacInstall::Other(High, "replace code signature (ad hoc)")
            }
            _ => return None,
        };
        self.effect(ReadFile, Path(target));
        Some(action)
    }

    fn xcode_select(&mut self, call: Call<'a, '_>) -> Option<MacInstall<'a>> {
        if !call.known(0) {
            return None;
        }
        Some(match call.args {
            ["-p" | "--print-path"] => {
                self.effect(ReadMeta, Target::None);
                MacInstall::Other(Low, "query active developer directory")
            }
            ["--install"] => {
                self.effects.push(Effect::possible(Network, Target::None));
                self.effects
                    .push(Effect::possible(WriteSystemBin, Target::None));
                MacInstall::Other(High, "request developer tools installation")
            }
            ["--switch" | "-s", dir] if path(dir) => {
                self.effect(ReadDir, Path(dir));
                self.effect(ModifyMeta, Target::None);
                MacInstall::Other(High, "switch active developer directory")
            }
            ["--reset" | "-r"] => {
                self.effect(ModifyMeta, Target::None);
                MacInstall::Other(High, "reset active developer directory")
            }
            _ => return None,
        })
    }
}

fn path(value: &str) -> bool {
    !value.is_empty() && !value.starts_with('-')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{analysis::analyze, policy::Policy};

    fn decode<'a>(tool: &'a str, args: &[&'a str]) -> Analysis<'a> {
        analyze(Policy::installer_rules(), Call::concrete(tool, args))
    }

    #[test]
    fn mac_install_distinguishes_inspection_from_state_changes() {
        let check = decode("pkgutil", &["--check-signature", "app.pkg"]);
        assert!(check.has(ReadFile) && !check.has(RunScript));
        assert!(decode("pkgutil", &["--forget", "org.fixture"]).has(DeleteFile));
        for (target, cap) in [
            ("/", WriteSystemBin),
            ("CurrentUserHomeDirectory", WriteUserBin),
        ] {
            let install = decode(
                "installer",
                &[
                    "-pkg",
                    "app.pkg",
                    "-target",
                    target,
                    "-applyChoiceChangesXML",
                    "choices.xml",
                ],
            );
            assert!(install.uncertainty.is_empty());
            assert!(install.has(cap) && install.has(RunScript));
            assert!(
                install
                    .effects
                    .contains(&Effect::new(ReadFile, Path("choices.xml")))
            );
        }
        for args in [
            &["-dvv", "Tool.app"][..],
            &["--verify", "--deep", "--strict", "Tool.app"],
        ] {
            let check = decode("codesign", args);
            assert!(check.has(ReadFile) && !check.has(ModifyMeta));
            assert!(check.uncertainty.is_empty());
        }
        let sign = decode("codesign", &["--force", "--sign", "-", "Tool.app"]);
        assert!(sign.has(ModifyMeta) && sign.has(WriteFile));
        assert!(decode("xcode-select", &["-p"]).has(ReadMeta));
        assert!(decode("xcode-select", &["--install"]).has(WriteSystemBin));
        assert!(decode("xcode-select", &["--switch", "SDK"]).has(ModifyMeta));
    }

    #[test]
    fn mount_archive_and_launch_modes_consume_only_their_own_arguments() {
        let image = decode(
            "hdiutil",
            &[
                "attach",
                "file.dmg",
                "-nobrowse",
                "-readonly",
                "-owners",
                "off",
            ],
        );
        assert!(image.has(MountFilesystem) && image.has(ReadFile) && !image.has(WriteFile));
        assert!(decode("hdiutil", &["attach", "file.dmg"]).has(WriteFile));
        let zip = decode("ditto", &["-x", "-k", "in.zip", "out"]);
        assert_eq!(zip.label(), Some("extract ZIP archive"));
        let launch = decode(
            "open",
            &[
                "-g",
                "-a",
                "/Applications/Kiro CLI.app",
                "--args",
                "--no-dashboard",
                "https://example.invalid",
            ],
        );
        assert!(launch.has(RunCommand) && !launch.has(Network));
        assert_eq!(launch.op, Op::MacInstall(MacInstall::Launch(Some(2))));
        assert!(decode("open", &["https://example.invalid"]).has(Network));
        assert!(decode("open", &["notes.txt"]).has(ReadFile));
        for (tool, args) in [
            ("open", &["-a"][..]),
            ("ditto", &["-x", "x", "y"]),
            ("installer", &["-pkg", "file", "-target"]),
            ("codesign", &["--sign", "-", "--verify", "Tool.app"]),
            ("hdiutil", &["attach", "file", "-owners"]),
            ("xcode-select", &["--switch"]),
            ("pkgutil", &["--unknown"]),
        ] {
            let result = decode(tool, args);
            assert!(
                result.has(Unknown) && !result.uncertainty.is_empty(),
                "{tool}"
            );
        }
    }
}
