//! Pure command inference. Callers own shell traversal, path resolution and enforcement.
use crate::sandbox::Backend;
use serde::Deserialize;
use std::collections::BTreeMap;
mod binaries;
pub mod detectors;
mod findings;
mod git;
mod integration;
mod intent;
mod redirect;
pub use redirect::Redirect;
pub mod report;
pub mod review;
pub mod value;
pub use binaries::binary_cap;
pub use findings::{Finding, FindingKind, Findings, Severity};
mod archive;
mod mac_install;
pub use mac_install::MacInstall;
mod checksum;
mod linux;
mod metadata;
mod program;
mod service;
mod verification;
pub use checksum::{Algorithm, Checksum};
mod inspection;
mod shell_state;
pub use archive::Archive;
pub use metadata::Metadata;
pub use program::Script;
pub use service::Service;
pub use shell_state::ShellState;
pub use verification::Verification;
mod compression;
mod stream;
pub use stream::{Compression, Decoder, Stream};
mod download;
mod filters;
mod operands;
mod packages;
pub use packages::PackageScope;
mod posix;
pub use posix::Temporary;
mod utilities;
pub use operands::Syntax;
pub use utilities::Utility;

#[derive(Clone, Copy, Debug, Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Cap {
    ReadFile,
    ReadDir,
    ReadMeta,
    ModifyMeta,
    ConfigureService,
    MountFilesystem,
    ConfigureNetwork,
    ChangeIdentity,
    ModifyAccounts,
    WriteFile,
    WriteSystemBin,
    WriteUserBin,
    AppendFile,
    DeleteFile,
    CreateDir,
    DeleteDir,
    Network,
    RunCommand,
    RunScript,
    SetEnv,
    Signal,
    SetClock,
    Unknown,
}

impl Cap {
    pub fn read_only(self) -> bool {
        matches!(self, Self::ReadFile | Self::ReadDir | Self::ReadMeta)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Prompt {
    Always,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    #[serde(deserialize_with = "tools")]
    pub tool: Vec<String>,
    pub sandbox: Option<Backend>,
    pub prompt: Option<Prompt>,
    pub role: Option<String>,
    pub caps: Option<Vec<Cap>>,
    #[serde(default)]
    any_arg: Vec<String>,
    #[serde(default)]
    first_only: bool,
    syntax: Option<Syntax>,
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
    pub fn matches(&self, name: &str, args: &[impl AsRef<str>]) -> bool {
        self.tool.iter().any(|n| n == name)
            && (self.any_arg.is_empty()
                || args
                    .iter()
                    .take(if self.first_only { 1 } else { args.len() })
                    .take_while(|a| self.flags.is_none() || a.as_ref() != "--")
                    .any(|a| self.any_arg.iter().any(|x| x == a.as_ref())))
    }

    // A richer syntax decoder must not silently extend the automatic flag set.
    pub fn exceeds_flags(&self, args: &[&str]) -> bool {
        self.syntax.is_some()
            && self.syntax != Some(Syntax::Cd)
            && self.flags.is_some()
            && self.operands(args).is_err()
    }

    fn operands<'a, 'words>(&self, mut args: &'words [&'a str]) -> Result<&'words [&'a str], ()> {
        let Some(flags) = &self.flags else {
            return Ok(&[]);
        };
        while let [arg, rest @ ..] = args {
            let arg = *arg;
            if arg == "--" {
                return Ok(rest.get(self.skip..).unwrap_or_default());
            }
            if !arg.starts_with('-') || arg == "-" {
                break;
            }
            args = rest;
            if self.long_flags.iter().any(|s| s == arg) {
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
        if args.iter().any(|s| s.starts_with('-') && *s != "-") {
            return Err(());
        }
        Ok(args.get(self.skip..).unwrap_or_default())
    }
}

#[derive(Clone, Copy)]
pub struct Rules<'a> {
    pub system_dirs: &'a [std::path::PathBuf],
    pub roles: &'a BTreeMap<String, Vec<Cap>>,
    pub when: &'a [Rule],
}

impl Rules<'_> {
    // Lexical hint for script and child analysis only. Trust for actual
    // execution is determined separately after the REPL resolves the binary.
    pub fn tool_name(self, command: &str) -> Option<&str> {
        match command.rsplit_once('/') {
            None => Some(command),
            Some((directory, name))
                if self
                    .system_dirs
                    .iter()
                    .any(|dir| dir.to_str() == Some(directory)) =>
            {
                Some(name)
            }
            _ => None,
        }
    }
}

/// Text is for rendering and literal operands. A symbolic option, program or
/// command is never evidence for a safe operation.
#[derive(Clone, Copy)]
pub struct Call<'a, 'words> {
    pub tool: &'a str,
    pub args: &'words [&'a str],
    pub symbolic: &'words [bool],
}

impl<'a, 'words> Call<'a, 'words> {
    pub fn concrete(tool: &'a str, args: &'words [&'a str]) -> Self {
        Self {
            tool,
            args,
            symbolic: &[],
        }
    }

    fn known(self, index: usize) -> bool {
        !self.symbolic.get(index).copied().unwrap_or(false)
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Target<'a> {
    None,
    Stdin,
    Path(&'a str),
    Suffixed(&'a str, &'static str),
    Process(&'a str),
    Service(&'a str),
    Account(&'static str, &'a str),
    Default(&'a str),
}

impl<'a> Target<'a> {
    pub fn path(self) -> Option<std::borrow::Cow<'a, str>> {
        match self {
            Self::Path(p) | Self::Default(p) => Some(p.into()),
            Self::Suffixed(p, suffix) => Some(format!("{p}{suffix}").into()),
            _ => None,
        }
    }
}

/// Certainty of an individual effect, independent of whether control flow
/// reaches the command. Both variants retain the same permission checks.
#[derive(Debug, PartialEq, Eq, Clone, Copy, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Certainty {
    Inferred,
    Possible,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Effect<'a> {
    pub cap: Cap,
    pub target: Target<'a>,
    pub certainty: Certainty,
}

impl<'a> Effect<'a> {
    pub fn new(cap: Cap, target: Target<'a>) -> Self {
        Self {
            cap,
            target,
            certainty: Certainty::Inferred,
        }
    }

    pub fn possible(cap: Cap, target: Target<'a>) -> Self {
        Self {
            cap,
            target,
            certainty: Certainty::Possible,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    UnknownTool,
    Unsupported,
    Ambiguous,
    Runtime,
    Platform,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum TempParent<'a> {
    Implicit,
    System,
    Path(&'a str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wrapper {
    Command,
    Elevated,
    Identity,
    Lock,
}

impl Wrapper {
    pub fn label(self) -> &'static str {
        match self {
            Self::Command => Cap::RunCommand.action().unwrap().1,
            Self::Identity => "change process identity and run command",
            Self::Elevated => "privilege escalation",
            Self::Lock => "lock and run command",
        }
    }
}

#[derive(Debug, PartialEq, Eq, Default)]
pub enum Op<'a> {
    #[default]
    Plain,
    Git(git::Git),
    Integration(&'static str),
    Basename(&'a str, &'a str),
    Date,
    Stat,
    Ps,
    Kill,
    Shift(Option<usize>),
    Temp(posix::Temporary<'a>),
    Find,
    Cd,
    Wrapper(Wrapper),
    Utility(Utility<'a>),
    Lookup(&'a str),
    Tee,
    Transfer {
        from: &'a str,
        to: &'a str,
        moving: bool,
    },
    ShellState(ShellState<'a>),
    HostOs,
    HostArch,
    Runtime,
    Digest(Checksum),
    DecodeBytes(Decoder),
    MacInstall(MacInstall<'a>),
    Metadata(Metadata<'a>),
    Link {
        from: &'a str,
        to: &'a str,
        symbolic: bool,
    },
    Install {
        executable: bool,
    },
    Archive(Archive<'a>),
    Verification(Verification),
    Script(Script),
    Execute,
    Service(Service),
    LinuxAdmin(linux::Admin),
    Compression(Compression),
    Package(PackageScope),
    Download {
        url: Option<&'a str>,
        output: Option<&'a str>,
        upload: bool,
    },
    Filter {
        review: Option<&'static str>,
        syntax: Syntax,
        programs: Vec<&'a str>,
        inplace: bool,
    },
}

impl Op<'_> {
    pub fn label(&self) -> Option<&'static str> {
        Some(match self {
            Op::MacInstall(action) => action.label(),
            Op::Git(git) => git.label,
            Op::Integration(label) => label,
            Op::Wrapper(wrapper) => wrapper.label(),
            Op::Digest(spec) => spec.label(),
            Op::ShellState(state) => state.label(),
            Op::Utility(utility) => utility.label()?,
            Op::Download { upload: true, .. } => "possible upload",
            Op::Download { .. } => "download",
            Op::Filter { .. } => self.filter_actions().next()?,
            Op::Temp(spec) => spec.label(),
            Op::Install { executable: true } => "install executable",
            Op::Install { executable: false } => "install",
            Op::Link { symbolic: true, .. } => "symlink",
            Op::Link {
                symbolic: false, ..
            } => "hard link",
            Op::Metadata(metadata) => metadata.label(),
            Op::Archive(archive) => archive.label(),
            Op::Verification(action) => action.label(),
            Op::LinuxAdmin(action) => action.label(),
            Op::Service(action) => action.label(),
            Op::Script(script) => script.label(),
            Op::Execute => "execute",
            Op::Compression(kind) => kind.label(),
            Op::Package(scope) => scope.label(),
            _ => return None,
        })
    }

    pub fn makes_executable(&self) -> bool {
        matches!(
            self,
            Op::Install { executable: true }
                | Op::Metadata(Metadata::Permissions {
                    executable: true,
                    ..
                })
        )
    }
}

#[derive(Debug, PartialEq, Eq, Default)]
pub struct Analysis<'a> {
    // Request body operands are indices, never copies of their values.
    pub body_args: Vec<usize>,
    // Index in this command only. Never forward an index from a child.
    pub review_url: Option<usize>,
    // curl can emit separate headers and status in addition to the body.
    pub response_headers: Option<&'a str>,
    pub write_status: bool,
    pub findings: Findings,
    pub pipe: detectors::PipeFacts,
    pub role: Option<&'a str>,
    pub effects: Vec<Effect<'a>>,
    pub op: Op<'a>,
    pub children: Vec<Child<'a>>,
    pub uncertainty: Vec<Reason>,
}

impl<'a> Analysis<'a> {
    fn effect(&mut self, cap: Cap, target: Target<'a>) {
        // A runtime operand can change option parsing for the whole command.
        // Keep the effect and its target even when the interpretation is tentative.
        self.effects
            .push(if self.uncertainty.contains(&Reason::Runtime) {
                Effect::possible(cap, target)
            } else {
                Effect::new(cap, target)
            });
    }

    fn unsure(&mut self, reason: Reason) {
        if !self.uncertainty.contains(&reason) {
            self.uncertainty.push(reason);
        }
    }

    fn paths(&mut self, cap: Cap, paths: &[&'a str], rule: &'a Rule) {
        let input = cap == Cap::ReadFile && (rule.flags.is_some() || rule.syntax.is_some());
        if cap == Cap::RunScript {
            self.effect(cap, Target::None);
        } else if paths.is_empty() {
            let fallback = if input { Target::Stdin } else { Target::None };
            self.effect(
                cap,
                rule.default_path
                    .as_deref()
                    .map_or(fallback, Target::Default),
            );
        } else {
            for &path in paths {
                self.effect(
                    cap,
                    if input && path == "-" {
                        Target::Stdin
                    } else {
                        Target::Path(path)
                    },
                );
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Child<'a> {
    pub args_start: usize,
    pub tool: &'a str,
    pub args: Vec<&'a str>,
    pub result: Analysis<'a>,
}

pub fn analyze<'a>(rules: Rules<'a>, call: Call<'a, '_>) -> Analysis<'a> {
    let mut result = decode(rules, call, 0);
    detectors::commands(&mut result, call.tool, call.args);
    result
}

fn decode<'a>(rules: Rules<'a>, call: Call<'a, '_>, depth: usize) -> Analysis<'a> {
    let mut out = Analysis::default();
    if depth > 6 || (!call.symbolic.is_empty() && call.symbolic.len() != call.args.len()) {
        out.unsure(Reason::Ambiguous);
        return out;
    }
    let args = call.args;
    let Some(rule) = rules
        .when
        .iter()
        .find(|r| (r.role.is_some() || r.caps.is_some()) && r.matches(call.tool, args))
    else {
        out.unsure(Reason::UnknownTool);
        return out;
    };
    if call.symbolic.contains(&true) {
        out.unsure(Reason::Runtime);
    }
    out.role = rule.role.as_deref();
    let caps = match out.role {
        Some(role) => &rules.roles[role],
        None => rule.caps.as_ref().unwrap(),
    };
    let parsed = match rule.syntax {
        Some(Syntax::Integration) => {
            out.integration(call);
            return out;
        }
        Some(Syntax::Git) => {
            out.git(call);
            return out;
        }
        Some(Syntax::MacInstall) => {
            out.mac_install(call);
            return out;
        }
        Some(Syntax::Inspection) => inspection::operands(rule, call),
        Some(Syntax::ShellState) => {
            out.shell_state(call);
            return out;
        }
        Some(Syntax::Utility) => {
            out.utility(rules, call, depth);
            return out;
        }
        Some(Syntax::Basename) => {
            out.op = Op::Runtime;
            let words = args.strip_prefix(&["--"]).unwrap_or(args);
            match words {
                ["-s", suffix, path] if call.known(0) => out.op = Op::Basename(path, suffix),
                [path] | [path, _] if !path.starts_with('-') || words.len() != args.len() => {
                    out.op = Op::Basename(path, words.get(1).copied().unwrap_or(""))
                }
                _ => out.unsure(Reason::Unsupported),
            }
            return out;
        }
        Some(Syntax::Date) => {
            out.op = Op::Date;
            out.date(call);
            return out;
        }
        Some(Syntax::Stat) => {
            out.op = Op::Stat;
            out.stat(call);
            return out;
        }
        Some(Syntax::Grep) => {
            out.grep(rule, call);
            return out;
        }
        Some(Syntax::Cd) => {
            out.op = Op::Cd;
            rule.operands(args)
        }
        Some(Syntax::Find) => {
            out.find(rules, rule, caps, call, depth);
            return out;
        }
        Some(Syntax::Lookup) => {
            out.op = match args {
                [_, tool] if call.known(0) && call.known(1) => Op::Lookup(tool),
                _ => Op::Runtime,
            };
            return out;
        }
        Some(Syntax::Wrapper) => {
            out.wrapper(rules, call, depth);
            return out;
        }
        Some(syntax @ (Syntax::Ps | Syntax::Kill | Syntax::Shift | Syntax::Mktemp)) => {
            out.posix(syntax, call);
            return out;
        }
        Some(Syntax::Download) => {
            out.download(call);
            return out;
        }
        Some(Syntax::Uname) => {
            out.op = match args {
                [] | ["-s"] if call.known(0) => Op::HostOs,
                ["-m"] if call.known(0) => Op::HostArch,
                [flags]
                    if flags.starts_with('-')
                        && flags[1..].chars().all(|c| "asnrvmpio".contains(c)) =>
                {
                    Op::Runtime
                }
                _ => {
                    out.unsure(Reason::Unsupported);
                    Op::Runtime
                }
            };
            return out;
        }
        Some(Syntax::Metadata) => {
            out.metadata(call);
            return out;
        }
        Some(Syntax::Archive) => {
            out.archive(call);
            return out;
        }
        Some(Syntax::Verification) => {
            out.verification(call);
            return out;
        }
        Some(Syntax::Script) => {
            out.script(rules, call, depth);
            return out;
        }
        Some(Syntax::LinuxAdmin) => {
            out.linux_admin(call);
            return out;
        }
        Some(Syntax::Service) => {
            out.service(call);
            return out;
        }
        Some(Syntax::Package) => {
            out.package(call, caps.contains(&Cap::WriteSystemBin));
            return out;
        }
        Some(Syntax::Compression) => {
            out.compression(call);
            return out;
        }
        Some(Syntax::Codec) => {
            out.codec(call, rule);
            return out;
        }
        Some(Syntax::Digest) => {
            out.checksum(call);
            return out;
        }
        Some(syntax @ (Syntax::Sed | Syntax::Awk | Syntax::Jq)) => {
            out.filter(syntax, call, rule);
            return out;
        }
        None => rule.operands(args),
    };
    let Ok(mut paths) = parsed else {
        for &cap in caps {
            if !cap.read_only() {
                out.effect(cap, Target::None);
            }
        }
        out.unsure(Reason::Unsupported);
        return out;
    };
    if let Some(dest) = &rule.destination {
        let Some((last, sources)) = paths.split_last() else {
            out.unsure(Reason::Ambiguous);
            return out;
        };
        for &cap in dest {
            out.effect(cap, Target::Path(last));
        }
        if sources.is_empty() {
            out.unsure(Reason::Ambiguous);
        }
        if let [from] = sources
            && matches!(call.tool, "cp" | "mv")
        {
            out.op = Op::Transfer {
                from,
                to: last,
                moving: caps.contains(&Cap::DeleteFile),
            };
        }
        paths = sources;
    }
    if call.tool == "tee"
        && caps
            .iter()
            .any(|c| matches!(c, Cap::WriteFile | Cap::AppendFile))
    {
        out.op = Op::Tee;
    }
    for &cap in caps {
        out.paths(cap, paths, rule);
    }
    out
}

#[cfg(test)]
mod tests;
