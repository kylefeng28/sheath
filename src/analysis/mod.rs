//! Pure command inference. Callers own shell traversal, path resolution and enforcement.
use crate::sandbox::Backend;
use serde::Deserialize;
use std::collections::BTreeMap;
mod operands;
mod posix;
pub use operands::Syntax;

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
    Signal,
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

    fn operands<'a>(&self, mut args: &'a [&'a str]) -> Result<&'a [&'a str], ()> {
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
    pub roles: &'a BTreeMap<String, Vec<Cap>>,
    pub when: &'a [Rule],
}

/// Text is for rendering and literal operands. A symbolic option, program or
/// command is never evidence for a safe operation.
#[derive(Clone, Copy)]
pub struct Call<'a> {
    pub tool: &'a str,
    pub args: &'a [&'a str],
    pub symbolic: &'a [bool],
}

impl<'a> Call<'a> {
    pub fn concrete(tool: &'a str, args: &'a [&'a str]) -> Self {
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
    Process(&'a str),
    Default(&'a str),
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Reason {
    UnknownTool,
    Unsupported,
    Ambiguous,
    Runtime,
    Platform,
}

#[derive(Debug, PartialEq, Eq, Default)]
pub enum Op<'a> {
    #[default]
    Plain,
    Basename(&'a str, &'a str),
    Date,
    Stat,
    Ps,
    Kill,
    Shift(Option<usize>),
    Temp {
        directory: bool,
        dry_run: bool,
        parent: Option<&'a str>,
        template: Option<&'a str>,
    },
    Find,
    Cd,
    Wrapper,
}

#[derive(Debug, PartialEq, Eq, Default)]
pub struct Analysis<'a> {
    pub role: Option<&'a str>,
    pub effects: Vec<(Cap, Target<'a>)>,
    pub op: Op<'a>,
    pub children: Vec<Child<'a>>,
    pub uncertainty: Vec<Reason>,
}

impl<'a> Analysis<'a> {
    fn unsure(&mut self, reason: Reason) {
        if !self.uncertainty.contains(&reason) {
            self.uncertainty.push(reason);
        }
    }

    fn paths(&mut self, cap: Cap, paths: &[&'a str], rule: &'a Rule) {
        let input = cap == Cap::ReadFile && (rule.flags.is_some() || rule.syntax.is_some());
        if cap == Cap::RunScript {
            self.effects.push((cap, Target::None));
        } else if paths.is_empty() {
            let fallback = if input { Target::Stdin } else { Target::None };
            self.effects.push((
                cap,
                rule.default_path
                    .as_deref()
                    .map_or(fallback, Target::Default),
            ));
        } else {
            for &path in paths {
                self.effects.push((
                    cap,
                    if input && path == "-" {
                        Target::Stdin
                    } else {
                        Target::Path(path)
                    },
                ));
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Child<'a> {
    pub tool: &'a str,
    pub args: &'a [&'a str],
    pub result: Analysis<'a>,
}

pub fn analyze<'a>(rules: Rules<'a>, call: Call<'a>) -> Analysis<'a> {
    decode(rules, call, 0)
}

fn decode<'a>(rules: Rules<'a>, call: Call<'a>, depth: usize) -> Analysis<'a> {
    let mut out = Analysis::default();
    if depth > 6 {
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
        Some(Syntax::Basename) => {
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
        Some(Syntax::Cd) => {
            out.op = Op::Cd;
            rule.operands(args).map(|paths| (paths, None))
        }
        Some(Syntax::Find) => {
            out.find(rules, rule, caps, call, depth);
            return out;
        }
        Some(Syntax::Wrapper) => {
            out.wrapper(rules, call, depth);
            return out;
        }
        Some(Syntax::Ps | Syntax::Kill | Syntax::Shift | Syntax::Mktemp) => {
            out.posix(rule.syntax.unwrap(), call);
            return out;
        }
        Some(syntax) => syntax.parse(args),
        None => rule.operands(args).map(|paths| (paths, None)),
    };
    let Ok((mut paths, extra)) = parsed else {
        out.unsure(Reason::Unsupported);
        return out;
    };
    if let Some(dest) = &rule.destination {
        let Some((last, sources)) = paths.split_last() else {
            out.unsure(Reason::Ambiguous);
            return out;
        };
        out.effects
            .extend(dest.iter().map(|&cap| (cap, Target::Path(last))));
        paths = sources;
    }
    for cap in caps.iter().copied().chain(extra) {
        out.paths(cap, paths, rule);
    }
    out
}

#[cfg(test)]
mod tests;
