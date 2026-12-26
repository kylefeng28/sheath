//! Parse request operands once. A smaller, explicit subset of these requests
//! is eligible for the REPL's automatic HTTPS source review.
use super::{Analysis, Call, Cap, Op, Reason, Target, detectors};

impl<'a> Analysis<'a> {
    pub(super) fn download(&mut self, call: Call<'a, '_>) {
        self.effect(Cap::Network, Target::None);
        let (mut url, mut output, mut upload) = (None, None, false);
        let mut eligible = call.tool == "curl";
        let mut url_index = None;
        let mut words = call.args.iter().copied().enumerate();
        while let Some((i, arg)) = words.next() {
            // Only these literal arguments can participate in automatic review.
            // Additional supported options below always disable it.
            if call.known(i) {
                match (call.tool, arg) {
                    (_, s) if detectors::remote(s) => {
                        if url.replace(s).is_some() {
                            self.unsure(Reason::Ambiguous);
                        }
                        url_index = Some(i);
                        continue;
                    }
                    (
                        "curl",
                        "--silent" | "--show-error" | "--location" | "--fail" | "--tlsv1.2",
                    ) => continue,
                    ("curl", "--proto")
                        if call.args.get(i + 1) == Some(&"=https") && call.known(i + 1) =>
                    {
                        words.next();
                        continue;
                    }
                    ("curl", "--") if words.len() == 1 && detectors::remote(call.args[i + 1]) => {
                        continue;
                    }
                    ("curl", s)
                        if s.starts_with('-')
                            && s.len() > 1
                            && s[1..].chars().all(|c| "fsSLq".contains(c)) =>
                    {
                        eligible &= !s.contains('q');
                        continue;
                    }
                    _ => {}
                }
            }
            eligible = false;
            let (option, attached) = if arg.starts_with("--") {
                arg.split_once('=')
                    .map_or((arg, None), |(key, val)| (key, Some(val)))
            } else if call.tool == "curl"
                && arg.len() > 2
                && ["-d", "-T", "-F"]
                    .iter()
                    .any(|prefix| arg.starts_with(prefix))
            {
                (&arg[..2], Some(&arg[2..]))
            } else {
                (arg, None)
            };
            if matches!(
                (call.tool, option),
                (
                    "curl",
                    "-T" | "-d"
                        | "-F"
                        | "--form"
                        | "--data"
                        | "--upload-file"
                        | "--data-binary"
                        | "--data-raw"
                ) | (
                    "wget",
                    "--post-file" | "--post-data" | "--body-file" | "--body-data"
                )
            ) {
                upload = true;
                let Some((index, data)) = attached.map(|val| (i, val)).or_else(|| words.next())
                else {
                    self.unsure(Reason::Ambiguous);
                    break;
                };
                let path = match option {
                    "-T" | "--upload-file" | "--post-file" | "--body-file" => Some(data),
                    "-F" | "--form" => data
                        .split_once("=@")
                        .or_else(|| data.split_once("=<"))
                        .map(|(_, p)| p.split(';').next().unwrap_or_default()),
                    "-d" | "--data" | "--data-binary" => data.strip_prefix('@'),
                    _ => None,
                };
                if let Some(path) = path {
                    self.effect(
                        Cap::ReadFile,
                        if path == "-" {
                            Target::Stdin
                        } else {
                            Target::Path(path)
                        },
                    );
                } else {
                    self.body_args.push(index);
                }
                continue;
            }
            if !call.known(i) {
                if arg.starts_with('-') || url.replace(arg).is_some() {
                    self.unsure(Reason::Ambiguous);
                }
                continue;
            }
            match (call.tool, arg) {
                ("curl", "--connect-timeout" | "--max-time" | "-m" | "--retry")
                | ("wget", "-t" | "-T" | "--timeout" | "--tries") => {
                    if words.next().is_none() {
                        self.unsure(Reason::Ambiguous);
                    }
                }
                ("curl", "-o" | "--output") | ("wget", "-O" | "--output-document") => {
                    let Some((_, path)) = words.next() else {
                        self.unsure(Reason::Ambiguous);
                        break;
                    };
                    if output.replace(path).is_some() {
                        self.unsure(Reason::Ambiguous);
                    }
                    if path != "-" {
                        self.effect(Cap::WriteFile, Target::Path(path));
                    }
                }
                ("wget", "-q" | "--quiet") => {}
                _ => self.unsure(Reason::Unsupported),
            }
        }
        if url.is_none() {
            self.unsure(Reason::Ambiguous);
        }
        if eligible && self.uncertainty.is_empty() && url.is_some_and(|s| s.starts_with("https://"))
        {
            self.review_url = url_index;
        }
        self.op = Op::Download {
            url,
            output: output.filter(|s| *s != "-"),
            upload,
        };
    }
}

impl Analysis<'_> {
    /// A sampled URL stays symbolic for normal analysis. Recheck only the
    /// URL operand for the reviewer's exact allowlist, never for dispatch.
    pub(super) fn simple_capture(&self, tool: &str, args: &[&str], symbolic: &[bool]) -> bool {
        if self.review_url.is_some() {
            return true;
        }
        let Op::Download { url: Some(url), .. } = self.op else {
            return false;
        };
        if tool != "curl" || !url.starts_with("https://") || url.contains('⟦') {
            return false;
        }
        let mut flags = symbolic.to_vec();
        for (flag, arg) in flags.iter_mut().zip(args) {
            if *arg == url {
                *flag = false;
            }
        }
        let mut check = Analysis::default();
        check.download(Call {
            tool,
            args,
            symbolic: &flags,
        });
        check.review_url.is_some()
    }
}
