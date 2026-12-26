use super::{Analysis, Call, Cap, Decoder, Op, Reason, Rule, Syntax, Target};

impl<'a> Analysis<'a> {
    // Identify decoding without ever reading or transforming the payload.
    pub(super) fn codec(&mut self, call: Call<'a, '_>, rule: &'a Rule) {
        let mut decode = call.tool == "base64decode";
        let mut plain_hex = false;
        let mut files = call.args;
        while let Some((&flag, rest)) = files.split_first() {
            if !flag.starts_with('-') || flag == "-" {
                break;
            }
            files = rest;
            match (call.tool, flag) {
                (_, "--") => break,
                ("xxd", "-rp" | "-pr") => {
                    decode = true;
                    plain_hex = true;
                }
                ("xxd", "-r" | "-revert")
                | ("base64" | "base64decode", "-d" | "-D" | "--decode") => decode = true,
                ("xxd", "-p" | "-plain") => plain_hex = true,
                _ => self.unsure(Reason::Unsupported),
            }
        }
        if decode {
            self.op = Op::DecodeBytes(if call.tool == "xxd" {
                Decoder::Hex
            } else {
                Decoder::Base64
            });
            // Without -p the input can contain addresses, padding and seeks.
            // Keep the decoding intent, but never treat a dump as plain hex.
            if call.tool == "xxd" && !plain_hex {
                self.unsure(Reason::Unsupported);
            }
        }
        if call.tool == "xxd" && files.len() >= 2 {
            self.effect(Cap::WriteFile, Target::Path(files[1]));
            if files.len() > 2 {
                self.unsure(Reason::Ambiguous);
            }
            files = &files[..1];
        }
        if files.iter().any(|f| f.starts_with('-') && *f != "-") {
            self.unsure(Reason::Ambiguous);
        }
        self.paths(Cap::ReadFile, files, rule);
    }

    pub(super) fn grep(&mut self, rule: &'a Rule, call: Call<'a, '_>) {
        let mut args = call.args;
        let mut pattern = false;
        while let Some((&arg, rest)) = args.split_first() {
            if !arg.starts_with('-') || arg == "-" {
                break;
            }
            args = rest;
            match arg {
                "--" => break,
                "-e" | "--regexp" | "-f" | "--file" => {
                    let Some((&operand, rest)) = args.split_first() else {
                        self.unsure(Reason::Ambiguous);
                        return;
                    };
                    if matches!(arg, "-f" | "--file") {
                        self.paths(Cap::ReadFile, &[operand], rule);
                    }
                    args = rest;
                    pattern = true;
                }
                s if s[1..]
                    .chars()
                    .all(|c| c == 'a' || rule.flags.as_deref().is_some_and(|f| f.contains(c))) => {}
                _ => self.unsure(Reason::Unsupported),
            }
        }
        if !pattern {
            let Some((_, rest)) = args.split_first() else {
                self.unsure(Reason::Ambiguous);
                return;
            };
            args = rest;
        }
        self.paths(Cap::ReadFile, args, rule);
    }

    pub(super) fn filter(&mut self, syntax: Syntax, call: Call<'a, '_>, rule: &'a Rule) {
        let args = call.args;
        let mut programs = vec![];
        let mut inplace = false;
        let mut external = false;
        let mut i = 0;
        'options: while let Some(&arg) = args.get(i) {
            if !call.known(i) || !arg.starts_with('-') || arg == "-" {
                break;
            }
            i += 1;
            if arg == "--" {
                break;
            }
            match (syntax, arg) {
                (Syntax::Sed, "--in-place") | (Syntax::Awk, "--include=inplace") => {
                    inplace = true;
                    continue;
                }
                (Syntax::Sed, s) if s.starts_with("--in-place=") => {
                    inplace = true;
                    continue;
                }
                _ => {}
            }
            let mut flags = arg[1..].chars();
            while let Some(flag) = flags.next() {
                match (syntax, flag) {
                    (Syntax::Sed, 'n' | 'E' | 'r' | 's' | 'u' | 'z')
                    | (Syntax::Jq, 'r' | 'c' | 'e' | 'M' | 's') => {}
                    (Syntax::Sed, 'i' | 'I') => {
                        inplace = true;
                        if flags.as_str().is_empty()
                            && args
                                .get(i)
                                .is_some_and(|s| s.is_empty() || s.starts_with('.'))
                        {
                            i += 1;
                        }
                        continue 'options;
                    }
                    (Syntax::Awk, 'F' | 'v' | 'i')
                    | (_, 'f')
                    | (Syntax::Sed | Syntax::Awk, 'e') => {
                        let (value, known) = if flags.as_str().is_empty() {
                            let Some(&value) = args.get(i) else {
                                self.unsure(Reason::Ambiguous);
                                break 'options;
                            };
                            i += 1;
                            (value, call.known(i - 1))
                        } else {
                            (flags.as_str(), true)
                        };
                        match flag {
                            'i' if known && value == "inplace" => inplace = true,
                            'i' | 'f' => {
                                self.effect(Cap::ReadFile, Target::Path(value));
                                external = true;
                            }
                            'e' => {
                                if !known {
                                    self.unsure(Reason::Ambiguous);
                                }
                                programs.push(value);
                            }
                            _ => {}
                        }
                        continue 'options;
                    }
                    _ => {
                        self.unsure(Reason::Unsupported);
                        break 'options;
                    }
                }
            }
        }
        if !external && programs.is_empty() {
            if let Some(&expr) = args.get(i) {
                if !call.known(i) {
                    self.unsure(Reason::Ambiguous);
                }
                programs.push(expr);
                i += 1;
            } else {
                self.unsure(Reason::Ambiguous);
            }
        }
        let files = &args[i..];
        if files.iter().any(|s| s.starts_with('-') && *s != "-") {
            self.unsure(Reason::Ambiguous);
        }
        self.paths(Cap::ReadFile, files, rule);
        if inplace {
            self.paths(Cap::WriteFile, files, rule);
        }
        let review = if external
            || self.uncertainty.iter().any(|r| *r != Reason::Runtime)
            || programs.iter().any(|expr| match syntax {
                Syntax::Sed => !passive_sed(expr),
                Syntax::Awk => active_awk(expr),
                Syntax::Jq => {
                    expr.starts_with('-')
                        || expr.contains("include ")
                        || expr.contains("import ")
                        || expr.contains("env")
                }
                _ => unreachable!(),
            }) {
            self.effect(Cap::RunScript, Target::None);
            Some(match syntax {
                Syntax::Sed => "sed program requires review",
                Syntax::Awk if programs.is_empty() => "awk options require review",
                Syntax::Awk => "awk program may execute commands or access files",
                _ => "jq program requires review",
            })
        } else {
            None
        };
        self.op = Op::Filter {
            review,
            syntax,
            programs,
            inplace,
        };
    }

    pub(super) fn download(&mut self, call: Call<'a, '_>) {
        self.effect(Cap::Network, Target::None);
        let (mut url, mut output, mut upload) = (None, None, false);
        let mut words = call.args.iter().copied().enumerate();
        while let Some((i, arg)) = words.next() {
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
                (_, s) if s.starts_with("https://") || s.starts_with("http://") => {
                    if url.replace(s).is_some() {
                        self.unsure(Reason::Ambiguous);
                    }
                }
                ("curl", s)
                    if s.starts_with('-') && s[1..].chars().all(|c| "fsSLq".contains(c)) => {}
                ("wget", "-q" | "--quiet") => {}
                _ => self.unsure(Reason::Unsupported),
            }
        }
        if url.is_none() {
            self.unsure(Reason::Ambiguous);
        }
        self.op = Op::Download {
            url,
            output: output.filter(|s| *s != "-"),
            upload,
        };
    }
}

fn active_awk(program: &str) -> bool {
    let code = program.replace("\\\n", "");
    code.split("system")
        .skip(1)
        .any(|tail| tail.trim_start().starts_with('('))
        || code.contains("getline")
        || code.contains("@load")
        || code.contains("@include")
        || code.replace("||", "").contains('|')
        || code.split(';').any(|line| {
            line.split_once("print")
                .is_some_and(|(_, tail)| tail.contains('>'))
        })
}

// Keep ambiguous programs visible. In particular, substitution flags may
// execute commands or write files even with a non-slash delimiter.
fn passive_sed(arg: &str) -> bool {
    if matches!(arg, "-e" | "-E" | "-n" | "-r") {
        return true;
    }
    arg.split(';').all(|cmd| {
        let cmd = cmd.trim();
        if let Some(expr) = cmd.strip_prefix('s') {
            let Some(delimiter) = expr.chars().next() else {
                return false;
            };
            let parts: Vec<_> = expr.split(delimiter).collect();
            return parts.len() == 4
                && parts[3].chars().all(|c| "gpIi0123456789".contains(c))
                && !expr.contains('\n');
        }
        matches!(
            cmd.trim_start_matches(|c: char| c.is_ascii_digit()),
            "d" | "p" | "q"
        )
    })
}
