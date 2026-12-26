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
            // The last flag in a cluster may consume the remaining text
            // or the next word. Never use this broader grammar for review.
            let (option, attached) = if call.known(i)
                && call.tool == "curl"
                && arg.starts_with('-')
                && !arg.starts_with("--")
                && arg.len() > 1
            {
                let tail = arg[1..].trim_start_matches(['f', 's', 'S', 'L', 'q', '#']);
                if tail.is_empty() {
                    continue;
                }
                let key = match tail.as_bytes()[0] {
                    b'o' => "-o",
                    b'w' => "-w",
                    b'D' => "-D",
                    b'd' => "-d",
                    b'T' => "-T",
                    b'F' => "-F",
                    _ => arg,
                };
                if key == arg {
                    (arg, None)
                } else {
                    (key, (tail.len() > 1).then(|| &tail[1..]))
                }
            } else if arg.starts_with("--") {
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
            if matches!(
                (call.tool, option),
                (
                    "curl",
                    "-D" | "--dump-header" | "-w" | "--write-out" | "-o" | "--output"
                ) | ("wget", "-O" | "--output-document" | "-qO-")
            ) {
                let value = if option == "-qO-" {
                    Some((i, "-"))
                } else {
                    attached.map(|v| (i, v)).or_else(|| words.next())
                };
                let Some((index, path)) = value else {
                    self.unsure(Reason::Ambiguous);
                    break;
                };
                match option {
                    "-w" | "--write-out" => {
                        if call.known(index)
                            && matches!(
                                path.trim_end_matches(r"\n").trim_end_matches('\n'),
                                "%{http_code}" | "%{response_code}"
                            )
                        {
                            self.write_status = true;
                        } else {
                            // Format strings may themselves open files via %output.
                            if let Some(file) = path.strip_prefix('@') {
                                self.effect(
                                    Cap::ReadFile,
                                    if file == "-" {
                                        Target::Stdin
                                    } else {
                                        Target::Path(file)
                                    },
                                );
                            }
                            self.unsure(Reason::Unsupported);
                        }
                        continue;
                    }
                    "-D" | "--dump-header" => {
                        if self.response_headers.replace(path).is_some() {
                            self.unsure(Reason::Ambiguous);
                        }
                    }
                    _ => {
                        if output.replace(path).is_some() {
                            self.unsure(Reason::Ambiguous);
                        }
                    }
                }
                if path != "-" {
                    self.effect(Cap::WriteFile, Target::Path(path));
                }
                continue;
            }
            match (call.tool, arg) {
                ("curl", "--progress-bar") => {}
                ("curl", "--connect-timeout" | "--max-time" | "-m" | "--retry")
                | ("wget", "-t" | "-T" | "--timeout" | "--tries") => {
                    if words.next().is_none() {
                        self.unsure(Reason::Ambiguous);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::{Effect, analyze};
    use crate::policy::Policy;

    const URL: &str = "https://example.org/release";

    fn parse<'a>(tool: &'a str, args: &[&'a str]) -> Analysis<'a> {
        let parsed = analyze(Policy::installer_rules(), Call::concrete(tool, args));
        assert_eq!(parsed.review_url, None);
        assert!(!parsed.simple_capture(tool, args, &vec![false; args.len()]));
        parsed
    }

    #[test]
    fn installer_progress_options_do_not_expand_capture_eligibility() {
        for (tool, args, output) in [
            ("curl", vec!["--progress-bar", URL], None),
            ("curl", vec!["-#", URL], None),
            ("curl", vec!["-#fLo", "release", URL], Some("release")),
            ("wget", vec!["-qO-", URL], None),
        ] {
            let parsed = parse(tool, &args);
            assert!(parsed.uncertainty.is_empty(), "{args:?}");
            assert_eq!(
                parsed.op,
                Op::Download {
                    url: Some(URL),
                    output,
                    upload: false
                }
            );
        }
    }

    #[test]
    fn response_headers_and_body_are_distinct_writes() {
        let parsed = parse(
            "curl",
            &[
                "-sL",
                "-D",
                "headers",
                "-w",
                "%{http_code}",
                "-o",
                "body",
                URL,
            ],
        );
        assert!(parsed.uncertainty.is_empty());
        assert!(parsed.write_status);
        assert_eq!(parsed.response_headers, Some("headers"));
        assert!(matches!(
            parsed.op,
            Op::Download {
                output: Some("body"),
                ..
            }
        ));
        for path in ["headers", "body"] {
            assert!(
                parsed
                    .effects
                    .contains(&Effect::new(Cap::WriteFile, Target::Path(path)))
            );
        }
        for flags in [
            vec!["-D"],
            vec!["-w", "%output{file}"],
            vec!["--write-out=@file"],
            vec!["-Dfoo", "-Dbar"],
        ] {
            let mut args = vec![URL];
            args.extend(flags);
            assert!(!parse("curl", &args).uncertainty.is_empty());
        }
    }
}
