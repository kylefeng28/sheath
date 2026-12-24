//! Walk syntax only. Never ask Brush to evaluate an installer word.
use brush_core::Shell;
use brush_parser::{
    ast::{
        Command, CommandPrefixOrSuffixItem as Item, CompoundCommand as Block, CompoundList,
        IoFileRedirectKind as Kind, IoFileRedirectTarget as Target, IoRedirect, SimpleCommand,
    },
    word::{self, WordPiece, WordPieceWithSource},
};

use super::{Style, visible};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Risk {
    Low,
    Medium,
    High,
    Critical,
}

impl Risk {
    fn label(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    fn color(self) -> &'static str {
        match self {
            Self::Low => "32",
            Self::Medium => "33",
            Self::High => "1;31",
            Self::Critical => "1;97;41",
        }
    }
}

#[derive(PartialEq)]
struct Step {
    risk: Risk,
    label: &'static str,
    text: String,
    conditional: bool,
}

#[derive(Default)]
struct Plan {
    messages: Vec<String>,
    actions: Vec<(Step, usize)>,
    functions: std::collections::BTreeSet<String>,
    warnings: Vec<String>,
    risk: Option<Risk>,
}

impl Plan {
    fn warn(&mut self, msg: impl Into<String>) {
        self.risk = self.risk.max(Some(Risk::High));
        let msg = msg.into();
        if self.warnings.len() < 30 && !self.warnings.contains(&msg) {
            self.warnings.push(msg);
        }
    }

    fn action(&mut self, risk: Risk, label: &'static str, text: &str, conditional: bool) {
        self.risk = self.risk.max(Some(risk));
        if self.actions.len() >= 250 {
            self.warn("Action display truncated after 250 entries");
            return;
        }
        let entry = Step {
            risk,
            label,
            text: excerpt(text),
            conditional,
        };
        if text.chars().count() <= 240
            && let Some((_, count)) = self
                .actions
                .iter_mut()
                .find(|(previous, _)| *previous == entry)
        {
            *count += 1;
        } else {
            self.actions.push((entry, 1));
        }
    }

    fn parse(&mut self, shell: &Shell, text: &str, conditional: bool, depth: usize) {
        if depth > 12 {
            self.warn("Nested substitutions exceed the analysis limit");
            return;
        }
        match shell.parse_string(text) {
            Ok(program) => {
                for list in &program.complete_commands {
                    self.list(shell, list, conditional, depth);
                }
            }
            Err(_) => self.warn("Could not parse shell syntax. Analysis incomplete"),
        }
    }

    fn list(&mut self, shell: &Shell, list: &CompoundList, conditional: bool, depth: usize) {
        for item in &list.0 {
            for (index, (_, pipeline)) in item.0.iter().enumerate() {
                for (stage, cmd) in pipeline.seq.iter().enumerate() {
                    let conditional = conditional || index > 0;
                    match cmd {
                        Command::Simple(s) => self.simple(shell, s, conditional, stage > 0, depth),
                        Command::Function(f) => {
                            self.functions.insert(f.fname.value.clone());
                            self.block(shell, &f.body.0, true, depth);
                            if f.body.1.is_some() {
                                self.warn("Function redirection requires review");
                            }
                        }
                        Command::Compound(block, redirects) => {
                            self.block(shell, block, conditional, depth);
                            if let Some(r) = redirects {
                                self.action(
                                    Risk::High,
                                    "compound redirection",
                                    &r.to_string(),
                                    conditional,
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    fn block(&mut self, shell: &Shell, block: &Block, conditional: bool, depth: usize) {
        match block {
            Block::ExtendedTest(_) => {
                let expression = block.to_string();
                if expression.contains("$(") || expression.contains('`') {
                    self.action(
                        Risk::High,
                        "unresolved substitution in test",
                        &expression,
                        conditional,
                    );
                }
            }
            Block::IfClause(b) => {
                self.list(shell, &b.condition, conditional, depth);
                self.list(shell, &b.then, true, depth);
                for branch in b.elses.iter().flatten() {
                    if let Some(test) = &branch.condition {
                        self.list(shell, test, true, depth);
                    }
                    self.list(shell, &branch.body, true, depth);
                }
            }
            Block::CaseClause(b) => {
                self.word(shell, &b.value.value, conditional, depth);
                for case in &b.cases {
                    if let Some(body) = &case.cmd {
                        self.list(shell, body, true, depth);
                    }
                }
            }
            Block::ForClause(b) => {
                for value in b.values.iter().flatten() {
                    self.word(shell, &value.value, conditional, depth);
                }
                self.list(shell, &b.body.list, true, depth);
            }
            Block::WhileClause(b) | Block::UntilClause(b) => {
                self.list(shell, &b.0, conditional, depth);
                self.list(shell, &b.1.list, true, depth);
            }
            Block::BraceGroup(b) => self.list(shell, &b.list, conditional, depth),
            Block::Subshell(b) => self.list(shell, &b.list, conditional, depth),
            Block::ArithmeticForClause(b) => {
                self.warn("Arithmetic loop not evaluated");
                self.list(shell, &b.body.list, true, depth);
            }
            _ => self.action(
                Risk::High,
                "unresolved shell expression",
                &block.to_string(),
                conditional,
            ),
        }
    }

    fn word(&mut self, shell: &Shell, raw: &str, conditional: bool, depth: usize) {
        if !raw.contains(['$', '`']) {
            return;
        }
        match word::parse(raw, &shell.parser_options()) {
            Ok(parts) => self.parts(shell, &parts, conditional, depth),
            Err(_) => self.warn("Could not parse an expansion"),
        }
    }

    fn parts(
        &mut self,
        shell: &Shell,
        parts: &[WordPieceWithSource],
        conditional: bool,
        depth: usize,
    ) {
        for part in parts {
            match &part.piece {
                WordPiece::DoubleQuotedSequence(inner)
                | WordPiece::GettextDoubleQuotedSequence(inner) => {
                    self.parts(shell, inner, conditional, depth)
                }
                WordPiece::CommandSubstitution(body)
                | WordPiece::BackquotedCommandSubstitution(body) => {
                    self.warn("Command substitutions use runtime output. Values may be unresolved");
                    self.parse(shell, body, conditional, depth + 1);
                }
                _ => {}
            }
        }
    }

    fn simple(
        &mut self,
        shell: &Shell,
        cmd: &SimpleCommand,
        conditional: bool,
        piped: bool,
        depth: usize,
    ) {
        use Risk::*;
        let text = cmd.to_string();
        let mut redirected = false;
        for part in cmd
            .prefix
            .iter()
            .flat_map(|p| &p.0)
            .chain(cmd.suffix.iter().flat_map(|s| &s.0))
        {
            match part {
                Item::Word(w) | Item::AssignmentWord(_, w) => {
                    self.word(shell, &w.value, conditional, depth)
                }
                Item::ProcessSubstitution(_, sub) => {
                    self.warn("Process substitution launches another command");
                    self.list(shell, &sub.list, conditional, depth);
                }
                Item::IoRedirect(r) => {
                    match r {
                        IoRedirect::File(_, _, Target::Filename(w) | Target::Duplicate(w))
                        | IoRedirect::OutputAndError(w, _)
                        | IoRedirect::HereString(_, w) => {
                            if w.value == "/dev/null" {
                                continue;
                            }
                            self.word(shell, &w.value, conditional, depth);
                        }
                        IoRedirect::File(_, _, Target::ProcessSubstitution(_, sub)) => {
                            self.list(shell, &sub.list, conditional, depth);
                        }
                        _ => {}
                    }
                    let (risk, label) = match r {
                        IoRedirect::File(_, Kind::DuplicateOutput | Kind::DuplicateInput, _) => {
                            continue;
                        }
                        IoRedirect::File(_, Kind::Read, _) => (Low, "read file"),
                        IoRedirect::File(_, Kind::Append, _) => (Medium, "append file"),
                        IoRedirect::HereDocument(..) | IoRedirect::HereString(..) => {
                            (High, "embedded input not evaluated")
                        }
                        _ => (High, "write or replace file"),
                    };
                    redirected = true;
                    self.action(risk, label, &r.to_string(), conditional);
                }
            }
        }
        if [
            "/.ssh",
            "/.aws",
            "/.gnupg",
            "/.bashrc",
            "/.zshrc",
            "/.profile",
            "/etc/",
            "/autostart/",
            "/systemd/",
            "/LaunchAgents/",
        ]
        .iter()
        .any(|path| text.contains(path))
        {
            self.action(
                High,
                "sensitive path or startup configuration",
                &text,
                conditional,
            );
        }
        let Some(word) = &cmd.word_or_name else {
            if text.contains("https://") || text.contains("http://") {
                self.action(Low, "URL assignment", &text, conditional);
            } else if text.contains('/') && !text.contains("$(") {
                self.action(Low, "path assignment", &text, conditional);
            }
            return;
        };
        self.word(shell, &word.value, conditional, depth);
        let name = word
            .value
            .trim_matches(['\'', '"'])
            .rsplit('/')
            .next()
            .unwrap_or("");
        let (risk, label) = match name {
            _ if self.functions.contains(name) => (Medium, "call script function"),
            "command" if text.starts_with("command -v ") || text.starts_with("command -V ") => {
                return;
            }
            "local" if !text.contains('[') => return,
            "echo" | "printf" if !redirected => {
                if text == "echo" || text.starts_with("echo \"\"") {
                    return;
                }
                if self.messages.len() < 30 {
                    let message = text.strip_prefix(name).unwrap_or(&text).trim();
                    let message = message.strip_suffix(" >& 2").unwrap_or(message);
                    let message = excerpt(message.trim_matches(['\'', '"']));
                    if !message.is_empty() && !self.messages.contains(&message) {
                        self.messages.push(message);
                    }
                }
                return;
            }
            "echo" | "printf" => (Medium, "redirect output"),
            "curl" | "wget"
                if [
                    " -T", "--upload", "--data", " -d", " -F", "--form", "--post",
                ]
                .iter()
                .any(|s| text.contains(s)) =>
            {
                (High, "possible upload")
            }
            "curl" | "wget" => (Medium, "download or network request"),
            "sh" | "bash" | "dash" | "zsh" | "ksh" | "ash" if piped => {
                (High, "execute piped script")
            }
            "find"
                if [" -exec", " -ok", " -delete"]
                    .iter()
                    .any(|flag| text.contains(flag)) =>
            {
                (High, "execute or delete matching files")
            }
            "env" | "xargs" | "command" | "nohup" => (High, "launch another command"),
            "sudo" | "doas" | "su" => (High, "privilege escalation"),
            "eval" | "source" | "." | "exec" | "trap" | "sh" | "bash" | "python" | "python3"
            | "node" => (High, "execute code"),
            "rm" | "unlink" | "rmdir" => (High, "remove files"),
            "chmod" | "chown" | "chgrp" => (Medium, "change permissions"),
            "cp" | "mv" | "install" | "ln" | "touch" | "tee" => (Medium, "modify files"),
            "mkdir" => (Low, "create directory"),
            "tar" | "unzip" | "zstd" | "gzip" => (Medium, "archive operation"),
            "apt" | "apt-get" | "dnf" | "yum" | "brew" | "npm" | "pip" | "cargo" => {
                (High, "package manager")
            }
            "sha256sum" | "shasum" | "openssl" | "gpg" => {
                (Medium, "checksum or cryptographic operation")
            }
            "cat" | "head" | "tail" | "grep" | "wc" | "cut" | "tr" | "uname" | "dirname" => {
                (Low, "read or inspect")
            }
            "true" | "false" | "exit" | "return" | ":" | "[" | "test" | "set" => return,
            _ => (High, "execute or unknown command"),
        };
        self.action(risk, label, &text, conditional);
    }
}

fn excerpt(s: &str) -> String {
    let mut text: String = s.chars().take(240).collect();
    if text.len() < s.len() {
        text.push_str("...");
    }
    visible(&text)
}

pub fn report(shell: &Shell, text: &str, style: Style) -> String {
    use std::fmt::Write;
    let mut plan = Plan::default();
    for (i, line) in text.split('\n').enumerate() {
        for (j, c) in line.chars().enumerate() {
            let kind = match c {
                '\u{061c}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}' => "bidirectional Unicode control",
                '\u{200b}'..='\u{200d}'
                | '\u{2060}'
                | '\u{feff}'
                | '\u{00ad}'
                | '\u{2028}'
                | '\u{2029}' => "invisible Unicode character",
                '\t' => continue,
                c if c.is_control() => "control character",
                _ => continue,
            };
            plan.risk = Some(Risk::Critical);
            plan.warn(format!("{kind} U+{:04X} at {}:{}", c as u32, i + 1, j + 1));
        }
    }
    plan.parse(shell, text, false, 0);
    let risk = plan.risk.unwrap_or(Risk::Low);
    let mut out = format!(
        "  Host     {}/{}\n  Risk     {}    {}\n",
        std::env::consts::OS,
        std::env::consts::ARCH,
        style.paint(risk.color(), &risk.label().to_uppercase()),
        style.paint("1", "REVIEW ONLY")
    );
    if risk == Risk::Critical {
        writeln!(
            out,
            "\n{}",
            style.paint(
                risk.color(),
                " WARNING · Hidden or control characters may disguise the script. "
            )
        )
        .unwrap();
    }
    if !plan.warnings.is_empty() {
        writeln!(out, "\n{}", style.paint("1;33", "Warnings")).unwrap();
        for warning in plan.warnings {
            writeln!(out, "  {} {warning}", style.paint("1;33", "!")).unwrap();
        }
    }
    if !plan.messages.is_empty() {
        writeln!(out, "\n{}", style.heading("Script messages (untrusted)")).unwrap();
        for msg in plan.messages.iter().take(8) {
            writeln!(out, "  {} {msg}", style.paint("36", "│")).unwrap();
        }
        if plan.messages.len() > 8 {
            writeln!(
                out,
                "  {}",
                style.paint("2", "… showing the first 8 messages")
            )
            .unwrap();
        }
    }
    writeln!(
        out,
        "\n{}  {}",
        style.heading("Possible actions"),
        style.paint("2", "Includes branches and function bodies")
    )
    .unwrap();
    if plan.actions.is_empty() {
        out.push_str("  No actions identified.\n");
    }
    for (i, (step, count)) in plan.actions.iter().enumerate() {
        let badge = format!("[{}]", step.risk.label());
        let badge = style.paint(step.risk.color(), &format!("{badge:<10}"));
        write!(
            out,
            "  {:>3}. {badge} {} · {}",
            i + 1,
            style.paint("1", step.label),
            step.text
        )
        .unwrap();
        if step.conditional {
            write!(out, "  {}", style.paint("2", "[conditional]")).unwrap();
        }
        if *count > 1 {
            write!(out, " {}", style.paint("36", &format!("(x{count})"))).unwrap();
        }
        out.push('\n');
    }
    writeln!(
        out,
        "\n{}",
        style.paint(
            "1",
            "No script commands executed. Static analysis may miss behavior."
        )
    )
    .unwrap();
    out.push_str(&style.heading("────────────────────────────────────────────────────────"));
    out
}
