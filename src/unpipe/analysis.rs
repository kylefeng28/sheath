//! Walk syntax only. Never ask Brush to evaluate an installer word.
use brush_core::Shell;
use brush_parser::{
    ast::{
        Command, CommandPrefixOrSuffixItem as Item, CompoundCommand as Block, CompoundList,
        IoFileRedirectKind as Kind, IoRedirect, SimpleCommand,
    },
    word::{self, WordPiece, WordPieceWithSource},
};

use super::visible;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Risk {
    Low,
    Medium,
    High,
}

#[derive(Default)]
struct Plan {
    messages: Vec<String>,
    actions: Vec<String>,
    warnings: Vec<String>,
    risk: Option<Risk>,
}

impl Plan {
    fn warn(&mut self, msg: impl Into<String>) {
        self.risk = Some(Risk::High);
        let msg = msg.into();
        if self.warnings.len() < 30 && !self.warnings.contains(&msg) {
            self.warnings.push(msg);
        }
    }

    fn action(&mut self, risk: Risk, label: &str, text: &str, conditional: bool) {
        self.risk = self.risk.max(Some(risk));
        if self.actions.len() >= 250 {
            self.warn("Action display truncated after 250 entries");
            return;
        }
        let marker = if conditional { " [conditional]" } else { "" };
        self.actions
            .push(format!("[{risk:?}] {label} · {}{marker}", excerpt(text)));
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
                            self.action(Risk::Low, "possible function body", &f.fname.value, true);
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
            "echo" | "printf" if !redirected => {
                if self.messages.len() < 30 {
                    self.messages.push(excerpt(&text));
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

pub fn report(shell: &Shell, text: &str) -> String {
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
            plan.warn(format!("{kind} U+{:04X} at {}:{}", c as u32, i + 1, j + 1));
        }
    }
    plan.parse(shell, text, false, 0);
    let mut out = format!(
        "unpipe · {}/{} · risk {:?} · review only\n",
        std::env::consts::OS,
        std::env::consts::ARCH,
        plan.risk.unwrap_or(Risk::Low)
    );
    if !plan.messages.is_empty() {
        out.push_str("Script messages (untrusted)\n");
        for msg in plan.messages {
            writeln!(out, "  | {msg}").unwrap();
        }
    }
    out.push_str("Possible actions (all branches and function bodies)\n");
    for (i, action) in plan.actions.iter().enumerate() {
        writeln!(out, "  {}. {action}", i + 1).unwrap();
    }
    for warning in plan.warnings {
        writeln!(out, "  ! {warning}").unwrap();
    }
    out.push_str("Static analysis may miss behavior. No script commands executed.");
    out
}
