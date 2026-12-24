//! One-shot sandbox selection. End the current edit before displaying the
//! selector, then restore the buffer and cursor without submitting it.
use crate::{
    editor::Editor,
    plan,
    policy::Policy,
    sandbox::{Backend, nono_args},
};
use brush_core::Shell;
use rustyline::{
    Cmd, ConditionalEventHandler, DefaultEditor, Event, EventContext, EventHandler, KeyCode,
    KeyEvent, Modifiers, Prompt, RepeatCount, Result, error::ReadlineError,
};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

const SUBMITTED: usize = usize::MAX;
struct CaptureCursor(Arc<AtomicUsize>);

impl ConditionalEventHandler for CaptureCursor {
    fn handle(&self, _: &Event, _: RepeatCount, _: bool, ctx: &EventContext<'_>) -> Option<Cmd> {
        self.0.store(ctx.pos(), Ordering::Relaxed);
        Some(Cmd::AcceptLine)
    }
}

// Only an interactive choice can bypass the configured sandbox.
pub enum Choice {
    Sandbox(Option<Backend>),
    Unsandboxed,
}

pub async fn readline(
    editor: &mut Editor,
    prompt: &str,
    policy: &Policy,
    shell: &mut Shell,
) -> Result<(String, Choice)> {
    let cursor = Arc::new(AtomicUsize::new(SUBMITTED));
    editor.bind_sequence(
        Event::KeySeq(vec![KeyEvent::ctrl('X'), KeyEvent::ctrl('P')]),
        EventHandler::Conditional(Box::new(CaptureCursor(cursor.clone()))),
    );
    let mut choice = Choice::Sandbox(None);
    let mut buffer = String::new();
    let mut pos = 0;
    loop {
        let label = match &choice {
            Choice::Sandbox(Some(backend)) => format!("[{}] {prompt}", backend.label()),
            Choice::Sandbox(None) => prompt.to_owned(),
            Choice::Unsandboxed => format!("[UNSANDBOXED] {prompt}"),
        };
        buffer = editor.readline_with_initial(&label, buffer.split_at(pos))?;
        pos = cursor.swap(SUBMITTED, Ordering::Relaxed);
        if pos == SUBMITTED {
            return Ok((buffer, choice));
        }
        match choose(&choice) {
            Ok(Action::Apply(selection)) => choice = selection,
            Ok(Action::Insert(selection)) => {
                match nono_line(policy, shell, &buffer, selection.as_ref()).await {
                    Ok(line) => {
                        buffer = line;
                        pos = buffer.len();
                        choice = Choice::Sandbox(None);
                    }
                    Err(e) => eprintln!("sheath: {e}"),
                }
            }
            Err(ReadlineError::Interrupted | ReadlineError::Eof) => {}
            Err(e) => return Err(e),
        }
    }
}

enum Action {
    Apply(Choice),
    Insert(Option<Backend>),
}

async fn nono_line(
    policy: &Policy,
    shell: &mut Shell,
    buffer: &str,
    choice: Option<&Backend>,
) -> std::result::Result<String, String> {
    // Inspect a separate AST for routing. Never put expanded variables into
    // the editable command or its eventual history entry.
    let stages = if buffer.trim().is_empty() {
        vec![]
    } else {
        let mut program = shell.parse_string(buffer).map_err(|e| e.to_string())?;
        let pipeline = plan::pipeline(&mut program)?;
        let stages = plan::inspect(policy, shell, pipeline)
            .await
            .map_err(|err| match err {
                plan::InspectError::Invalid(e) | plan::InspectError::Missing(e) => e,
            })?;
        if stages.len() != 1 || stages[0].access.iter().any(|a| a.redirect) {
            return Err("use Enter to sandbox pipelines or redirects".into());
        }
        if stages[0]
            .executable
            .file_name()
            .is_some_and(|name| name == "nono")
        {
            return Err("command already invokes nono".into());
        }
        stages
    };
    let args = match Backend::select(policy, &stages, choice)? {
        Some(Backend::Seatbelt) => return Err("select nono to insert a nono command".into()),
        Some(Backend::Nono { profile, args }) => nono_args(profile.as_deref(), args),
        None => nono_args(None, &[]),
    };
    Ok(format!(
        "nono {} {}",
        shell_words::join(args),
        buffer.trim_start()
    ))
}

// All rows have the same display width across repaints, so rustyline
// can keep the edit cursor in place while the selection moves.
const OPTIONS: [&str; 4] = [
    "Default (configured rules)",
    "nono",
    "Seatbelt",
    "Unsandboxed (full user access)",
];

struct Picker {
    selected: Arc<AtomicUsize>,
    prompts: [String; OPTIONS.len()],
}

impl Prompt for Picker {
    fn raw(&self) -> &str {
        &self.prompts[self.selected.load(Ordering::Relaxed)]
    }
}

struct Navigate {
    selected: Arc<AtomicUsize>,
    delta: isize,
}

impl ConditionalEventHandler for Navigate {
    fn handle(&self, _: &Event, _: RepeatCount, _: bool, _: &EventContext<'_>) -> Option<Cmd> {
        let next = (self.selected.load(Ordering::Relaxed) as isize + self.delta)
            .rem_euclid(OPTIONS.len() as isize);
        self.selected.store(next as usize, Ordering::Relaxed);
        Some(Cmd::Repaint)
    }
}

fn choose(current: &Choice) -> Result<Action> {
    let mut menu = DefaultEditor::new()?;
    let insert = Arc::new(AtomicUsize::new(SUBMITTED));
    menu.bind_sequence(
        KeyEvent::ctrl('T'),
        EventHandler::Conditional(Box::new(CaptureCursor(insert.clone()))),
    );
    let (index, mut input) = match current {
        Choice::Sandbox(None) => (0, String::new()),
        Choice::Sandbox(Some(Backend::Nono { profile, args })) => {
            let flags = profile
                .iter()
                .flat_map(|p| ["-p", p.as_str()])
                .chain(args.iter().map(String::as_str));
            (1, shell_words::join(flags))
        }
        Choice::Sandbox(Some(Backend::Seatbelt)) => (2, String::new()),
        Choice::Unsandboxed => (3, String::new()),
    };
    let original = input.clone();
    let picker = Picker {
        selected: Arc::new(AtomicUsize::new(index)),
        prompts: std::array::from_fn(|active| {
            let mut prompt = String::new();
            for (i, name) in OPTIONS.iter().enumerate() {
                let marker = if active == i { ">" } else { " " };
                prompt.push_str(&format!("{marker} {name}\n"));
            }
            prompt.push_str(if active == 1 {
                "nono args > "
            } else {
                "          > "
            });
            prompt
        }),
    };
    for (key, delta) in [(KeyCode::Up, -1), (KeyCode::Down, 1)] {
        menu.bind_sequence(
            KeyEvent(key, Modifiers::NONE),
            EventHandler::Conditional(Box::new(Navigate {
                selected: picker.selected.clone(),
                delta,
            })),
        );
    }
    eprintln!(
        "Sandbox · ↑/↓ select · Enter apply · Ctrl-T insert nono · Ctrl-C cancel\nnono accepts optional flags, e.g. -p myprofile --block-net"
    );
    loop {
        input = menu.readline_with_initial(&picker, (&input, ""))?;
        let inserting = insert.swap(SUBMITTED, Ordering::Relaxed) != SUBMITTED;
        let selected = picker.selected.load(Ordering::Relaxed);
        if selected != 1 && !input.trim().is_empty() && input != original {
            eprintln!("sheath: select nono to apply flags or clear the field");
            continue;
        }
        let backend = match selected {
            0 => None,
            1 => match nono(&input) {
                Ok(backend) => Some(backend),
                Err(e) => {
                    eprintln!("sheath: {e}");
                    continue;
                }
            },
            2 => Some(Backend::Seatbelt),
            3 if inserting => {
                eprintln!("sheath: select nono to insert a nono command");
                continue;
            }
            3 => return Ok(Action::Apply(Choice::Unsandboxed)),
            _ => unreachable!(),
        };
        return Ok(if inserting {
            Action::Insert(backend)
        } else {
            Action::Apply(Choice::Sandbox(backend))
        });
    }
}

fn nono(input: &str) -> std::result::Result<Backend, String> {
    let mut words = shell_words::split(input)
        .map_err(|_| "unclosed quote in nono flags")?
        .into_iter();
    let mut profile = None;
    let mut args = Vec::new();
    while let Some(word) = words.next() {
        let value = match word.as_str() {
            "-p" | "--profile" => words.next().ok_or("missing nono profile name")?,
            _ if word.starts_with("--profile=") => word["--profile=".len()..].to_owned(),
            _ => {
                args.push(word);
                continue;
            }
        };
        if profile.replace(value).is_some() {
            return Err("specify only one nono profile".into());
        }
    }
    let backend = Backend::Nono { profile, args };
    backend.validate()?;
    Ok(backend)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn inserted_command_uses_routing_and_preserves_unexpanded_input() {
        let mut shell = Shell::builder()
            .profile(brush_core::ProfileLoadBehavior::Skip)
            .rc(brush_core::RcLoadBehavior::Skip)
            .build()
            .await
            .unwrap();
        let policy = Policy::parse(include_str!("../policies/default.toml")).unwrap();
        assert_eq!(
            nono_line(&policy, &mut shell, r#"git log "$HOME""#, None)
                .await
                .unwrap(),
            r#"nono run --silent -p git --allow-cwd -- git log "$HOME""#
        );
        let custom = nono("-p custom --read 'a b'").unwrap();
        let line = nono_line(&policy, &mut shell, "git status", Some(&custom))
            .await
            .unwrap();
        assert_eq!(
            shell_words::split(&line).unwrap(),
            [
                "nono",
                "run",
                "--silent",
                "-p",
                "custom",
                "--allow-cwd",
                "--read",
                "a b",
                "--",
                "git",
                "status"
            ]
        );
        assert_eq!(
            nono_line(&policy, &mut shell, "", None).await.unwrap(),
            "nono run --silent --allow-cwd -- "
        );
        for input in ["git status | cat", "git status > file"] {
            assert!(nono_line(&policy, &mut shell, input, None).await.is_err());
        }
    }

    #[test]
    fn flags_preserve_quoting_without_expanding_or_accepting_a_separator() {
        assert_eq!(
            nono("-p git --read 'a b' --read '$HOME'").unwrap(),
            Backend::Nono {
                profile: Some("git".into()),
                args: ["--read", "a b", "--read", "$HOME"]
                    .map(String::from)
                    .into(),
            }
        );
        assert!(nono("--read 'bad").is_err());
        assert!(nono("--block-net -- echo").is_err());
        assert!(nono("-p --bad").is_err());
        assert!(nono("-p").is_err());
        assert!(nono("-p a --profile=b").is_err());
        assert_eq!(
            nono("").unwrap(),
            Backend::Nono {
                profile: None,
                args: vec![]
            }
        );
    }
}
