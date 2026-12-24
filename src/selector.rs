//! One-shot sandbox selection. End the current edit before displaying the
//! selector, then restore the buffer and cursor without submitting it.
use crate::{editor::Editor, sandbox::Backend};
use rustyline::{
    Cmd, ConditionalEventHandler, DefaultEditor, Event, EventContext, EventHandler, KeyCode,
    KeyEvent, Modifiers, Prompt, RepeatCount, Result, error::ReadlineError,
};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

const SUBMITTED: usize = usize::MAX;
struct OpenSelector(Arc<AtomicUsize>);

impl ConditionalEventHandler for OpenSelector {
    fn handle(&self, _: &Event, _: RepeatCount, _: bool, ctx: &EventContext<'_>) -> Option<Cmd> {
        self.0.store(ctx.pos(), Ordering::Relaxed);
        Some(Cmd::AcceptLine)
    }
}

pub fn readline(editor: &mut Editor, prompt: &str) -> Result<(String, Option<Backend>)> {
    let cursor = Arc::new(AtomicUsize::new(SUBMITTED));
    editor.bind_sequence(
        Event::KeySeq(vec![KeyEvent::ctrl('X'), KeyEvent::ctrl('P')]),
        EventHandler::Conditional(Box::new(OpenSelector(cursor.clone()))),
    );
    let mut choice: Option<Backend> = None;
    let mut buffer = String::new();
    let mut pos = 0;
    loop {
        let label = match &choice {
            Some(backend) => format!("[{}] {prompt}", backend.label()),
            None => prompt.to_owned(),
        };
        buffer = editor.readline_with_initial(&label, buffer.split_at(pos))?;
        pos = cursor.swap(SUBMITTED, Ordering::Relaxed);
        if pos == SUBMITTED {
            return Ok((buffer, choice));
        }
        match choose(choice.as_ref()) {
            Ok(selection) => choice = selection,
            Err(ReadlineError::Interrupted | ReadlineError::Eof) => {}
            Err(e) => return Err(e),
        }
    }
}

// All rows have the same display width across repaints, so rustyline
// can keep the edit cursor in place while the selection moves.
struct Picker {
    selected: Arc<AtomicUsize>,
    prompts: [String; 3],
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
        let next = (self.selected.load(Ordering::Relaxed) as isize + self.delta).rem_euclid(3);
        self.selected.store(next as usize, Ordering::Relaxed);
        Some(Cmd::Repaint)
    }
}

fn choose(current: Option<&Backend>) -> Result<Option<Backend>> {
    let mut menu = DefaultEditor::new()?;
    let (index, mut input) = match current {
        None => (0, String::new()),
        Some(Backend::Nono { profile, args }) => {
            let flags = profile
                .iter()
                .flat_map(|p| ["-p", p.as_str()])
                .chain(args.iter().map(String::as_str));
            (1, shell_words::join(flags))
        }
        Some(Backend::Seatbelt) => (2, String::new()),
    };
    let original = input.clone();
    let picker = Picker {
        selected: Arc::new(AtomicUsize::new(index)),
        prompts: std::array::from_fn(|active| {
            let mut prompt = String::new();
            for (i, name) in ["Default (configured rules)", "nono", "Seatbelt"]
                .iter()
                .enumerate()
            {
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
        "Sandbox · ↑/↓ select · Enter apply · Ctrl-C cancel\nnono accepts optional flags, e.g. -p myprofile --block-net"
    );
    loop {
        input = menu.readline_with_initial(&picker, (&input, ""))?;
        match picker.selected.load(Ordering::Relaxed) {
            0 | 2 if !input.trim().is_empty() && input != original => {
                eprintln!("sheath: select nono to apply flags or clear the field");
            }
            0 => return Ok(None),
            1 => match nono(&input) {
                Ok(backend) => return Ok(Some(backend)),
                Err(e) => eprintln!("sheath: {e}"),
            },
            _ => return Ok(Some(Backend::Seatbelt)),
        }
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
