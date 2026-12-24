//! One-shot sandbox selection. End the current edit before displaying the
//! selector, then restore the buffer and cursor without submitting it.
use crate::{editor::Editor, sandbox::Backend};
use rustyline::{
    Cmd, ConditionalEventHandler, DefaultEditor, Event, EventContext, EventHandler, KeyEvent,
    RepeatCount, Result, error::ReadlineError,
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

pub fn readline(
    editor: &mut Editor,
    menu: &mut DefaultEditor,
    prompt: &str,
) -> Result<(String, Option<Backend>)> {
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
        match choose(menu) {
            Ok(selection) => choice = selection,
            Err(ReadlineError::Interrupted | ReadlineError::Eof) => {}
            Err(e) => return Err(e),
        }
    }
}

fn choose(menu: &mut DefaultEditor) -> Result<Option<Backend>> {
    eprintln!(
        "Sandbox for this command\n  1  Default (configured rules)\n  2  nono (optional profile and flags)\n  3  Seatbelt (macOS fallback)"
    );
    loop {
        match menu.readline("Choose [1–3] or Ctrl-C to cancel > ")?.trim() {
            "" | "1" | "default" => return Ok(None),
            "2" | "nono" => {
                let profile = menu.readline("nono profile [blank for default] > ")?;
                let args = menu.readline("Extra nono flags [optional] > ")?;
                match nono(profile.trim(), &args) {
                    Ok(backend) => return Ok(Some(backend)),
                    Err(e) => eprintln!("sheath: {e}"),
                }
            }
            "3" | "seatbelt" => return Ok(Some(Backend::Seatbelt)),
            _ => eprintln!("Choose 1, 2 or 3."),
        }
    }
}

fn nono(profile: &str, args: &str) -> std::result::Result<Backend, String> {
    let backend = Backend::Nono {
        profile: (!profile.is_empty()).then(|| profile.to_owned()),
        args: shell_words::split(args).map_err(|_| "unclosed quote in nono flags")?,
    };
    backend.validate()?;
    Ok(backend)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn flags_preserve_quoting_without_expanding_or_accepting_a_separator() {
        assert_eq!(
            nono("git", "--read 'a b' --read '$HOME'").unwrap(),
            Backend::Nono {
                profile: Some("git".into()),
                args: ["--read", "a b", "--read", "$HOME"]
                    .map(String::from)
                    .into(),
            }
        );
        assert!(nono("", "--read 'bad").is_err());
        assert!(nono("", "--block-net -- echo").is_err());
        assert!(nono("--bad", "").is_err());
    }
}
