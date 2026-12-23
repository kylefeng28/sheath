use std::io::{self, Write};

fn prompt(message: &str) -> io::Result<Option<String>> {
    eprint!("{message}");
    io::stderr().flush()?;
    let mut line = String::new();
    match io::stdin().read_line(&mut line)? {
        0 => Ok(None),
        _ => Ok(Some(line)),
    }
}

fn main() -> io::Result<()> {
    while let Some(line) = prompt("sheath$ ")? {
        match line.trim() {
            "" => continue,
            "exit" => break,
            _ => eprintln!("sheath: command execution is not enabled yet"),
        }
    }
    Ok(())
}
