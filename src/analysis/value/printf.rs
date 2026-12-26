//! Bounded string reconstruction for review. Escapes produce bytes, never shell syntax.
use super::Value;
use std::{iter::Peekable, str::Chars};

use super::VALUE_LIMIT as LIMIT;

fn digits(chars: &mut Peekable<Chars<'_>>, radix: u32, max: usize) -> Option<u32> {
    let mut number = None;
    for _ in 0..max {
        let Some(digit) = chars.peek().and_then(|c| c.to_digit(radix)) else {
            break;
        };
        chars.next();
        number = Some(number.unwrap_or(0) * radix + digit);
    }
    number
}

fn escape(
    chars: &mut Peekable<Chars<'_>>,
    bytes: &mut Vec<u8>,
    percent_b: bool,
    numeric: &mut bool,
) -> Option<()> {
    let c = chars.next()?;

    let byte = match c {
        'a' => 7,
        'b' => 8,
        'e' | 'E' => 27,
        'f' => 12,
        'n' => 10,
        'r' => 13,
        't' => 9,
        'v' => 11,
        '\\' | '\'' | '"' => c as u8,
        '0' if percent_b => digits(chars, 8, 3).unwrap_or(0) as u8,
        '0'..='7' => {
            let mut n = c.to_digit(8)?;
            for _ in 0..2 {
                let Some(d) = digits(chars, 8, 1) else { break };
                n = n * 8 + d;
            }
            n as u8
        }
        'x' => digits(chars, 16, 2)? as u8,
        'u' | 'U' => {
            let n = digits(chars, 16, if c == 'u' { 4 } else { 8 })?;
            if n > 127 {
                *numeric = true;
                bytes.extend_from_slice(char::from_u32(n)?.encode_utf8(&mut [0; 4]).as_bytes());
                return Some(());
            }
            n as u8
        }
        _ => return None,
    };
    if matches!(c, '0'..='7' | 'x' | 'u' | 'U') {
        // Exempt only an ESC immediately followed by an SGR color/style code.
        // Other escapes in the same format still count independently.
        let mut tail = chars.clone();
        let sgr = byte == 27
            && tail.next() == Some('[')
            && tail.find(|c| !c.is_ascii_digit() && !matches!(c, ';' | ':')) == Some('m');
        *numeric |= !sgr;
    }
    bytes.push(byte);
    Some(())
}

fn escaped(text: &str, bytes: &mut Vec<u8>, percent_b: bool, numeric: &mut bool) -> Option<()> {
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' {
            escape(&mut chars, bytes, percent_b, numeric)?;
        } else {
            bytes.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
        }
        if bytes.len() > LIMIT {
            break;
        }
    }
    Some(())
}

fn finish(bytes: Vec<u8>) -> Value {
    if bytes.len() > LIMIT {
        let mut value = Value::unknown("truncated");
        value.truncated = true;
        value.text = String::from_utf8_lossy(&bytes[..LIMIT - 32]).into_owned() + &value.text;
        return value;
    }
    Value::from_bytes(bytes)
}

pub(crate) fn evaluate<'a>(args: &[&'a str], unresolved: bool) -> (Option<&'a str>, Value) {
    let (destination, mut value) = match args {
        ["-v", var, rest @ ..] => (Some(*var), render(rest)),
        _ => (None, render(args)),
    };
    // A shell variable cannot reliably carry a binary stream through NULs.
    if destination.is_some() || unresolved {
        value.binary = None;
    }
    value.symbolic |= unresolved;
    (destination, value)
}

pub(crate) fn ansi(text: &str) -> Value {
    let mut numeric = false;
    let mut value = decode(text, &mut numeric);
    value.binary = None;
    value.trace.numeric = numeric;
    value
}

fn decode(text: &str, numeric: &mut bool) -> Value {
    let mut bytes = vec![];
    if escaped(text, &mut bytes, false, numeric).is_none() {
        return Value::unknown("runtime");
    }
    finish(bytes)
}

fn render(args: &[&str]) -> Value {
    let mut numeric = false;
    let mut value = format_args(args, &mut numeric);
    value.trace.numeric = numeric;
    value
}

fn format_args(args: &[&str], numeric: &mut bool) -> Value {
    let args = args.strip_prefix(&["--"]).unwrap_or(args);
    let Some((format, values)) = args.split_first() else {
        return Value::unknown("runtime");
    };
    let mut bytes = vec![];
    let mut index = 0;
    loop {
        let before = index;
        let mut chars = format.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '%' => match chars.next() {
                    Some(spec @ ('s' | 'b')) => {
                        let arg = values.get(index).copied().unwrap_or("");
                        index += 1;
                        if spec == 's' {
                            bytes.extend_from_slice(arg.as_bytes());
                        } else if escaped(arg, &mut bytes, true, numeric).is_none() {
                            return Value::unknown("runtime");
                        }
                    }
                    Some('%') => bytes.push(b'%'),
                    _ => return Value::unknown("runtime"),
                },
                '\\' => {
                    if escape(&mut chars, &mut bytes, false, numeric).is_none() {
                        return Value::unknown("runtime");
                    }
                }
                _ => bytes.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
            }
            if bytes.len() > LIMIT {
                return finish(bytes);
            }
        }
        if before == index || index >= values.len() {
            break;
        }
    }
    let mut output = finish(bytes);
    if !output.text.contains(['/', ' ']) {
        output.trace.joins = index.saturating_sub(1).min(2) as u8;
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_requires_a_known_stream() {
        let bytes = r"\x00\377";
        assert_eq!(
            evaluate(&[bytes], false).1.binary.as_deref(),
            Some(&[0, 255][..])
        );
        assert!(evaluate(&[bytes], true).1.binary.is_none());
        assert!(evaluate(&["-v", "out", bytes], false).1.binary.is_none());
        assert!(ansi(bytes).binary.is_none());
        assert!(render(&[&bytes.repeat(LIMIT)]).binary.is_none());
    }

    #[test]
    fn reconstructs_bytes_and_unicode_without_interpreting_the_output() {
        assert_eq!(render(&[r"\110\x69\u0021\U0001F600"]).text, "Hi!😀");
        assert_eq!(render(&["%b", r"\0101", r"\x42", r"\u0043"]).text, "ABC");
        assert_eq!(render(&[r"\303\251"]).text, "é");
        assert_eq!(render(&["%s%%", r"\101"]).text, r"\101%");
        assert_eq!(render(&[r"\045s", "ignore"]).text, "%s");
        for bad in [r"\uD800", r"\UFFFFFFFF", r"\x", r"\0", "%d"] {
            assert!(!render(&[bad]).known());
        }
        let long = render(&["%s", &"a".repeat(5000)]);
        assert!(!long.known() && long.text.len() <= LIMIT);
    }
}
