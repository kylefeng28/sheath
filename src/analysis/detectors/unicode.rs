use super::{Finding, FindingKind, Findings, Severity};

#[derive(Default)]
pub struct UnicodeScan<'a> {
    pub count: usize,
    pub examples: Vec<(usize, usize, char, &'a str)>,
}

// Locations count Unicode scalar values, starting at one. Keep the source
// borrowed until the renderer escapes the few excerpts it actually shows.
pub fn scan<'a>(text: &'a str, findings: &mut Findings) -> UnicodeScan<'a> {
    let mut scan = UnicodeScan::default();
    let mut hidden = 0;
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
                c if !c.is_ascii() => {
                    scan.count += 1;
                    if scan.examples.len() < 6 {
                        scan.examples.push((i + 1, j + 1, c, line));
                    }
                    continue;
                }
                _ => continue,
            };
            if hidden < 30 {
                findings.add(Finding::new(
                    FindingKind::HiddenCharacter,
                    Severity::Critical,
                    format!("{kind} U+{:04X} at {}:{}", c as u32, i + 1, j + 1),
                ));
                hidden += 1;
            }
        }
    }
    scan
}
