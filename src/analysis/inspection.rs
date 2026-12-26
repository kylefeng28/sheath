//! Bind extra review-only flag layouts. The policy's original flag sets
//! remain the automatic-execution boundary via Rule::exceeds_flags.
use super::{Call, Rule};

pub(super) fn operands<'a, 'w>(rule: &Rule, call: Call<'a, 'w>) -> Result<&'w [&'a str], ()> {
    if let Ok(paths) = rule.operands(call.args) {
        return Ok(paths);
    }
    let mut args = call.args;
    while let [arg, rest @ ..] = args {
        let offset = call.args.len() - args.len();
        if !call.known(offset) || !arg.starts_with('-') || *arg == "-" {
            break;
        }
        if *arg == "--" {
            return Ok(rest);
        }
        args = rest;
        match (call.tool, *arg) {
            ("ls", s)
                if s[1..].chars().all(|c| {
                    c == 'n' || rule.flags.as_ref().is_some_and(|flags| flags.contains(c))
                }) => {}
            ("head", s) if offset == 0 && s[1..].bytes().all(|b| b.is_ascii_digit()) => {
                return rule.operands(rest);
            }
            ("diff", "-q" | "--brief") => {}
            ("od", s) if matches!(s.as_bytes().get(1), Some(b'A' | b'N' | b't')) => {
                let value = if s.len() == 2 {
                    let (v, rest) = args.split_first().ok_or(())?;
                    args = rest;
                    if !call.known(offset + 1) {
                        return Err(());
                    }
                    *v
                } else {
                    &s[2..]
                };
                match s.as_bytes()[1] {
                    b'A' if matches!(value, "n" | "x" | "o" | "d") => {}
                    b'N' if value.parse::<u64>().is_ok() => {}
                    b't' if matches!(value, "x1" | "x2" | "x4" | "x8" | "c" | "a") => {}
                    _ => return Err(()),
                }
            }
            _ => return Err(()),
        }
    }
    Ok(args)
}

#[cfg(test)]
mod tests {
    use crate::{
        analysis::{Call, Target, analyze},
        policy::Policy,
    };

    #[test]
    fn installer_flags_consume_values_without_expanding_automatic_access() {
        let policy = Policy::parse(include_str!("../../policies/default.toml")).unwrap();
        for (tool, args, paths) in [
            ("head", &["-1", "data"][..], vec!["data"]),
            ("ls", &["-ln", "data"], vec!["data", "data"]),
            ("diff", &["-q", "a", "b"], vec!["a", "b"]),
            ("od", &["-An", "-N16", "-tx1", "data"], vec!["data"]),
            (
                "od",
                &["-A", "n", "-N", "16", "-t", "x1", "--", "-data"],
                vec!["-data"],
            ),
        ] {
            let result = analyze(Policy::installer_rules(), Call::concrete(tool, args));
            assert!(result.uncertainty.is_empty(), "{tool}: {result:?}");
            assert_eq!(
                result
                    .effects
                    .iter()
                    .filter_map(|e| match e.target {
                        Target::Path(s) => Some(s),
                        _ => None,
                    })
                    .collect::<Vec<_>>(),
                paths
            );
            assert!(policy.always_prompt(tool, args));
        }
        for (tool, args) in [
            ("head", &["-1z"][..]),
            ("ls", &["-lnZ"]),
            ("diff", &["-ql"]),
            ("od", &["-An", "-N"]),
        ] {
            assert!(
                !analyze(Policy::installer_rules(), Call::concrete(tool, args))
                    .uncertainty
                    .is_empty()
            );
        }
    }
}
