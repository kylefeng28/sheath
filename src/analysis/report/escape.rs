pub(crate) fn visible(s: &str) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_graphic() || c == ' ' {
            out.push(c);
        } else {
            write!(out, "<U+{:04X}>", c as u32).unwrap();
        }
    }
    out
}

// Review excerpts can include literal headers and URL credentials even when
// there are no environment expansions. Keep these out of terminal evidence.
pub(crate) fn redact_request(text: &str) -> std::borrow::Cow<'_, str> {
    use std::borrow::Cow;
    let accounts = ["useradd", "usermod", "groupadd"]
        .iter()
        .any(|name| text.contains(name));
    if text.contains("dialog")
        && (text.contains("--passwordbox") || text.contains("--passwordform"))
    {
        return Cow::Owned("dialog [password prompt hidden]".into());
    }
    let request = text.contains("curl") || text.contains("wget") || text.contains("://");
    let mut git = false;
    let mut pihole = false;
    let mut offset = 0;
    for token in text.split_inclusive(char::is_whitespace) {
        let word = token.trim_end().trim_matches(['\'', '"']);
        // Raw script snippets and flattened argv can use either flag spelling.
        // Never try to infer the end of a possibly quoted credential or body.
        let option = word.split_once('=').map_or(word, |(name, _)| name);
        let base = word.rsplit('/').next();
        git |= base == Some("git");
        pihole |= base == Some("pihole");
        if pihole && word == "setpassword" {
            return Cow::Owned(format!(
                "{}setpassword [credentials hidden]",
                &text[..offset]
            ));
        }
        if git
            && (word == "config"
                || word.starts_with("-c")
                || option == "--config-env"
                || option == "--config")
        {
            return Cow::Owned(format!("{}[Git configuration hidden]", &text[..offset]));
        }
        if accounts
            && (word.starts_with("-p")
                || option == "--password"
                || word.starts_with('-') && !word.starts_with("--") && word.contains('p'))
        {
            return Cow::Owned(format!("{}[account credentials hidden]", &text[..offset]));
        }
        if request
            && (matches!(
                option,
                "--header"
                    | "--user"
                    | "--data"
                    | "--data-binary"
                    | "--data-raw"
                    | "--data-ascii"
                    | "--data-urlencode"
                    | "--post-data"
                    | "--body-data"
                    | "--form"
                    | "--form-string"
                    | "--cookie"
                    | "--password"
                    | "--http-password"
                    | "--proxy-user"
                    | "--proxy-header"
                    | "--oauth2-bearer"
                    | "--json"
            ) || ["-H", "-u", "-d", "-F", "-b"]
                .iter()
                .any(|flag| word.starts_with(flag)))
        {
            return Cow::Owned(format!("{}[request arguments hidden]", &text[..offset]));
        }
        if let Some((_, tail)) = word.split_once("://") {
            let authority = tail.split('/').next().unwrap_or_default();
            if authority.contains('@') || tail.contains(['?', '#']) {
                return Cow::Owned(format!(
                    "{}[URL credentials or parameters hidden]",
                    &text[..offset]
                ));
            }
        }
        offset += token.len();
    }
    Cow::Borrowed(text)
}
