//! At most one GET per explicitly approved URL. No URL from a script or from
//! the response is ever passed to the HTTP client.
use super::review::{Inputs, Platform, endpoint, identifier};
use brush_core::Shell;
use reqwest::Url;
use std::{net::Ipv4Addr, time::Duration};

const LIMIT: usize = 256;

#[derive(Default)]
pub(super) struct Options {
    urls: Vec<Url>,
    inputs: Inputs,
}

impl Options {
    pub fn add(&mut self, flag: &str, arg: &str) -> Result<(), &'static str> {
        if flag == "--resolve-url" {
            let url = endpoint(arg)?;
            if !self.urls.contains(&url) {
                if self.urls.len() >= 8 {
                    return Err("unpipe: at most 8 distinct resolution URLs per review");
                }
                self.urls.push(url);
            }
            return Ok(());
        }
        let (name, text) = arg
            .split_once('=')
            .ok_or("unpipe: expected --resolve-value NAME=VALUE")?;
        if !identifier(name)
            || text.len() > 1024
            || text.is_empty()
            || !text.bytes().all(|c| c.is_ascii_graphic() || c == b' ')
        {
            return Err("unpipe: expected a variable name and 1-1024 printable ASCII bytes");
        }
        if self
            .inputs
            .manual
            .insert(name.to_owned(), text.to_owned())
            .is_some()
        {
            return Err("unpipe: duplicate variable override");
        }
        Ok(())
    }
}

fn token(text: &str) -> bool {
    text.len() <= LIMIT
        && text.starts_with(|c: char| c.is_ascii_alphanumeric())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
}

// Use only IPv4, conservatively excluding special-use space including
// shared, link-local, documentation, benchmark, multicast and reserved ranges.
fn public(ip: Ipv4Addr) -> bool {
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_documentation()
        && !matches!(
            ip.octets(),
            [0 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [192, 0, 0, _]
                | [192, 88, 99, _]
                | [198, 18..=19, ..]
        )
}

fn parse(data: &[u8]) -> Option<String> {
    if data.len() > LIMIT {
        return None;
    }
    let line = std::str::from_utf8(data).ok()?;
    let line = line
        .strip_suffix("\r\n")
        .or_else(|| line.strip_suffix('\n'))
        .unwrap_or(line);
    token(line).then(|| line.into())
}

async fn fetch(url: &Url) -> Option<String> {
    let host = url.domain()?;
    // Absolute DNS name avoids local search suffixes. Pin the checked
    // address while retaining the original hostname for TLS verification.
    let addr = tokio::net::lookup_host((format!("{host}."), 443))
        .await
        .ok()?
        .find(|addr| matches!(addr.ip(), std::net::IpAddr::V4(ip) if public(ip)))?;
    let client = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .resolve(host, addr)
        .build()
        .ok()?;
    let mut response = client.get(url.clone()).send().await.ok()?;
    if response.status() != reqwest::StatusCode::OK
        || response.content_length().is_some_and(|n| n > LIMIT as u64)
    {
        return None;
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.ok()? {
        if bytes.len() + chunk.len() > LIMIT {
            return None;
        }
        bytes.extend_from_slice(&chunk);
    }
    parse(&bytes)
}

pub(super) async fn resolve(
    shell: &Shell,
    source: &str,
    platform: &Platform,
    options: Options,
) -> Inputs {
    resolve_with(shell, source, platform, options, fetch).await
}

async fn resolve_with(
    shell: &Shell,
    source: &str,
    platform: &Platform,
    options: Options,
    mut lookup: impl AsyncFnMut(&Url) -> Option<String>,
) -> Inputs {
    let Options {
        mut urls,
        mut inputs,
    } = options;
    // Revisit remaining approvals after a sample fills a URL segment.
    // Only user-provided URLs ever reach the HTTP client.
    while !urls.is_empty() {
        let candidates = inputs.candidates(shell, source, platform);
        let Some(i) = urls
            .iter()
            .position(|url| candidates.contains(url.as_str()))
        else {
            eprintln!(
                "unpipe: no matching simple curl assignment for {} unused URL approval(s)",
                urls.len()
            );
            break;
        };
        let url = urls.remove(i);
        eprintln!("unpipe: requesting live sample from {url}");
        match tokio::time::timeout(Duration::from_secs(8), lookup(&url)).await {
            Ok(Some(text)) => {
                inputs.samples.insert(url.into(), text);
            }
            _ => eprintln!("unpipe: lookup failed or response rejected. Keeping symbolic values."),
        }
    }
    inputs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        analysis::{FindingKind, review},
        preview,
    };
    use brush_core::{ProfileLoadBehavior, RcLoadBehavior};

    #[test]
    fn rejects_non_public_targets_and_untrusted_text() {
        for raw in [
            "http://versions.example/latest",
            "https://127.0.0.1/latest",
            "https://[::1]/latest",
            "https://localhost/latest",
            "https://host.local/latest",
            "https://user@versions.example/latest",
            "https://versions.example:8443/latest",
            "https://versions.example/latest?id=123",
            "https://versions.example/latest#fragment",
            "https://versions.example/a/../latest",
            "https://versions.example/%0a",
        ] {
            assert!(endpoint(raw).is_err(), "{raw}");
        }
        for addr in [
            "127.0.0.1",
            "169.254.169.254",
            "192.168.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "10.0.0.1",
            "172.16.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!public(addr.parse().unwrap()), "{addr}");
        }
        assert!(public("1.1.1.1".parse().unwrap()));
        assert_eq!(parse(b"v1.2.3\r\n").as_deref(), Some("v1.2.3"));
        for data in [
            b"".as_slice(),
            b"1.2\n3.4",
            b"1.2/extra",
            b"2.3$HOME",
            b"1.2\x1b",
            b"1.2?track",
            b"<html>",
            b"\xff",
            &[b'1'; LIMIT + 1],
        ] {
            assert_eq!(parse(data), None, "{data:?}");
        }
    }

    async fn shell() -> Shell {
        Shell::builder()
            .profile(ProfileLoadBehavior::Skip)
            .rc(RcLoadBehavior::Skip)
            .build()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn only_unmodified_curl_assignments_are_eligible() {
        let shell = shell().await;
        let url = "https://versions.example/latest";
        let platform = Platform::default();
        assert!(
            Inputs::default()
                .candidates(
                    &shell,
                    "v=$(curl -fsSL https://versions.example/latest)",
                    &platform,
                )
                .contains(url)
        );
        for source in [
            "curl https://versions.example/latest",
            "v=$(curl https://other.example/latest)",
            "v=$(curl https://versions.example/latest | sed s/a/b/)",
            "v=$(curl -H header https://versions.example/latest)",
            "v=$(curl -d data https://versions.example/latest)",
            "v=$(curl https://versions.example/latest > out)",
            "v=$(curl -o out https://versions.example/latest)",
            "v=$(wget -q -O - https://versions.example/latest)",
            "v=$(curl https://versions.example/$unknown)",
            "v=$(curl https://versions.example/latest)/suffix",
        ] {
            assert!(
                !Inputs::default()
                    .candidates(&shell, source, &platform)
                    .contains(url),
                "{source}"
            );
        }
    }

    #[tokio::test]
    async fn helper_branches_must_agree_on_the_url() {
        let shell = shell().await;
        let source = r#"
            download() {
                if unknown_test; then curl -fsSL "$1"; else wget -q -O - "$1"; fi
            }
            v=$(download https://versions.example/latest)
        "#;
        let candidates = |s| Inputs::default().candidates(&shell, s, &Platform::default());
        assert!(candidates(source).contains("https://versions.example/latest"));
        let conflicting = source.replace(
            r#"wget -q -O - "$1""#,
            "wget -q -O - https://other.example/latest",
        );
        assert!(candidates(&conflicting).is_empty());
    }

    #[tokio::test]
    async fn sampled_version_flows_through_helper_but_remains_untrusted() {
        let shell = shell().await;
        let platform = Platform::new(Some("darwin"), Some("arm64"));
        let source = r#"
            base=https://versions.example
            download_file() { local url="$1"; curl -fsSL "$url"; }
            version=$(download_file "$base/latest")
            manifest=$(download_file "$base/$version/manifest.json")
            curl -fsSL "$base/$version/tool" -o "./tool-$version"
            "./tool-$version"
            sh -c "$version"
        "#;
        let url = "https://versions.example/latest";
        assert!(
            Inputs::default()
                .candidates(&shell, source, &platform)
                .contains(url)
        );
        let mut options = Options::default();
        options.add("--resolve-url", url).unwrap();
        let version = resolve_with(&shell, source, &platform, options, async |requested| {
            assert_eq!(requested.as_str(), url);
            parse(b"2.1.358\n")
        })
        .await;
        let report = review::build_for(&shell, source, None, platform, Some(version));
        let text = preview::review::render(&report, preview::Style::output(true), true, None);
        assert!(
            text.contains("https://versions.example/2.1.358/manifest.json"),
            "{text}"
        );
        assert!(
            text.contains("https://versions.example/2.1.358/tool"),
            "{text}"
        );
        assert!(text.contains("Live sample"), "{text}");
        assert!(
            report
                .inventory
                .write_then_execute
                .contains("$PWD/tool-2.1.358"),
            "{text}"
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.kind == FindingKind::RuntimeExecution),
            "{text}"
        );
    }

    #[tokio::test]
    async fn approvals_are_exact_deduplicated_and_independent_of_order() {
        let shell = shell().await;
        let platform = Platform::default();
        let source = r#"
            version=$(curl https://versions.example/latest)
            tag=$(curl "https://versions.example/$version/tag")
            id=$(curl https://other.example/track)
            build=$(curl https://versions.example/build)
        "#;
        let first = "https://versions.example/latest";
        let second = "https://versions.example/1.2/tag";
        let mut options = Options::default();
        options.add("--resolve-url", second).unwrap();
        options.add("--resolve-url", first).unwrap();
        options.add("--resolve-url", first).unwrap();
        options.add("--resolve-value", "build=local").unwrap();
        options
            .add("--resolve-url", "https://versions.example/build")
            .unwrap();
        let mut called = vec![];
        let inputs = resolve_with(&shell, source, &platform, options, async |url| {
            called.push(url.to_string());
            Some(
                if url.as_str() == first {
                    "1.2"
                } else {
                    "nightly"
                }
                .into(),
            )
        })
        .await;
        assert_eq!(called, [first, second]);
        assert_eq!(inputs.samples[second], "nightly");
        let mut only_first = Options::default();
        only_first.add("--resolve-url", first).unwrap();
        let inputs = resolve_with(&shell, source, &platform, only_first, async |url| {
            assert_eq!(url.as_str(), first);
            Some("1.2".into())
        })
        .await;
        assert_eq!(inputs.samples.len(), 1);
    }
}
