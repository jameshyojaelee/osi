//! Which studio a webview URL belongs to. Pure, so the rule can be tested without Tauri.

use crate::{ErrorCode, OsiError, Result};

/// `Some(slug)` for a studio page and `None` for the Hub's own start page. Every other URL is
/// refused: a page nobody recognises must not get the Hub's rights.
///
/// `url` must come from the host's webview handle, never from the page.
pub fn classify_caller_url(url: &str) -> Result<Option<String>> {
    let (scheme, rest) = url.split_once("://").ok_or_else(unrecognized)?;
    let rest = rest.split(['?', '#']).next().unwrap_or_default();
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (scheme, host) = (scheme.to_ascii_lowercase(), host.to_ascii_lowercase());

    let studio_host = match scheme.as_str() {
        "osiapp" => Some(host.as_str()),
        // WebView2 shows osiapp://<slug>/ as http://osiapp.<slug>/.
        "http" | "https" => host.strip_prefix("osiapp."),
        _ => None,
    };
    if let Some(slug) = studio_host {
        return studio(slug);
    }
    if !is_app_origin(&scheme, &host) {
        return Err(unrecognized());
    }

    // Tauri decodes the path once and merges slashes when it looks up a file, so do the same.
    let path = percent_decode(path);
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if segments
        .iter()
        .any(|s| matches!(*s, "." | "..") || s.contains('\\'))
    {
        return Err(unrecognized());
    }
    match segments[..] {
        [] | ["index.html"] => Ok(None),
        [folder, slug, ..] if folder.eq_ignore_ascii_case("studios") => {
            studio(&slug.to_ascii_lowercase())
        }
        _ => Err(unrecognized()),
    }
}

fn unrecognized() -> OsiError {
    OsiError::new(ErrorCode::PrivacyDenied, "Unrecognized caller origin")
}

fn studio(slug: &str) -> Result<Option<String>> {
    let is_slug = !slug.is_empty()
        && slug.len() <= 64
        && !slug.starts_with('-')
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    is_slug
        .then(|| Some(slug.to_owned()))
        .ok_or_else(unrecognized)
}

/// The packaged app (`tauri.localhost` is its WebView2 and Android spelling) or a local dev server.
fn is_app_origin(scheme: &str, host: &str) -> bool {
    let (name, port) = match host.split_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (host, None),
    };
    match (scheme, name) {
        ("tauri", "localhost") | ("http" | "https", "tauri.localhost") => port.is_none(),
        ("http", "localhost" | "127.0.0.1") => {
            port.is_none_or(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        }
        _ => false,
    }
}

fn percent_decode(raw: &str) -> String {
    let hex = |b: Option<&u8>| b.and_then(|b| (*b as char).to_digit(16));
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match (bytes[i], hex(bytes.get(i + 1)), hex(bytes.get(i + 2))) {
            (b'%', Some(high), Some(low)) => {
                out.push((high * 16 + low) as u8);
                i += 3;
            }
            (byte, ..) => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn studios_are_recognised_in_every_spelling() {
        for url in [
            "osiapp://pstash/",
            "osiapp://pstash",
            "osiapp://pstash/index.html?x=1#y",
            "http://osiapp.pstash/",
            "http://osiapp.pstash/index.html",
            "https://osiapp.pstash/index.html",
            "tauri://localhost/studios/pstash/index.html",
            "tauri://localhost/studios/PStash",
            "tauri://localhost//studios/pstash/",
            "tauri://localhost///studios//pstash/",
            "tauri://localhost/%73tudios/pstash/",
            "tauri://localhost/%2Fstudios%2fpstash/index.html",
            "tauri://localhost/Studios/pstash/",
            "http://tauri.localhost//studios/pstash/",
            "http://localhost:5180/studios/pstash/?next=/",
        ] {
            assert_eq!(
                classify_caller_url(url).unwrap().as_deref(),
                Some("pstash"),
                "{url}"
            );
        }
    }

    #[test]
    fn only_the_start_page_of_the_app_is_the_hub() {
        for url in [
            "tauri://localhost",
            "tauri://localhost/",
            "tauri://localhost/index.html",
            "tauri://localhost//index.html",
            "tauri://localhost/?tab=2#/studios/pstash/",
            "http://tauri.localhost/",
            "http://tauri.localhost/index.html",
            "https://tauri.localhost/",
            "https://tauri.localhost/index.html",
            "http://localhost/",
            "http://localhost:5180/",
            "http://127.0.0.1:5180/index.html",
        ] {
            assert_eq!(classify_caller_url(url).unwrap(), None, "{url}");
        }
    }

    #[test]
    fn everything_else_is_refused() {
        for url in [
            "",
            "about:blank",
            "/",
            "/studios/pstash/",
            "data:text/html,x",
            "file:///studios/pstash/index.html",
            "https://example.org/",
            "https://example.org/studios/pstash/",
            "https://localhost.example.org/",
            "http://tauri.localhost.example.org/",
            "http://tauri.localhost:8080/",
            "http://user@localhost/",
            "http://localhost:/",
            "http://localhost:80a/",
            "https://localhost:5180/",
            "tauri://example/",
            "tauri://localhost/settings",
            "tauri://localhost/index.html/x",
            "tauri://localhost/x/studios/pstash/",
            "tauri://localhost/studios",
            "tauri://localhost/studios/",
            "tauri://localhost/studios/../index.html",
            "tauri://localhost/studios/pstash/..%2fflowcyto/index.html",
            "tauri://localhost/studios/pstash/..%5cflowcyto/index.html",
            "tauri://localhost/%2573tudios/pstash/",
            "tauri://localhost/studios/%2570stash/",
            "tauri://localhost/%",
            "osiapp://",
            "osiapp:///pstash/",
            "osiapp://-pstash/",
            "osiapp://user@pstash/",
            "http://osiapp./",
            "http://osiapp.pstash.example.org/",
            "http://osiapp.pstash:8080/",
        ] {
            let refused = classify_caller_url(url).expect_err(url);
            assert_eq!(refused.code, ErrorCode::PrivacyDenied, "{url}");
        }
    }
}
