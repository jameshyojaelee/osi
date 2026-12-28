//! Read-only `osiwidget://` URI scheme responder serving compile-time bundled MCP-Apps HTML pages.
//!
//! Security invariants:
//! - Zero filesystem reads: only the 6 compile-time embedded pages from `mcp-apps/widgets/*.html`.
//! - Strict per-response CSP (`default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'none'; img-src 'none'; form-action 'none'`).
//! - Rendered inside `<iframe sandbox="allow-scripts">` (omitting `allow-same-origin` so the widget
//!   runs in an opaque `null` origin with zero access to Tauri IPC, Hub DOM, or network).

use osi_supervisor::AppResponse;

pub const WIDGET_SCHEME: &str = "osiwidget";

pub const WIDGET_CSP: &str = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'none'; img-src 'none'; media-src 'none'; font-src 'none'; object-src 'none'; form-action 'none'; base-uri 'none'";

struct BundledWidget {
    slug: &'static str,
    uri: &'static str,
    html: &'static str,
}

macro_rules! widget_page {
    ($name:literal) => {
        include_str!(concat!("../../../mcp-apps/widgets/", $name, ".html"))
    };
}

static BUNDLED_WIDGETS: [BundledWidget; 6] = [
    BundledWidget {
        slug: "histology-inspector",
        uri: "ui://pixelogy/histology-inspector",
        html: widget_page!("histology-inspector"),
    },
    BundledWidget {
        slug: "batch-contact-sheet",
        uri: "ui://pixelogy/batch-contact-sheet",
        html: widget_page!("batch-contact-sheet"),
    },
    BundledWidget {
        slug: "slide-reviewer",
        uri: "ui://cytocount/slide-reviewer",
        html: widget_page!("slide-reviewer"),
    },
    BundledWidget {
        slug: "fl-gating-studio",
        uri: "ui://cytocount/fl-gating-studio",
        html: widget_page!("fl-gating-studio"),
    },
    BundledWidget {
        slug: "curve-inspector",
        uri: "ui://sigcurve/curve-inspector",
        html: widget_page!("curve-inspector"),
    },
    BundledWidget {
        slug: "studio-viewer",
        uri: "ui://osi/studio-viewer",
        html: widget_page!("studio-viewer"),
    },
];

pub fn list_widget_uris() -> Vec<&'static str> {
    BUNDLED_WIDGETS.iter().map(|w| w.uri).collect()
}

pub fn widget_html_by_slug(slug: &str) -> Option<&'static str> {
    let clean = slug.strip_suffix(".html").unwrap_or(slug);
    BUNDLED_WIDGETS
        .iter()
        .find(|w| w.slug == clean)
        .map(|w| w.html)
}

pub fn widget_html_by_uri(uri: &str) -> Option<&'static str> {
    BUNDLED_WIDGETS
        .iter()
        .find(|w| w.uri == uri)
        .map(|w| w.html)
}

fn response(status: u16, content_type: &str, body: Vec<u8>) -> AppResponse {
    AppResponse {
        status,
        headers: vec![
            ("content-type".into(), content_type.into()),
            ("content-security-policy".into(), WIDGET_CSP.into()),
            ("x-content-type-options".into(), "nosniff".into()),
            ("referrer-policy".into(), "no-referrer".into()),
            ("cache-control".into(), "no-store".into()),
        ],
        body,
    }
}

/// Serve a single `osiwidget://localhost/<slug>.html` (or Windows `http://osiwidget.localhost/<slug>.html`)
/// request. Rejects non-GET, traversal, query strings, and unknown widget slugs.
pub fn serve_widget_request(method: &str, uri: &str) -> AppResponse {
    if !method.eq_ignore_ascii_case("GET") {
        return response(405, "text/plain; charset=utf-8", b"Method Not Allowed".to_vec());
    }
    if uri
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b'\\')
    {
        return response(400, "text/plain; charset=utf-8", b"Bad Request".to_vec());
    }
    let Some((raw_scheme, rest)) = uri.split_once("://") else {
        return response(400, "text/plain; charset=utf-8", b"Bad Request".to_vec());
    };
    let scheme = raw_scheme.to_ascii_lowercase();
    let rest_no_qf = rest.split(['?', '#']).next().unwrap_or_default();
    let (raw_host, raw_path) = rest_no_qf.split_once('/').unwrap_or((rest_no_qf, ""));
    let host = raw_host.to_ascii_lowercase();

    let valid_origin = match scheme.as_str() {
        "osiwidget" => host == "localhost" || host == "studio-viewer",
        "http" | "https" => host == "osiwidget.localhost",
        _ => false,
    };
    if !valid_origin {
        return response(403, "text/plain; charset=utf-8", b"Forbidden".to_vec());
    }

    let path = raw_path.trim_start_matches('/');
    if path.is_empty()
        || path.contains('/')
        || path.contains("..")
        || path.contains('%')
    {
        return response(404, "text/plain; charset=utf-8", b"Not Found".to_vec());
    }

    match widget_html_by_slug(path) {
        Some(html) => response(200, "text/html; charset=utf-8", html.as_bytes().to_vec()),
        None => response(404, "text/plain; charset=utf-8", b"Not Found".to_vec()),
    }
}
