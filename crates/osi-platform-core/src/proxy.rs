//! Outbound proxy for ELNs (Notion, Benchling, eLabFTW) and the local Ollama server.
//!
//! Promoted from SigCurve's `integrations.rs`. Strict offline by default, HTTPS on port 443 only,
//! public addresses only, same-origin redirects, and size caps. The rules are pure;
//! [`ProxyTransport`] does the I/O.
//!
//! Errors never quote the URL, because a query string can hold a secret.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use osi_core::privacy::{PrivacyShield, PrivacyTier};
use osi_core::{ErrorCode, OsiError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use url::{Host, Url};

pub const ALLOWED_NOTION_HOST: &str = "api.notion.com";
pub const ALLOWED_BENCHLING_SUFFIX: &str = ".benchling.com";
pub const ALLOWED_OLLAMA_HOST: &str = "127.0.0.1";
pub const ALLOWED_OLLAMA_PORT: u16 = 11434;
pub const MAX_PROXY_REDIRECTS: usize = 5;
pub const MAX_PROXY_REQUEST_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_PROXY_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
const ELN_TIMEOUT: Duration = Duration::from_secs(60);
const OLLAMA_TIMEOUT: Duration = Duration::from_secs(180);

/// Local inference and metadata only. Offline, `/api/pull` and `/api/push` would make Ollama
/// itself reach the internet.
pub const ALLOWED_OFFLINE_OLLAMA_PATHS: &[&str] = &[
    "/api/tags",
    "/api/generate",
    "/api/chat",
    "/api/embed",
    "/api/embeddings",
    "/api/show",
    "/api/version",
];

/// Endpoints whose body names the model to run or to describe.
const OLLAMA_MODEL_PATHS: &[&str] = &[
    "/api/chat",
    "/api/generate",
    "/api/embed",
    "/api/embeddings",
    "/api/show",
    "/v1/chat/completions",
    "/v1/completions",
    "/v1/embeddings",
];

const ALLOWED_HTTP_METHODS: &[&str] = &["GET", "POST", "PATCH", "PUT", "DELETE", "HEAD"];

const FORBIDDEN_PROXY_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "connection",
    "keep-alive",
    "transfer-encoding",
    "te",
    "trailer",
    "upgrade",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "x-forwarded-for",
    "x-forwarded-host",
    "forwarded",
];

const SENSITIVE_CREDENTIAL_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "x-goog-api-key",
    "anthropic-api-key",
    "api-key",
    "x-auth-token",
];

const RESERVED_BENCHLING_TENANTS: &[&str] = &["localhost", "127", "0", "api", "www"];

const FORBIDDEN_ELABFTW_HOST_SUFFIXES: &[&str] = &[
    ".localhost",
    ".local",
    ".localdomain",
    ".internal",
    ".arpa",
    ".intranet",
    ".lan",
    ".corp",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ElnProvider {
    Notion,
    Benchling,
    #[serde(alias = "elab_ftw", alias = "elab-ftw")]
    ElabFtw,
}

/// Lower-case header names with their values.
pub type Headers = Vec<(String, String)>;

/// Host-owned proxy state. It starts strictly offline until the host applies a vault policy.
#[derive(Debug)]
pub struct ProxyState {
    strict_offline: AtomicBool,
    elabftw_base: Mutex<Option<Url>>,
}

impl Default for ProxyState {
    fn default() -> Self {
        Self::new()
    }
}

impl ProxyState {
    pub fn new() -> Self {
        Self {
            strict_offline: AtomicBool::new(true),
            elabftw_base: Mutex::new(None),
        }
    }

    pub fn is_strict_offline(&self) -> bool {
        self.strict_offline.load(Ordering::SeqCst)
    }

    /// Follow the vault's policy. Host code only; never expose this to a webview.
    pub fn apply_policy(&self, shield: &PrivacyShield) {
        self.strict_offline
            .store(shield.tier == PrivacyTier::StrictOffline, Ordering::SeqCst);
    }

    /// Pin the eLabFTW server a person approved in the Hub. Host code only.
    pub fn pin_elabftw_base(&self, raw_base: &str) -> Result<()> {
        let base = validate_elabftw_base_url(raw_base)?;
        *self.elabftw_base.lock().map_err(|_| poisoned())? = Some(base);
        Ok(())
    }

    fn check_online(&self) -> Result<()> {
        if self.is_strict_offline() {
            return Err(OsiError::new(
                ErrorCode::StrictOfflineBlocked,
                "Strict offline mode blocks requests to electronic lab notebooks",
            ));
        }
        Ok(())
    }

    fn approved_elabftw_base(&self, requested: Option<&str>) -> Result<Url> {
        let pinned = self.elabftw_base.lock().map_err(|_| poisoned())?.clone();
        let requested = requested
            .filter(|r| !r.trim().is_empty())
            .map(validate_elabftw_base_url)
            .transpose()?;
        match (pinned, requested) {
            (Some(pin), Some(req)) if !same_https_origin(&pin, &req) => Err(blocked(
                "Requested eLabFTW server differs from the approved one",
            )),
            (Some(pin), _) => Ok(pin),
            (None, Some(_)) => Err(blocked("No approved eLabFTW server is pinned")),
            (None, None) => Err(OsiError::invalid(
                "eLabFTW needs a user-approved HTTPS base URL",
            )),
        }
    }
}

fn poisoned() -> OsiError {
    OsiError::invalid("Proxy state is unavailable")
}

fn blocked(message: &'static str) -> OsiError {
    OsiError::new(ErrorCode::PrivacyDenied, message)
}

// ---------------------------------------------------------------------------------------------
// Addresses
// ---------------------------------------------------------------------------------------------

pub fn is_disallowed_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || a == 0
        || (a == 100 && (64..=127).contains(&b)) // carrier-grade NAT
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 88 && c == 99) // 6to4 relays
        || (a == 198 && (b == 18 || b == 19)) // benchmarking
        || a >= 240
}

pub fn is_disallowed_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_disallowed_ipv4(mapped);
    }
    let s = ip.segments();
    let v4 = |hi: u16, lo: u16| Ipv4Addr::from((u32::from(hi) << 16) | u32::from(lo));
    // Transition formats that carry an IPv4 address: compatible, SIIT (::ffff:0:0:0/96), NAT64 and 6to4.
    if s[..6] == [0; 6]
        || s[..6] == [0, 0, 0, 0, 0xffff, 0]
        || (s[..2] == [0x64, 0xff9b] && s[2..6] == [0; 4])
    {
        return is_disallowed_ipv4(v4(s[6], s[7]));
    }
    if s[0] == 0x2002 {
        return is_disallowed_ipv4(v4(s[1], s[2]));
    }
    (s[0] & 0xfe00) == 0xfc00 // unique local
        || (s[0] & 0xffc0) == 0xfe80 // link local
        || (s[0] & 0xffc0) == 0xfec0 // site local
        || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0) // RFC 6666 discard-only
        || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
        || (s[0] == 0x2001 && s[1] == 0x0002 && s[2] == 0) // RFC 5180 benchmarking
        || (s[0] == 0x2001 && ((s[1] & 0xfff0) == 0x0010 || (s[1] & 0xfff0) == 0x0020)) // ORCHID / ORCHIDv2
        || (s[0] == 0x2001 && s[1] == 0) // Teredo
        || (s[0] == 0x64 && s[1] == 0xff9b) // locally assigned NAT64
}

pub fn is_disallowed_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_disallowed_ipv4(v4),
        IpAddr::V6(v6) => is_disallowed_ipv6(v6),
    }
}

/// One private address in the answer refuses the whole host.
pub fn check_resolved(addresses: &[IpAddr]) -> Result<()> {
    if addresses.is_empty() {
        return Err(OsiError::new(ErrorCode::NotFound, "Host has no address"));
    }
    if addresses.iter().any(|ip| is_disallowed_ip(*ip)) {
        return Err(blocked("Host resolves to a private or reserved address"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// URLs
// ---------------------------------------------------------------------------------------------

fn has_unsafe_characters(url: &str) -> bool {
    url.is_empty()
        || url
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b'\\')
}

fn parse_https_443(raw: &str) -> Result<Url> {
    let raw = raw.trim();
    if has_unsafe_characters(raw) {
        return Err(OsiError::invalid(
            "URL is empty or contains whitespace, backslashes or control characters",
        ));
    }
    let url = Url::parse(raw).map_err(|_| OsiError::invalid("Invalid URL"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(blocked("URL must not contain credentials"));
    }
    if url.scheme() != "https" {
        return Err(blocked("Only https:// is permitted"));
    }
    // `port()` is None for the default port 443.
    if url.port().is_some() {
        return Err(blocked("Only port 443 is permitted"));
    }
    Ok(url)
}

fn domain(url: &Url) -> Result<String> {
    match url.host() {
        Some(Host::Domain(d)) if !d.ends_with('.') => Ok(d.to_ascii_lowercase()),
        _ => Err(blocked("URL must name a DNS host, not an IP address")),
    }
}

fn is_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn same_https_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == "https" && b.scheme() == "https" && a.origin() == b.origin()
}

fn has_encoded_traversal(raw: &str) -> bool {
    let path = raw
        .split(['?', '#'])
        .next()
        .unwrap_or(raw)
        .to_ascii_lowercase();
    ["%2e", "%2f..", "..%2f", "%5c"]
        .iter()
        .any(|p| path.contains(p))
}

pub fn validate_notion_url(raw: &str) -> Result<Url> {
    let url = parse_https_443(raw)?;
    if domain(&url)? != ALLOWED_NOTION_HOST {
        return Err(blocked("Notion requests must go to api.notion.com"));
    }
    Ok(url)
}

pub fn validate_benchling_url(raw: &str) -> Result<Url> {
    let url = parse_https_443(raw)?;
    let host = domain(&url)?;
    let tenant = host.strip_suffix(ALLOWED_BENCHLING_SUFFIX).unwrap_or("");
    if !is_dns_label(tenant)
        || RESERVED_BENCHLING_TENANTS.contains(&tenant)
        || tenant.starts_with("127")
    {
        return Err(blocked(
            "Benchling requests must go to https://<tenant>.benchling.com",
        ));
    }
    Ok(url)
}

pub fn validate_elabftw_base_url(raw: &str) -> Result<Url> {
    let url = parse_https_443(raw)?;
    if url.query().is_some() || url.fragment().is_some() || has_encoded_traversal(raw) {
        return Err(blocked(
            "eLabFTW base URL must not contain a query, fragment or encoded path traversal",
        ));
    }
    let host = domain(&url)?;
    let labels: Vec<&str> = host.split('.').collect();
    let public_tld = labels
        .last()
        .is_some_and(|tld| tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()));
    if labels.len() < 2
        || !public_tld
        || !labels.iter().all(|l| is_dns_label(l))
        || FORBIDDEN_ELABFTW_HOST_SUFFIXES
            .iter()
            .any(|s| host.ends_with(s))
    {
        return Err(blocked("eLabFTW needs a public DNS host name"));
    }
    Ok(url)
}

pub fn validate_elabftw_url(raw: &str, approved_base: &Url) -> Result<Url> {
    if has_encoded_traversal(raw) {
        return Err(blocked("URL contains an encoded path traversal"));
    }
    let url = parse_https_443(raw)?;
    if !same_https_origin(&url, approved_base) {
        return Err(blocked("Request leaves the approved eLabFTW server"));
    }
    let prefix = approved_base.path().trim_end_matches('/');
    let inside = url
        .path()
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
    if !inside {
        return Err(blocked("Request leaves the approved eLabFTW base path"));
    }
    Ok(url)
}

pub fn validate_eln_url(
    provider: ElnProvider,
    raw: &str,
    approved_base: Option<&Url>,
) -> Result<Url> {
    match provider {
        ElnProvider::Notion => validate_notion_url(raw),
        ElnProvider::Benchling => validate_benchling_url(raw),
        ElnProvider::ElabFtw => validate_elabftw_url(
            raw,
            approved_base
                .ok_or_else(|| OsiError::invalid("eLabFTW needs a user-approved HTTPS base URL"))?,
        ),
    }
}

pub fn validate_eln_redirect(
    provider: ElnProvider,
    current: &Url,
    next: &Url,
    approved_base: Option<&Url>,
) -> Result<()> {
    if !same_https_origin(current, next) {
        return Err(blocked("Redirect leaves the original HTTPS origin"));
    }
    validate_eln_url(provider, next.as_str(), approved_base).map(drop)
}

/// The host exactly as written. `Url` would turn `0x7f.1` or `2130706433` into 127.0.0.1.
fn raw_http_host_with_port(url: &str) -> Option<&str> {
    let scheme = url.get(..7)?;
    if !scheme.eq_ignore_ascii_case("http://") {
        return None;
    }
    let authority = url[7..].split(['/', '?', '#']).next()?;
    let (host, port) = authority.split_once(':')?;
    let port_is_number = !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
    (port_is_number && !authority.contains('@')).then_some(host)
}

/// Accept only the local Ollama API and pin it to 127.0.0.1, so `localhost` is never looked up.
pub fn validate_ollama_url(raw: &str) -> Result<Url> {
    let raw = raw.trim();
    if has_unsafe_characters(raw) || has_encoded_traversal(raw) {
        return Err(OsiError::invalid("Invalid Ollama URL"));
    }
    let local = raw_http_host_with_port(raw)
        .is_some_and(|h| h == ALLOWED_OLLAMA_HOST || h.eq_ignore_ascii_case("localhost"));
    let mut url = Url::parse(raw).map_err(|_| OsiError::invalid("Invalid Ollama URL"))?;
    if !local || url.scheme() != "http" || url.port() != Some(ALLOWED_OLLAMA_PORT) {
        return Err(blocked(
            "Ollama is reachable only at http://127.0.0.1:11434",
        ));
    }
    if url.path().strip_prefix("/api/").is_none_or(str::is_empty) {
        return Err(blocked("Only Ollama /api/ endpoints are permitted"));
    }
    url.set_host(Some(ALLOWED_OLLAMA_HOST))
        .map_err(|_| OsiError::invalid("Invalid Ollama URL"))?;
    Ok(url)
}

pub fn validate_offline_ollama_policy(method: &str, url: &Url) -> Result<()> {
    if !matches!(method, "GET" | "POST") || !ALLOWED_OFFLINE_OLLAMA_PATHS.contains(&url.path()) {
        return Err(OsiError::new(
            ErrorCode::StrictOfflineBlocked,
            "Strict offline mode permits only local Ollama inference and metadata",
        ));
    }
    Ok(())
}

/// The local Ollama server forwards `:cloud` models to the internet, so offline the model name
/// decides as much as the address does. A body that cannot be read is refused.
pub fn validate_offline_ollama_body(method: &str, url: &Url, body: &[u8]) -> Result<()> {
    let names_a_model = method == "POST" && OLLAMA_MODEL_PATHS.contains(&url.path());
    if body.is_empty() && !names_a_model {
        return Ok(());
    }
    let refused = |message| OsiError::new(ErrorCode::StrictOfflineBlocked, message);
    let fields: Map<String, Value> = serde_json::from_slice(body)
        .map_err(|_| refused("Strict offline mode needs a JSON object as the Ollama request"))?;
    // Ollama is written in Go, which ignores the case of field names and lets `null` keep an
    // earlier duplicate. So every spelling counts, and only a string is accepted.
    let is_local = fields
        .iter()
        .filter(|(key, _)| {
            ["model", "name"]
                .iter()
                .any(|k| key.eq_ignore_ascii_case(k))
        })
        .all(|(_, value)| {
            value
                .as_str()
                .is_some_and(|name| !is_remote_ollama_model(name))
        });
    if !is_local {
        return Err(refused(
            "Strict offline mode permits only local Ollama models",
        ));
    }
    Ok(())
}

/// A cloud model (`gemma4:cloud`, `gpt-oss:120b-cloud`) or one with a registry host in its name.
fn is_remote_ollama_model(name: &str) -> bool {
    // Ollama also accepts spaces around the tag.
    let name = name.split_whitespace().collect::<String>().to_lowercase();
    name.ends_with(":cloud")
        || name.contains(":cloud-")
        || name.ends_with("-cloud")
        || name.contains("://")
        || name
            .split_once('/')
            .is_some_and(|(host, _)| host.contains('.'))
}

// ---------------------------------------------------------------------------------------------
// Methods, headers and bodies
// ---------------------------------------------------------------------------------------------

pub fn validate_http_method(raw: &str) -> Result<String> {
    let method = raw.trim().to_ascii_uppercase();
    if !ALLOWED_HTTP_METHODS.contains(&method.as_str()) {
        return Err(OsiError::invalid("Unsupported HTTP method"));
    }
    Ok(method)
}

pub fn validate_headers(headers: &BTreeMap<String, String>) -> Result<Headers> {
    let mut seen = std::collections::BTreeSet::new();
    headers
        .iter()
        .map(|(name, value)| {
            let name = name.trim().to_ascii_lowercase();
            let is_token = !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
            let is_clean = value
                .bytes()
                .all(|b| b == b'\t' || (b >= 0x20 && b != 0x7f));
            if !is_token || !is_clean {
                return Err(OsiError::invalid("Invalid request header"));
            }
            if FORBIDDEN_PROXY_HEADERS.contains(&name.as_str()) {
                return Err(blocked("Request header is set by the proxy itself"));
            }
            if !seen.insert(name.clone()) {
                return Err(OsiError::invalid("Duplicate request header"));
            }
            Ok((name, value.clone()))
        })
        .collect()
}

/// Second line of defence: cross-origin redirects are already refused.
pub fn strip_credentials_on_origin_change(current: &Url, next: &Url, headers: &mut Headers) {
    if current.origin() != next.origin() {
        headers.retain(|(name, _)| !SENSITIVE_CREDENTIAL_HEADERS.contains(&name.as_str()));
    }
}

pub fn decode_request_body(text: Option<&str>, base64: Option<&str>) -> Result<Option<Vec<u8>>> {
    let too_large = || OsiError::invalid("Request body is larger than 16 MiB");
    let bytes = match (text, base64) {
        (Some(_), Some(_)) => {
            return Err(OsiError::invalid(
                "Give either body or bodyBase64, not both",
            ));
        }
        (None, None) => return Ok(None),
        (Some(text), None) => text.as_bytes().to_vec(),
        (None, Some(encoded)) => {
            let encoded = encoded.trim();
            // Checked before decoding, so an oversized body is never allocated twice.
            if encoded.len() > MAX_PROXY_REQUEST_BYTES.div_ceil(3) * 4 {
                return Err(too_large());
            }
            STANDARD
                .decode(encoded)
                .map_err(|_| OsiError::invalid("Invalid bodyBase64"))?
        }
    };
    if bytes.len() > MAX_PROXY_REQUEST_BYTES {
        return Err(too_large());
    }
    Ok(Some(bytes))
}

// ---------------------------------------------------------------------------------------------
// Execution
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ElnApiRequest {
    pub provider: ElnProvider,
    pub url: String,
    pub method: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    pub body: Option<String>,
    pub body_base64: Option<String>,
    pub approved_base_url: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OllamaApiRequest {
    pub url: String,
    #[serde(default = "default_ollama_method")]
    pub method: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    pub body: Option<String>,
    pub body_base64: Option<String>,
}

fn default_ollama_method() -> String {
    "POST".into()
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyApiResponse {
    pub status: u16,
    pub ok: bool,
    pub text: String,
    pub headers: BTreeMap<String, String>,
    /// Set when the body is not text, or not valid UTF-8.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_base64: Option<String>,
}

/// One validated hop. Only this module can build one, so a transport never sees an unchecked URL.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct OutboundRequest {
    pub method: String,
    pub url: Url,
    pub headers: Headers,
    pub body: Option<Vec<u8>>,
    /// Checked addresses. Connecting elsewhere would let a second DNS answer bypass the check.
    pub addresses: Vec<SocketAddr>,
    pub timeout: Duration,
    pub max_response_bytes: usize,
}

#[derive(Debug, Clone, Default)]
pub struct OutboundResponse {
    pub status: u16,
    /// Lower-case names.
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

/// Network access for the proxy. Implementations must not follow redirects, must not use a system
/// proxy, and must connect only to `OutboundRequest::addresses`.
pub trait ProxyTransport: Sync {
    fn resolve(&self, host: &str, port: u16) -> impl Future<Output = Result<Vec<IpAddr>>> + Send;
    fn send(
        &self,
        request: OutboundRequest,
    ) -> impl Future<Output = Result<OutboundResponse>> + Send;
}

/// Host an ELN request goes to, for a check against the calling app's signed network allowlist.
pub fn eln_request_host(state: &ProxyState, request: &ElnApiRequest) -> Result<String> {
    let base = approved_base(state, request)?;
    domain(&validate_eln_url(
        request.provider,
        &request.url,
        base.as_ref(),
    )?)
}

fn approved_base(state: &ProxyState, request: &ElnApiRequest) -> Result<Option<Url>> {
    (request.provider == ElnProvider::ElabFtw)
        .then(|| state.approved_elabftw_base(request.approved_base_url.as_deref()))
        .transpose()
}

pub async fn execute_eln_request<T: ProxyTransport>(
    state: &ProxyState,
    transport: &T,
    request: &ElnApiRequest,
) -> Result<ProxyApiResponse> {
    state.check_online()?;
    let base = approved_base(state, request)?;
    let first = OutboundRequest {
        method: validate_http_method(&request.method)?,
        url: validate_eln_url(request.provider, &request.url, base.as_ref())?,
        headers: validate_headers(&request.headers)?,
        body: decode_request_body(request.body.as_deref(), request.body_base64.as_deref())?,
        addresses: Vec::new(),
        timeout: ELN_TIMEOUT,
        max_response_bytes: MAX_PROXY_RESPONSE_BYTES,
    };
    follow(
        transport,
        first,
        Route::Eln {
            state,
            provider: request.provider,
            base,
        },
    )
    .await
}

pub async fn execute_ollama_request<T: ProxyTransport>(
    state: &ProxyState,
    transport: &T,
    request: &OllamaApiRequest,
) -> Result<ProxyApiResponse> {
    let first = OutboundRequest {
        method: validate_http_method(&request.method)?,
        url: validate_ollama_url(&request.url)?,
        headers: validate_headers(&request.headers)?,
        body: decode_request_body(request.body.as_deref(), request.body_base64.as_deref())?,
        addresses: Vec::new(),
        timeout: OLLAMA_TIMEOUT,
        max_response_bytes: MAX_PROXY_RESPONSE_BYTES,
    };
    follow(transport, first, Route::Ollama { state }).await
}

enum Route<'a> {
    Eln {
        state: &'a ProxyState,
        provider: ElnProvider,
        base: Option<Url>,
    },
    Ollama {
        state: &'a ProxyState,
    },
}

impl Route<'_> {
    /// Runs before every hop, because the policy can change while a request is under way.
    fn check_policy(&self, request: &OutboundRequest) -> Result<()> {
        match self {
            Route::Eln { state, .. } => state.check_online(),
            Route::Ollama { state } if state.is_strict_offline() => {
                validate_offline_ollama_policy(&request.method, &request.url)?;
                let body = request.body.as_deref().unwrap_or_default();
                validate_offline_ollama_body(&request.method, &request.url, body)
            }
            Route::Ollama { .. } => Ok(()),
        }
    }

    async fn addresses<T: ProxyTransport>(
        &self,
        transport: &T,
        url: &Url,
    ) -> Result<Vec<SocketAddr>> {
        match self {
            Route::Eln { .. } => {
                let found = transport.resolve(&domain(url)?, 443).await?;
                check_resolved(&found)?;
                Ok(found
                    .into_iter()
                    .map(|ip| SocketAddr::new(ip, 443))
                    .collect())
            }
            Route::Ollama { .. } => Ok(vec![SocketAddr::new(
                Ipv4Addr::LOCALHOST.into(),
                ALLOWED_OLLAMA_PORT,
            )]),
        }
    }

    fn redirect(&self, current: &Url, next: Url) -> Result<Url> {
        match self {
            Route::Eln { provider, base, .. } => {
                validate_eln_redirect(*provider, current, &next, base.as_ref())?;
                Ok(next)
            }
            Route::Ollama { .. } => validate_ollama_url(next.as_str()),
        }
    }
}

async fn follow<T: ProxyTransport>(
    transport: &T,
    mut request: OutboundRequest,
    route: Route<'_>,
) -> Result<ProxyApiResponse> {
    for _ in 0..=MAX_PROXY_REDIRECTS {
        route.check_policy(&request)?;
        request.addresses = route.addresses(transport, &request.url).await?;
        // The lookup took time; do not send if the vault went offline meanwhile.
        route.check_policy(&request)?;
        let response = transport.send(request.clone()).await?;

        let location = response.headers.get("location");
        let Some(location) = location.filter(|_| (300..400).contains(&response.status)) else {
            return into_api_response(response);
        };
        let next = request
            .url
            .join(location)
            .map_err(|_| OsiError::invalid("Invalid redirect location"))?;
        let next = route.redirect(&request.url, next)?;
        if matches!(response.status, 301..=303)
            && !matches!(request.method.as_str(), "GET" | "HEAD")
        {
            request.method = "GET".into();
            request.body = None;
            request.headers.retain(|(name, _)| name != "content-type");
        }
        strip_credentials_on_origin_change(&request.url, &next, &mut request.headers);
        request.url = next;
    }
    Err(blocked("Too many redirects"))
}

fn into_api_response(response: OutboundResponse) -> Result<ProxyApiResponse> {
    if response.body.len() > MAX_PROXY_RESPONSE_BYTES {
        return Err(response_too_large());
    }
    let is_text = response
        .headers
        .get("content-type")
        .is_some_and(|ct| is_text_content_type(ct));
    let utf8 = std::str::from_utf8(&response.body);
    let bytes_base64 = (!is_text || utf8.is_err()).then(|| STANDARD.encode(&response.body));
    let text = match utf8 {
        Ok(text) => text.to_owned(),
        Err(_) => String::from_utf8_lossy(&response.body).into_owned(),
    };
    let mut headers = response.headers;
    // A session cookie belongs to the proxy, not to the page that asked.
    headers.remove("set-cookie");
    Ok(ProxyApiResponse {
        status: response.status,
        ok: (200..300).contains(&response.status),
        text,
        headers,
        bytes_base64,
    })
}

fn response_too_large() -> OsiError {
    OsiError::new(ErrorCode::SubprocessError, "Response is larger than 64 MiB")
}

fn is_text_content_type(content_type: &str) -> bool {
    let mime = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    mime.starts_with("text/")
        || mime.ends_with("+json")
        || mime.ends_with("+xml")
        || matches!(
            mime.as_str(),
            "application/json"
                | "application/javascript"
                | "application/xml"
                | "application/x-www-form-urlencoded"
        )
}

/// rustls-only HTTP transport.
#[cfg(feature = "http")]
#[derive(Debug, Clone, Copy, Default)]
pub struct ReqwestTransport;

#[cfg(feature = "http")]
fn network_error(e: reqwest::Error) -> OsiError {
    if e.is_timeout() {
        OsiError::new(ErrorCode::JobTimeout, "Proxy request timed out")
    } else {
        OsiError::new(ErrorCode::SubprocessError, "Proxy request failed")
    }
}

#[cfg(feature = "http")]
impl ProxyTransport for ReqwestTransport {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<IpAddr>> {
        let lookup = tokio::time::timeout(ELN_TIMEOUT, tokio::net::lookup_host((host, port)));
        let found = lookup
            .await
            .map_err(|_| OsiError::new(ErrorCode::JobTimeout, "DNS lookup timed out"))?
            .map_err(|_| OsiError::new(ErrorCode::NotFound, "DNS lookup failed"))?;
        Ok(found.map(|a| a.ip()).collect())
    }

    async fn send(&self, request: OutboundRequest) -> Result<OutboundResponse> {
        // One client per hop: the address override is a property of the client.
        let mut client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(request.timeout);
        if let Some(Host::Domain(host)) = request.url.host() {
            client = client.resolve_to_addrs(host, &request.addresses);
        }
        let client = client.build().map_err(network_error)?;
        let method = reqwest::Method::from_bytes(request.method.as_bytes())
            .map_err(|_| OsiError::invalid("Unsupported HTTP method"))?;
        let mut outgoing = client.request(method, request.url);
        for (name, value) in &request.headers {
            outgoing = outgoing.header(name, value);
        }
        if let Some(body) = request.body {
            outgoing = outgoing.body(body);
        }
        let mut response = outgoing.send().await.map_err(network_error)?;

        let cap = request.max_response_bytes;
        if response.content_length().is_some_and(|n| n > cap as u64) {
            return Err(response_too_large());
        }
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .filter_map(|(k, v)| Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned())))
            .collect();
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(network_error)? {
            if body.len() + chunk.len() > cap {
                return Err(response_too_large());
            }
            body.extend_from_slice(&chunk);
        }
        Ok(OutboundResponse {
            status,
            headers,
            body,
        })
    }
}

#[cfg(test)]
mod tests;
