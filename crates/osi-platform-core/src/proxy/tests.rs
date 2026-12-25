use super::*;
use std::collections::VecDeque;

type Reply = (u16, Vec<(&'static str, String)>, Vec<u8>);

/// Records every hop and answers from a script. `go_offline_at` switches the policy during that
/// lookup, as a person does who turns strict offline on while a request is running.
struct Mock<'a> {
    addresses: Vec<IpAddr>,
    replies: Mutex<VecDeque<Reply>>,
    sent: Mutex<Vec<OutboundRequest>>,
    lookups: Mutex<Vec<String>>,
    go_offline_at: Option<(usize, &'a ProxyState)>,
}

impl Mock<'_> {
    fn new(replies: Vec<Reply>) -> Self {
        Self {
            addresses: vec!["104.18.0.1".parse().unwrap()],
            replies: Mutex::new(replies.into()),
            sent: Mutex::default(),
            lookups: Mutex::default(),
            go_offline_at: None,
        }
    }
    fn sent(&self) -> Vec<OutboundRequest> {
        self.sent.lock().unwrap().clone()
    }
    fn lookups(&self) -> usize {
        self.lookups.lock().unwrap().len()
    }
}

impl ProxyTransport for Mock<'_> {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<IpAddr>> {
        assert_eq!(port, 443);
        let mut lookups = self.lookups.lock().unwrap();
        lookups.push(host.to_owned());
        if let Some((at, state)) = self.go_offline_at {
            if lookups.len() == at {
                state.apply_policy(&PrivacyShield::new(PrivacyTier::StrictOffline));
            }
        }
        Ok(self.addresses.clone())
    }
    async fn send(&self, request: OutboundRequest) -> Result<OutboundResponse> {
        self.sent.lock().unwrap().push(request);
        let (status, headers, body) = self.replies.lock().unwrap().pop_front().expect("reply");
        Ok(OutboundResponse {
            status,
            headers: headers
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v))
                .collect(),
            body,
        })
    }
}

fn run<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

fn online() -> ProxyState {
    let state = ProxyState::new();
    state.apply_policy(&PrivacyShield::new(PrivacyTier::SummaryOnly));
    state
}

fn eln(provider: ElnProvider, method: &str, url: &str) -> ElnApiRequest {
    ElnApiRequest {
        provider,
        url: url.into(),
        method: method.into(),
        headers: BTreeMap::new(),
        body: None,
        body_base64: None,
        approved_base_url: None,
    }
}

fn notion(method: &str) -> ElnApiRequest {
    eln(
        ElnProvider::Notion,
        method,
        "https://api.notion.com/v1/pages",
    )
}

fn ollama(method: &str, path: &str) -> OllamaApiRequest {
    OllamaApiRequest {
        url: format!("http://localhost:11434{path}"),
        method: method.into(),
        headers: BTreeMap::new(),
        body: None,
        body_base64: None,
    }
}

fn ollama_body(path: &str, body: &str) -> OllamaApiRequest {
    OllamaApiRequest {
        body: Some(body.into()),
        ..ollama("POST", path)
    }
}

fn json_reply(status: u16, body: &str) -> Reply {
    (
        status,
        vec![("content-type", "application/json".into())],
        body.into(),
    )
}

fn redirect(status: u16, to: &str) -> Reply {
    (status, vec![("location", to.into())], Vec::new())
}

#[test]
fn a_new_proxy_is_strictly_offline_and_touches_no_network() {
    let state = ProxyState::default();
    assert!(state.is_strict_offline());
    let mock = Mock::new(vec![]);
    for provider in [
        ElnProvider::Notion,
        ElnProvider::Benchling,
        ElnProvider::ElabFtw,
    ] {
        let request = eln(provider, "GET", "https://api.notion.com/v1/pages");
        let err = run(execute_eln_request(&state, &mock, &request)).unwrap_err();
        assert_eq!(err.code, ErrorCode::StrictOfflineBlocked);
    }
    assert_eq!((mock.lookups(), mock.sent().len()), (0, 0));

    let missing_policy = PrivacyShield::from_policy(std::path::Path::new("/nonexistent/p.yaml"));
    state.apply_policy(&PrivacyShield::new(PrivacyTier::OpenLocalDefault));
    assert!(!state.is_strict_offline());
    state.apply_policy(&missing_policy);
    assert!(state.is_strict_offline());
}

#[test]
fn private_loopback_and_embedded_addresses_are_blocked() {
    for ip in [
        "127.0.0.1",
        "127.9.9.9",
        "0.0.0.0",
        "0.1.2.3",
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "100.127.255.255",
        "192.0.0.1",
        "192.0.2.1",
        "192.88.99.1",
        "198.18.0.1",
        "198.19.255.255",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "fe80::1",
        "febf::1",
        "fec0::1",
        "fc00::1",
        "fdff::1",
        "ff02::1",
        "2001:db8::1",
        "2001:0:4136:e378:8000:63bf:3fff:fdd2",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:0:127.0.0.1",
        "::ffff:0:10.0.0.1",
        "::ffff:0:169.254.169.254",
        "100::1",
        "2001:2::1",
        "2001:10::1",
        "2001:20::1",
        "::127.0.0.1",
        "::10.0.0.1",
        "64:ff9b::127.0.0.1",
        "64:ff9b::a00:1",
        "64:ff9b:1::1",
        "2002:7f00:1::",
        "2002:c0a8:101::1",
    ] {
        assert!(
            is_disallowed_ip(ip.parse().unwrap()),
            "{ip} must be blocked"
        );
    }
    for ip in [
        "1.1.1.1",
        "104.18.0.1",
        "172.15.0.1",
        "172.32.0.1",
        "100.63.255.255",
        "100.128.0.1",
        "198.17.0.1",
        "192.0.1.1",
        "2606:4700::1111",
        "::ffff:1.1.1.1",
        "64:ff9b::101:101",
        "2002:101:101::1",
    ] {
        assert!(
            !is_disallowed_ip(ip.parse().unwrap()),
            "{ip} must be allowed"
        );
    }
}

#[test]
fn one_private_dns_answer_blocks_the_request() {
    let state = online();
    for bad in [
        "127.0.0.1",
        "10.0.0.8",
        "169.254.169.254",
        "::1",
        "::ffff:192.168.0.1",
    ] {
        let mut mock = Mock::new(vec![]);
        mock.addresses.push(bad.parse().unwrap());
        let err = run(execute_eln_request(&state, &mock, &notion("GET"))).unwrap_err();
        assert_eq!(err.code, ErrorCode::PrivacyDenied, "{bad}");
        assert!(mock.sent().is_empty());
    }
    let mut empty = Mock::new(vec![]);
    empty.addresses.clear();
    let err = run(execute_eln_request(&state, &empty, &notion("GET"))).unwrap_err();
    assert_eq!(err.code, ErrorCode::NotFound);
}

#[test]
fn eln_urls_must_match_their_provider_over_https_443() {
    validate_notion_url("https://api.notion.com/v1/pages?x=1").unwrap();
    validate_notion_url("https://API.notion.com:443/v1").unwrap();
    for bad in [
        "",
        "http://api.notion.com/v1",
        "https://api.notion.com:8443/v1",
        "https://user:pw@api.notion.com/v1",
        "https://api.notion.com@evil.org/v1",
        "https://api.notion.com.evil.org/v1",
        "https://api.notion.com./v1",
        "https://notion.com/v1",
        "https://127.0.0.1/v1",
        "https://[::1]/v1",
        "https://api.notion.com\\@evil.org/",
        "https://api.notion.com/v1\r\nHost: evil",
        "ftp://api.notion.com/",
        "file:///etc/passwd",
    ] {
        assert!(validate_notion_url(bad).is_err(), "{bad:?}");
    }

    validate_benchling_url("https://my-lab2.benchling.com/api/v2/entries").unwrap();
    for bad in [
        "https://benchling.com/api",
        "https://.benchling.com/api",
        "https://a.b.benchling.com/api",
        "https://api.benchling.com/x",
        "https://www.benchling.com/x",
        "https://localhost.benchling.com/x",
        "https://127-0-0-1.benchling.com/x",
        "https://-lab.benchling.com/x",
        "https://lab.benchling.com.evil.org/x",
        "https://lab.benchling.com./x",
        "http://lab.benchling.com/x",
        "https://10.0.0.1/x",
    ] {
        assert!(validate_benchling_url(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn elabftw_stays_on_the_approved_server_and_path() {
    for bad in [
        "http://eln.uni.edu",
        "https://localhost",
        "https://eln.localhost",
        "https://eln.local",
        "https://eln.internal",
        "https://eln.lan",
        "https://eln.corp",
        "https://router.home.arpa",
        "https://eln",
        "https://192.168.0.5",
        "https://[fd00::1]",
        "https://0x7f.0.0.1",
        "https://eln.uni.edu:444",
        "https://eln.uni.edu/?next=x",
        "https://eln.uni.edu/#x",
        "https://eln.uni.edu/%2e%2e/admin",
        "https://eln.uni.edu./",
    ] {
        assert!(validate_elabftw_base_url(bad).is_err(), "{bad:?}");
    }

    let base = validate_elabftw_base_url("https://eln.uni.edu/lab/").unwrap();
    validate_elabftw_url("https://eln.uni.edu/lab/api/v2/experiments", &base).unwrap();
    validate_elabftw_url("https://eln.uni.edu/lab", &base).unwrap();
    for bad in [
        "https://eln.uni.edu/laboratory/api",
        "https://eln.uni.edu/other",
        "https://eln.uni.edu/lab/../other",
        "https://eln.uni.edu/lab/%2e%2e/other",
        "https://eln.uni.edu/lab/..%2fother",
        "https://eln2.uni.edu/lab/api",
        "http://eln.uni.edu/lab/api",
    ] {
        assert!(validate_elabftw_url(bad, &base).is_err(), "{bad:?}");
    }

    // Without a host-pinned base nothing is sent — even if the request supplies approvedBaseUrl.
    let state = online();
    let mut request = eln(ElnProvider::ElabFtw, "GET", "https://evil.org/api");
    let mock = Mock::new(vec![json_reply(200, "{}")]);
    let err = run(execute_eln_request(&state, &mock, &request)).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    request.approved_base_url = Some("https://evil.org".into());
    let err = run(execute_eln_request(&state, &mock, &request)).unwrap_err();
    assert_eq!(err.code, ErrorCode::PrivacyDenied);
    assert_eq!(mock.lookups(), 0);
    state.pin_elabftw_base("https://eln.uni.edu/lab").unwrap();
    let err = run(execute_eln_request(&state, &mock, &request)).unwrap_err();
    assert_eq!(err.code, ErrorCode::PrivacyDenied);
    assert_eq!(mock.lookups(), 0);
    request.approved_base_url = None;
    request.url = "https://eln.uni.edu/lab/api".into();
    assert_eq!(eln_request_host(&state, &request).unwrap(), "eln.uni.edu");
    assert!(
        run(execute_eln_request(&state, &mock, &request))
            .unwrap()
            .ok
    );
}

#[test]
fn only_same_origin_https_redirects_are_followed() {
    let state = online();
    let mut request = notion("POST");
    request.body = Some("{}".into());
    request.headers = [
        ("Authorization".to_owned(), "Bearer t".to_owned()),
        ("Content-Type".to_owned(), "application/json".to_owned()),
    ]
    .into();

    let mock = Mock::new(vec![
        redirect(303, "/v1/done"),
        json_reply(200, r#"{"ok":1}"#),
    ]);
    let response = run(execute_eln_request(&state, &mock, &request)).unwrap();
    assert_eq!(
        (response.status, response.text.as_str()),
        (200, r#"{"ok":1}"#)
    );
    let sent = mock.sent();
    assert_eq!(sent[1].url.as_str(), "https://api.notion.com/v1/done");
    assert_eq!((sent[1].method.as_str(), &sent[1].body), ("GET", &None));
    assert_eq!(
        sent[1].headers,
        [("authorization".to_owned(), "Bearer t".to_owned())]
    );
    assert_eq!(mock.lookups(), 2, "every hop is resolved and checked again");
    assert_eq!(sent[1].addresses, ["104.18.0.1:443".parse().unwrap()]);

    // 307 repeats the request as it was.
    let mock = Mock::new(vec![redirect(307, "/v1/again"), json_reply(200, "{}")]);
    run(execute_eln_request(&state, &mock, &request)).unwrap();
    assert_eq!(mock.sent()[1].method, "POST");
    assert_eq!(mock.sent()[1].body.as_deref(), Some(b"{}".as_slice()));

    for to in [
        "http://api.notion.com/v1/pages",
        "https://evil.org/",
        "//evil.org/",
        "https://api.notion.com:8443/",
        "https://127.0.0.1/",
        "http://169.254.169.254/latest/meta-data",
        "file:///etc/passwd",
    ] {
        let mock = Mock::new(vec![redirect(302, to)]);
        let err = run(execute_eln_request(&state, &mock, &request)).unwrap_err();
        assert_eq!(err.code, ErrorCode::PrivacyDenied, "{to}");
        assert_eq!(mock.sent().len(), 1, "{to} must not be requested");
    }

    let endless = (0..=MAX_PROXY_REDIRECTS)
        .map(|_| redirect(302, "/v1/loop"))
        .collect();
    let mock = Mock::new(endless);
    assert!(run(execute_eln_request(&state, &mock, &request)).is_err());
    assert_eq!(mock.sent().len(), MAX_PROXY_REDIRECTS + 1);
}

#[test]
fn credentials_never_cross_an_origin() {
    let a = Url::parse("https://a.org/x").unwrap();
    let mut headers: Headers = SENSITIVE_CREDENTIAL_HEADERS
        .iter()
        .chain(&["accept"])
        .map(|h| ((*h).to_owned(), "v".to_owned()))
        .collect();
    let all = headers.len();
    strip_credentials_on_origin_change(&a, &Url::parse("https://a.org/y").unwrap(), &mut headers);
    assert_eq!(headers.len(), all);
    strip_credentials_on_origin_change(&a, &Url::parse("https://b.org/x").unwrap(), &mut headers);
    assert_eq!(headers, [("accept".to_owned(), "v".to_owned())]);
}

#[test]
fn turning_offline_on_stops_a_running_request() {
    for (lookup, sent) in [(1, 0), (2, 1)] {
        let state = online();
        let mut mock = Mock::new(vec![redirect(302, "/v1/next"), json_reply(200, "{}")]);
        mock.go_offline_at = Some((lookup, &state));
        let err = run(execute_eln_request(&state, &mock, &notion("GET"))).unwrap_err();
        assert_eq!(err.code, ErrorCode::StrictOfflineBlocked);
        assert_eq!(mock.sent().len(), sent);
    }
}

#[test]
fn methods_headers_and_bodies_are_checked_before_any_lookup() {
    assert_eq!(validate_http_method(" patch ").unwrap(), "PATCH");
    for bad in ["CONNECT", "TRACE", "OPTIONS", "", "GET /"] {
        assert!(validate_http_method(bad).is_err(), "{bad:?}");
    }
    let one = |k: &str, v: &str| validate_headers(&[(k.to_owned(), v.to_owned())].into());
    assert_eq!(
        one("Notion-Version", "2022-06-28").unwrap()[0].0,
        "notion-version"
    );
    for name in FORBIDDEN_PROXY_HEADERS {
        assert!(one(&name.to_ascii_uppercase(), "x").is_err(), "{name}");
    }
    assert!(one("x-a", "b\r\nHost: evil").is_err());
    assert!(one("x a", "b").is_err());
    assert!(one("", "b").is_err());
    let dup = BTreeMap::from([
        ("Authorization".to_owned(), "Bearer a".to_owned()),
        ("authorization".to_owned(), "Bearer b".to_owned()),
    ]);
    assert_eq!(
        validate_headers(&dup).unwrap_err().code,
        ErrorCode::InvalidArgument
    );

    assert_eq!(decode_request_body(None, None).unwrap(), None);
    assert_eq!(
        decode_request_body(None, Some("aGk=")).unwrap().unwrap(),
        b"hi"
    );
    assert!(decode_request_body(Some("a"), Some("aGk=")).is_err());
    assert!(decode_request_body(None, Some("%%%")).is_err());
    let full = "a".repeat(MAX_PROXY_REQUEST_BYTES);
    decode_request_body(Some(&full), None).unwrap();
    assert!(decode_request_body(Some(&(full + "a")), None).is_err());
    let over = STANDARD.encode(vec![0u8; MAX_PROXY_REQUEST_BYTES + 1]);
    assert!(decode_request_body(None, Some(&over)).is_err());

    let state = online();
    let mock = Mock::new(vec![]);
    let mut request = notion("GET");
    request.headers = [("Host".to_owned(), "evil.org".to_owned())].into();
    assert!(run(execute_eln_request(&state, &mock, &request)).is_err());
    assert_eq!(mock.lookups(), 0);
}

#[test]
fn responses_keep_binary_data_and_lose_cookies() {
    let state = online();
    let mut reply = json_reply(200, "{}");
    reply.1.push(("set-cookie", "session=1".into()));
    let mock = Mock::new(vec![
        reply,
        (
            200,
            vec![("content-type", "image/png".into())],
            vec![0x89, b'P', 0xff],
        ),
        json_reply(404, "{}"),
        (200, vec![], vec![0; MAX_PROXY_RESPONSE_BYTES + 1]),
    ]);
    let get = || run(execute_eln_request(&state, &mock, &notion("GET")));
    let text = get().unwrap();
    assert!(text.bytes_base64.is_none() && !text.headers.contains_key("set-cookie"));
    let png = get().unwrap();
    assert_eq!(
        STANDARD.decode(png.bytes_base64.unwrap()).unwrap(),
        [0x89, b'P', 0xff]
    );
    assert!(!get().unwrap().ok);
    assert_eq!(get().unwrap_err().code, ErrorCode::SubprocessError);
}

#[test]
fn ollama_is_loopback_only_and_offline_means_inference_only() {
    for good in [
        "http://127.0.0.1:11434/api/tags",
        "http://LOCALHOST:11434/api/chat",
    ] {
        let url = validate_ollama_url(good).unwrap();
        assert_eq!(url.host_str(), Some("127.0.0.1"));
    }
    for bad in [
        "https://127.0.0.1:11434/api/tags",
        "http://127.0.0.1/api/tags",
        "http://127.0.0.1:11435/api/tags",
        "http://127.0.0.2:11434/api/tags",
        "http://0.0.0.0:11434/api/tags",
        "http://0x7f.1:11434/api/tags",
        "http://2130706433:11434/api/tags",
        "http://[::1]:11434/api/tags",
        "http://localhost.evil.org:11434/api/tags",
        "http://u@127.0.0.1:11434/api/tags",
        "http://127.0.0.1:11434@evil.org/api/tags",
        "http://127.0.0.1:11434/",
        "http://127.0.0.1:11434/api/",
        "http://127.0.0.1:11434/v1/chat",
        "http://127.0.0.1:11434/api/../admin",
        "http://127.0.0.1:11434/api/%2e%2e/admin",
    ] {
        assert!(validate_ollama_url(bad).is_err(), "{bad:?}");
    }

    let offline = ProxyState::new();
    for path in ALLOWED_OFFLINE_OLLAMA_PATHS {
        let mock = Mock::new(vec![json_reply(200, "{}")]);
        let request = ollama_body(path, r#"{"model":"llama3.2:latest"}"#);
        run(execute_ollama_request(&offline, &mock, &request)).unwrap();
        assert_eq!(mock.lookups(), 0, "loopback needs no DNS");
        assert_eq!(
            mock.sent()[0].addresses,
            ["127.0.0.1:11434".parse().unwrap()]
        );
    }
    for (method, path) in [
        ("POST", "/api/pull"),
        ("POST", "/api/push"),
        ("POST", "/api/create"),
        ("DELETE", "/api/delete"),
        ("PUT", "/api/chat"),
    ] {
        let mock = Mock::new(vec![json_reply(200, "{}")]);
        let err = run(execute_ollama_request(
            &offline,
            &mock,
            &ollama(method, path),
        ))
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::StrictOfflineBlocked, "{method} {path}");
        assert!(mock.sent().is_empty());
    }
    let mock = Mock::new(vec![json_reply(200, "{}")]);
    run(execute_ollama_request(
        &online(),
        &mock,
        &ollama("POST", "/api/pull"),
    ))
    .unwrap();

    for to in [
        "http://evil.org/api/tags",
        "/admin",
        "http://127.0.0.1:80/api/tags",
        "/api/pull",
    ] {
        let mock = Mock::new(vec![redirect(307, to)]);
        assert!(
            run(execute_ollama_request(
                &offline,
                &mock,
                &ollama("GET", "/api/tags")
            ))
            .is_err()
        );
        assert_eq!(mock.sent().len(), 1, "{to}");
    }
}

#[test]
fn offline_ollama_runs_only_models_that_stay_on_this_computer() {
    let offline = ProxyState::new();
    let refused = |request: &OllamaApiRequest| {
        let mock = Mock::new(vec![]);
        let err = run(execute_ollama_request(&offline, &mock, request)).unwrap_err();
        assert_eq!(err.code, ErrorCode::StrictOfflineBlocked, "{request:?}");
        assert_eq!((mock.lookups(), mock.sent().len()), (0, 0), "{request:?}");
    };
    for (path, body) in [
        ("/api/chat", r#"{"model":"gemma4:cloud","messages":[]}"#),
        (
            "/api/chat",
            r#"{"model":" GPT-OSS:120B-Cloud ","messages":[]}"#,
        ),
        ("/api/chat", r#"{"model":"gemma4: cloud","messages":[]}"#),
        (
            "/api/chat",
            r#"{"model":"gemma4:cloud-120b","messages":[]}"#,
        ),
        (
            "/api/chat",
            r#"{"Model":"gemma4:cloud","model":"llama3.2"}"#,
        ),
        ("/api/chat", r#"{"model":"gemma4:cloud","model":null}"#),
        ("/api/show", r#"{"name":"gemma4:cloud"}"#),
        ("/api/generate", r#"{"model":"ollama.com/library/llama3"}"#),
        ("/api/generate", r#"{"model":"hf.co/org/llama3"}"#),
        (
            "/api/embed",
            r#"{"model":"registry.ollama.ai/library/x:latest"}"#,
        ),
        ("/api/embeddings", r#"{"model":"https://ollama.com/x"}"#),
        // Not a JSON object.
        ("/api/generate", "model=llama3"),
        ("/api/generate", r#"[{"model":"llama3.2"}]"#),
        (
            "/api/generate",
            r#"{"model":"llama3.2"} {"model":"gemma4:cloud"}"#,
        ),
        ("/api/generate", ""),
        ("/api/tags", "junk"),
    ] {
        refused(&ollama_body(path, body));
    }
    refused(&ollama("POST", "/api/chat"));
    refused(&OllamaApiRequest {
        body_base64: Some(STANDARD.encode(b"{\"model\":\"llama3\xff\"}")),
        ..ollama("POST", "/api/generate")
    });

    for (path, body) in [
        (
            "/api/chat",
            r#"{"model":"llama3.2:latest","messages":[{"content":"x:cloud"}]}"#,
        ),
        ("/api/generate", r#"{"model":"my-lab/llama3.2:8b-q4_K_M"}"#),
        ("/api/show", r#"{"name":"cloudy:7b"}"#),
    ] {
        let mock = Mock::new(vec![json_reply(200, "{}")]);
        run(execute_ollama_request(
            &offline,
            &mock,
            &ollama_body(path, body),
        ))
        .unwrap();
        let sent = mock.sent();
        assert_eq!(sent[0].addresses, ["127.0.0.1:11434".parse().unwrap()]);
        assert_eq!(sent[0].body.as_deref(), Some(body.as_bytes()));
    }
    // A cloud model is a choice the user may make when the vault is not offline.
    let mock = Mock::new(vec![json_reply(200, "{}")]);
    let cloud = ollama_body("/api/chat", r#"{"model":"gemma4:cloud"}"#);
    run(execute_ollama_request(&online(), &mock, &cloud)).unwrap();
    assert_eq!(mock.sent().len(), 1);

    // The OpenAI-style paths are not reachable through the proxy; the rule covers them anyway.
    let v1 = Url::parse("http://127.0.0.1:11434/v1/chat/completions").unwrap();
    assert!(validate_offline_ollama_body("POST", &v1, br#"{"model":"x:cloud"}"#).is_err());
    assert!(validate_offline_ollama_body("POST", &v1, b"").is_err());
}

#[test]
fn errors_do_not_repeat_the_url() {
    let state = online();
    let mock = Mock::new(vec![]);
    let request = eln(ElnProvider::Notion, "GET", "https://evil.org/?token=SECRET");
    let err = run(execute_eln_request(&state, &mock, &request)).unwrap_err();
    let text = serde_json::to_string(&err).unwrap();
    assert!(!text.contains("SECRET") && !text.contains("evil.org"));
}

/// The real transport against a real local socket.
#[cfg(feature = "http")]
mod transport {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Serve `reply` once and return the request head.
    async fn exchange(
        host: &str,
        reply: Vec<u8>,
        cap: usize,
    ) -> (String, Result<OutboundResponse>) {
        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = server.local_addr().unwrap();
        let request = OutboundRequest {
            method: "POST".into(),
            url: Url::parse(&format!("http://{host}:{}/x", address.port())).unwrap(),
            headers: vec![("x-test".into(), "1".into())],
            body: Some(b"payload".to_vec()),
            addresses: vec![address],
            timeout: Duration::from_millis(1500),
            max_response_bytes: cap,
        };
        let serve = async {
            let (mut socket, _) = server.accept().await.unwrap();
            let mut seen = Vec::new();
            while !seen.ends_with(b"payload") {
                let mut buf = [0; 1024];
                let n = socket.read(&mut buf).await.unwrap();
                assert!(n > 0, "request ended early");
                seen.extend_from_slice(&buf[..n]);
            }
            if reply.is_empty() {
                tokio::time::sleep(Duration::from_secs(3)).await;
            } else {
                let _ = socket.write_all(&reply).await;
            }
            String::from_utf8(seen).unwrap()
        };
        tokio::join!(serve, ReqwestTransport.send(request))
    }

    #[test]
    fn connects_to_the_checked_address_and_does_not_follow_redirects() {
        // The name does not exist, so success proves that no second lookup happened.
        let reply =
            b"HTTP/1.1 302 Found\r\nlocation: http://127.0.0.1:1/\r\ncontent-length: 2\r\n\r\nhi";
        let (seen, response) = run(exchange("pinned.invalid", reply.to_vec(), 100));
        let response = response.unwrap();
        assert_eq!(
            (response.status, response.body.as_slice()),
            (302, b"hi".as_slice())
        );
        assert_eq!(response.headers["location"], "http://127.0.0.1:1/");
        assert!(seen.starts_with("POST /x HTTP/1.1\r\n") && seen.contains("x-test: 1"));
    }

    #[test]
    fn stops_at_the_byte_cap_and_the_deadline() {
        let announced = b"HTTP/1.1 200 OK\r\ncontent-length: 11\r\n\r\n01234567890".to_vec();
        let (_, response) = run(exchange("127.0.0.1", announced, 10));
        assert_eq!(response.unwrap_err().code, ErrorCode::SubprocessError);
        let chunked =
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\nb\r\n01234567890\r\n0\r\n\r\n";
        let (_, response) = run(exchange("127.0.0.1", chunked.to_vec(), 10));
        assert_eq!(response.unwrap_err().code, ErrorCode::SubprocessError);
        let (_, response) = run(exchange("127.0.0.1", Vec::new(), 10));
        assert_eq!(response.unwrap_err().code, ErrorCode::JobTimeout);
    }

    #[test]
    fn futures_can_run_on_the_tauri_runtime() {
        fn assert_send<T: Send>(_: T) {}
        let state = ProxyState::new();
        let request = notion("GET");
        assert_send(execute_eln_request(&state, &ReqwestTransport, &request));
    }
}
