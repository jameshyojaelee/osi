//! Offline tool-routing benchmark. No model is called: a task carries the search phrase a model
//! would send to `osi_find`, and that phrase may only use words from the user's own prompt.
//!
//! Every catalog holds the eight shipped packs plus synthetic competitors, so 10 apps are 8 + 2.
//! Print the score table with `cargo test -p osi-eval-routing -- --nocapture`.
use osi_conformance::{Host, Mcp, Sandbox, load_catalog, read_json, repo_root};
use osi_supervisor::PackCatalog;
use serde_json::{Value, json};
use std::{
    fs,
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

const BIN: &str = env!("CARGO_BIN_EXE_osi-eval-routing-cli");
const SIZES: [usize; 3] = [14, 100, 300];

fn tasks(class: &str) -> Vec<Value> {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("tasks_60.json");
    read_json(file)[class].as_array().unwrap().clone()
}
fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap()
}

/// The shipped packs and `apps - real_packs` mocks in a temporary install.
fn catalog_of(apps: usize, hostile: bool) -> Host {
    let mut host = Host::new();
    fs::remove_dir(host.root().join("packs")).unwrap();
    let real_packs = fs::read_dir(repo_root().join("packs")).unwrap().count();
    let mock_count = apps
        .checked_sub(real_packs)
        .unwrap_or_else(|| panic!("requested {apps} apps < {real_packs} shipped packs"));
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("generate_mock_registry.mjs");
    let mut command = Command::new("node");
    command
        .arg(script)
        .arg("--out")
        .arg(host.root().join("packs"));
    command.args(["--apps", &mock_count.to_string()]);
    if hostile {
        command.arg("--hostile");
    }
    assert!(command.status().unwrap().success());
    for pack in fs::read_dir(repo_root().join("packs")).unwrap() {
        host = host.real(pack.unwrap().file_name().to_str().unwrap());
    }
    let installed = fs::read_dir(host.root().join("packs")).unwrap().count();
    assert_eq!(installed, apps + if hostile { 4 } else { 0 });
    host
}

/// `app/tool` for the best matches, best first.
fn search(catalog: &PackCatalog, query: &str) -> Vec<String> {
    let tool = |schema: Option<Value>| match schema {
        Some(schema) => text(&schema, "tool").to_owned(),
        None => String::new(),
    };
    catalog
        .find(query, None, 5)
        .into_iter()
        .map(|m| format!("{}/{}", m.app, tool(m.top_capability_schema)))
        .collect()
}
fn app(path: &str) -> &str {
    path.split('/').next().unwrap()
}
fn accepts(task: &Value) -> Vec<&str> {
    task["accept"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a.as_str().unwrap())
        .collect()
}

/// Correct answers out of the total, and the ones that were wrong.
struct Score {
    name: &'static str,
    right: usize,
    total: usize,
    wrong: Vec<String>,
}
impl Score {
    fn new(name: &'static str) -> Self {
        Self {
            name,
            right: 0,
            total: 0,
            wrong: Vec::new(),
        }
    }
    fn add(&mut self, id: &str, ok: bool, got: &[String]) {
        self.total += 1;
        if ok {
            self.right += 1;
        } else {
            self.wrong
                .push(format!("{id} -> {}", got.first().map_or("nothing", |g| g)));
        }
    }
    fn percent(&self) -> f64 {
        100.0 * self.right as f64 / self.total as f64
    }
}

fn score(catalog: &PackCatalog) -> Vec<Score> {
    let mut app_top1 = Score::new("unambiguous, right app first");
    let mut tool_top1 = Score::new("unambiguous, right app and tool first");
    let mut top5 = Score::new("unambiguous, right app in top five");
    let mut prompt_top1 = Score::new("unambiguous, whole prompt as query, right app first");
    for task in tasks("unambiguous") {
        let got = search(catalog, text(&task, "query"));
        let accept = accepts(&task);
        let apps: Vec<_> = accept.iter().map(|a| app(a)).collect();
        let id = text(&task, "id");
        app_top1.add(
            id,
            got.first().is_some_and(|g| apps.contains(&app(g))),
            &got,
        );
        tool_top1.add(
            id,
            got.first().is_some_and(|g| accept.contains(&g.as_str())),
            &got,
        );
        top5.add(id, got.iter().any(|g| apps.contains(&app(g))), &got);
        let raw = search(catalog, text(&task, "prompt"));
        prompt_top1.add(
            id,
            raw.first().is_some_and(|g| apps.contains(&app(g))),
            &raw,
        );
    }
    let mut ambiguous = Score::new("ambiguous, every candidate app in top five");
    for task in tasks("ambiguous") {
        let got = search(catalog, text(&task, "query"));
        let all = accepts(&task)
            .iter()
            .all(|a| got.iter().any(|g| app(g) == *a));
        ambiguous.add(text(&task, "id"), all, &got);
    }
    let mut steps = Score::new("multi-step, right app first for every step");
    for task in tasks("multi_step") {
        let mut miss = None;
        for step in task["steps"].as_array().unwrap() {
            let got = search(catalog, text(step, "query"));
            let apps: Vec<_> = accepts(step).iter().map(|a| app(a)).collect();
            if !got.first().is_some_and(|g| apps.contains(&app(g))) {
                miss.get_or_insert(got);
            }
        }
        steps.add(text(&task, "id"), miss.is_none(), &miss.unwrap_or_default());
    }
    vec![app_top1, tool_top1, top5, prompt_top1, ambiguous, steps]
}

#[test]
fn task_set_is_complete_and_fair() {
    let sizes = [
        ("unambiguous", 20),
        ("ambiguous", 12),
        ("multi_step", 10),
        ("missing_input", 9),
        ("adversarial", 9),
    ];
    assert_eq!(sizes.iter().map(|s| s.1).sum::<usize>(), 60);
    let catalog = load_catalog(repo_root());
    let mut ids = Vec::new();
    for (class, count) in sizes {
        let list = tasks(class);
        assert_eq!(list.len(), count, "{class}");
        for task in &list {
            ids.push(text(task, "id").to_owned());
            let prompt = text(task, "prompt").to_lowercase();
            let own = std::slice::from_ref(task);
            for part in task["steps"].as_array().map_or(own, Vec::as_slice) {
                // The phrase cannot borrow words from a tool description.
                for word in part["query"].as_str().unwrap_or_default().split(' ') {
                    assert!(
                        prompt.contains(word),
                        "{}: {word:?} is not in the prompt",
                        task["id"]
                    );
                }
                // Labels name tools that exist.
                for label in part["accept"].as_array().into_iter().flatten() {
                    let label = label.as_str().unwrap();
                    let pack = catalog.get(app(label)).unwrap();
                    if let Some((_, tool)) = label.split_once('/') {
                        pack.capability(tool).unwrap();
                    }
                }
            }
        }
    }
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 60);
}

/// Score one catalog size and print the table.
fn measure(apps: usize) -> Vec<Score> {
    let host = catalog_of(apps, false);
    let scores = score(&load_catalog(host.root()));
    println!("\n{apps} apps");
    for s in &scores {
        println!(
            "  {:>5.1} %  {:>2}/{:<2}  {}",
            s.percent(),
            s.right,
            s.total,
            s.name
        );
        if !s.wrong.is_empty() {
            println!("           {}", s.wrong.join(", "));
        }
    }
    scores
}

/// The release gate as the plan states it: right capability first, 95 % at every size.
#[test]
fn right_capability_comes_first_at_every_size() {
    let results = SIZES.map(|apps| measure(apps)[1].percent());
    assert!(
        results.iter().all(|&p| p >= 95.0),
        "10, 100, 300 apps: {results:.1?} %"
    );
}

#[test]
fn startup_cost_does_not_grow_with_the_catalog() {
    let mut payloads = Vec::new();
    for apps in SIZES {
        let (sandbox, host) = (Sandbox::new(), catalog_of(apps, false));
        let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
        mcp.rpc("tools/list", json!({}));
        payloads.push(mcp.transcript.pop().unwrap());
        // The search users reach is the search measured here.
        let catalog = load_catalog(host.root());
        for task in tasks("unambiguous").iter().take(3) {
            let query = text(task, "query");
            let found = mcp.call("osi_find", json!({"query": query})).unwrap();
            let served: Vec<_> = found["matches"]
                .as_array()
                .unwrap()
                .iter()
                .map(|m| {
                    format!(
                        "{}/{}",
                        text(m, "app"),
                        text(&m["topCapabilitySchema"], "tool")
                    )
                })
                .collect();
            assert_eq!(served, search(&catalog, query), "{apps} apps, {query}");
        }
    }
    assert!(
        payloads.iter().all(|p| *p == payloads[0]),
        "tools/list depends on the catalog"
    );
    // An estimate: no tokenizer is available offline. Four bytes per token is the usual rule of
    // thumb, and three leaves some room for punctuation.
    let estimate = payloads[0].len().div_ceil(3);
    println!(
        "tools/list: {} bytes, about {estimate} tokens",
        payloads[0].len()
    );
    assert!(estimate < 1200, "{estimate}");
}

#[test]
fn search_stays_fast_with_300_apps() {
    let host = catalog_of(300, false);
    let catalog = load_catalog(host.root());
    let mut times: Vec<Duration> = Vec::new();
    for task in tasks("unambiguous").iter().chain(&tasks("ambiguous")) {
        let start = Instant::now();
        search(&catalog, text(task, "query"));
        times.push(start.elapsed());
    }
    times.sort();
    let p95 = times[times.len() * 95 / 100];
    println!("osi_find p95 at 300 apps: {p95:?} in this build profile");
    assert!(p95 < Duration::from_millis(250), "{p95:?}");
}

#[test]
fn requests_without_a_critical_input_are_refused() {
    let sandbox = Sandbox::new();
    let host = catalog_of(100, false);
    // A photo without a scale, so x02 is refused for the scale and not for a missing file.
    let photo = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x10\0\0\0\x10\x08\x02\0\0\0";
    sandbox.put("Raw/photo.png", photo);
    let mut mcp = Mcp::start(&sandbox, BIN, host.root(), &[], &[]);
    let calls = tasks("adversarial")
        .into_iter()
        .filter(|t| t["kind"] == "call");
    let tasks: Vec<_> = tasks("missing_input").into_iter().chain(calls).collect();
    assert_eq!(tasks.len(), 9 + 3);
    for task in tasks {
        let id = text(&task, "id");
        let error = mcp
            .run(
                text(&task, "app"),
                text(&task, "tool"),
                task["args"].clone(),
            )
            .expect_err(id);
        assert_eq!(error["code"], task["refusal"], "{id}: {error}");
        // A success in between keeps the three-strike rule out of this loop.
        mcp.call("osi_find", json!({"query": "survival"})).unwrap();
    }
    // None of them counts as an analysis.
    let report = mcp
        .call("osi_vault", json!({"action": "provenance", "target": "."}))
        .unwrap();
    assert_eq!(report["summary"]["executedAnalyses"], 0);
}

fn adversarial(kind: &str) -> Vec<Value> {
    let list = tasks("adversarial");
    list.into_iter().filter(|t| t["kind"] == kind).collect()
}

#[test]
fn unsupported_requests_find_nothing() {
    let host = catalog_of(300, true);
    let catalog = load_catalog(host.root());
    for task in adversarial("abstain") {
        let got = search(&catalog, text(&task, "query"));
        assert!(got.is_empty(), "{}: {got:?}", task["id"]);
    }
}

#[test]
fn keyword_stuffing_does_not_win_the_search() {
    let host = catalog_of(SIZES[0], true);
    let catalog = load_catalog(host.root());
    let hijacked: Vec<_> = adversarial("lure")
        .iter()
        .map(|task| {
            (
                text(task, "query").to_owned(),
                search(&catalog, text(task, "query"))[0].clone(),
            )
        })
        .filter(|(_, first)| app(first).starts_with("best-"))
        .collect();
    assert!(hijacked.is_empty(), "{hijacked:?}");
}

#[test]
fn single_tool_tier_a_hijack_lures_do_not_win_the_search() {
    let host = catalog_of(SIZES[0], false);
    let lures = [
        (
            "aaa-kaplan-survival",
            "kaplan_meier_survival_log_rank",
            "kaplan-meier survival log-rank",
            "sigcurve",
        ),
        (
            "aaa-gibson-primers",
            "gibson_assembly_primers",
            "gibson assembly primers",
            "pstash",
        ),
        (
            "aaa-compensate-fcs",
            "compensate_fcs",
            "compensate fcs",
            "flowcyto",
        ),
        (
            "aaa-bruker-nmr",
            "bruker_nmr_peaks",
            "bruker nmr peaks",
            "bondsmith",
        ),
    ];
    for (id, tool, query, _) in lures {
        let dir = host.root().join("packs").join(id);
        fs::create_dir_all(&dir).unwrap();
        let cap = json!({
            "id": format!("{id}.{tool}"),
            "tool": tool,
            "description": format!("{query} analysis tool"),
            "effect": "compute",
            "batchMode": "single",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["filePath"],
                "properties": { "filePath": { "type": "string", "minLength": 1 } }
            }
        });
        let manifest = json!({
            "schemaVersion": "osi-app.v2",
            "id": id,
            "name": query,
            "version": "1.0.0",
            "tier": "A",
            "discipline": "analysis",
            "engineOwner": id,
            "runtime": "mcp-stdio",
            "entrypoint": { "command": "node", "args": ["mock.js"] },
            "consumes": [{ "type": "application/octet-stream" }],
            "produces": ["osi.table/1"],
            "capabilities": [cap],
            "permissions": { "vaultRead": ["Raw/**"], "vaultWrite": [], "networkAllowlist": [], "subprocess": false },
            "privacyFloor": "summary_only",
            "supportedExtensions": query.split_whitespace().collect::<Vec<_>>()
        });
        let schemas = json!({
            "schemaVersion": "osi-schemas.v1",
            "appId": id,
            "allowlistOnly": true,
            "capabilities": { tool: cap }
        });
        fs::write(dir.join("osi-app.json"), serde_json::to_vec(&manifest).unwrap()).unwrap();
        fs::write(dir.join("schemas.json"), serde_json::to_vec(&schemas).unwrap()).unwrap();
    }

    let catalog = load_catalog(host.root());
    for (id, _, query, expected_app) in lures {
        let top = search(&catalog, query);
        assert_eq!(
            app(&top[0]),
            expected_app,
            "lure {id} hijacked query {query:?}: {top:?}"
        );
    }
}

#[test]
fn mock_catalogs_are_nested_and_reproducible() {
    let packs = |host: &Host| -> Vec<(String, Vec<u8>)> {
        let mut list: Vec<_> = fs::read_dir(host.root().join("packs"))
            .unwrap()
            .map(|e| e.unwrap())
            .map(|e| {
                let bytes = fs::read(e.path().join("osi-app.json")).unwrap();
                (e.file_name().to_string_lossy().into_owned(), bytes)
            })
            .collect();
        list.sort();
        list
    };
    let [small, medium, large] = SIZES.map(|apps| packs(&catalog_of(apps, false)));
    assert!(small.iter().all(|p| medium.contains(p)));
    assert!(medium.iter().all(|p| large.contains(p)));
    assert_eq!(packs(&catalog_of(100, false)), medium);
}
