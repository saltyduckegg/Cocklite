use super::*;
use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
use axum::{
    Json, Router,
    body::Bytes,
    http::HeaderMap,
    response::{IntoResponse, Sse, sse::Event},
    routing::any,
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use package::{export, open, seal};
use policy::Policy;
use runtime::{Runtime, Targets};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, convert::Infallible, path::Path, sync::Mutex};
use tokio::net::TcpListener;

fn encrypted(v: Value) -> Value {
    let nonce = rand::random::<[u8; 12]>();
    let cipher = Aes256Gcm::new(&[7; 32].into());
    let buf = cipher
        .encrypt(Nonce::from_slice(&nonce), v.to_string().as_bytes())
        .unwrap();
    json!({"version":1,"algorithm":"AES-256-GCM","kind":"codex","key_id":"local","encrypted_at":1,"nonce":STANDARD.encode(nonce),"ciphertext":STANDARD.encode(buf)})
}
fn fixture(root: &Path, ids: &[String], ports: &BTreeMap<String, u16>, bad: &str) {
    fs::create_dir_all(root.join("codex_accounts")).unwrap();
    fs::create_dir_all(root.join("codex-proxy-assets")).unwrap();
    fs::write(
        root.join("secure-account-storage.key"),
        STANDARD.encode([7; 32]),
    )
    .unwrap();
    fs::write(
        root.join("codex_local_access.json"),
        json!({"accountIds":ids,"apiKey":"outside-key"}).to_string(),
    )
    .unwrap();
    for id in ids.iter().chain([&"sentinel".to_owned()]) {
        let port = ports.get(id).copied().unwrap_or(12345);
        let config = json!({"proxies":[{"name":"one","type":"http","server":"127.0.0.1","port":port,"username":id,"password":format!("node-secret-{id}")},{"name":"two","type":"http","server":"127.0.0.1","port":port,"password":"sibling"},{"name":"other","type":"http","server":"unused","port":1,"password":"unrelated"}],"proxy-groups":[{"name":"inner","type":"select","proxies":["two",if bad.is_empty(){"one"}else{bad}]},{"name":"outer","type":"select","proxies":["inner"]}],"rules":["MATCH,DIRECT"]});
        let p = json!({"config":config,"files":{},"members":{},"names":{}}).to_string();
        let hash = format!("{:x}", Sha256::digest(p.as_bytes()));
        fs::write(
            root.join(format!("codex-proxy-assets/{hash}.json")),
            encrypted(json!(STANDARD.encode(p))).to_string(),
        )
        .unwrap();
        let target = if id == "B" { "outer" } else { "one" };
        let b = json!({"version":3,"sourceId":id,"sourceName":"offline","itemId":"item","groupId":"picker","name":target,"names":{"account-node":target},"outbounds":[{"type":"mihomo-profile","tag":"account-node","profileId":hash,"target":{"name":target},"selections":{"inner":"one","outer":"inner"}}]});
        let url = format!("cockpit-proxy://{}", URL_SAFE_NO_PAD.encode(b.to_string()));
        let detail = json!({"id":id,"email":"private@example.invalid","account_id":format!("up-{id}"),"egress_proxy_url":url,"tokens":{"access_token":"expired","refresh_token":format!("T0-{id}")}});
        fs::write(
            root.join(format!("codex_accounts/{id}.json")),
            encrypted(detail).to_string(),
        )
        .unwrap();
    }
}
fn hash(root: &Path) -> Vec<u8> {
    let mut paths: Vec<_> = fs::read_dir(root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    paths.sort();
    let mut h = Sha256::new();
    for p in paths {
        if p.is_dir() {
            h.update(hash(&p))
        } else {
            h.update(fs::read(p).unwrap())
        }
    }
    h.finalize().to_vec()
}
fn keys(root: &Path) {
    package::init(root, false).unwrap();
    package::init(root, true).unwrap();
}
fn ids(list: &str) -> Vec<String> {
    list.chars().map(|c| c.to_string()).collect()
}
#[test]
fn offline_roundtrip_minimal_10_50() {
    for count in [10, 50] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        keys(root);
        let mut names = ids("AB");
        names.extend((2..count).map(|i| format!("id_{i:02}")));
        fixture(root, &names, &BTreeMap::new(), "");
        let before = hash(root);
        let bytes = seal(root, &export(root, false).unwrap()).unwrap();
        assert_eq!(before, hash(root));
        let raw = String::from_utf8_lossy(&bytes);
        assert!(!raw.contains("node-secret") && !raw.contains("T0-") && !raw.contains("up-A"));
        let p = open(root, &bytes).unwrap();
        assert_eq!(p.members.keys().cloned().collect::<Vec<_>>(), names);
        let clear = serde_json::to_string(&p).unwrap();
        for s in ["sentinel", "unrelated", "private@", "outside-key", "DIRECT"] {
            assert!(!clear.contains(s));
        }
        for (id, m) in p.members {
            let cfg = m.route.config(12345, "test").unwrap();
            assert_eq!(cfg["proxies"][0]["username"], id);
            if id == "B" {
                assert_eq!(cfg["proxy-groups"][0]["proxies"], json!(["one", "two"]));
                assert_eq!(cfg["rules"][0], "MATCH,outer");
            } else {
                assert_eq!(cfg["proxies"].as_array().unwrap().len(), 1);
                assert!(!cfg.to_string().contains("sibling"));
            }
        }
        let mut broken = bytes.clone();
        broken[20] ^= 1;
        assert!(open(root, &broken).is_err());
        let other = tempfile::tempdir().unwrap();
        keys(other.path());
        assert!(open(other.path(), &bytes).is_err());
        fs::copy(root.join("signer.pub"), other.path().join("signer.pub")).unwrap();
        assert!(open(other.path(), &bytes).is_err());
    }
}
#[test]
fn rejects_missing_or_bypassing() {
    let tmp = tempfile::tempdir().unwrap();
    let r = tmp.path();
    for bad in ["DIRECT", "missing", "outer", "PASS"] {
        fixture(r, &ids("B"), &BTreeMap::new(), bad);
        assert!(export(r, false).is_err());
    }
    fs::write(
        r.join("codex_accounts/B.json"),
        r#"{"id":"B","account_id":"up-B"}"#,
    )
    .unwrap();
    assert!(export(r, false).is_err());
}

type Log = Arc<Mutex<Vec<(String, Value)>>>;
async fn listen(router: Router) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, router).await.unwrap() });
    port
}
async fn mock(id: String, log: Log) -> u16 {
    listen(Router::new().fallback(any(move |h: HeaderMap, b: Bytes| {
        record(id.clone(), log.clone(), h, b)
    })))
    .await
}
async fn record(id: String, log: Log, h: HeaderMap, b: Bytes) -> axum::response::Response {
    let body: Value = serde_json::from_slice(&b).unwrap_or_default();
    if let Some(token) = body["refresh_token"].as_str() {
        assert!(token.ends_with(&id));
        log.lock().unwrap().push((id.clone(), body.clone()));
        tokio::time::sleep(Duration::from_millis(50)).await;
        return Json(json!({"access_token":format!("access-{id}"),"refresh_token":format!("T1-{id}"),"expires_in":3600})).into_response();
    }
    assert_eq!(h["chatgpt-account-id"], format!("up-{id}"));
    assert_eq!(h["authorization"], format!("Bearer access-{id}"));
    log.lock().unwrap().push((id, body.clone()));
    if body.is_null() {
        return Json(json!({"rate_limit":{"allowed":true}})).into_response();
    }
    assert_eq!(body["store"], false);
    assert_eq!(body["stream"], true);
    let output = body["input"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["type"] == "function_call_output");
    if let Some(v) = output {
        assert_eq!(v["call_id"], "call_test");
    }
    let tool = body["tools"]
        .as_array()
        .is_some_and(|ts| ts.iter().any(|t| t["name"] == "read"))
        && output.is_none();
    let events = async_stream::stream! {
        let event=|v:Value|Ok::<_,Infallible>(Event::default().event(v["type"].as_str().unwrap()).data(v.to_string()));
        yield event(json!({"type":"response.created","response":{"id":"resp_test"}}));
        tokio::time::sleep(Duration::from_millis(250)).await;
        let item=if tool{
            let mut item=json!({"id":"fc_test","type":"function_call","name":"read","call_id":"call_test","arguments":""});
            yield event(json!({"type":"response.output_item.added","output_index":1,"item":item}));
            for piece in ["{\"path\":", "\"sample.txt\"}"]{yield event(json!({"type":"response.function_call_arguments.delta","output_index":1,"delta":piece}));}
            item["arguments"]=json!(r#"{"path":"sample.txt"}"#);item
        }else{yield event(json!({"type":"response.output_text.delta","delta":"pong"}));json!({"type":"message","role":"assistant","content":[{"type":"output_text","text":"pong"}]})};
        yield event(json!({"type":"response.completed","response":{"id":"resp_test","object":"response","model":"gpt-5.4","status":"completed","output":[item],"usage":{"input_tokens":5,"output_tokens":3,"total_tokens":8}}}));
    };
    Sse::new(events).into_response()
}
fn server(r: &Path, ports: BTreeMap<String, u16>, target: u16) -> Arc<Runtime> {
    let Some(engine) = std::env::var_os("MIHOMO") else {
        panic!(
            "MIHOMO must point to the external test engine; set it to the checked Mihomo test binary"
        )
    };
    let mut s = Runtime::new(r.to_owned(), engine.into()).unwrap();
    s.proxies = ports;
    let url = format!("http://127.0.0.1:{target}");
    s.targets = Targets {
        oauth: format!("{url}/token"),
        quota: format!("{url}/usage"),
        responses: format!("{url}/responses"),
    };
    Arc::new(s)
}
async fn setup(r: &Path) -> (Arc<Runtime>, Log) {
    keys(r);
    let log = Log::default();
    let mut ports = BTreeMap::new();
    for id in ids("ABC") {
        ports.insert(id.clone(), mock(id, log.clone()).await);
    }
    let raw_ports = ports.clone();
    for (id, port) in raw_ports {
        ports.insert(id, tunnel(port).await);
    }
    let trap = listen(Router::new().fallback(|| async { panic!("direct traffic") })).await;
    let s = server(r, ports, trap);
    fixture(r, &ids("AB"), &s.proxies, "");
    s.change(Some(export(r, false).unwrap()), Some(0))
        .await
        .unwrap();
    (s, log)
}
const API: &str = "only-for-isolated-tests-local-api";
#[tokio::test]
#[ignore = "interactive synthetic loopback preview; Ctrl-C to finish"]
async fn preview_gateway() {
    let tmp = tempfile::tempdir().unwrap();
    let (s, _) = setup(tmp.path()).await;
    let Ok(port) = std::env::var("PREVIEW_PORT") else {
        return;
    };
    let port = port.parse::<u16>().unwrap();
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    let admin = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>());
    println!("Synthetic gateway http://127.0.0.1:{port}/v1");
    axum::serve(
        listener,
        api::router(api::App {
            runtime: s,
            api: API.into(),
            admin,
        }),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn signed_control_and_stream_drain() {
    let tmp = tempfile::tempdir().unwrap();
    let r = tmp.path();
    let (s, _) = setup(r).await;
    let base = gateway(s.clone()).await;
    let control = base.trim_end_matches("/v1");
    let admin = "private-admin-not-the-public-key";
    fixture(r, &ids("B"), &s.proxies, "");
    let pack = seal(r, &export(r, false).unwrap()).unwrap();
    let apply = |secret: &str, bytes: Vec<u8>| {
        client()
            .post(format!("{control}/control/apply/1"))
            .bearer_auth(secret)
            .body(bytes)
            .send()
    };
    assert_eq!(apply(API, pack.clone()).await.unwrap().status(), 401);
    let mut bad = pack.clone();
    bad[15] ^= 1;
    assert_eq!(apply(admin, bad).await.unwrap().status(), 409);
    let mut q = text(false);
    q["stream"] = json!(true);
    let mut reply = send(&base, false, q).await;
    assert!(reply.chunk().await.unwrap().is_some());
    assert_eq!(apply(admin, pack).await.unwrap().status(), 200);
    assert_eq!(s.candidates().await.len(), 1);
    assert_eq!(s.candidates().await[0].id, "B");
    assert!(reply.text().await.unwrap().contains("response.completed"));
}
#[tokio::test]
async fn health_is_independent() {
    let port = listen(api::health()).await;
    for (path, code) in [
        ("healthz", 200),
        ("v1/models", 404),
        ("control/status/0", 404),
    ] {
        assert_eq!(
            client()
                .get(format!("http://127.0.0.1:{port}/{path}"))
                .send()
                .await
                .unwrap()
                .status(),
            code
        );
    }
}

#[tokio::test]
async fn explicit_catalog_controls_models_and_requests() {
    let tmp = tempfile::tempdir().unwrap();
    let s = Arc::new(Runtime::new(tmp.path().to_owned(), "mihomo-not-needed".into()).unwrap());
    *s.policy.write().await = Policy {
        models: BTreeMap::from([("gpt-explicit".into(), "gpt-explicit".into())]),
        affinity_ms: 0,
    };
    let base = gateway(s).await;
    let models = client()
        .get(format!("{base}/models"))
        .bearer_auth(API)
        .send()
        .await
        .unwrap();
    assert_eq!(models.status(), 200);
    let body: Value = models.json().await.unwrap();
    assert_eq!(body["data"].as_array().unwrap().len(), 1);
    assert_eq!(body["data"][0]["id"], "gpt-explicit");

    let rejected = client()
        .post(format!("{base}/responses"))
        .bearer_auth(API)
        .json(&json!({"model":"gpt-5.4","input":"ping"}))
        .send()
        .await
        .unwrap();
    assert_eq!(rejected.status(), 400);
}

#[tokio::test]
async fn empty_explicit_catalog_returns_no_models_and_rejects_requests() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("cockpit-model-catalog.json"),
        json!({"models": []}).to_string(),
    )
    .unwrap();
    let s = Arc::new(Runtime::new(tmp.path().to_owned(), "mihomo-not-needed".into()).unwrap());
    *s.policy.write().await = Policy::read(tmp.path(), &json!({})).unwrap();
    let base = gateway(s).await;

    let models = client()
        .get(format!("{base}/models"))
        .bearer_auth(API)
        .send()
        .await
        .unwrap();
    assert_eq!(models.status(), 200);
    let body: Value = models.json().await.unwrap();
    assert_eq!(body["data"].as_array().unwrap().len(), 0);

    let rejected = client()
        .post(format!("{base}/responses"))
        .bearer_auth(API)
        .json(&json!({"model":"gpt-5.4","input":"ping"}))
        .send()
        .await
        .unwrap();
    assert_eq!(rejected.status(), 400);
}

#[tokio::test]
#[ignore = "set CADDY_BIN; uses an ephemeral private CA, never installs trust"]
async fn https_stream() {
    let Some(caddy) = std::env::var_os("CADDY_BIN") else {
        eprintln!("skipping https_stream: CADDY_BIN is not set");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let r = tmp.path();
    let (s, _) = setup(r).await;
    let base = gateway(s).await;
    let upstream = base.trim_start_matches("http://").trim_end_matches("/v1");
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    drop(l);
    let cfg = include_str!("../deploy/Caddyfile")
        .replace(
            "{$COCKLITE_DOMAIN} {",
            &format!("https://{addr} {{\n tls internal\n bind 127.0.0.1"),
        )
        .replace("127.0.0.1:18291", upstream);
    fs::write(
        r.join("Caddyfile"),
        format!("{{\n admin off\n auto_https disable_redirects\n skip_install_trust\n}}\n{cfg}"),
    )
    .unwrap();
    let mut cmd = tokio::process::Command::new(caddy);
    cmd.env_clear().current_dir(r).kill_on_drop(true);
    for k in ["SystemRoot", "TEMP", "TMP"] {
        if let Some(v) = std::env::var_os(k) {
            cmd.env(k, v);
        }
    }
    for k in [
        "HOME",
        "USERPROFILE",
        "XDG_DATA_HOME",
        "XDG_CONFIG_HOME",
        "APPDATA",
        "LOCALAPPDATA",
    ] {
        cmd.env(k, r);
    }
    let mut child = cmd.args(["run", "--config", "Caddyfile"]).spawn().unwrap();
    let ca = r
        .join(if cfg!(windows) { "Caddy" } else { "caddy" })
        .join("pki/authorities/local/root.crt");
    for _ in 0..100 {
        assert!(child.try_wait().unwrap().is_none());
        if ca.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let c = reqwest::Client::builder()
        .no_proxy()
        .add_root_certificate(reqwest::Certificate::from_pem(&fs::read(ca).unwrap()).unwrap())
        .build()
        .unwrap();
    let url = format!("https://{addr}");
    for _ in 0..50 {
        if c.get(format!("{url}/v1/models")).send().await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for (path, code) in [("v1/models", 401), ("control/status/0", 404)] {
        assert_eq!(
            c.get(format!("{url}/{path}"))
                .send()
                .await
                .unwrap()
                .status(),
            code
        );
    }
    let mut res = c
        .post(format!("{url}/v1/responses"))
        .bearer_auth(API)
        .json(&json!({"model":"gpt-5.4","input":"ping","stream":true}))
        .send()
        .await
        .unwrap();
    let chunk = res.chunk().await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&chunk).contains("response.created"));
    let first = std::time::Instant::now();
    assert!(res.text().await.unwrap().contains("response.completed"));
    assert!(first.elapsed() > Duration::from_millis(150));
    child.kill().await.unwrap();
}
async fn gateway(s: Arc<Runtime>) -> String {
    let port = listen(api::router(api::App {
        runtime: s,
        api: API.into(),
        admin: "private-admin-not-the-public-key".into(),
    }))
    .await;
    format!("http://127.0.0.1:{port}/v1")
}
#[tokio::test]
async fn atomic_refresh_update_rollback_and_restart() {
    let dir = tempfile::tempdir().unwrap();
    let r = dir.path();
    let (s, log) = setup(r).await;
    let a = s.pool.read().await[0].clone();
    let old = a.member.route.clone();
    let mut ports = s.proxies.clone();
    ports.insert(
        "A".into(),
        tunnel(mock("A".into(), log.clone()).await).await,
    );
    fixture(r, &ids("AC"), &ports, "");
    let update = export(r, true).unwrap();
    let (first, second, change) = tokio::join!(s.token(&a), s.token(&a), async {
        tokio::time::sleep(Duration::from_millis(15)).await;
        s.change(Some(update), Some(1)).await
    });
    first.unwrap();
    second.unwrap();
    change.unwrap();
    assert_eq!(log.lock().unwrap().len(), 1);
    assert_eq!(s.pool.read().await.len(), 3);
    assert!(s.pool.read().await[0].member.route != old);
    s.change(Some(export(r, true).unwrap()), Some(2))
        .await
        .unwrap();
    let preview = s
        .change(Some(export(r, false).unwrap()), None)
        .await
        .unwrap();
    assert_eq!(preview["removed"], json!(["B"]));
    s.change(Some(export(r, false).unwrap()), Some(3))
        .await
        .unwrap();
    assert_eq!(s.pool.read().await.len(), 2);
    fixture(r, &ids("D"), &ports, "");
    // Mihomo validates the local route graph at activation; reachability of a
    // remote proxy is checked when a request uses the lane, not at startup.
    s.change(Some(export(r, false).unwrap()), Some(4))
        .await
        .unwrap();
    assert_eq!(s.pool.read().await.len(), 1);
    s.change(None, Some(5)).await.unwrap();
    assert_eq!(s.pool.read().await.len(), 2);
    assert!(s.change(None, Some(4)).await.is_err());
    s.db()
        .unwrap()
        .execute(
            "UPDATE secrets SET tokens=json_set(tokens,'$.expires',0) WHERE id='A'",
            [],
        )
        .unwrap();
    let restarted = server(r, s.proxies.clone(), 1);
    restarted.restore().await.unwrap();
    restarted
        .probe(&restarted.pool.read().await[0])
        .await
        .unwrap();
    assert_eq!(log.lock().unwrap()[1].1["refresh_token"], "T1-A");
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap()
}
async fn send(base: &str, chat: bool, body: Value) -> reqwest::Response {
    client()
        .post(format!(
            "{base}/{}",
            if chat {
                "chat/completions"
            } else {
                "responses"
            }
        ))
        .bearer_auth(API)
        .json(&body)
        .send()
        .await
        .unwrap()
}
fn text(chat: bool) -> Value {
    if chat {
        json!({"model":"gpt-5.4","messages":[{"role":"user","content":"ping"}]})
    } else {
        json!({"model":"gpt-5.4","input":"ping"})
    }
}
#[tokio::test]
async fn json_and_sse_tools() {
    use eventsource_stream::Eventsource;
    let tmp = tempfile::tempdir().unwrap();
    let (s, log) = setup(tmp.path()).await;
    let base = gateway(s).await;
    for reference in [
        json!({"type":"item_reference","id":"opaque"}),
        json!({"type":"reasoning","encrypted_content":"opaque"}),
    ] {
        assert_eq!(
            send(&base, false, json!({"model":"gpt-5.4","input":[reference]}))
                .await
                .status(),
            400
        );
    }
    assert!(log.lock().unwrap().is_empty());
    let url = format!("{base}/models");
    assert_eq!(client().get(&url).send().await.unwrap().status(), 401);
    assert_eq!(
        client()
            .get(url)
            .bearer_auth(API)
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()["data"][0]["id"],
        "gpt-5.4"
    );
    for chat in [true, false] {
        let result = send(&base, chat, text(chat))
            .await
            .json::<Value>()
            .await
            .unwrap();
        assert_eq!(
            if chat {
                &result["choices"][0]["message"]["content"]
            } else {
                &result["output"][0]["content"][0]["text"]
            },
            "pong"
        );
        let mut q = text(chat);
        q["stream"] = json!(true);
        q["tools"] = if chat {
            json!([{"type":"function","function":{"name":"read"}}])
        } else {
            json!([{"type":"function","name":"read"}])
        };
        let mut stream = send(&base, chat, q).await.bytes_stream().eventsource();
        let first = stream.next().await.unwrap().unwrap();
        assert!(first.data.contains(if chat {
            "assistant"
        } else {
            "response.created"
        }));
        let start = std::time::Instant::now();
        let mut args = String::new();
        let mut id = String::new();
        let mut done = false;
        while let Some(e) = stream.next().await {
            let e = e.unwrap();
            if e.data == "[DONE]" {
                done = true;
                break;
            }
            let v: Value = serde_json::from_str(&e.data).unwrap();
            let call = &v["choices"][0]["delta"]["tool_calls"][0];
            if let Some(s) = call["id"].as_str().or(v["item"]["call_id"].as_str()) {
                id = s.into();
            }
            if let Some(s) = call["function"]["arguments"]
                .as_str()
                .or(v["delta"].as_str())
            {
                args.push_str(s);
            }
            if e.event == "response.completed" {
                done = true;
            }
        }
        assert!(done && start.elapsed() >= Duration::from_millis(150));
        assert_eq!(id, "call_test");
        assert_eq!(args, r#"{"path":"sample.txt"}"#);
        let next = if chat {
            json!({"model":"gpt-5.4","stream":true,"messages":[{"role":"assistant","tool_calls":[{"id":id,"type":"function","function":{"name":"read","arguments":args}}]},{"role":"tool","tool_call_id":id,"content":"sample"}]})
        } else {
            json!({"model":"gpt-5.4","stream":true,"input":[{"type":"function_call","name":"read","arguments":args,"call_id":id},{"type":"function_call_output","call_id":id,"output":"sample"}]})
        };
        let body = send(&base, chat, next).await.text().await.unwrap();
        assert!(
            body.contains("pong")
                && body.contains(if chat { "[DONE]" } else { "response.completed" })
        );
    }
    assert_eq!(
        log.lock()
            .unwrap()
            .iter()
            .filter(|(_, v)| v["input"].to_string().contains("ping"))
            .count(),
        4
    );
}
#[tokio::test]
async fn failover_only_before_delivery() {
    let tmp = tempfile::tempdir().unwrap();
    let r = tmp.path();
    let (s, log) = setup(r).await;
    let before = log.lock().unwrap().len();
    let mut ports = s.proxies.clone();
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    ports.insert("A".into(), dead.local_addr().unwrap().port());
    drop(dead);
    fixture(r, &ids("AB"), &ports, "");
    s.change(Some(export(r, false).unwrap()), Some(1))
        .await
        .unwrap();
    let restarted = server(r, ports, 1);
    restarted.restore().await.unwrap();
    let base = gateway(restarted).await;
    assert_eq!(send(&base, true, text(true)).await.status(), 200);
    assert!(
        log.lock().unwrap()[before..]
            .iter()
            .all(|(id, _)| id == "B")
    );
    let broken =
        listen(Router::new().fallback(|| async { axum::http::StatusCode::BAD_GATEWAY })).await;
    let mut ports = s.proxies.clone();
    ports.insert("B".into(), tunnel(broken).await);
    fixture(r, &ids("AB"), &ports, "");
    let next = server(r, ports, 1);
    next.restore().await.unwrap();
    next.change(Some(export(r, false).unwrap()), Some(2))
        .await
        .unwrap();
    next.cursor.store(1, std::sync::atomic::Ordering::Relaxed);
    let before = log.lock().unwrap().len();
    assert_eq!(
        send(&gateway(next).await, true, text(true)).await.status(),
        502
    );
    assert_eq!(log.lock().unwrap().len(), before);
}

#[tokio::test]
async fn global_proxy_trap() {
    // Keep the poisoned environment out of parallel tests.
    if std::env::var_os("COCKLITE_TEST_TRAP").is_none() {
        let trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", trap.local_addr().unwrap());
        let mut child = tokio::process::Command::new(std::env::current_exe().unwrap());
        for k in [
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
        ] {
            child.env(k, &url);
        }
        child
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .env("COCKLITE_TEST_TRAP", "1")
            .args(["--exact", "tests::global_proxy_trap"])
            .kill_on_drop(true);
        tokio::select! {
            result=child.output()=> {
                let output=result.unwrap();
                assert!(output.status.success(), "child failed: stdout={} stderr={}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
            },
            _=trap.accept()=>panic!("global proxy used"),
            _=tokio::time::sleep(Duration::from_secs(20))=>panic!("test timed out")
        };
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let r = tmp.path();
    let (s, log) = setup(r).await;
    let direct = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let ports = ids("AB").into_iter().map(|id| (id, port)).collect();
    let failed = server(r, ports, direct.local_addr().unwrap().port());
    failed.restore().await.unwrap();
    fixture(r, &ids("AB"), &failed.proxies, "");
    failed
        .change(Some(export(r, false).unwrap()), Some(1))
        .await
        .unwrap();
    let request = async {
        let response = send(&gateway(failed).await, false, text(false)).await;
        assert_eq!(response.status(), 503);
    };
    tokio::select! {_=request=>(),_=direct.accept()=>panic!("direct connection")};
    assert!(log.lock().unwrap().is_empty());
    drop(s);
}

#[tokio::test]
async fn offline_management_does_not_rotate_credentials() {
    let tmp = tempfile::tempdir().unwrap();
    let r = tmp.path();
    let (s, log) = setup(r).await;
    let a = s.pool.read().await[0].clone();
    s.probe(&a).await.unwrap();
    let old = s
        .db()
        .unwrap()
        .query_row("SELECT tokens FROM secrets WHERE id='A'", [], |r| {
            r.get::<_, String>(0)
        })
        .unwrap();
    let mut ports = s.proxies.clone();
    ports.insert(
        "A".into(),
        tunnel(mock("A".into(), log.clone()).await).await,
    );
    fixture(r, &ids("AB"), &ports, "");
    for rev in 1..=2 {
        let pack = seal(r, &export(r, false).unwrap()).unwrap();
        s.change(Some(open(r, &pack).unwrap()), Some(rev))
            .await
            .unwrap();
    }
    assert_eq!(log.lock().unwrap().len(), 2);
    assert_eq!(
        old,
        s.db()
            .unwrap()
            .query_row("SELECT tokens FROM secrets WHERE id='A'", [], |r| r
                .get::<_, String>(0))
            .unwrap()
    );
    s.change(None, Some(3)).await.unwrap();
    s.db()
        .unwrap()
        .execute(
            "UPDATE secrets SET tokens=json_set(tokens,'$.expires',0)",
            [],
        )
        .unwrap();
    let base = gateway(s).await;
    assert_eq!(send(&base, true, text(true)).await.status(), 200);
    let log = log.lock().unwrap();
    assert_eq!(log[2].1["refresh_token"], "T1-A");
    assert_eq!(log.len(), 4);
}

#[tokio::test]
async fn rollback_restores_route_and_latest_token() {
    let tmp = tempfile::tempdir().unwrap();
    let r = tmp.path();
    let (s, log) = setup(r).await;
    let old = s.pool.read().await[0].member.route.clone();
    let mut ports = s.proxies.clone();
    ports.insert(
        "A".into(),
        tunnel(mock("A".into(), log.clone()).await).await,
    );
    fixture(r, &ids("AC"), &ports, "");
    s.change(Some(export(r, false).unwrap()), Some(1))
        .await
        .unwrap();
    let lane = s.pool.read().await[0].clone();
    assert!(old != lane.member.route);
    s.probe(&lane).await.unwrap();
    s.change(None, Some(2)).await.unwrap();
    let restarted = server(r, s.proxies.clone(), 1);
    restarted.restore().await.unwrap();
    let lanes = restarted.pool.read().await;
    assert!(old == lanes[0].member.route);
    assert_eq!(lanes[1].id, "B");
    assert_eq!(restarted.token(&lanes[0]).await.unwrap(), "access-A");
    assert_eq!(
        restarted.status().await.unwrap()["members"][0]["generation"],
        1
    );
}

// Mihomo tunnels even plain HTTP over CONNECT. The mock exit ignores the
// destination entirely and only bridges to its own loopback recorder.
async fn tunnel(recorder: u16) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                while !buf.ends_with(b"\r\n\r\n") {
                    assert!(buf.len() < 4096);
                    buf.push(socket.read_u8().await.unwrap());
                }
                let mut exit =
                    tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, recorder))
                        .await
                        .unwrap();
                if buf.starts_with(b"CONNECT ") {
                    socket
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await
                        .unwrap();
                } else {
                    // Mihomo may use an ordinary HTTP proxy request for an
                    // HTTP destination. Preserve that real engine contract
                    // and forward the already-read request to the recorder.
                    exit.write_all(&buf).await.unwrap();
                }
                let _ = tokio::io::copy_bidirectional(&mut socket, &mut exit).await;
            });
        }
    });
    port
}
#[tokio::test]
#[ignore = "set MIHOMO to an isolated test binary"]
async fn real_engines() {
    let tmp = tempfile::tempdir().unwrap();
    let r = tmp.path();
    let (s, log) = setup(r).await;
    let mut ports = BTreeMap::new();
    for id in ids("AB") {
        ports.insert(id.clone(), tunnel(s.proxies[&id]).await);
    }
    fixture(r, &ids("AB"), &ports, "");
    s.change(Some(export(r, false).unwrap()), Some(1))
        .await
        .unwrap();
    for round in 0..2 {
        let mut real = Runtime::new(r.into(), std::env::var_os("MIHOMO").unwrap().into()).unwrap();
        let trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", trap.local_addr().unwrap());
        real.targets = Targets {
            oauth: format!("{url}/token"),
            quota: format!("{url}/quota"),
            responses: format!("{url}/responses"),
        };
        let real = Arc::new(real);
        real.restore().await.unwrap();
        let lanes = real.pool.read().await.clone();
        let (a, b) = tokio::join!(real.probe(&lanes[0]), real.probe(&lanes[1]));
        a.unwrap();
        b.unwrap();
        let base = gateway(real.clone()).await;
        let (a, b) = tokio::join!(
            send(&base, true, text(true)),
            send(&base, false, text(false))
        );
        assert_eq!(a.status(), 200);
        assert_eq!(b.status(), 200);
        assert!(
            tokio::time::timeout(Duration::from_millis(100), trap.accept())
                .await
                .is_err()
        );
        for id in ids("AB") {
            assert_eq!(
                log.lock().unwrap().iter().filter(|(i, _)| *i == id).count(),
                3 * (round + 1)
            );
        }
        s.db()
            .unwrap()
            .execute(
                "UPDATE secrets SET tokens=json_set(tokens,'$.expires',0)",
                [],
            )
            .unwrap();
    }
}

#[tokio::test]
#[ignore = "set OPENCODE_BIN to a standalone CLI"]
async fn isolated_opencode() {
    let Some(opencode) = std::env::var_os("OPENCODE_BIN") else {
        eprintln!("skipping isolated_opencode: OPENCODE_BIN is not set");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let (s, log) = setup(root).await;
    let base = gateway(s).await;
    let home = root.join("client");
    fs::create_dir(&home).unwrap();
    fs::write(home.join("sample.txt"), "synthetic-read-result").unwrap();
    let config = json!({"providers":{"cocklite":{"name":"Cocklite","env":["COCKLITE_KEY"],"package":"@opencode/ai/providers/openai-compatible","settings":{"baseURL":base},"models":{"gpt-5.4":{"name":"Test"}}}},"model":"cocklite/gpt-5.4"});
    fs::write(home.join("opencode.json"), config.to_string()).unwrap();
    let mut cmd = tokio::process::Command::new(opencode);
    cmd.env_clear().current_dir(&home).kill_on_drop(true);
    for k in ["SystemRoot", "PATH", "COMSPEC", "PATHEXT", "TEMP", "TMP"] {
        if let Some(v) = std::env::var_os(k) {
            cmd.env(k, v);
        }
    }
    for k in [
        "HOME",
        "USERPROFILE",
        "XDG_DATA_HOME",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_STATE_HOME",
        "APPDATA",
        "LOCALAPPDATA",
    ] {
        cmd.env(k, &home);
    }
    cmd.env("COCKLITE_KEY", API)
        .env("OPENCODE_DISABLE_MODELS_FETCH", "1")
        .env("OPENCODE_DISABLE_AUTOUPDATE", "1")
        .env("HTTP_PROXY", "http://127.0.0.1:1")
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env("NO_PROXY", "127.0.0.1,localhost");
    let output = tokio::time::timeout(
        Duration::from_secs(45),
        cmd.args([
            "run",
            "--standalone",
            "--model",
            "cocklite/gpt-5.4",
            "--format",
            "json",
            "Read sample.txt once and answer pong.",
        ])
        .output(),
    )
    .await
    .unwrap()
    .unwrap();
    let result = String::from_utf8_lossy(&output.stdout);
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success()
            && result.contains("pong")
            && log
                .lock()
                .unwrap()
                .iter()
                .any(|(_, b)| b["input"].to_string().contains("synthetic-read-result")),
        "{result:.1800} {err:.500}"
    );
}
