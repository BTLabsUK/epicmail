//! The `push` feature end to end: push/1 negotiation, PushSet and PushClear, and the notifier
//! against a mock gateway on 127.0.0.1. Run with `cargo test --features push --test push`.
#![cfg(feature = "push")]

use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::post as post_route;
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use parking_lot::Mutex;
use secp256k1::{PublicKey, SecretKey};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

use epicmail::clock::now_ms;
use epicmail::config::Config;
use epicmail::http::{self, AppState};
use epicmail::push::{Push, PushCfg};
use epicmail::relay::Relay;
use epicmail::sig;
use epicmail::store::sqlite::SqliteStore;

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

const DOMAIN: &str = "relay.test";

// ---- mock gateway ----

#[derive(Clone)]
struct Gateway {
    addr: SocketAddr,
    /// (push_id, when) of every notify received.
    calls: Arc<Mutex<Vec<(String, Instant)>>>,
    /// The JSON body of every notify received.
    bodies: Arc<Mutex<Vec<Value>>>,
    status: Arc<AtomicU16>,
}

struct GwState {
    calls: Arc<Mutex<Vec<(String, Instant)>>>,
    bodies: Arc<Mutex<Vec<Value>>>,
    status: Arc<AtomicU16>,
    hang: bool,
}

async fn notify(State(st): State<Arc<GwState>>, Json(v): Json<Value>) -> StatusCode {
    st.bodies.lock().push(v.clone());
    st.calls.lock().push((v["push_id"].as_str().unwrap_or_default().to_string(), Instant::now()));
    if st.hang {
        tokio::time::sleep(Duration::from_secs(120)).await;
    }
    StatusCode::from_u16(st.status.load(Ordering::Relaxed)).unwrap()
}

async fn gateway(status: u16, hang: bool) -> Gateway {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let status = Arc::new(AtomicU16::new(status));
    let st = Arc::new(GwState { calls: calls.clone(), bodies: bodies.clone(), status: status.clone(), hang });
    let app = Router::new().route("/v1/notify", post_route(notify)).with_state(st);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    Gateway { addr, calls, bodies, status }
}

impl Gateway {
    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
    fn count(&self) -> usize {
        self.calls.lock().len()
    }
    /// Wait up to `secs` for the notify count to reach `n`.
    async fn wait_for(&self, n: usize, secs: u64) -> bool {
        let end = Instant::now() + Duration::from_secs(secs);
        while Instant::now() < end {
            if self.count() >= n {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        self.count() >= n
    }
}

// ---- relay under test ----

struct Node {
    addr: SocketAddr,
    relay: Arc<Relay>,
}

async fn start(dir: &Path, gw: Option<String>, tweak: impl FnOnce(&mut PushCfg)) -> Node {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    // Log lines show with RUST_LOG=info and --nocapture.
    let _ = tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).try_init();
    let mut cfg = Config::default();
    cfg.server.domain = DOMAIN.into();
    cfg.store.path = dir.join("relay.db");
    if let Some(url) = gw {
        let mut p = PushCfg {
            gateway: url,
            delay_min_s: 1,
            delay_max_s: 1,
            holder_check_s: 3,
            min_interval_s: 3,
            ..Default::default()
        };
        tweak(&mut p);
        cfg.push = Some(p);
    }
    cfg.validate().unwrap();
    let cfg = Arc::new(cfg);
    let store = Arc::new(SqliteStore::open(&cfg.store.path, 2, 64).unwrap());
    let relay = Relay::new(cfg.clone(), store);
    if let Some(p) = &cfg.push {
        relay.set_push(Push::open(p, &cfg.store.path, &relay).unwrap());
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = http::router(AppState { relay: relay.clone(), metrics: None, metrics_on_main: false })
        .into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Node { addr, relay }
}

struct Key {
    secret: SecretKey,
    pk: String,
}

impl Key {
    fn new() -> Self {
        let secret = SecretKey::from_secret_bytes(rand::random()).unwrap();
        let pk = sig::encode_public_key(&PublicKey::from_secret_key(&secret), sig::VERSION_MAINNET);
        Key { secret, pk }
    }
    fn sign(&self, m: &str) -> String {
        sig::sign(&self.secret, m)
    }
}

fn post_frame(from: &Key, to: &Key, n: u32) -> Value {
    let body = json!({
        "destination": {"public_key": to.pk, "domain": DOMAIN, "port": 443},
        "encrypted_message": format!("{n:08x}"), "salt": "00", "nonce": "00"
    })
    .to_string();
    json!({"type":"PostSlate","from":format!("{}@{DOMAIN}", from.pk),"to":format!("{}@{DOMAIN}", to.pk),"str":body,"signature":from.sign(&body)})
}

async fn connect(n: &Node) -> Ws {
    let (ws, _) = tokio_tungstenite::connect_async(format!("ws://{}/", n.addr)).await.unwrap();
    ws
}

async fn send(ws: &mut Ws, v: Value) {
    ws.send(Message::Text(v.to_string().into())).await.unwrap();
}

async fn recv(ws: &mut Ws) -> Value {
    loop {
        let m = tokio::time::timeout(Duration::from_secs(10), ws.next())
            .await
            .expect("timed out waiting for a frame")
            .expect("socket ended")
            .expect("socket error");
        if let Message::Text(t) = m {
            let v: Value = serde_json::from_str(&t).unwrap();
            if v["type"] == "Challenge" {
                continue;
            }
            return v;
        }
    }
}

/// A classic socket posts one slate and waits for the Ok.
async fn post(n: &Node, from: &Key, to: &Key, i: u32) {
    let mut a = connect(n).await;
    send(&mut a, post_frame(from, to, i)).await;
    assert_eq!(recv(&mut a).await["type"], "Ok");
}

/// A mux/1 socket with `ext`, attached to `keys`. Returns the socket and the ClientDetails Ok.
async fn mux(n: &Node, ext: Value, keys: &[&Key]) -> (Ws, Value) {
    let mut m = connect(n).await;
    send(&mut m, json!({"type":"ClientDetails","wallet_version":"t","wallet_mode":"listener","protocol_version":"3.0.0","ext":ext})).await;
    let ok = recv(&mut m).await;
    let ch = ok["challenge"].as_str().expect("mux/1 challenge").to_string();
    let boxes: Vec<Value> = keys.iter().map(|k| json!({"address":k.pk,"signature":k.sign(&ch)})).collect();
    send(&mut m, json!({"type":"Attach","ref":"a","mailboxes":boxes})).await;
    assert_eq!(recv(&mut m).await["type"], "Attached");
    (m, ok)
}

fn push_id(c: char) -> String {
    c.to_string().repeat(43)
}

async fn push_set(m: &mut Ws, n: &Node, id: &str, keys: &[&Key]) -> Value {
    let gw = n.relay.push().unwrap().gateway_host.clone();
    let ks: Vec<&str> = keys.iter().map(|k| k.pk.as_str()).collect();
    send(m, json!({"type":"PushSet","ref":"p","gateway":gw,"push_id":id,"mailboxes":ks})).await;
    recv(m).await
}

fn subs(n: &Node, k: &Key) -> Option<String> {
    n.relay.push().unwrap().subs.get(&k.pk)
}

// ---- negotiation and frames ----

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_is_offered_only_when_asked_and_configured() {
    let dir = tempfile::tempdir().unwrap();
    let gw = gateway(202, false).await;
    let n = start(dir.path(), Some(gw.url()), |_| {}).await;
    let k = Key::new();
    let (mut m, ok) = mux(&n, json!(["mux/1", "push/1"]), &[&k]).await;
    assert_eq!(ok["ext"], json!(["mux/1", "push/1"]));
    drop(m.close(None).await);

    // Not asked for: not echoed, and the frames are unknown.
    let (mut m, ok) = mux(&n, json!(["mux/1"]), &[&k]).await;
    assert_eq!(ok["ext"], json!(["mux/1"]));
    let gwh = n.relay.push().unwrap().gateway_host.clone();
    send(&mut m, json!({"type":"PushSet","ref":"p","gateway":gwh,"push_id":push_id('a'),"mailboxes":[k.pk]})).await;
    assert_eq!(recv(&mut m).await["code"], "unknown_type");
    send(&mut m, json!({"type":"PushClear","ref":"q","mailboxes":[k.pk]})).await;
    assert_eq!(recv(&mut m).await["code"], "unknown_type");
    assert_eq!(subs(&n, &k), None);

    // The info document names the gateway host.
    let mut s = TcpStream::connect(n.addr).await.unwrap();
    s.write_all(b"GET /.well-known/epicbox.json HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8_lossy(&out).to_string();
    let doc: Value = serde_json::from_str(text.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(doc["features"]["push/1"], json!({"gateway": gwh}));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn push_is_not_offered_without_a_push_section() {
    let dir = tempfile::tempdir().unwrap();
    let n = start(dir.path(), None, |_| {}).await;
    let k = Key::new();
    let (mut m, ok) = mux(&n, json!(["mux/1", "push/1"]), &[&k]).await;
    assert_eq!(ok["ext"], json!(["mux/1"]));
    send(&mut m, json!({"type":"PushSet","ref":"p","gateway":"x","push_id":push_id('a'),"mailboxes":[k.pk]})).await;
    assert_eq!(recv(&mut m).await["code"], "unknown_type");
    let mut s = TcpStream::connect(n.addr).await.unwrap();
    s.write_all(b"GET /.well-known/epicbox.json HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    assert!(!String::from_utf8_lossy(&out).contains("push/1"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pushset_and_pushclear_rules() {
    let dir = tempfile::tempdir().unwrap();
    let gw = gateway(202, false).await;
    let n = start(dir.path(), Some(gw.url()), |_| {}).await;
    let (a, b, stranger) = (Key::new(), Key::new(), Key::new());
    let (mut m, _) = mux(&n, json!(["mux/1", "push/1"]), &[&a, &b]).await;

    // Attached mailboxes are set; others are skipped. The row is committed before the Ok.
    let r = push_set(&mut m, &n, &push_id('A'), &[&a, &stranger]).await;
    assert_eq!(r, json!({"type":"Ok","ref":"p","push":[a.pk]}));
    assert_eq!(subs(&n, &a).as_deref(), Some(push_id('A').as_str()));
    assert_eq!(subs(&n, &stranger), None);

    // A new PushSet replaces the id.
    let r = push_set(&mut m, &n, &push_id('B'), &[&a, &b]).await;
    assert_eq!(r["push"], json!([a.pk, b.pk]));
    assert_eq!(subs(&n, &a).as_deref(), Some(push_id('B').as_str()));
    assert_eq!(subs(&n, &b).as_deref(), Some(push_id('B').as_str()));

    // Another gateway, a bad push_id and a bad list change nothing.
    send(
        &mut m,
        json!({"type":"PushSet","ref":"x","gateway":"other.example","push_id":push_id('C'),"mailboxes":[a.pk]}),
    )
    .await;
    let e = recv(&mut m).await;
    assert_eq!(
        (e["code"].as_str(), e["kind"].as_str(), e["ref"].as_str()),
        (Some("push_gateway"), Some("InvalidRequest"), Some("x"))
    );
    let gwh = n.relay.push().unwrap().gateway_host.clone();
    for bad in [push_id('C') + "x", "short".to_string(), format!("{}=", "C".repeat(42)), format!("{}+", "C".repeat(42))]
    {
        send(&mut m, json!({"type":"PushSet","ref":"y","gateway":gwh,"push_id":bad,"mailboxes":[a.pk]})).await;
        assert_eq!(recv(&mut m).await["code"], "bad_frame", "{bad}");
    }
    send(&mut m, json!({"type":"PushSet","ref":"z","gateway":gwh,"push_id":push_id('C'),"mailboxes":[]})).await;
    assert_eq!(recv(&mut m).await["code"], "bad_frame");
    send(&mut m, json!({"type":"PushSet","ref":"z","gateway":gwh,"push_id":push_id('C')})).await;
    assert_eq!(recv(&mut m).await["code"], "bad_frame");
    let too_many: Vec<String> = (0..=n.relay.cfg.limits.mux_mailboxes_per_socket).map(|i| format!("k{i}")).collect();
    send(&mut m, json!({"type":"PushClear","ref":"z","mailboxes":too_many})).await;
    assert_eq!(recv(&mut m).await["code"], "bad_frame");
    assert_eq!(subs(&n, &a).as_deref(), Some(push_id('B').as_str()));

    // PushClear: attached only.
    send(&mut m, json!({"type":"PushClear","ref":"c","mailboxes":[a.pk, stranger.pk]})).await;
    assert_eq!(recv(&mut m).await, json!({"type":"Ok","ref":"c"}));
    assert_eq!(subs(&n, &a), None);
    assert!(subs(&n, &b).is_some());

    // Over 30 push frames a minute on a socket.
    let mut last = Value::Null;
    for i in 0..31 {
        send(&mut m, json!({"type":"PushClear","ref":format!("r{i}"),"mailboxes":[a.pk]})).await;
        last = recv(&mut m).await;
    }
    assert_eq!(last["code"], "rate_limited", "{last}");
    assert!(last["retry_after"].as_u64().unwrap() >= 1);
}

// ---- the notifier ----

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn notifies_when_nobody_holds_the_mailbox() {
    let dir = tempfile::tempdir().unwrap();
    let gw = gateway(202, false).await;
    let n = start(dir.path(), Some(gw.url()), |_| {}).await;
    let (alice, bob) = (Key::new(), Key::new());
    let (mut m, _) = mux(&n, json!(["mux/1", "push/1"]), &[&bob]).await;
    push_set(&mut m, &n, &push_id('P'), &[&bob]).await;
    drop(m); // the phone's app goes away: nobody holds the mailbox
    tokio::time::sleep(Duration::from_millis(300)).await;

    let t0 = Instant::now();
    post(&n, &alice, &bob, 1).await;
    assert!(t0.elapsed() < Duration::from_millis(900), "post_slate waited for the notify");
    assert_eq!(gw.count(), 0, "a notify must wait out the delay");
    assert!(gw.wait_for(1, 5).await, "no notify arrived");
    let (id, at) = gw.calls.lock()[0].clone();
    assert_eq!(id, push_id('P'));
    assert!(at.duration_since(t0) >= Duration::from_millis(900), "notified after {:?}", at.duration_since(t0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_notify_body_carries_a_trace_and_the_time_the_mail_was_stored() {
    let dir = tempfile::tempdir().unwrap();
    let gw = gateway(202, false).await;
    let n = start(dir.path(), Some(gw.url()), |_| {}).await;
    let (alice, bob) = (Key::new(), Key::new());
    let (mut m, _) = mux(&n, json!(["mux/1", "push/1"]), &[&bob]).await;
    push_set(&mut m, &n, &push_id('P'), &[&bob]).await;
    drop(m);
    tokio::time::sleep(Duration::from_millis(300)).await;

    let before = now_ms();
    post(&n, &alice, &bob, 1).await;
    let after = now_ms();
    assert!(gw.wait_for(1, 5).await, "no notify arrived");
    let b = gw.bodies.lock()[0].clone();
    assert_eq!(b["push_id"], push_id('P'));
    let trace = b["trace"].as_str().expect("trace is a string");
    assert_eq!(trace.len(), 8, "{trace}");
    assert!(trace.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)), "{trace}");
    let stored = b["stored_at"].as_i64().expect("stored_at is a number");
    assert!((before..=after).contains(&stored), "stored_at {stored} outside {before}..={after}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_duplicate_post_does_not_notify() {
    let dir = tempfile::tempdir().unwrap();
    let gw = gateway(202, false).await;
    let n = start(dir.path(), Some(gw.url()), |_| {}).await;
    let (alice, bob) = (Key::new(), Key::new());
    let (mut m, _) = mux(&n, json!(["mux/1", "push/1"]), &[&bob]).await;
    push_set(&mut m, &n, &push_id('P'), &[&bob]).await;
    drop(m);
    tokio::time::sleep(Duration::from_millis(300)).await;

    post(&n, &alice, &bob, 1).await;
    assert!(gw.wait_for(1, 5).await, "no notify arrived");
    // The same slate again: stored once already, so nothing new to notify about. The interval
    // (3 s) and the delay (1 s) are over well before the wait ends.
    post(&n, &alice, &bob, 1).await;
    tokio::time::sleep(Duration::from_millis(5000)).await;
    assert_eq!(gw.count(), 1, "a duplicate post started a notify");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_subscription_no_notify() {
    let dir = tempfile::tempdir().unwrap();
    let gw = gateway(202, false).await;
    let n = start(dir.path(), Some(gw.url()), |_| {}).await;
    let (alice, bob) = (Key::new(), Key::new());
    post(&n, &alice, &bob, 1).await;
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(gw.count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_holder_that_collects_and_acks_means_no_notify() {
    let dir = tempfile::tempdir().unwrap();
    let gw = gateway(202, false).await;
    let n = start(dir.path(), Some(gw.url()), |_| {}).await;
    let (alice, bob) = (Key::new(), Key::new());
    let (mut m, _) = mux(&n, json!(["mux/1", "push/1"]), &[&bob]).await;
    push_set(&mut m, &n, &push_id('P'), &[&bob]).await;
    post(&n, &alice, &bob, 1).await;
    let mail = recv(&mut m).await;
    assert_eq!(mail["type"], "Mail", "{mail}");
    send(&mut m, json!({"type":"Ack","ref":"k","ids":[mail["id"]]})).await;
    assert_eq!(recv(&mut m).await["type"], "Ok");
    // Past the delay and the holder check.
    tokio::time::sleep(Duration::from_millis(4500)).await;
    assert_eq!(gw.count(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_live_socket_that_never_acks_still_leads_to_a_notify_at_the_holder_check() {
    let dir = tempfile::tempdir().unwrap();
    let gw = gateway(202, false).await;
    let n = start(dir.path(), Some(gw.url()), |_| {}).await;
    let (alice, bob) = (Key::new(), Key::new());
    let (mut m, _) = mux(&n, json!(["mux/1", "push/1"]), &[&bob]).await;
    push_set(&mut m, &n, &push_id('P'), &[&bob]).await;
    let t0 = Instant::now();
    post(&n, &alice, &bob, 1).await;
    let mail = recv(&mut m).await; // delivered, never acknowledged
    assert_eq!(mail["type"], "Mail");
    tokio::time::sleep(Duration::from_millis(1800)).await;
    assert_eq!(gw.count(), 0, "the holder had until the holder check");
    assert!(gw.wait_for(1, 5).await, "no notify at the holder check");
    assert!(gw.calls.lock()[0].1.duration_since(t0) >= Duration::from_millis(2800));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mail_while_a_check_waits_is_one_notify_and_the_interval_spaces_the_next() {
    let dir = tempfile::tempdir().unwrap();
    let gw = gateway(202, false).await;
    let n = start(dir.path(), Some(gw.url()), |p| p.min_interval_s = 4).await;
    let (alice, bob) = (Key::new(), Key::new());
    let (mut m, _) = mux(&n, json!(["mux/1", "push/1"]), &[&bob]).await;
    push_set(&mut m, &n, &push_id('P'), &[&bob]).await;
    drop(m);
    tokio::time::sleep(Duration::from_millis(300)).await;

    post(&n, &alice, &bob, 1).await;
    post(&n, &alice, &bob, 2).await;
    post(&n, &alice, &bob, 3).await;
    assert!(gw.wait_for(1, 5).await);
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(gw.count(), 1, "three posts inside one wait give one notify");
    let first = gw.calls.lock()[0].1;

    // More mail, still unacknowledged, inside the interval: the notify waits for it.
    post(&n, &alice, &bob, 4).await;
    assert!(gw.wait_for(2, 8).await, "the second notify never came");
    let second = gw.calls.lock()[1].1;
    assert!(
        second.duration_since(first) >= Duration::from_millis(3900),
        "spaced by {:?}",
        second.duration_since(first)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_410_deletes_the_subscription_and_other_answers_keep_it() {
    let dir = tempfile::tempdir().unwrap();
    let gw = gateway(500, false).await;
    let n = start(dir.path(), Some(gw.url()), |p| p.min_interval_s = 0).await;
    let (alice, bob) = (Key::new(), Key::new());
    let (mut m, _) = mux(&n, json!(["mux/1", "push/1"]), &[&bob]).await;
    push_set(&mut m, &n, &push_id('P'), &[&bob]).await;
    drop(m);
    tokio::time::sleep(Duration::from_millis(300)).await;

    post(&n, &alice, &bob, 1).await;
    assert!(gw.wait_for(1, 5).await);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(subs(&n, &bob).is_some(), "a 500 must not delete the row");

    gw.status.store(410, Ordering::Relaxed);
    post(&n, &alice, &bob, 2).await;
    assert!(gw.wait_for(2, 5).await);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(subs(&n, &bob), None, "a 410 deletes the row");
    // And it is gone from the file.
    drop(n);
    let reopened = epicmail::push::Subs::open(&dir.path().join("epicmail-push.db")).unwrap();
    assert_eq!(reopened.get(&bob.pk), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_gateway_that_hangs_or_is_down_never_blocks_a_post() {
    let dir = tempfile::tempdir().unwrap();
    let hanging = gateway(202, true).await;
    let n = start(dir.path(), Some(hanging.url()), |_| {}).await;
    let (alice, bob) = (Key::new(), Key::new());
    let (mut m, _) = mux(&n, json!(["mux/1", "push/1"]), &[&bob]).await;
    push_set(&mut m, &n, &push_id('P'), &[&bob]).await;
    drop(m);
    tokio::time::sleep(Duration::from_millis(300)).await;
    for i in 0..5 {
        let t = Instant::now();
        post(&n, &alice, &bob, i).await;
        assert!(t.elapsed() < Duration::from_millis(900), "post {i} took {:?}", t.elapsed());
    }
    assert!(hanging.wait_for(1, 5).await, "the notify was not even tried");

    // A gateway that refuses connections.
    let dir2 = tempfile::tempdir().unwrap();
    let dead = TcpStream::connect(hanging.addr).await.map(|_| ()).is_ok(); // the mock is up
    assert!(dead);
    let closed = {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap()
    };
    let n2 = start(dir2.path(), Some(format!("http://{closed}")), |_| {}).await;
    let (mut m, _) = mux(&n2, json!(["mux/1", "push/1"]), &[&bob]).await;
    push_set(&mut m, &n2, &push_id('Q'), &[&bob]).await;
    drop(m);
    tokio::time::sleep(Duration::from_millis(300)).await;
    post(&n2, &alice, &bob, 1).await;
    tokio::time::sleep(Duration::from_millis(1800)).await;
    assert!(subs(&n2, &bob).is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn housekeeping_deletes_subscriptions_not_refreshed_for_expire_days() {
    let dir = tempfile::tempdir().unwrap();
    let gw = gateway(202, false).await;
    let n = start(dir.path(), Some(gw.url()), |p| p.expire_days = 30).await;
    let (old, fresh) = (Key::new(), Key::new());
    let push = n.relay.push().unwrap().clone();
    push.subs.set(vec![old.pk.clone()], push_id('O'), now_ms() - 31 * 86_400_000).await.unwrap();
    push.subs.set(vec![fresh.pk.clone()], push_id('F'), now_ms() - 29 * 86_400_000).await.unwrap();
    push.housekeeping().await;
    assert_eq!(subs(&n, &old), None);
    assert!(subs(&n, &fresh).is_some());
}
