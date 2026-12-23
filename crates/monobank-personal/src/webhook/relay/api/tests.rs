//! The HTTP API of protocol `relay/1`. Expected values come from plans/webhook-relay.md
//! and the contract agreed with go-monobank-sdk (#231, its "HTTP API" docs), whose tests
//! these follow case by case.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::{HeaderMap, HeaderValue, Method, StatusCode};
use serde_json::{Value, json};
use tokio::time::Instant;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::body::read_key_fields;
use super::credentials::{
    ACCEPTED_FOR, BANK_CHECK_INTERVAL, CheckState, ClientAddr, FAILURE_LIMIT, FAILURE_WINDOW,
    FailureLimiter, IpNet, KNOWN_FOR, KnownTokens, MAX_BANK_WAIT, MAX_CHECK_CACHE,
    MAX_FAILURE_CLIENTS, MAX_KNOWN_TOKENS, Outcome, REFUSED_FOR, client_addr, client_id_of,
    client_key, status_outcome,
};
use super::keys::{KeyFields, KeyId, parse_key};
use super::state::{WriteError, Writer};
use super::{Api, RelayApi, Route, decode_path, serve};
use crate::client::Client;
use crate::client_info::ClientId;
use crate::webhook::relay::accounts::OwnerAccounts;
use crate::webhook::relay::{Direction, Filter, KeyError, KeyRequest, KeyUpdate};

const ADMIN: &str = "synthetic-admin-secret-0123456789abcdef";
const INGRESS: &str = "https://relay.example/mono/hook";
const SAMPLE_KEY: &str = "mrk_abcdefgh23_a-b_c-d_e-f_g-h_i-j_k-l_m-n_o-p_q-r_s-t_u-v";
const OWNER_TOKEN: &str = "owner-token";
/// 2100-01-01, a valid expiry for the tests' whole life.
const FUTURE: i64 = 4_102_444_800;

// ---------------------------------------------------------------- key grammar

#[test]
fn only_the_exact_key_grammar_is_a_key() {
    assert_eq!(SAMPLE_KEY.len(), 58);
    let id = |v: &str| parse_key(v.as_bytes()).map(|id| id.as_str().to_owned());
    assert_eq!(id(SAMPLE_KEY).as_deref(), Some("abcdefgh23"));
    let leading_underscore = format!("mrk_abcdefgh23__{}", "a".repeat(42));
    assert_eq!(id(&leading_underscore).as_deref(), Some("abcdefgh23"));
    let (head, tail) = SAMPLE_KEY.split_at(57);
    for refused in [
        String::new(),
        head.to_owned(),
        format!("{SAMPLE_KEY}a"),
        format!("mrx_{}", &SAMPLE_KEY[4..]),
        format!("MRK_{}", &SAMPLE_KEY[4..]),
        format!("{}-{}", &SAMPLE_KEY[..14], &SAMPLE_KEY[15..]),
        format!("mrk_ABCDEFGH23_{}", &SAMPLE_KEY[15..]),
        format!("mrk_abcdefgh01_{}", &SAMPLE_KEY[15..]),
        format!("{head}="),
        format!("{head}+"),
        format!("mrk_abcdefgh2_{}", &SAMPLE_KEY[14..]),
        format!("{}é", &SAMPLE_KEY[..56]),
    ] {
        assert_eq!(id(&refused), None, "{refused}");
    }
    assert_eq!(tail.len(), 1);
}

#[tokio::test]
async fn issued_keys_have_the_grammar_and_only_their_digest_is_kept() {
    let api = api(RelayApi::new(INGRESS).admin_secret(ADMIN.into()));
    for _ in 0..50 {
        let issued = api.keys.issue(KeyRequest::new("bot").into()).await.unwrap();
        let key = issued.key.expose_secret();
        let id = parse_key(key.as_bytes()).unwrap();
        assert_eq!(id, issued.info.id);
        assert!(!format!("{issued:?}").contains(&key[15..]));
    }
}

// ---------------------------------------------------------------- routes

#[test]
fn routes_and_their_methods() {
    assert_eq!(Route::read("/relay/v1/info"), Some(Route::Info));
    assert_eq!(Route::read("/relay/v1/whoami"), Some(Route::Whoami));
    assert_eq!(Route::read("/relay/v1/keys"), Some(Route::Keys));
    assert_eq!(
        Route::read("/relay/v1/keys/abcdefgh23"),
        Some(Route::Key("abcdefgh23"))
    );
    for none in [
        "/",
        "",
        "/relay/v1/nothing",
        "/relay/v1/keys/",
        "/relay/v1/keys/abcdefgh23/more",
        "/relay/v1/info/",
        "/relay/v1/keys//",
        "/relay/v2/info",
    ] {
        assert_eq!(Route::read(none), None, "{none}");
    }
    assert_eq!(Route::Keys.allow(), "GET, POST");
    assert_eq!(Route::Key("x").allow(), "PATCH, DELETE");
    assert!(!Route::Info.takes(&Method::HEAD));
    assert!(!Route::Info.takes(&Method::OPTIONS));
}

#[test]
fn paths_are_decoded_and_the_query_dropped() {
    assert_eq!(decode_path("/bank/sync?x=1").as_deref(), Some("/bank/sync"));
    assert_eq!(
        decode_path("/relay/v1/%6Beys").as_deref(),
        Some("/relay/v1/keys")
    );
    assert_eq!(
        decode_path("/relay/v1/keys/a%2Fb").as_deref(),
        Some("/relay/v1/keys/a/b")
    );
    assert_eq!(decode_path("/a%zz"), None);
    assert_eq!(decode_path("/a%4"), None);
}

// ---------------------------------------------------------------- limiter

#[test]
fn ten_failures_a_minute_then_wait_for_the_oldest_to_expire() {
    let mut limiter = FailureLimiter::default();
    let start = Instant::now();
    for _ in 0..FAILURE_LIMIT {
        limiter.begin("a", start).unwrap();
        limiter.end("a", true, start);
    }
    assert_eq!(limiter.begin("a", start), Err(Duration::from_secs(60)));
    assert_eq!(
        limiter.begin("a", start + Duration::from_secs(30)),
        Err(Duration::from_secs(30))
    );
    // Less than a second left still says one second.
    assert_eq!(
        limiter.begin("a", start + Duration::from_millis(59_900)),
        Err(Duration::from_secs(1))
    );
    assert!(limiter.begin("b", start).is_ok(), "another client");
    assert!(limiter.begin("a", start + FAILURE_WINDOW).is_ok());
}

#[test]
fn attempts_in_progress_count_toward_the_limit() {
    let mut limiter = FailureLimiter::default();
    let now = Instant::now();
    for _ in 0..FAILURE_LIMIT {
        limiter.begin("a", now).unwrap();
    }
    assert!(limiter.begin("a", now).is_err());
    limiter.end("a", false, now);
    assert!(limiter.begin("a", now).is_ok(), "a success is taken back");
}

#[test]
fn succeeding_clients_take_no_room() {
    let mut limiter = FailureLimiter::default();
    let now = Instant::now();
    for n in 0..3 * MAX_FAILURE_CLIENTS {
        let client = n.to_string();
        limiter.begin(&client, now).unwrap();
        limiter.end(&client, false, now);
    }
    assert_eq!(limiter.len(), 0);
    limiter.begin("failing", now).unwrap();
    limiter.end("failing", true, now);
    let later = now + FAILURE_WINDOW;
    limiter.begin("failing", later).unwrap();
    limiter.end("failing", false, later);
    assert_eq!(
        limiter.len(),
        0,
        "a client whose failures expired is dropped"
    );
}

#[test]
fn a_full_limiter_forgets_the_oldest_last_failure() {
    let mut limiter = FailureLimiter::default();
    let start = Instant::now();
    let fail = |limiter: &mut FailureLimiter, client: &str, at: Instant| {
        limiter.begin(client, at).unwrap();
        limiter.end(client, true, at);
    };
    fail(&mut limiter, "first", start);
    let next = start + Duration::from_secs(1);
    for n in 0..MAX_FAILURE_CLIENTS - 1 {
        fail(&mut limiter, &n.to_string(), next);
    }
    assert_eq!(limiter.len(), MAX_FAILURE_CLIENTS);
    let later = start + Duration::from_secs(2);
    fail(&mut limiter, "first", later);
    fail(&mut limiter, "new", later);
    assert_eq!(limiter.len(), MAX_FAILURE_CLIENTS);
    assert!(limiter.holds("first"));
    assert!(limiter.holds("new"));
    assert!(!limiter.holds("0"), "the oldest last failure made room");
}

// ---------------------------------------------------------------- client address

fn xff(values: &[&str]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for value in values {
        headers.append("x-forwarded-for", value.parse().unwrap());
    }
    headers
}

#[test]
fn client_address_cases() {
    let proxies = [
        IpNet::parse("10.0.0.0/8").unwrap(),
        IpNet::parse("fd00::/8").unwrap(),
    ];
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let cases: [(Option<&str>, &[&str], ClientAddr); 13] = [
        (
            Some("203.0.113.9"),
            &[],
            ClientAddr::Known(ip("203.0.113.9")),
        ),
        (
            Some("203.0.113.9"),
            &["1.1.1.1"],
            ClientAddr::Known(ip("203.0.113.9")),
        ),
        (
            Some("::ffff:203.0.113.9"),
            &[],
            ClientAddr::Known(ip("203.0.113.9")),
        ),
        (None, &[], ClientAddr::Unknown),
        (
            Some("10.0.0.1"),
            &["203.0.113.9"],
            ClientAddr::Known(ip("203.0.113.9")),
        ),
        (
            Some("10.0.0.1"),
            &["1.1.1.1, 203.0.113.9, 10.0.0.2"],
            ClientAddr::Known(ip("203.0.113.9")),
        ),
        (
            Some("10.0.0.1"),
            &["1.1.1.1", "203.0.113.9"],
            ClientAddr::Known(ip("203.0.113.9")),
        ),
        (
            Some("10.0.0.1"),
            &["10.0.0.3, 10.0.0.2"],
            ClientAddr::Known(ip("10.0.0.3")),
        ),
        (Some("10.0.0.1"), &[], ClientAddr::Known(ip("10.0.0.1"))),
        (
            Some("10.0.0.1"),
            &["203.0.113.9:80"],
            ClientAddr::Known(ip("203.0.113.9")),
        ),
        (
            Some("10.0.0.1"),
            &["[2001:db8::7]:443"],
            ClientAddr::Known(ip("2001:db8::7")),
        ),
        (
            Some("10.0.0.1"),
            &["unknown"],
            ClientAddr::UnknownVia(ip("10.0.0.1")),
        ),
        (
            Some("fd00::1"),
            &["2001:db8::7"],
            ClientAddr::Known(ip("2001:db8::7")),
        ),
    ];
    for (peer, hops, want) in cases {
        assert_eq!(
            client_addr(peer.map(ip), &xff(hops), &proxies),
            want,
            "{peer:?} {hops:?}"
        );
    }
}

#[test]
fn ipv6_counts_by_its_64_and_unknown_hops_per_proxy() {
    let ip = |s: &str| ClientAddr::Known(s.parse().unwrap());
    assert_eq!(
        client_key(ip("2001:db8:1:2::1")),
        client_key(ip("2001:db8:1:2:ffff::9"))
    );
    assert_ne!(
        client_key(ip("2001:db8:1:2::1")),
        client_key(ip("2001:db8:1:3::1"))
    );
    assert_eq!(client_key(ClientAddr::Unknown), "");
    assert_eq!(
        client_key(ClientAddr::UnknownVia("10.0.0.1".parse().unwrap())),
        "unknown@10.0.0.1"
    );
}

#[test]
fn trusted_proxy_networks() {
    assert!(IpNet::parse("10.0.0.0/33").is_none());
    assert!(IpNet::parse("10.0.0.0/").is_none());
    assert!(IpNet::parse("10.0.0.0/+8").is_none());
    assert!(IpNet::parse("proxy").is_none());
    assert_eq!(IpNet::parse("10.1.2.3/8"), IpNet::parse("10.0.0.0/8"));
}

// ---------------------------------------------------------------- token memory

fn digest(n: usize) -> [u8; 32] {
    let mut d = [0_u8; 32];
    d[..8].copy_from_slice(&(n as u64).to_le_bytes());
    d
}

#[test]
fn accepted_tokens_are_remembered_for_a_day_and_bounded() {
    let mut known = KnownTokens::default();
    let now = Instant::now();
    known.add(digest(0), now);
    assert!(known.has(&digest(0), now + KNOWN_FOR - Duration::from_secs(1)));
    assert!(!known.has(&digest(0), now + KNOWN_FOR));
    for n in 0..=MAX_KNOWN_TOKENS {
        known.add(digest(n), now);
    }
    assert_eq!(known.len(), MAX_KNOWN_TOKENS);
    assert!(!known.has(&digest(0), now), "the oldest went");
    assert!(known.has(&digest(MAX_KNOWN_TOKENS), now));
}

#[test]
fn the_relay_asks_the_bank_once_per_five_seconds_except_for_known_tokens() {
    let mut state = CheckState::default();
    let now = Instant::now();
    assert_eq!(state.reserve(&digest(1), now), Duration::ZERO);
    assert_eq!(state.reserve(&digest(2), now), BANK_CHECK_INTERVAL);
    assert_eq!(
        state.reserve(&digest(2), now + Duration::from_secs(2)),
        Duration::from_secs(3)
    );
    state.store(digest(1), Outcome::Accepted, Duration::ZERO, now);
    assert_eq!(
        state.reserve(&digest(1), now),
        Duration::ZERO,
        "known: no turn"
    );
    assert_eq!(
        state.reserve(&digest(2), now),
        BANK_CHECK_INTERVAL,
        "and took none"
    );
    state.store(digest(1), Outcome::Refused, Duration::ZERO, now);
    assert_eq!(
        state.reserve(&digest(1), now),
        BANK_CHECK_INTERVAL,
        "a refusal forgets it"
    );
}

#[test]
fn answers_are_kept_for_their_time() {
    let mut state = CheckState::default();
    let now = Instant::now();
    state.store(digest(1), Outcome::Accepted, Duration::ZERO, now);
    state.store(digest(2), Outcome::Refused, Duration::ZERO, now);
    state.store(digest(3), Outcome::Unavailable, Duration::from_secs(7), now);
    let just_before = |d: Duration| now + d - Duration::from_millis(1);
    assert_eq!(
        state.cached(&digest(1), just_before(ACCEPTED_FOR)),
        Some((Outcome::Accepted, Duration::ZERO))
    );
    assert_eq!(state.cached(&digest(1), now + ACCEPTED_FOR), None);
    assert_eq!(
        state.cached(&digest(2), just_before(REFUSED_FOR)),
        Some((Outcome::Refused, Duration::ZERO))
    );
    assert_eq!(state.cached(&digest(2), now + REFUSED_FOR), None);
    assert_eq!(
        state.cached(&digest(3), now + Duration::from_secs(2)),
        Some((Outcome::Unavailable, Duration::from_secs(5)))
    );
    assert_eq!(state.cached(&digest(3), now + Duration::from_secs(7)), None);
    // An outage changes nothing in what is known about a token.
    state.store(digest(1), Outcome::Unavailable, Duration::from_secs(5), now);
    assert!(state.known().has(&digest(1), now));
}

#[test]
fn the_answer_cache_is_bounded() {
    let mut state = CheckState::default();
    let now = Instant::now();
    for n in 0..MAX_CHECK_CACHE + 10 {
        state.store(digest(n), Outcome::Refused, Duration::ZERO, now);
    }
    assert_eq!(state.cache_len(), MAX_CHECK_CACHE);
}

#[test]
fn only_401_and_403_refuse_a_token() {
    let five = BANK_CHECK_INTERVAL;
    assert_eq!(
        status_outcome(StatusCode::UNAUTHORIZED, None),
        (Outcome::Refused, Duration::ZERO)
    );
    assert_eq!(
        status_outcome(StatusCode::FORBIDDEN, Some(Duration::from_secs(9))),
        (Outcome::Refused, Duration::ZERO)
    );
    for (status, retry_after, wait) in [
        (429, None, five),
        (429, Some(1), five),
        (429, Some(120), Duration::from_secs(120)),
        (503, Some(3600), MAX_BANK_WAIT),
        (500, None, five),
        (404, None, five),
        (400, None, five),
        (302, None, five),
    ] {
        assert_eq!(
            status_outcome(
                StatusCode::from_u16(status).unwrap(),
                retry_after.map(Duration::from_secs)
            ),
            (Outcome::Unavailable, wait),
            "{status}"
        );
    }
}

#[test]
fn the_client_id_is_one_string_member() {
    assert_eq!(
        client_id_of(br#"{"clientId":"c1","name":"N"}"#).as_deref(),
        Some("c1")
    );
    for body in [
        &br#"{"name":"N"}"#[..],
        br#"{"clientId":1}"#,
        br#"{"clientId":null}"#,
        br#"{"clientId":"a","clientId":"b"}"#,
        br#"["clientId"]"#,
        b"",
    ] {
        assert_eq!(
            client_id_of(body),
            None,
            "{}",
            String::from_utf8_lossy(body)
        );
    }
}

// ---------------------------------------------------------------- bodies

#[test]
fn key_bodies_are_read_strictly() {
    let ok = [
        "{}",
        r#"{"expiresAt":null}"#,
        r#"{"\u006eame":"x"}"#,
        r#"{"name":"x","scope":{"accounts":["a"],"mcc":[1,[2,3]]},"maxTargets":3,"expiresAt":4102444800}"#,
        " {\"name\":\"x\"} ",
    ];
    for body in ok {
        assert!(read_key_fields(body.as_bytes()).is_ok(), "{body}");
    }
    let bad_request: [&[u8]; 23] = [
        b"",
        b"[]",
        b"{} {}",
        br#"{"name":"x"}x"#,
        br#"{"name":"a","name":"b"}"#,
        br#"{"name":"a","\u006eame":"b"}"#,
        br#"{"scope":{},"scope":{"direction":"debit"}}"#,
        br#"{"scope":{"direction":"credit"},"SCOPE":null}"#,
        br#"{"name":"x","admin":true}"#,
        br#"{"name":1}"#,
        br#"{"name":null}"#,
        br#"{"name":"\ud800"}"#,
        b"{\"name\":\"\xff\"}",
        b"{\"\xff\":1}",
        br#"{"maxTargets":0}"#,
        br#"{"maxTargets":-1}"#,
        br#"{"maxTargets":1.0}"#,
        br#"{"maxTargets":1e1}"#,
        br#"{"maxTargets":"2"}"#,
        br#"{"maxTargets":2147483648}"#,
        br#"{"expiresAt":-0}"#,
        br#"{"expiresAt":"2030-01-01"}"#,
        br#"{"expiresAt":9223372036854775808}"#,
    ];
    for body in bad_request {
        let error = read_key_fields(body).unwrap_err();
        assert!(
            matches!(error, super::body::BodyError::Request(_)),
            "{}: {error:?}",
            String::from_utf8_lossy(body)
        );
    }
    let bad_filter: [&[u8]; 9] = [
        br#"{"scope":null}"#,
        br#"{"scope":[]}"#,
        br#"{"scope":{"accounts":[]}}"#,
        br#"{"scope":{"hold":true,"hold":false}}"#,
        br#"{"scope":{"Hold":true}}"#,
        br#"{"scope":{"accounts":["\ud800"]}}"#,
        br#"{"scope":{"hold":null}}"#,
        br#"{"scope":{"minAmount":-0}}"#,
        b"{\"scope\":{\"accounts\":[\"\xff\"]}}",
    ];
    for body in bad_filter {
        let error = read_key_fields(body).unwrap_err();
        assert!(
            matches!(error, super::body::BodyError::Filter(_)),
            "{}: {error:?}",
            String::from_utf8_lossy(body)
        );
    }
}

#[test]
fn an_unknown_field_is_named_cut_and_escaped() {
    let long = "ж".repeat(100);
    let body = format!(r#"{{"{long}":1}}"#);
    let super::body::BodyError::Request(text) = read_key_fields(body.as_bytes()).unwrap_err()
    else {
        panic!("not BAD_REQUEST");
    };
    assert_eq!(text, format!("unknown field \"{}\"", "ж".repeat(64)));
    let super::body::BodyError::Request(text) =
        read_key_fields(br#"{"a\"b\u0001":1}"#).unwrap_err()
    else {
        panic!("not BAD_REQUEST");
    };
    assert_eq!(text, r#"unknown field "a\"b\u0001""#);
}

#[test]
fn a_body_over_64_kib_is_refused() {
    let ids = vec![r#""acc-0""#; (64 << 10) / 8].join(",");
    let body = format!(r#"{{"scope":{{"accounts":[{ids}]}}}}"#);
    assert!(body.len() > 64 << 10);
    assert!(matches!(
        read_key_fields(body.as_bytes()),
        Err(super::body::BodyError::Request(_))
    ));
}

// ---------------------------------------------------------------- the API

/// A clock the tests set, in unix seconds.
#[derive(Clone)]
struct TestClock(Arc<AtomicI64>);

impl TestClock {
    fn new() -> Self {
        Self(Arc::new(AtomicI64::new(1_800_000_000)))
    }

    fn advance(&self, seconds: i64) {
        self.0.fetch_add(seconds, Ordering::SeqCst);
    }

    fn get(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn api(config: RelayApi) -> Api {
    api_with(config, None, &TestClock::new())
}

fn api_with(config: RelayApi, owner: Option<Arc<OwnerAccounts>>, clock: &TestClock) -> Api {
    let clock = clock.clone();
    config
        .build_with(owner, Arc::new(move || clock.get()))
        .unwrap()
}

fn admin_api() -> Api {
    api(RelayApi::new(INGRESS).admin_secret(ADMIN.into()))
}

struct Answer {
    status: u16,
    headers: HeaderMap,
    body: Value,
}

async fn call_with(
    api: &Api,
    method: Method,
    path: &str,
    headers: HeaderMap,
    body: &str,
    peer: Option<&str>,
) -> Answer {
    let response = serve(
        Some(api),
        false,
        &method,
        path,
        &headers,
        body.as_bytes(),
        peer.map(|p| p.parse().unwrap()),
    )
    .await
    .into_response();
    assert_eq!(response.headers()["x-mono-relay"], "1");
    assert_eq!(response.headers()["cache-control"], "no-store");
    let value = if response.body().is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(response.body()).unwrap()
    };
    Answer {
        status: response.status().as_u16(),
        headers: response.headers().clone(),
        body: value,
    }
}

fn token(value: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if !value.is_empty() {
        headers.insert(
            "x-token",
            HeaderValue::from_bytes(value.as_bytes()).unwrap(),
        );
    }
    headers
}

async fn call(api: &Api, method: Method, path: &str, credential: &str, body: &str) -> Answer {
    call_with(api, method, path, token(credential), body, None).await
}

fn code(answer: &Answer) -> &str {
    answer.body["errCode"].as_str().unwrap_or("")
}

#[tokio::test]
async fn info_needs_no_credential() {
    let api = admin_api();
    let answer = call(&api, Method::GET, "/relay/v1/info", "", "").await;
    assert_eq!(answer.status, 200);
    assert_eq!(answer.body, json!({"protocol": "relay/1"}));
    assert_eq!(answer.headers["content-type"], "application/json");
}

#[tokio::test]
async fn bank_paths_unknown_paths_and_methods() {
    let api = admin_api();
    for path in [
        "/bank/sync",
        "/bank/currency",
        "/bank",
        "/bank/",
        "/bank/sync?x=1",
    ] {
        for credential in ["", ADMIN] {
            let answer = call(&api, Method::GET, path, credential, "").await;
            assert_eq!((answer.status, code(&answer)), (404, "NOT_FOUND"), "{path}");
        }
        let answer = call(&api, Method::POST, path, "", "").await;
        assert_eq!(answer.status, 404, "/bank/* stays 404 for every method");
    }
    for (method, path) in [
        (Method::GET, "/"),
        (Method::GET, "/relay/v1/nothing"),
        (Method::POST, "/relay/v1/nothing"),
        (Method::PATCH, "/relay/v1/keys/zzzzzzzzzz"),
        (Method::DELETE, "/relay/v1/keys/zzzzzzzzzz"),
        (Method::GET, "/relay/v1/keys/"),
        (Method::GET, "/relay/v1/keys/abcdefgh23/more"),
        (Method::GET, "/relay/v2/info"),
        (Method::PATCH, "/relay/v1/keys/../keys"),
        (Method::PATCH, "/relay/v1/keys/not-an-id"),
    ] {
        let answer = call(&api, method.clone(), path, ADMIN, "{}").await;
        assert_eq!(
            (answer.status, code(&answer)),
            (404, "NOT_FOUND"),
            "{method} {path}"
        );
    }
    let other = Method::from_bytes(b"OTHER").unwrap();
    for (path, allow) in [
        ("/relay/v1/info", "GET"),
        ("/relay/v1/whoami", "GET"),
        ("/relay/v1/keys", "GET, POST"),
        ("/relay/v1/keys/abcdefgh23", "PATCH, DELETE"),
    ] {
        for method in [
            Method::GET,
            Method::HEAD,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
            other.clone(),
        ] {
            if allow.split(", ").any(|m| m == method.as_str()) {
                continue;
            }
            // Without a credential: the method is refused first.
            let answer = call(&api, method.clone(), path, "", "").await;
            assert_eq!(answer.status, 405, "{method} {path}");
            assert_eq!(answer.headers["allow"], allow);
            assert_eq!(code(&answer), "METHOD_NOT_ALLOWED");
        }
    }
    let answer = call(&api, Method::GET, "/a%zz", "", "").await;
    assert_eq!((answer.status, code(&answer)), (400, "BAD_REQUEST"));
}

#[tokio::test]
async fn without_the_api_every_path_is_404_and_stopping_is_503() {
    for path in ["/relay/v1/info", "/relay/v1/whoami"] {
        let response = serve(
            None,
            false,
            &Method::GET,
            path,
            &HeaderMap::new(),
            b"",
            None,
        )
        .await
        .into_response();
        assert_eq!(response.status(), 404);
    }
    let api = admin_api();
    for (path, method, status, want) in [
        ("/relay/v1/whoami", Method::GET, 503, "SHUTTING_DOWN"),
        ("/relay/v1/nothing", Method::GET, 503, "SHUTTING_DOWN"),
        ("/relay/v1/info", Method::POST, 503, "SHUTTING_DOWN"),
        ("/bank/sync", Method::GET, 404, "NOT_FOUND"),
    ] {
        let response = serve(Some(&api), true, &method, path, &token(ADMIN), b"", None)
            .await
            .into_response();
        assert_eq!(response.status(), status, "{path}");
        let body: Value = serde_json::from_slice(response.body()).unwrap();
        assert_eq!(body["errCode"], want);
    }
}

#[tokio::test]
async fn whoami_of_each_credential() {
    let api = admin_api();
    let issued = api
        .keys
        .issue(
            KeyRequest::new("bot")
                .scope(Filter::default().direction(Direction::Credit))
                .max_targets(2)
                .expires_at(jiff::Timestamp::from_second(FUTURE).unwrap())
                .into(),
        )
        .await
        .unwrap();
    let answer = call(
        &api,
        Method::GET,
        "/relay/v1/whoami",
        issued.key.expose_secret(),
        "",
    )
    .await;
    assert_eq!(answer.status, 200);
    assert_eq!(
        answer.body,
        json!({"kind":"key","id":issued.info.id.as_str(),"name":"bot","scope":{"direction":"credit"},"maxTargets":2,"expiresAt":FUTURE})
    );
    let answer = call(&api, Method::GET, "/relay/v1/whoami", ADMIN, "").await;
    assert_eq!(
        answer.body,
        json!({"kind":"admin","id":"admin","name":"admin","scope":{},"maxTargets":null,"expiresAt":null})
    );
}

#[tokio::test]
async fn credentials_that_are_not_accepted() {
    let api = admin_api();
    let issued = api.keys.issue(KeyRequest::new("").into()).await.unwrap();
    let key = issued.key.expose_secret().to_owned();
    let last = if key.ends_with('A') { "B" } else { "A" };
    let wrong = format!("{}{last}", &key[..57]);
    let answer = call(&api, Method::GET, "/relay/v1/whoami", "", "").await;
    assert_eq!((answer.status, code(&answer)), (401, "UNAUTHORIZED"));
    let mut empty = HeaderMap::new();
    empty.insert("x-token", HeaderValue::from_static(""));
    let answer = call_with(&api, Method::GET, "/relay/v1/whoami", empty, "", None).await;
    assert_eq!(answer.status, 401);
    for credential in [
        format!("mrk_zzzzzzzzzz_{}", &key[15..]),
        wrong,
        format!("{ADMIN}x"),
        "some-token".to_owned(),
        format!("mrk_{ADMIN}"),
    ] {
        let answer = call(&api, Method::GET, "/relay/v1/whoami", &credential, "").await;
        assert_eq!(
            (answer.status, code(&answer)),
            (403, "FORBIDDEN"),
            "{credential}"
        );
    }
    let mut twice = HeaderMap::new();
    twice.append("x-token", ADMIN.parse().unwrap());
    twice.append("x-token", ADMIN.parse().unwrap());
    let answer = call_with(&api, Method::GET, "/relay/v1/whoami", twice, "", None).await;
    assert_eq!(answer.status, 403, "X-Token twice is not accepted");
}

#[tokio::test]
async fn keys_over_http() {
    let api = admin_api();
    let answer = call(
        &api,
        Method::POST,
        "/relay/v1/keys",
        ADMIN,
        r#"{"name":"family bot","scope":{"accounts":["jar-1"],"direction":"credit"},"maxTargets":2,"expiresAt":4102444800}"#,
    )
    .await;
    assert_eq!(answer.status, 200, "{}", answer.body);
    let id = answer.body["id"].as_str().unwrap().to_owned();
    let key = answer.body["key"].as_str().unwrap().to_owned();
    assert_eq!(parse_key(key.as_bytes()).unwrap().as_str(), id);

    let answer = call(&api, Method::GET, "/relay/v1/keys", ADMIN, "").await;
    assert_eq!(answer.status, 200);
    assert!(
        !answer.body.to_string().contains(&key[15..]),
        "shown only when issued"
    );
    assert_eq!(
        answer.body,
        json!({"keys":[{"id":id,"name":"family bot","scope":{"accounts":["jar-1"],"direction":"credit"},
            "maxTargets":2,"expiresAt":FUTURE,"createdAt":1_800_000_000,"lastUsedAt":null}]})
    );

    // The new key works, but may not manage keys.
    assert_eq!(
        call(&api, Method::GET, "/relay/v1/whoami", &key, "")
            .await
            .status,
        200
    );
    let one = format!("/relay/v1/keys/{id}");
    for (method, path, body) in [
        (Method::GET, "/relay/v1/keys", ""),
        (Method::POST, "/relay/v1/keys", "{}"),
        (Method::PATCH, one.as_str(), r#"{"maxTargets":9}"#),
        (Method::DELETE, one.as_str(), ""),
    ] {
        let answer = call(&api, method.clone(), path, &key, body).await;
        assert_eq!(
            (answer.status, code(&answer)),
            (403, "FORBIDDEN"),
            "{method} {path}"
        );
    }
    // An error of the body goes only to those who may manage keys.
    let answer = call(
        &api,
        Method::POST,
        "/relay/v1/keys",
        &key,
        r#"{"secret-field":1}"#,
    )
    .await;
    assert!(!answer.body.to_string().contains("secret-field"));

    let answer = call(
        &api,
        Method::PATCH,
        &one,
        ADMIN,
        r#"{"name":"renamed","scope":{},"expiresAt":null}"#,
    )
    .await;
    assert_eq!(answer.status, 200, "{}", answer.body);
    assert_eq!(answer.body["name"], "renamed");
    assert_eq!(answer.body["scope"], json!({}));
    assert_eq!(answer.body["expiresAt"], Value::Null);
    assert_eq!(answer.body["maxTargets"], 2);
    assert_eq!(
        answer.body["lastUsedAt"], 1_800_000_000,
        "the key was used for whoami"
    );

    let answer = call(&api, Method::DELETE, &one, ADMIN, "").await;
    assert_eq!(answer.status, 204);
    assert_eq!(answer.body, Value::Null);
    assert!(!answer.headers.contains_key("content-type"));
    assert_eq!(
        call(&api, Method::GET, "/relay/v1/whoami", &key, "")
            .await
            .status,
        403
    );
    let answer = call(&api, Method::DELETE, &one, ADMIN, "").await;
    assert_eq!((answer.status, code(&answer)), (404, "NOT_FOUND"));
}

#[tokio::test]
async fn too_many_keys_is_409() {
    let api = api(RelayApi::new(INGRESS)
        .admin_secret(ADMIN.into())
        .max_keys(1));
    assert_eq!(
        call(&api, Method::POST, "/relay/v1/keys", ADMIN, "{}")
            .await
            .status,
        200
    );
    let answer = call(&api, Method::POST, "/relay/v1/keys", ADMIN, "{}").await;
    assert_eq!((answer.status, code(&answer)), (409, "TOO_MANY_KEYS"));
}

#[tokio::test]
async fn name_and_expiry_bounds_in_post_and_patch() {
    let api = admin_api();
    let issued = api.keys.issue(KeyRequest::new("").into()).await.unwrap();
    let one = format!("/relay/v1/keys/{}", issued.info.id);
    for (body, want) in [
        (format!(r#"{{"name":"{}"}}"#, "a".repeat(256)), 200),
        (format!(r#"{{"name":"{}"}}"#, "a".repeat(257)), 400),
        (format!(r#"{{"name":"{}"}}"#, "ї".repeat(128)), 200),
        (format!(r#"{{"name":"{}"}}"#, "ї".repeat(129)), 400),
        (r#"{"expiresAt":253402300799}"#.to_owned(), 200),
        (r#"{"expiresAt":253402300800}"#.to_owned(), 400),
        (r#"{"expiresAt":9223372036854775807}"#.to_owned(), 400),
        (r#"{"expiresAt":1800000000}"#.to_owned(), 400),
        (r#"{"expiresAt":1800000001}"#.to_owned(), 200),
        (r#"{"expiresAt":0}"#.to_owned(), 400),
    ] {
        for (method, path) in [
            (Method::POST, "/relay/v1/keys"),
            (Method::PATCH, one.as_str()),
        ] {
            let answer = call(&api, method.clone(), path, ADMIN, &body).await;
            assert_eq!(answer.status, want, "{method} {body}");
            if want != 200 {
                assert_eq!(code(&answer), "BAD_REQUEST");
            }
        }
    }
    assert!(matches!(
        api.keys
            .issue(KeyRequest::new("a".repeat(257)).into())
            .await,
        Err(KeyError::Invalid(_))
    ));
    assert!(matches!(
        api.keys
            .issue(KeyRequest::new("").max_targets(0).into())
            .await,
        Err(KeyError::Invalid(_))
    ));
}

#[tokio::test]
async fn an_expired_key_is_refused_listed_nowhere_and_not_found() {
    let clock = TestClock::new();
    let api = api_with(
        RelayApi::new(INGRESS).admin_secret(ADMIN.into()),
        None,
        &clock,
    );
    let request =
        KeyRequest::new("").expires_at(jiff::Timestamp::from_second(clock.get() + 60).unwrap());
    let issued = api.keys.issue(request.into()).await.unwrap();
    let key = issued.key.expose_secret();
    assert_eq!(
        call(&api, Method::GET, "/relay/v1/whoami", key, "")
            .await
            .status,
        200
    );
    clock.advance(60);
    assert_eq!(
        call(&api, Method::GET, "/relay/v1/whoami", key, "")
            .await
            .status,
        403
    );
    assert_eq!(api.keys.list(), Vec::new());
    let one = format!("/relay/v1/keys/{}", issued.info.id);
    assert_eq!(
        call(&api, Method::PATCH, &one, ADMIN, "{}").await.status,
        404
    );
    assert_eq!(
        call(&api, Method::DELETE, &one, ADMIN, "").await.status,
        404
    );
}

// ---------------------------------------------------------------- limits over HTTP

fn wrong_key(n: usize) -> String {
    format!("mrk_zzzzzzzzzz_{:_>43}", n)
}

#[tokio::test(start_paused = true)]
async fn failed_credentials_are_limited_per_address() {
    let api = admin_api();
    let limited = Some("198.51.100.7");
    let get = |credential: &str, peer: Option<&'static str>| {
        call_with(
            &api,
            Method::GET,
            "/relay/v1/whoami",
            token(credential),
            "",
            peer,
        )
    };
    for _ in 0..3 {
        assert_eq!(
            get("", limited).await.status,
            401,
            "a missing token is not a failure"
        );
    }
    for n in 0..FAILURE_LIMIT {
        assert_eq!(get(&wrong_key(n), limited).await.status, 403);
    }
    let answer = get(&wrong_key(99), limited).await;
    assert_eq!((answer.status, code(&answer)), (429, "RATE_LIMITED"));
    assert_eq!(answer.headers["retry-after"], "60");
    assert_eq!(
        get(ADMIN, limited).await.status,
        429,
        "nothing else is checked"
    );
    assert_eq!(
        get(ADMIN, Some("203.0.113.5")).await.status,
        200,
        "own counter"
    );
    tokio::time::advance(Duration::from_secs(30)).await;
    assert_eq!(get(ADMIN, limited).await.headers["retry-after"], "30");
    tokio::time::advance(Duration::from_secs(30)).await;
    assert_eq!(get(ADMIN, limited).await.status, 200);
}

#[tokio::test(start_paused = true)]
async fn a_valid_key_passes_a_limited_address() {
    let api = admin_api();
    let issued = api.keys.issue(KeyRequest::new("").into()).await.unwrap();
    let key = issued.key.expose_secret();
    let peer = Some("198.51.100.7");
    for n in 0..FAILURE_LIMIT {
        call_with(
            &api,
            Method::GET,
            "/relay/v1/whoami",
            token(&wrong_key(n)),
            "",
            peer,
        )
        .await;
    }
    let answer = call_with(&api, Method::GET, "/relay/v1/whoami", token(key), "", peer).await;
    assert_eq!(answer.status, 200);
    let answer = call_with(&api, Method::GET, "/relay/v1/keys", token(key), "", peer).await;
    assert_eq!(answer.status, 403, "accepted, but may not manage keys");
    let answer = call_with(
        &api,
        Method::GET,
        "/relay/v1/whoami",
        token(&wrong_key(1)),
        "",
        peer,
    )
    .await;
    assert_eq!(answer.status, 429, "a wrong key from there still is 429");
}

#[tokio::test(start_paused = true)]
async fn ipv6_by_64_and_unknown_addresses_together() {
    let api = admin_api();
    for n in 0..FAILURE_LIMIT {
        let peer = format!("2001:db8:1:2::{:x}", n + 1);
        call_with(
            &api,
            Method::GET,
            "/relay/v1/whoami",
            token(&wrong_key(n)),
            "",
            Some(&peer),
        )
        .await;
    }
    let get = |peer: Option<&'static str>| {
        call_with(
            &api,
            Method::GET,
            "/relay/v1/whoami",
            token(ADMIN),
            "",
            peer,
        )
    };
    assert_eq!(get(Some("2001:db8:1:2:ffff::1")).await.status, 429);
    assert_eq!(get(Some("2001:db8:1:3::1")).await.status, 200);
    for n in 0..FAILURE_LIMIT {
        call_with(
            &api,
            Method::GET,
            "/relay/v1/whoami",
            token(&wrong_key(n)),
            "",
            None,
        )
        .await;
    }
    assert_eq!(get(None).await.status, 429, "no address shares one counter");
}

#[tokio::test(start_paused = true)]
async fn unknown_hops_are_counted_per_proxy() {
    let api = &api(RelayApi::new(INGRESS)
        .admin_secret(ADMIN.into())
        .trusted_proxies(["10.0.0.0/8"]));
    let via = |credential: String, hop: &'static str| {
        let mut headers = token(&credential);
        headers.insert("x-forwarded-for", hop.parse().unwrap());
        async move {
            call_with(
                api,
                Method::GET,
                "/relay/v1/whoami",
                headers,
                "",
                Some("10.0.0.1"),
            )
            .await
            .status
        }
    };
    for n in 0..FAILURE_LIMIT {
        assert_eq!(via(wrong_key(n), "unknown").await, 403);
    }
    assert_eq!(via(ADMIN.to_owned(), "unknown").await, 429);
    assert_eq!(via(ADMIN.to_owned(), "203.0.113.9:4444").await, 200);
    let answer = call_with(api, Method::GET, "/relay/v1/whoami", token(ADMIN), "", None).await;
    assert_eq!(
        answer.status, 200,
        "not the counter of peers without an address"
    );
}

#[tokio::test]
async fn parallel_attempts_cannot_pass_the_limit() {
    let api = Arc::new(admin_api());
    let tasks: Vec<_> = (0..64)
        .map(|n| {
            let api = Arc::clone(&api);
            tokio::spawn(async move {
                call_with(
                    &api,
                    Method::GET,
                    "/relay/v1/whoami",
                    token(&wrong_key(n)),
                    "",
                    Some("198.51.100.7"),
                )
                .await
                .status
            })
        })
        .collect();
    let mut forbidden = 0;
    for task in tasks {
        match task.await.unwrap() {
            403 => forbidden += 1,
            429 => {}
            other => panic!("{other}"),
        }
    }
    assert!(forbidden <= FAILURE_LIMIT);
}

// ---------------------------------------------------------------- build checks

#[test]
fn build_refuses_bad_options() {
    let build = |config: RelayApi| config.build_with(None, Arc::new(|| 0)).map(|_| ());
    assert!(build(RelayApi::new(INGRESS).admin_secret("x".repeat(31).into())).is_err());
    assert!(build(RelayApi::new(INGRESS).admin_secret("ї".repeat(31).into())).is_err());
    assert!(build(RelayApi::new(INGRESS).admin_secret(SAMPLE_KEY.into())).is_err());
    assert!(build(RelayApi::new(INGRESS).admin_secret("x".repeat(32).into())).is_ok());
    assert!(build(RelayApi::new(INGRESS).admin_secret("".into())).is_ok());
    assert!(build(RelayApi::new("not a url")).is_err());
    assert!(build(RelayApi::new("https://u:p@relay.example/")).is_err());
    assert!(
        build(RelayApi::new("http://relay.example/hook")).is_ok(),
        "behind a proxy"
    );
    assert!(build(RelayApi::new(INGRESS).max_keys(0)).is_err());
    assert!(build(RelayApi::new(INGRESS).trusted_proxies(["proxy"])).is_err());
    assert!(build(RelayApi::new(INGRESS).account_token_check(Client::new("x"))).is_err());
    assert!(
        build(
            RelayApi::new(INGRESS)
                .account_token_check(Client::new("x"))
                .account_client_id(ClientId::from("c1"))
        )
        .is_ok()
    );
}

#[test]
fn debug_shows_no_secret() {
    let config = RelayApi::new("https://relay.example/mono/secret-path")
        .admin_secret(ADMIN.into())
        .account_client_id(ClientId::from("client-id-1"));
    let text = format!("{config:?}");
    assert!(
        !text.contains("secret-path") && !text.contains(ADMIN) && !text.contains("client-id-1"),
        "{text}"
    );
    let update = KeyUpdate::new().name("Олена's bot");
    assert!(!format!("{update:?}").contains("Олена"));
    assert!(!format!("{:?}", KeyRequest::new("Олена")).contains("Олена"));
}

// ---------------------------------------------------------------- key changes and the state file

fn temp_file(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "monobank-relay-{}-{name}-{}",
        std::process::id(),
        jiff::Timestamp::now().as_nanosecond()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("state.json")
}

fn with_writer(mut api: Api, writer: Writer) -> Api {
    Arc::get_mut(&mut api.keys).unwrap().set_writer(writer);
    api
}

fn failing_writer() -> Writer {
    Arc::new(|_: &Path, _: &[u8]| Err(WriteError::Failed(std::io::Error::other("disk full"))))
}

#[tokio::test]
async fn the_state_file_keeps_digests_only_across_restarts() {
    let path = temp_file("restart");
    let clock = TestClock::new();
    let config = || {
        RelayApi::new(INGRESS)
            .admin_secret(ADMIN.into())
            .state_file(&path)
    };
    let api = api_with(config(), None, &clock);
    let issued = api.keys.issue(KeyRequest::new("bot").into()).await.unwrap();
    let key = issued.key.expose_secret().to_owned();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(!text.contains(&key) && !text.contains(&key[15..]) && !text.contains(ADMIN));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    drop(api);
    let api = api_with(config(), None, &clock);
    let answer = call(&api, Method::GET, "/relay/v1/whoami", &key, "").await;
    assert_eq!(answer.body["id"], issued.info.id.as_str());
    api.keys.revoke(issued.info.id.clone()).await.unwrap();
    drop(api);
    let api = api_with(config(), None, &clock);
    assert_eq!(
        call(&api, Method::GET, "/relay/v1/whoami", &key, "")
            .await
            .status,
        403
    );
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn load_tidies_and_refuses_what_it_cannot_read() {
    let path = temp_file("load");
    let dir = path.parent().unwrap().to_path_buf();
    std::fs::write(dir.join(".state.json.tmp-left"), b"x").unwrap();
    std::fs::write(dir.join(".other.json.tmp-x"), b"x").unwrap();
    std::fs::write(&path, br#"{"version":1,"keys":[]}"#).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let build = |p: &Path| {
        RelayApi::new(INGRESS)
            .state_file(p)
            .build_with(None, Arc::new(|| 0))
    };
    build(&path).unwrap();
    assert!(!dir.join(".state.json.tmp-left").exists());
    assert!(
        dir.join(".other.json.tmp-x").exists(),
        "another file's temp is left alone"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let digest = "ab".repeat(32);
    let key = |id: &str, sha: &str| {
        format!(
            r#"{{"id":"{id}","sha256":"{sha}","name":"","scope":{{}},"maxTargets":1,"expiresAt":null,"createdAt":1,"lastUsedAt":null}}"#
        )
    };
    for content in [
        "not json".to_owned(),
        r#"{"version":2,"keys":[]}"#.to_owned(),
        r#"{"version":1,"keys":[],"extra":1}"#.to_owned(),
        format!(r#"{{"version":1,"keys":[{}]}}"#, key("BAD", &digest)),
        format!(r#"{{"version":1,"keys":[{}]}}"#, key("abcdefgh23", "zz")),
        format!(
            r#"{{"version":1,"keys":[{},{}]}}"#,
            key("abcdefgh23", &digest),
            key("abcdefgh23", &digest)
        ),
    ] {
        std::fs::write(&path, &content).unwrap();
        let error = build(&path).unwrap_err().to_string();
        assert!(!error.contains(dir.to_str().unwrap()), "{error}");
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn expired_keys_are_dropped_at_load() {
    let path = temp_file("expired");
    let clock = TestClock::new();
    let config = || RelayApi::new(INGRESS).state_file(&path);
    let api = api_with(config(), None, &clock);
    let soon = jiff::Timestamp::from_second(clock.get() + 10).unwrap();
    api.keys
        .issue(KeyRequest::new("").expires_at(soon).into())
        .await
        .unwrap();
    api.keys.issue(KeyRequest::new("").into()).await.unwrap();
    drop(api);
    clock.advance(10);
    let api = api_with(config(), None, &clock);
    assert_eq!(api.keys.list().len(), 1);
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

#[tokio::test]
async fn a_failed_write_changes_nothing_and_is_500() {
    let path = temp_file("fail");
    let api = api(RelayApi::new(INGRESS)
        .admin_secret(ADMIN.into())
        .state_file(&path));
    let issued = api
        .keys
        .issue(KeyRequest::new("kept").into())
        .await
        .unwrap();
    let api = with_writer(api, failing_writer());
    let one = format!("/relay/v1/keys/{}", issued.info.id);
    for (method, path) in [
        (Method::POST, "/relay/v1/keys"),
        (Method::PATCH, one.as_str()),
        (Method::DELETE, one.as_str()),
    ] {
        let answer = call(&api, method.clone(), path, ADMIN, r#"{"name":"x"}"#).await;
        assert_eq!(
            (answer.status, code(&answer)),
            (500, "INTERNAL_ERROR"),
            "{method}"
        );
        assert!(!answer.body.to_string().contains("disk full"));
    }
    let keys = api.keys.list();
    assert_eq!(keys.len(), 1, "no key issued");
    assert_eq!(keys[0].name, "kept", "not renamed");
    let key = issued.key.expose_secret();
    assert_eq!(
        call(&api, Method::GET, "/relay/v1/whoami", key, "")
            .await
            .status,
        200,
        "the revoked key is back"
    );
    std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
}

/// A writer that waits at `gate` until the test lets it go, and fails while `fail` is
/// set; it counts its writes.
struct SlowWriter {
    entered: tokio::sync::Notify,
    release: Mutex<bool>,
    released: std::sync::Condvar,
    fail: std::sync::atomic::AtomicBool,
    writes: AtomicUsize,
    last: Mutex<Vec<u8>>,
}

impl SlowWriter {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            entered: tokio::sync::Notify::new(),
            release: Mutex::new(false),
            released: std::sync::Condvar::new(),
            fail: std::sync::atomic::AtomicBool::new(false),
            writes: AtomicUsize::new(0),
            last: Mutex::new(Vec::new()),
        })
    }

    fn writer(self: &Arc<Self>) -> Writer {
        let this = Arc::clone(self);
        Arc::new(move |_: &Path, data: &[u8]| {
            this.entered.notify_one();
            let mut open = this.release.lock().unwrap();
            while !*open {
                open = this.released.wait(open).unwrap();
            }
            *open = false;
            drop(open);
            this.writes.fetch_add(1, Ordering::SeqCst);
            if this.fail.load(Ordering::SeqCst) {
                return Err(WriteError::Failed(std::io::Error::other("disk full")));
            }
            *this.last.lock().unwrap() = data.to_vec();
            Ok(())
        })
    }

    fn open_once(&self) {
        *self.release.lock().unwrap() = true;
        self.released.notify_all();
    }

    fn saved_ids(&self) -> Vec<String> {
        let file: Value = serde_json::from_slice(&self.last.lock().unwrap()).unwrap();
        let mut ids: Vec<String> = file["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k["id"].as_str().unwrap().to_owned())
            .collect();
        ids.sort();
        ids
    }
}

fn slow_api(writer: &Arc<SlowWriter>, path: &Path) -> Arc<Api> {
    let api = api(RelayApi::new(INGRESS)
        .admin_secret(ADMIN.into())
        .state_file(path));
    Arc::new(with_writer(api, writer.writer()))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_takes_effect_before_the_file_is_written_and_checks_do_not_wait() {
    let path = temp_file("revoke-slow");
    let writer = SlowWriter::new();
    let api = slow_api(&writer, &path);
    let issue = tokio::spawn({
        let api = Arc::clone(&api);
        async move { api.keys.issue(KeyRequest::new("").into()).await }
    });
    writer.entered.notified().await;
    writer.open_once();
    let issued = issue.await.unwrap().unwrap();
    let key = issued.key.expose_secret().to_owned();

    let revoke = tokio::spawn({
        let api = Arc::clone(&api);
        let id = issued.info.id.clone();
        async move { api.keys.revoke(id).await }
    });
    writer.entered.notified().await;
    // The write hangs; the key is refused already, and a check does not wait for it.
    let answer = call(&api, Method::GET, "/relay/v1/whoami", &key, "").await;
    assert_eq!(answer.status, 403);
    assert_eq!(
        call(&api, Method::GET, "/relay/v1/whoami", ADMIN, "")
            .await
            .status,
        200
    );
    writer.open_once();
    revoke.await.unwrap().unwrap();
    assert_eq!(writer.saved_ids(), Vec::<String>::new());
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_update_leaves_nothing_to_the_next_change() {
    let path = temp_file("update-fail");
    let writer = SlowWriter::new();
    let api = slow_api(&writer, &path);
    let issue = {
        let api = Arc::clone(&api);
        tokio::spawn(async move { api.keys.issue(KeyRequest::new("old").into()).await })
    };
    writer.entered.notified().await;
    writer.open_once();
    let issued = issue.await.unwrap().unwrap();

    writer.fail.store(true, Ordering::SeqCst);
    let update = {
        let api = Arc::clone(&api);
        let id = issued.info.id.clone();
        tokio::spawn(async move {
            api.keys
                .update(id, KeyUpdate::new().name("new").into())
                .await
        })
    };
    writer.entered.notified().await;
    // A change queued behind the failing one.
    let second = {
        let api = Arc::clone(&api);
        tokio::spawn(async move { api.keys.issue(KeyRequest::new("second").into()).await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    writer.open_once();
    assert!(matches!(update.await.unwrap(), Err(KeyError::State(_))));
    writer.fail.store(false, Ordering::SeqCst);
    writer.entered.notified().await;
    writer.open_once();
    let second = second.await.unwrap().unwrap();
    let saved: Value = serde_json::from_slice(&writer.last.lock().unwrap()).unwrap();
    let names: Vec<&str> = saved["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"old") && names.contains(&"second") && !names.contains(&"new"));
    let mut want = vec![
        issued.info.id.as_str().to_owned(),
        second.info.id.as_str().to_owned(),
    ];
    want.sort();
    assert_eq!(writer.saved_ids(), want);
    assert_eq!(
        api.keys
            .list()
            .iter()
            .find(|k| k.id == issued.info.id)
            .unwrap()
            .name,
        "old"
    );
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_during_an_update_of_its_key_is_saved_after_it() {
    let path = temp_file("update-revoke");
    let writer = SlowWriter::new();
    let api = slow_api(&writer, &path);
    let issue = {
        let api = Arc::clone(&api);
        tokio::spawn(async move { api.keys.issue(KeyRequest::new("k").into()).await })
    };
    writer.entered.notified().await;
    writer.open_once();
    let issued = issue.await.unwrap().unwrap();
    let id = issued.info.id.clone();

    let update = {
        let api = Arc::clone(&api);
        let id = id.clone();
        tokio::spawn(async move {
            api.keys
                .update(id, KeyUpdate::new().max_targets(3).into())
                .await
        })
    };
    writer.entered.notified().await;
    let revoke = {
        let api = Arc::clone(&api);
        let id = id.clone();
        tokio::spawn(async move { api.keys.revoke(id).await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    // Revoked in memory while the update's write hangs.
    assert!(api.keys.list().is_empty());
    writer.open_once();
    update.await.unwrap().unwrap();
    // The update's write held the key; the revocation's own write removes it.
    writer.entered.notified().await;
    writer.open_once();
    revoke.await.unwrap().unwrap();
    assert_eq!(writer.saved_ids(), Vec::<String>::new());
    assert_eq!(writer.writes.load(Ordering::SeqCst), 3);
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revocation_finishes_when_its_caller_stops_waiting() {
    let path = temp_file("revoke-cancel");
    let writer = SlowWriter::new();
    let api = slow_api(&writer, &path);
    let issue = {
        let api = Arc::clone(&api);
        tokio::spawn(async move { api.keys.issue(KeyRequest::new("k").into()).await })
    };
    writer.entered.notified().await;
    writer.open_once();
    let issued = issue.await.unwrap().unwrap();
    let revoke = {
        let api = Arc::clone(&api);
        let id = issued.info.id.clone();
        tokio::spawn(async move { api.keys.revoke(id).await })
    };
    writer.entered.notified().await;
    revoke.abort();
    writer.open_once();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(writer.writes.load(Ordering::SeqCst), 2);
    assert_eq!(writer.saved_ids(), Vec::<String>::new());
    std::fs::remove_dir_all(path.parent().unwrap()).ok();
}

#[tokio::test]
async fn an_update_keeps_the_key_working_and_its_fields() {
    let api = admin_api();
    let issued = api
        .keys
        .issue(KeyRequest::new("a").max_targets(4).into())
        .await
        .unwrap();
    let id = issued.info.id.clone();
    let info = api
        .keys
        .update(
            id.clone(),
            KeyFields {
                name: Some("b".into()),
                ..KeyFields::default()
            },
        )
        .await
        .unwrap();
    assert_eq!((info.name.as_str(), info.max_targets), ("b", 4));
    let key = issued.key.expose_secret();
    assert_eq!(
        call(&api, Method::GET, "/relay/v1/whoami", key, "")
            .await
            .body["name"],
        "b"
    );
    assert!(matches!(
        api.keys
            .update(KeyId::parse("zzzzzzzzzz").unwrap(), KeyFields::default())
            .await,
        Err(KeyError::NotFound)
    ));
}

// ---------------------------------------------------------------- account token
//
// These talk to a mock bank over the network, so they run on the real clock: the
// check's own clock is moved with `skip` instead of waiting for its intervals.

fn client_info(client_id: &str) -> Value {
    json!({"clientId": client_id, "name": "N", "permissions": "psfj", "accounts": [], "jars": []})
}

fn bank_client(server: &MockServer, token: &str) -> Client {
    Client::builder(token)
        .base_url(server.uri())
        .retry(monobank_core::RetryPolicy::none())
        .build()
        .unwrap()
}

async fn answers(server: &MockServer, token: &str, response: ResponseTemplate) {
    Mock::given(method("GET"))
        .and(path("/personal/client-info"))
        .and(header("x-token", token))
        .respond_with(response)
        .mount(server)
        .await;
}

async fn calls(server: &MockServer, token: &str) -> usize {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.headers.get("x-token").is_some_and(|v| v == token))
        .count()
}

/// An API that checks account tokens with `server`; its account is `c1`, read with the
/// owner's token.
async fn account_api(server: &MockServer) -> Api {
    answers(
        server,
        OWNER_TOKEN,
        ResponseTemplate::new(200).set_body_json(client_info("c1")),
    )
    .await;
    let owner = Arc::new(OwnerAccounts::new(bank_client(server, OWNER_TOKEN)));
    api_with(
        RelayApi::new(INGRESS)
            .admin_secret(ADMIN.into())
            .account_token_check(bank_client(server, "never-sent")),
        Some(owner),
        &TestClock::new(),
    )
}

fn skip(api: &Api, by: Duration) {
    api.check.as_ref().unwrap().skip(by);
}

async fn whoami_as(api: &Api, credential: &str) -> Answer {
    call(api, Method::GET, "/relay/v1/whoami", credential, "").await
}

#[tokio::test]
async fn the_account_token_is_checked_with_the_bank() {
    let server = MockServer::start().await;
    let api = account_api(&server).await;
    answers(
        &server,
        "other-account",
        ResponseTemplate::new(200).set_body_json(client_info("c2")),
    )
    .await;
    let answer = whoami_as(&api, OWNER_TOKEN).await;
    assert_eq!(answer.status, 200);
    assert_eq!(
        answer.body,
        json!({"kind":"account","id":"account","name":"account","scope":{},"maxTargets":1,"expiresAt":null})
    );
    let keys = call(&api, Method::GET, "/relay/v1/keys", OWNER_TOKEN, "").await;
    assert_eq!(keys.status, 200, "the account may manage keys");
    skip(&api, BANK_CHECK_INTERVAL);
    let answer = whoami_as(&api, "other-account").await;
    assert_eq!((answer.status, code(&answer)), (403, "FORBIDDEN"));
    assert_eq!(
        calls(&server, "never-sent").await,
        0,
        "the check client's token is never sent"
    );
}

#[tokio::test]
async fn without_the_check_the_account_token_is_refused() {
    let server = MockServer::start().await;
    let api = admin_api();
    assert_eq!(whoami_as(&api, OWNER_TOKEN).await.status, 403);
    assert_eq!(server.received_requests().await.unwrap().len(), 0);
}

#[tokio::test]
async fn bank_checks_are_one_per_five_seconds_but_a_known_token_does_not_wait() {
    let server = MockServer::start().await;
    let api = account_api(&server).await;
    answers(&server, "random-1", ResponseTemplate::new(401)).await;
    answers(&server, "random-2", ResponseTemplate::new(401)).await;
    assert_eq!(whoami_as(&api, OWNER_TOKEN).await.status, 200);
    let answer = whoami_as(&api, "random-1").await;
    assert_eq!((answer.status, code(&answer)), (503, "BANK_UNAVAILABLE"));
    assert_eq!(answer.headers["retry-after"], "5");
    assert_eq!(calls(&server, "random-1").await, 0);
    skip(&api, BANK_CHECK_INTERVAL);
    assert_eq!(whoami_as(&api, "random-2").await.status, 403);
    // The owner's kept answer is over; random-1 takes the relay's turn, and the owner,
    // remembered for a day, does not wait for the next one.
    skip(&api, ACCEPTED_FOR);
    assert_eq!(whoami_as(&api, "random-1").await.status, 403);
    assert_eq!(whoami_as(&api, OWNER_TOKEN).await.status, 200);
    skip(&api, KNOWN_FOR);
    assert_eq!(whoami_as(&api, "random-2").await.status, 403);
    let answer = whoami_as(&api, OWNER_TOKEN).await;
    assert_eq!(
        answer.status, 503,
        "after a day the owner waits like anyone"
    );
}

#[tokio::test]
async fn a_bank_refusal_forgets_an_accepted_token() {
    let server = MockServer::start().await;
    let api = account_api(&server).await;
    answers(
        &server,
        "account-token",
        ResponseTemplate::new(200).set_body_json(client_info("c1")),
    )
    .await;
    assert_eq!(whoami_as(&api, "account-token").await.status, 200);
    server.reset().await;
    answers(&server, "account-token", ResponseTemplate::new(403)).await;
    skip(&api, ACCEPTED_FOR);
    assert_eq!(whoami_as(&api, "account-token").await.status, 403);
    let check = api.check.as_ref().unwrap();
    let digest = super::keys::sha256(b"account-token");
    let now = check.now_for_tests();
    assert!(!check.state().known().has(&digest, now));
}

#[tokio::test]
async fn a_bank_that_cannot_answer_is_asked_again_only_after_its_wait() {
    let server = MockServer::start().await;
    let api = account_api(&server).await;
    answers(
        &server,
        "t",
        ResponseTemplate::new(429).insert_header("retry-after", "120"),
    )
    .await;
    let answer = whoami_as(&api, "t").await;
    assert_eq!((answer.status, code(&answer)), (503, "BANK_UNAVAILABLE"));
    assert_eq!(answer.headers["retry-after"], "120");
    skip(&api, Duration::from_secs(60));
    let answer = whoami_as(&api, "t").await;
    assert_eq!(answer.headers["retry-after"], "60");
    assert_eq!(calls(&server, "t").await, 1, "not asked during the wait");
    // Not a failed credential: an outage does not limit the address.
    for _ in 0..FAILURE_LIMIT {
        whoami_as(&api, "t").await;
    }
    assert_eq!(whoami_as(&api, ADMIN).await.status, 200);

    for (status, retry_after, want) in [
        (500, None, "5"),
        (503, Some("3600"), "300"),
        (404, None, "5"),
    ] {
        let credential = format!("t{status}");
        let mut response = ResponseTemplate::new(status);
        if let Some(value) = retry_after {
            response = response.insert_header("retry-after", value);
        }
        answers(&server, &credential, response).await;
        skip(&api, BANK_CHECK_INTERVAL);
        let answer = whoami_as(&api, &credential).await;
        assert_eq!(
            (answer.status, code(&answer)),
            (503, "BANK_UNAVAILABLE"),
            "{status}"
        );
        assert_eq!(answer.headers["retry-after"], want, "{status}");
    }
}

#[tokio::test]
async fn a_bank_timeout_and_a_missing_client_id_give_503() {
    let server = MockServer::start().await;
    let mut api = account_api(&server).await;
    api.check
        .as_mut()
        .unwrap()
        .set_timeout(Duration::from_millis(300));
    answers(
        &server,
        "slow",
        ResponseTemplate::new(200).set_delay(Duration::from_secs(5)),
    )
    .await;
    answers(
        &server,
        "no-id",
        ResponseTemplate::new(200).set_body_json(json!({"name": "N"})),
    )
    .await;
    // The owner's id first, so the timeouts below are the bank call's.
    assert_eq!(whoami_as(&api, OWNER_TOKEN).await.status, 200);
    for credential in ["slow", "no-id"] {
        skip(&api, BANK_CHECK_INTERVAL);
        let answer = whoami_as(&api, credential).await;
        assert_eq!(
            (answer.status, code(&answer)),
            (503, "BANK_UNAVAILABLE"),
            "{credential}"
        );
        assert_eq!(answer.headers["retry-after"], "5");
        assert_eq!(calls(&server, credential).await, 1);
    }
}

#[tokio::test]
async fn the_client_id_set_and_the_owners_must_agree() {
    let server = MockServer::start().await;
    answers(
        &server,
        OWNER_TOKEN,
        ResponseTemplate::new(200).set_body_json(client_info("c1")),
    )
    .await;
    let config = |id: &str| {
        RelayApi::new(INGRESS)
            .account_token_check(bank_client(&server, "x"))
            .account_client_id(ClientId::from(id))
    };
    let owner = || {
        Some(Arc::new(OwnerAccounts::new(bank_client(
            &server,
            OWNER_TOKEN,
        ))))
    };
    let agrees = api_with(config("c1"), owner(), &TestClock::new());
    assert_eq!(whoami_as(&agrees, OWNER_TOKEN).await.status, 200);
    let differs = api_with(config("c9"), owner(), &TestClock::new());
    let answer = whoami_as(&differs, OWNER_TOKEN).await;
    assert_eq!((answer.status, code(&answer)), (503, "BANK_UNAVAILABLE"));
    // Without an owner, the id set is the account's.
    let alone = api_with(config("c1"), None, &TestClock::new());
    assert_eq!(whoami_as(&alone, OWNER_TOKEN).await.status, 200);
}

#[tokio::test]
async fn an_owner_that_cannot_be_read_gives_503() {
    let server = MockServer::start().await;
    answers(&server, OWNER_TOKEN, ResponseTemplate::new(500)).await;
    let owner = Arc::new(OwnerAccounts::new(bank_client(&server, OWNER_TOKEN)));
    let api = api_with(
        RelayApi::new(INGRESS).account_token_check(bank_client(&server, "x")),
        Some(owner),
        &TestClock::new(),
    );
    let answer = whoami_as(&api, "t").await;
    assert_eq!((answer.status, code(&answer)), (503, "BANK_UNAVAILABLE"));
}

#[tokio::test]
async fn the_owners_read_outlives_its_request() {
    let server = MockServer::start().await;
    answers(
        &server,
        OWNER_TOKEN,
        ResponseTemplate::new(200)
            .set_body_json(client_info("c1"))
            .set_delay(Duration::from_millis(300)),
    )
    .await;
    let owner = Arc::new(OwnerAccounts::new(bank_client(&server, OWNER_TOKEN)));
    let api = api_with(
        RelayApi::new(INGRESS).account_token_check(bank_client(&server, "x")),
        Some(Arc::clone(&owner)),
        &TestClock::new(),
    );
    let gave_up =
        tokio::time::timeout(Duration::from_millis(100), whoami_as(&api, OWNER_TOKEN)).await;
    assert!(gave_up.is_err());
    tokio::time::sleep(Duration::from_millis(500)).await;
    // No second read (the bank's minute has not passed), yet the id is known.
    assert_eq!(owner.client_id().await.as_deref(), Some("c1"));
    assert_eq!(calls(&server, OWNER_TOKEN).await, 1);
}

#[tokio::test(start_paused = true)]
async fn the_owners_read_is_bounded_by_five_seconds() {
    let server = MockServer::start().await;
    answers(
        &server,
        OWNER_TOKEN,
        ResponseTemplate::new(200)
            .set_body_json(client_info("c1"))
            .set_delay(Duration::from_secs(30)),
    )
    .await;
    let owner = Arc::new(OwnerAccounts::new(bank_client(&server, OWNER_TOKEN)));
    let started = Instant::now();
    assert_eq!(owner.client_id().await, None);
    assert!(started.elapsed() <= Duration::from_secs(6));
}

#[test]
fn a_dropped_attempt_holds_no_place_in_the_limit() {
    use super::credentials::Attempt;
    let limiter = Mutex::new(FailureLimiter::default());
    for _ in 0..2 * FAILURE_LIMIT {
        let attempt = Attempt::begin(&limiter, "a".to_owned(), Instant::now()).unwrap();
        // A request cancelled during its check.
        drop(attempt);
    }
    assert_eq!(limiter.lock().unwrap().len(), 0);
}
