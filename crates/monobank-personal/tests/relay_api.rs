//! The relay's HTTP API through the public API: `Relay::serve`, the key methods, the
//! state file, and (with `axum`) the router.
#![allow(clippy::unwrap_used, reason = "test fixtures and assertions")]

use std::time::Duration;

use http::{HeaderMap, Method};
use monobank_personal::Secret;
use monobank_personal::webhook::Receiver;
use monobank_personal::webhook::relay::{
    Direction, Filter, KeyError, KeyId, KeyRequest, KeyUpdate, RelayApi,
};
use serde_json::{Value, json};

const ADMIN: &str = "synthetic-admin-secret-0123456789abcdef";
const INGRESS: &str = "https://relay.example/mono/hook";

fn build(api: RelayApi) -> Receiver {
    Receiver::builder().relay_api(api).build().unwrap()
}

fn headers(token: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if !token.is_empty() {
        headers.insert("x-token", token.parse().unwrap());
    }
    headers
}

async fn call(r: &Receiver, method: Method, path: &str, token: &str, body: &str) -> (u16, Value) {
    let response = r
        .relay()
        .serve(method, path, &headers(token), body.as_bytes(), None)
        .await;
    assert_eq!(response.headers()["x-mono-relay"], "1");
    let body = if response.body().is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(response.body()).unwrap()
    };
    (response.status().as_u16(), body)
}

#[tokio::test]
async fn keys_in_code_and_over_http_are_the_same_keys() {
    let r = build(RelayApi::new(INGRESS).admin_secret(Secret::new(ADMIN)));
    let issued = r
        .relay()
        .issue_key(KeyRequest::new("bot").scope(Filter::default().direction(Direction::Debit)))
        .await
        .unwrap();
    let key = issued.key.expose_secret().to_owned();
    assert!(!format!("{issued:?}").contains(&key));
    let (status, whoami) = call(&r, Method::GET, "/relay/v1/whoami", &key, "").await;
    assert_eq!(status, 200);
    assert_eq!(whoami["kind"], "key");
    assert_eq!(whoami["scope"], json!({"direction": "debit"}));

    let (status, issued_over_http) = call(
        &r,
        Method::POST,
        "/relay/v1/keys",
        ADMIN,
        r#"{"name":"second"}"#,
    )
    .await;
    assert_eq!(status, 200);
    let second = KeyId::parse(issued_over_http["id"].as_str().unwrap()).unwrap();
    let mut names: Vec<String> = r
        .relay()
        .keys()
        .unwrap()
        .into_iter()
        .map(|k| k.name)
        .collect();
    names.sort();
    assert_eq!(names, ["bot", "second"]);

    let info = r
        .relay()
        .update_key(&second, KeyUpdate::new().max_targets(3))
        .await
        .unwrap();
    assert_eq!(info.max_targets, 3);
    r.relay().revoke_key(&issued.info.id).await.unwrap();
    assert_eq!(
        call(&r, Method::GET, "/relay/v1/whoami", &key, "").await.0,
        403
    );
    let again = r.relay().revoke_key(&issued.info.id).await.unwrap_err();
    assert!(matches!(again, KeyError::NotFound));
    assert_eq!(again.code(), "NOT_FOUND");
}

#[tokio::test]
async fn without_the_api_there_are_no_keys_and_every_path_is_404() {
    let r = Receiver::new();
    assert!(matches!(r.relay().keys(), Err(KeyError::NoApi)));
    assert!(matches!(
        r.relay().issue_key(KeyRequest::new("x")).await,
        Err(KeyError::NoApi)
    ));
    assert_eq!(call(&r, Method::GET, "/relay/v1/info", "", "").await.0, 404);
}

#[tokio::test]
async fn after_shutdown_the_api_answers_503_but_bank_paths_stay_404() {
    let r = build(RelayApi::new(INGRESS).admin_secret(Secret::new(ADMIN)));
    r.relay().shutdown(Duration::from_secs(1)).await;
    let (status, body) = call(&r, Method::GET, "/relay/v1/whoami", ADMIN, "").await;
    assert_eq!(
        (status, body["errCode"].as_str()),
        (503, Some("SHUTTING_DOWN"))
    );
    assert_eq!(call(&r, Method::GET, "/bank/sync", "", "").await.0, 404);
}

#[test]
fn build_refuses_a_short_admin_secret_or_one_shaped_like_a_key() {
    for secret in ["x".repeat(31), format!("mrk_abcdefgh23_{}", "_".repeat(43))] {
        let built = Receiver::builder()
            .relay_api(RelayApi::new(INGRESS).admin_secret(Secret::new(secret)))
            .build();
        assert!(built.is_err());
    }
}

#[tokio::test]
async fn the_state_file_survives_a_restart() {
    let dir = std::env::temp_dir().join(format!(
        "monobank-relay-api-{}-{}",
        std::process::id(),
        monobank_personal::Timestamp::now().as_nanosecond()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("relay.json");
    let config = || RelayApi::new(INGRESS).state_file(&path);
    let r = build(config());
    let issued = r.relay().issue_key(KeyRequest::new("bot")).await.unwrap();
    let key = issued.key.expose_secret().to_owned();
    drop(r);
    let file = std::fs::read_to_string(&path).unwrap();
    assert!(!file.contains(&key));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let r = build(config());
    let (status, whoami) = call(&r, Method::GET, "/relay/v1/whoami", &key, "").await;
    assert_eq!(status, 200);
    assert_eq!(whoami["id"], issued.info.id.as_str());
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(feature = "axum")]
#[tokio::test]
async fn the_axum_router_serves_the_api_with_the_client_address() {
    let r = build(RelayApi::new(INGRESS).admin_secret(Secret::new(ADMIN)));
    let app = r.relay_api_router();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let http = reqwest::Client::new();
    let info = http
        .get(format!("http://{addr}/relay/v1/info?x=1"))
        .send()
        .await
        .unwrap();
    assert_eq!(info.status(), 200);
    assert_eq!(info.headers()["x-mono-relay"], "1");
    assert_eq!(
        info.json::<Value>().await.unwrap(),
        json!({"protocol": "relay/1"})
    );

    let big = format!(r#"{{"name":"{}"}}"#, "a".repeat(70_000));
    let answer = http
        .post(format!("http://{addr}/relay/v1/keys"))
        .header("x-token", ADMIN)
        .body(big)
        .send()
        .await
        .unwrap();
    assert_eq!(answer.status(), 400, "the API's own answer to a large body");
    assert_eq!(
        answer.json::<Value>().await.unwrap()["errCode"],
        "BAD_REQUEST"
    );

    // Failed credentials are counted by the address the router passes.
    for _ in 0..10 {
        let answer = http
            .get(format!("http://{addr}/relay/v1/whoami"))
            .header("x-token", "wrong")
            .send()
            .await
            .unwrap();
        assert_eq!(answer.status(), 403);
    }
    let limited = http
        .get(format!("http://{addr}/relay/v1/whoami"))
        .header("x-token", ADMIN)
        .send()
        .await
        .unwrap();
    assert_eq!(limited.status(), 429);
}
