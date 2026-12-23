//! One account's webhook, shared with several programs: the relay.
//!
//! ```sh
//! cargo run -p monobank --example webhook_relay
//! ```
//!
//! Builds a receiver that passes events on to three programs, answers a POST the bank
//! never signed (401, nothing relayed), issues a relay key for another program and asks
//! the relay's HTTP API who that key is, stops the relay and prints its targets. With
//! `MONO_RELAY_KEY` set it also registers with a relay at `MONO_RELAY_API`, at
//! `/webhooks/monobank/personal/<secret>`, the secret from
//! `MONOBANK_PERSONAL_WEBHOOK_PATH_SECRET` (make one with
//! `openssl rand -base64 32 | tr '+/' '-_' | tr -d '='`).

use std::time::Duration;

use monobank::personal::Category;
use monobank::personal::webhook::relay::{Direction, Filter, KeyRequest, RelayApi, Source};
use monobank::personal::webhook::{HeaderMap, Receiver, WebhookEvent};

// region: targets
fn receiver(token: &str) -> monobank::personal::Result<Receiver> {
    Receiver::builder()
        // Only the events of your own accounts and jars are relayed: the receiver reads
        // them from client-info with this client when an event names an account it does
        // not know yet.
        .source(Source::Bank(monobank::personal::Client::new(token)))
        // A card someone shared with you is not in client-info: list it.
        .relay_accounts(["shared-card-account-id"])
        // Money in, to a budget app. The path is the target's secret: the SDK never
        // logs it.
        .relay_to(
            "https://budget.example/mono/s3cret",
            Filter::default().direction(Direction::Credit),
        )
        // Groceries and cafés, to a family notifier.
        .relay_to(
            "https://family.example/hook",
            Filter::default()
                .direction(Direction::Debit)
                .categories([Category::Groceries, Category::Restaurants]),
        )
        // Anything of 10 000 UAH or more, chosen in code.
        .relay_to_with("https://alerts.example/big", |event| {
            event.statement_item.amount.unsigned_abs() >= 1_000_000 // kopiyky
        })
        // What this app's own handler gets: one jar. The relay still passes on what its
        // own rules above let through.
        .accounts(["jar-id-from-client-info"])
        .build()
}
// endregion

// region: handle
/// The webhook's POST handler, in any framework: the same call as without a relay. The
/// event is queued for the targets that want it, then the closure runs. The status to
/// answer the bank with comes back.
async fn on_post(receiver: Receiver, headers: HeaderMap, body: Vec<u8>) -> u16 {
    // A task of its own: it finishes even if the bank hangs up after 5 s.
    let task = tokio::spawn(async move {
        receiver
            .handle(&headers, &body, |event: WebhookEvent| async move {
                if let Some(event) = event.as_statement_item() {
                    println!("{} kopiyky", event.statement_item.amount);
                }
                Ok::<_, std::convert::Infallible>(())
            })
            .await
    });
    match task.await {
        Ok(Ok(())) => 200,
        Ok(Err(error)) => error.status().as_u16(),
        Err(_panicked) => 500,
    }
}
// endregion

// region: api
/// A relay that issues keys to other programs. Each program registers its own targets
/// with its key and gets only what the key's scope allows, without the bank token.
async fn relay_with_api(admin_secret: String) -> Result<(), Box<dyn std::error::Error>> {
    let receiver = Receiver::builder()
        .relay_any_account()
        .relay_api(
            // The URL the bank posts to, which a relay never takes as a target.
            RelayApi::new("https://relay.example/webhooks/monobank/personal/s3cret")
                // For you, to manage keys over HTTP without the bank token.
                .admin_secret(admin_secret.into())
                // Keys survive a restart; only their SHA-256 is written.
                // .state_file("relay-state.json")
                // Behind a reverse proxy: whose X-Forwarded-For to read.
                .trusted_proxies(["10.0.0.0/8"]),
        )
        .build()?;
    // Money in to one jar, for a family member's program. The key is shown only now.
    let issued = receiver
        .relay()
        .issue_key(
            KeyRequest::new("family bot").scope(
                Filter::default()
                    .accounts(["jar-id"])
                    .direction(Direction::Credit),
            ),
        )
        .await?;
    // Serve the API with any HTTP server: method, path, headers, body, client address.
    let mut headers = HeaderMap::new();
    headers.insert("x-token", issued.key.expose_secret().parse()?);
    let answer = receiver
        .relay()
        .serve(http::Method::GET, "/relay/v1/whoami", &headers, b"", None)
        .await;
    println!("whoami: {}", String::from_utf8_lossy(answer.body()));
    Ok(())
}
// endregion

// region: source
/// A program that gets its events from a relay: it registers there with the key the
/// relay issued, and checks every event with the bank's own key, as always.
async fn register_with_relay(
    api_url: String,
    key: String,
    webhook_url: &str,
) -> monobank::personal::Result<()> {
    let receiver = Receiver::builder()
        .source(Source::Relay {
            api_url,
            key: key.into(),
        })
        .build()?;
    receiver
        .register_filtered(webhook_url, &Filter::default().direction(Direction::Credit))
        .await
}
// endregion

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let token = std::env::var("MONO_TOKEN").unwrap_or_else(|_| "token".to_owned());
    let receiver = receiver(&token)?;

    // A POST the bank never signed: 401 before anything else, nothing relayed.
    let status = on_post(receiver.clone(), HeaderMap::new(), b"{}".to_vec()).await;
    println!("unsigned POST: {status}");

    let admin_secret = std::env::var("MONO_RELAY_ADMIN_SECRET")
        .unwrap_or_else(|_| "an-example-admin-secret-of-32-chars-or-more".to_owned());
    relay_with_api(admin_secret).await?;

    if let Ok(key) = std::env::var("MONO_RELAY_KEY") {
        let api_url = std::env::var("MONO_RELAY_API")?;
        // The path's secret segment keeps the URL to you and the relay.
        let secret = std::env::var("MONOBANK_PERSONAL_WEBHOOK_PATH_SECRET")?;
        let url = format!("https://this-app.example/webhooks/monobank/personal/{secret}");
        register_with_relay(api_url, key, &url).await?;
    }

    // region: shutdown
    // When the app stops: the receiver answers 503 from now on (the bank delivers again
    // later), and the deliveries already queued get 10 s.
    receiver.relay().shutdown(Duration::from_secs(10)).await;
    for target in receiver.relay().targets() {
        println!(
            "{}: {} delivered, {} dropped",
            target.host, target.delivered, target.dropped
        );
    }
    // endregion
    Ok(())
}
