//! The receiver: key, signature, body, redeliveries, in one call.

use std::collections::HashSet;
use std::fmt;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use http::HeaderMap;
use jiff::{SignedDuration, Timestamp};
use k256::ecdsa::VerifyingKey;
use monobank_core::webhook::{
    BankKey, DEFAULT_LEASE, DEFAULT_MAX_BODY_BYTES, DEFAULT_MIN_REFRESH_INTERVAL, Deduper,
    Delivery, KeyCache, KeyUnavailable, MemoryDeduper, Pending, WebhookError, check_body_size,
    check_lease, claim,
};
use monobank_core::{Error, InvalidRequest, Result, SignatureError};

use super::event::{StatementEvent, WebhookEvent, parse};
use super::relay::{
    Accounts, DEFAULT_MAX_EVENT_AGE, Filter, OwnerAccounts, RawEvent, Registration, Relay,
    RelayApi, Rule, Sender, Source, Target, TargetUrl, event_time,
};
use super::unparsed::UnparsedEvent;
use super::verify::XSign;
use crate::client_info::AccountId;
use crate::public::PublicClient;
use crate::server_key::ServerKey;

/// The bank's first redelivery of a webhook that got no 200: 60 s after the first
/// delivery (the spec). A claim must end before it.
const BANK_REDELIVERY: Duration = Duration::from_secs(60);

/// How long a delivery waits for the bank's key unless told otherwise: 3 s.
///
/// The bank gives the whole answer 5 s (the spec); the rest is for your handler.
pub const DEFAULT_KEY_TIMEOUT: Duration = Duration::from_secs(3);

/// Receives the personal API's webhook events: checks the size and the bank's
/// signature, reads the event, filters the bank's redeliveries, and says what to
/// answer.
///
/// Set the webhook's URL with [`Client::set_webhook`](crate::Client::set_webhook)
/// (`POST /personal/webhook`, [official
/// docs](https://api.monobank.ua/docs/index.html#tag/Kliyentski-personalni-dani/paths/~1personal~1webhook/post));
/// the bank then sends each new transaction as a POST there. Give the receiver the
/// request's headers and its body **as it came** (the bytes, not re-encoded JSON):
///
/// - **Recommended:** [`handle`](Self::handle), one call that runs your closure on a
///   new event; if the closure succeeds, the event is confirmed, and if it fails, the
///   event is released and the answer is 500, so the bank's redelivery is processed.
///   With the `axum` feature, `into_router` gives a ready axum router built on it.
/// - [`receive`](Self::receive) returns a [`Pending`] event for you to process; then
///   [`confirm`](Pending::confirm) it when that succeeded, or
///   [`release`](Pending::release) it before answering with an error when it failed.
///
/// A new event is claimed in the deduper for a lease
/// ([`dedup_lease`](ReceiverBuilder::dedup_lease), 30 s): a delivery of the same event
/// while the lease holds is answered 503 ([`WebhookError::InProgress`]), and the bank
/// tries again later. If the processing never ends (the process crashed, the request
/// was dropped), the lease runs out and the bank's redelivery 60 s later is
/// processed: the event is not lost.
///
/// **Run `handle` and `receive` in a task of their own** (`tokio::spawn`, then await
/// the handle), as `into_router` does. The bank hangs up after 5 s, and most
/// frameworks then drop the request's future, which stops your processing halfway;
/// the event is processed again on the redelivery, after the lease. A spawned task
/// runs to the end whatever happens to the request.
///
/// Answer the bank with 200 when they succeed (a duplicate too), and with
/// [`WebhookError::status`] when they fail. Answer a **GET** to the same URL with 200
/// and nothing else: the bank sends one, unsigned, to check the URL when the webhook
/// is set (observed on 2026-12-16), and the spec requires 200.
///
/// A **POST with no body** is the bank's test of a corporate webhook's URL (spec
/// `v261113`; the personal webhook is tested with the GET above). The receiver answers
/// it 200 without a signature, the key, the deduper, the relay or your handler
/// (`handle` returns `Ok`; `receive` returns [`Delivery::Duplicate`], which also
/// means "nothing to process, answer 200"). No event has an empty body, so nothing a
/// forger could send is let through by this, and it is not logged as a rejection
/// (`on_rejected` does not see it).
///
/// What the bank does, as observed on 2026-12-16 (issue #7; the spec `v250818`
/// documents no signature on events): every event is signed, `X-Key-Id` names the key
/// of `GET /bank/sync`, and `X-Sign` is base64 of a raw `r||s` ECDSA signature over
/// SHA-256 of the body (see [`verify`](super::verify)). So the signature is
/// required: an unsigned POST is answered 401.
///
/// Every answer other than 200 within 5 s makes the bank deliver the event again after
/// 60 and 600 s, and after the third failure it switches the webhook off until it is
/// set again (the spec). That includes 401, which the bank's own events never get
/// unless something is wrong. A signed body the SDK cannot parse (after the bank
/// changed a field's type, say) is not refused: your handler gets it as
/// [`WebhookEvent::Unparsed`], with the bank's bytes and the reason, and the answer is
/// 200 once the handler succeeds (500 when it fails), as for any event. Repeats of it
/// are recognised by the SHA-256 of the body.
///
/// | Step | Fails with | Status |
/// |---|---|---|
/// | The receiver is not shut down ([`Relay::shutdown`]) | [`WebhookError::ShuttingDown`] | 503 |
/// | The body is not empty; an empty one is the bank's test POST and ends here, answered 200 without the steps below | none | 200 |
/// | The body is at most [`max_body_bytes`](ReceiverBuilder::max_body_bytes) | [`WebhookError::TooLarge`] | 413 |
/// | `X-Sign` is there and is a signature | [`WebhookError::Signature`] | 401 |
/// | The bank's key, fetched with `GET /bank/sync` the first time and again when `X-Key-Id` names another key | [`WebhookError::KeyUnavailable`] | 503 |
/// | The signature matches the body; a mismatch while `X-Key-Id` names a key that could not be fetched yet is 503 (below) | [`WebhookError::Signature`] | 401 |
/// | The body is an event the SDK can parse; a signed body it cannot parse goes on as [`WebhookEvent::Unparsed`] through the steps below, never 400 | none | |
/// | With an age check: the event is not older than [`max_event_age`](ReceiverBuilder::max_event_age); otherwise it is answered 200 and nothing else (see below) | none | 200 |
/// | With [`accounts`](ReceiverBuilder::accounts): the event's account is one of them; otherwise it is answered 200 without the deduper or your handler ([`Delivery::OtherAccount`]), unless relaying it fails, as for any event (the relay row below) | none | 200 |
/// | No other delivery of the event is being processed ([`Deduper`]) | [`WebhookError::InProgress`] | 503 |
/// | The deduper's store answers | [`WebhookError::Deduper`] | 503 |
/// | With [relay targets](ReceiverBuilder::relay_to): the event is queued for them (its record in the relay's deduper answers; a tokio runtime is there) | [`WebhookError::Deduper`], [`WebhookError::Handler`] | 503, 500 |
/// | Your handler (in `handle`) | [`WebhookError::Handler`] | 500 |
///
/// With relay targets or a relay [`source`](ReceiverBuilder::source), an event older
/// than [`max_event_age`](ReceiverBuilder::max_event_age) (24 h) is answered 200
/// without being processed or relayed (`handle` returns `Ok`, `receive`
/// [`Delivery::Stale`] with the event, not claimed). See [`relay`](super::relay) for
/// passing events on to other programs.
///
/// The key: anyone can POST to the URL and name any key id, so the receiver fetches
/// the key at most once per 30 s ([`min_key_refresh_interval`](ReceiverBuilder::min_key_refresh_interval)),
/// one fetch at a time, and the fetch is not cancelled when the request that started
/// it goes away (core's [`KeyCache`]): a stranger can neither make it call the bank
/// often nor keep it from fetching.
///
/// Only the bank's current key is accepted (no grace period for a retired one). When
/// `X-Key-Id` names a key other than the one held, the receiver fetches the key again:
///
/// - if the key it was checked with was fetched by a fetch that started after the
///   delivery arrived, it is what the bank served then, and a signature it does not
///   verify is 401 (a forgery, or an event signed with a key the bank has retired);
/// - otherwise (inside the 30 s throttle, the fetch failed, it took longer than
///   [`key_timeout`](ReceiverBuilder::key_timeout), or it had started before the
///   delivery arrived and may predate a change of key), the named key may be the bank's
///   new one: 503, so the bank tries again a minute later, when the receiver can
///   fetch. So requests naming made-up key ids, sent faster than one per 30 s,
///   show up as 503 in your monitoring, not only as 401.
///
/// A delivery waits for the key at most [`key_timeout`](ReceiverBuilder::key_timeout)
/// (3 s), then gets 503; the fetch goes on for the next one.
///
/// The key is always fetched with the receiver's own [`PublicClient`]
/// (`https://api.monobank.ua` unless you give another with
/// [`key_client`](ReceiverBuilder::key_client)), never through the client the
/// webhook was set with: whatever receives or registers events, the key that checks
/// them comes from the bank.
///
/// Redeliveries are recognised by the account and the transaction id (`account|id`;
/// see [`WebhookEvent`]'s `DedupKey`) with a [`MemoryDeduper`] of the last 10 000
/// events unless you give another [`Deduper`]. A processed event is a
/// [`Delivery::Duplicate`], answered 200. Never use `X-Sign` for this: one event
/// has several valid signatures. It forgets everything when the
/// process restarts; then a redelivery is processed twice, and an event someone
/// captured can be replayed (events carry no one-time token). In production use a
/// persistent one shared by all instances.
///
/// Cheap to clone (an [`Arc`] inside); clones share the key and the deduper.
/// `Send + Sync + 'static`, needs no framework: make one when the app starts and put
/// it into your framework's state. See the [module docs](super) for axum and Laravel
/// for Rust.
///
/// ```no_run
/// use monobank_personal::webhook::{Receiver, WebhookEvent};
///
/// # async fn run(headers: monobank_personal::webhook::HeaderMap, body: Vec<u8>) {
/// let receiver = Receiver::new();
///
/// // In the POST handler of your framework:
/// let result = receiver
///     .handle(&headers, &body, |event| async move {
///         if let WebhookEvent::StatementItem(event) = event {
///             println!("{} kopiyky", event.statement_item.amount);
///         }
///         Ok::<_, std::io::Error>(())
///     })
///     .await;
/// let status = match result {
///     Ok(()) => 200,
///     Err(error) => error.status().as_u16(),
/// };
/// # let _ = status;
/// # }
/// ```
#[derive(Clone)]
#[doc(alias = "/personal/webhook")]
pub struct Receiver {
    inner: Arc<Inner>,
}

struct Inner {
    keys: KeyCache<StampedKey>,
    /// Only for `Debug`: the key cache holds its own clone inside the fetch closure.
    key_client: PublicClient,
    dedup: Arc<dyn Deduper>,
    lease: Duration,
    max_body: usize,
    key_timeout: Duration,
    relay: Relay,
    /// Events older than this are ignored; `None`: no age check.
    max_event_age: Option<Duration>,
    source: Option<Registration>,
    /// The accounts whose events reach the handler; `None`: every account.
    accounts: Option<HashSet<AccountId>>,
    on_other_account: Option<OtherAccountHook>,
    #[cfg(feature = "axum")]
    on_rejected: Option<RejectedHook>,
}

/// What [`ReceiverBuilder::on_other_account`] keeps.
type OtherAccountHook = Arc<dyn Fn(&WebhookEvent) + Send + Sync>;

/// What [`ReceiverBuilder::on_rejected`] keeps.
#[cfg(feature = "axum")]
type RejectedHook = Arc<dyn Fn(&WebhookError) + Send + Sync>;

impl Default for Receiver {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Receiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Receiver")
            .field("keys", &self.inner.keys)
            .field("key_client", &self.inner.key_client)
            .field("dedup_lease", &self.inner.lease)
            .field("max_body_bytes", &self.inner.max_body)
            .field("key_timeout", &self.inner.key_timeout)
            .field("relay", &self.inner.relay)
            .field("max_event_age", &self.inner.max_event_age)
            .field("source", &self.inner.source.as_ref().map(|s| s.to_relay))
            .field("accounts", &self.inner.accounts.as_ref().map(HashSet::len))
            .finish_non_exhaustive()
    }
}

impl Receiver {
    /// A receiver with the defaults: the key from `https://api.monobank.ua`, a
    /// [`MemoryDeduper`], a body limit of 1 MiB. Does no I/O: the key is fetched by the
    /// first delivery.
    #[must_use]
    pub fn new() -> Self {
        Self::from_builder(
            Self::builder(),
            Relay::new(Vec::new(), None, memory()),
            None,
        )
    }

    /// A builder to change the defaults: the deduper and its lease, the body limit, the
    /// client the key is fetched with, how the key is refreshed.
    ///
    /// ```
    /// use std::sync::Arc;
    ///
    /// use monobank_personal::webhook::{MemoryDeduper, Receiver};
    ///
    /// # fn run() -> monobank_personal::Result<()> {
    /// let receiver = Receiver::builder()
    ///     .deduper(Arc::new(MemoryDeduper::with_capacity(50_000)))
    ///     .max_body_bytes(256 * 1024)
    ///     .build()?;
    /// # let _ = receiver;
    /// # Ok(())
    /// # }
    /// ```
    pub fn builder() -> ReceiverBuilder {
        ReceiverBuilder {
            key_client: None,
            dedup: None,
            lease: DEFAULT_LEASE,
            max_body: DEFAULT_MAX_BODY_BYTES,
            min_refresh: DEFAULT_MIN_REFRESH_INTERVAL,
            key_timeout: DEFAULT_KEY_TIMEOUT,
            targets: Vec::new(),
            allow_insecure_targets: false,
            relay_record: None,
            max_event_age: None,
            source: None,
            relay_accounts: Vec::new(),
            relay_any_account: false,
            relay_api: None,
            accounts: None,
            on_other_account: None,
            #[cfg(feature = "axum")]
            on_rejected: None,
        }
    }

    fn from_builder(builder: ReceiverBuilder, relay: Relay, source: Option<Registration>) -> Self {
        // The age check guards relayed events against replays: on with relay targets
        // or a relay as the source, or when set explicitly.
        let max_event_age = builder.max_event_age.or_else(|| {
            (relay.has_targets() || source.as_ref().is_some_and(|s| s.to_relay))
                .then_some(DEFAULT_MAX_EVENT_AGE)
        });
        let key_client = builder.key_client.unwrap_or_default();
        let fetch_client = key_client.clone();
        let keys = KeyCache::new(move || {
            let client = fetch_client.clone();
            // Taken when the cache starts the fetch, not when it ends: a key whose fetch
            // started after a request arrived is the bank's key of that moment.
            let fetch_started = Instant::now();
            Box::pin(async move {
                let key = client.server_key().await?;
                let id = key.key_id.as_str().to_owned();
                Ok(BankKey::new(StampedKey { key, fetch_started }).with_id(id))
            })
        })
        .min_refresh_interval(builder.min_refresh);
        let dedup = builder
            .dedup
            .unwrap_or_else(|| Arc::new(MemoryDeduper::new()));
        Self {
            inner: Arc::new(Inner {
                keys,
                key_client,
                dedup,
                lease: builder.lease,
                max_body: builder.max_body,
                key_timeout: builder.key_timeout,
                relay,
                max_event_age,
                source,
                accounts: builder.accounts.map(|ids| ids.into_iter().collect()),
                on_other_account: builder.on_other_account,
                #[cfg(feature = "axum")]
                on_rejected: builder.on_rejected,
            }),
        }
    }

    /// Checks a delivery and runs `handler` on its event, once per event: the main way
    /// to receive.
    ///
    /// `headers` and `body` are those of the bank's POST, the body as it came. Returns
    /// `Ok` for a new event your handler processed (the event is then confirmed) and
    /// for a redelivery of one already processed (the handler does not run): answer
    /// both with 200. So does an event that [`accounts`](ReceiverBuilder::accounts)
    /// leaves out: the handler does not run for it. An empty `body`, the bank's test
    /// of a corporate webhook's URL, is `Ok` too, without the handler. If the handler
    /// fails, the event is released and the result is [`WebhookError::Handler`] (500),
    /// so the bank's redelivery runs the handler again. A signed body the SDK cannot
    /// parse comes to the handler as [`WebhookEvent::Unparsed`]; if the handler returns
    /// `Ok` without looking at it (its body, reason or report), as a wildcard arm does,
    /// `handle` logs its [report](super::UnparsedEvent::report) at `warn`, the first
    /// time for that body in the process (later, a short line). A delivery that comes
    /// while another delivery of the event is being handled gets
    /// [`WebhookError::InProgress`] (503). The handler runs inside the request, within
    /// the bank's 5 s: put long work on a queue, and keep it well inside the
    /// [lease](ReceiverBuilder::dedup_lease).
    ///
    /// **If the returned future is dropped after the event was claimed** (the bank hung
    /// up after 5 s and the framework cancelled the request), the handler stops
    /// halfway; the claim holds until its lease runs out, and the bank's redelivery
    /// after that runs the handler again. Run the call in a task of its own, as below
    /// and as `into_router` does, so it finishes. A panic in the handler is not caught
    /// either; `into_router` releases the event then.
    ///
    /// # Errors
    ///
    /// [`WebhookError`]; its [`status`](WebhookError::status) is the answer. See the
    /// table on [`Receiver`].
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use monobank_personal::webhook::{HeaderMap, Receiver, WebhookError, WebhookEvent};
    ///
    /// # async fn store(_: &monobank_personal::StatementItem) -> Result<(), std::io::Error> { Ok(()) }
    /// # async fn keep(_: &[u8]) -> Result<(), std::io::Error> { Ok(()) }
    /// async fn on_post(
    ///     receiver: Receiver,
    ///     headers: HeaderMap,
    ///     body: Vec<u8>,
    /// ) -> Result<(), WebhookError> {
    ///     // A task of its own: it runs to the end even if this request is cancelled.
    ///     tokio::spawn(async move {
    ///         receiver
    ///             .handle(&headers, &body, |event| async move {
    ///                 match event {
    ///                     WebhookEvent::StatementItem(event) => store(&event.statement_item).await,
    ///                     // Signed, but this SDK could not read it: keep the bytes, and
    ///                     // send the report (a link to a prefilled issue).
    ///                     WebhookEvent::Unparsed(event) => {
    ///                         keep(event.body()).await?;
    ///                         tracing::error!("{}", event.report());
    ///                         Ok(())
    ///                     }
    ///                     _ => Ok(()), // a type this SDK does not know yet
    ///                 }
    ///             })
    ///             .await
    ///     })
    ///     .await
    ///     .map_err(WebhookError::handler)?
    /// }
    /// ```
    pub async fn handle<F, Fut, E>(
        &self,
        headers: &HeaderMap,
        body: &[u8],
        handler: F,
    ) -> std::result::Result<(), WebhookError>
    where
        F: FnOnce(WebhookEvent) -> Fut,
        Fut: Future<Output = std::result::Result<(), E>>,
        E: Into<Box<dyn std::error::Error + Send + Sync + 'static>>,
    {
        let arrived = Instant::now();
        let event = match self.accepted_event(headers, body, arrived).await? {
            Accepted::Fresh(event) => event,
            Accepted::Stale(_) | Accepted::Test => return Ok(()),
            Accepted::OtherAccount(event) => {
                self.relay_other_account(headers, body, &event, arrived)
                    .await?;
                self.call_on_other_account(&event);
                return Ok(());
            }
        };
        let Delivery::New(pending) = claim(&*self.inner.dedup, event, self.inner.lease).await?
        else {
            return Ok(());
        };
        let pending = self
            .relay_or_release(headers, body, pending, arrived)
            .await?;
        // A clone shares the "seen" flag: after the handler it says whether the app
        // looked at the event, or dropped it in a wildcard arm.
        let unparsed = match pending.event() {
            WebhookEvent::Unparsed(event) => Some(event.clone()),
            _ => None,
        };
        pending.handle(handler).await?;
        if let Some(event) = unparsed.filter(|event| !event.was_seen()) {
            tracing::warn!("{}", event.ignored_line(event.first_ignored()));
        }
        Ok(())
    }

    /// Checks a delivery and returns its event, for full control over what follows.
    /// Prefer [`handle`](Self::handle), which does the rest in one call.
    ///
    /// [`Delivery::New`] holds a verified event as a [`Pending`]: the deduper has
    /// claimed it for the [lease](ReceiverBuilder::dedup_lease).
    /// [`Delivery::Duplicate`] is a redelivery of one already processed; it is also
    /// what an empty `body` gives, the bank's test POST of a corporate webhook's URL,
    /// which has no event (and so no signature, and costs no key fetch).
    /// [`Delivery::Stale`] holds an event older than
    /// [`max_event_age`](ReceiverBuilder::max_event_age) (only with an age check, which
    /// relaying turns on): it was not claimed and must not be processed as new.
    /// [`Delivery::OtherAccount`] holds an event for an account outside
    /// [`accounts`](ReceiverBuilder::accounts) (only when that is set): not claimed,
    /// not for your processing. Answer all four with 200. Then:
    ///
    /// - when your processing of the event succeeded, call
    ///   [`pending.confirm()`](Pending::confirm), so later deliveries are duplicates;
    /// - when it failed, call [`pending.release()`](Pending::release) before
    ///   answering with an error, so the bank's redelivery is processed.
    ///
    /// A `Pending` dropped without either is safe: the claim holds until the lease runs
    /// out, deliveries until then are answered 503, and the one after is processed
    /// again. Run `receive` and the processing in a task of their own
    /// (`tokio::spawn`), so a request the framework drops does not stop them halfway.
    ///
    /// # Errors
    ///
    /// [`WebhookError`]; its [`status`](WebhookError::status) is the answer. See the
    /// table on [`Receiver`]. [`WebhookError::InProgress`] when another delivery of the
    /// event holds its claim.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use monobank_personal::webhook::{Delivery, Receiver, WebhookError};
    ///
    /// # async fn save(_: &monobank_personal::webhook::WebhookEvent) -> Result<(), std::io::Error> { Ok(()) }
    /// async fn on_post(
    ///     receiver: &Receiver,
    ///     headers: &monobank_personal::webhook::HeaderMap,
    ///     body: &[u8],
    /// ) -> Result<(), WebhookError> {
    ///     let Delivery::New(pending) = receiver.receive(headers, body).await? else {
    ///         // A redelivery (already processed), an event older than
    ///         // `max_event_age` (`Delivery::Stale`, with relaying on), or one for an
    ///         // account outside `accounts` (`Delivery::OtherAccount`): answer 200.
    ///         return Ok(());
    ///     };
    ///     if let Err(error) = save(pending.event()).await {
    ///         pending.release().await?;
    ///         return Err(WebhookError::handler(error));
    ///     }
    ///     // Saved: answer 200. A deduper that cannot record it now is logged, and
    ///     // there is nothing else to do (see `Pending::confirm`).
    ///     pending.confirm().await;
    ///     Ok(())
    /// }
    /// ```
    pub async fn receive(
        &self,
        headers: &HeaderMap,
        body: &[u8],
    ) -> std::result::Result<
        Delivery<Pending<WebhookEvent>, WebhookEvent, WebhookEvent>,
        WebhookError,
    > {
        let arrived = Instant::now();
        let event = match self.accepted_event(headers, body, arrived).await? {
            Accepted::Fresh(event) => event,
            Accepted::Stale(event) => return Ok(Delivery::Stale(event)),
            // Nothing to claim, process or confirm, and 200 to answer, which is what
            // `Duplicate` asks of the caller (see `receive`).
            Accepted::Test => return Ok(Delivery::Duplicate),
            Accepted::OtherAccount(event) => {
                self.relay_other_account(headers, body, &event, arrived)
                    .await?;
                return Ok(Delivery::OtherAccount(event));
            }
        };
        match claim(Arc::clone(&self.inner.dedup), event, self.inner.lease).await? {
            Delivery::New(pending) => Ok(Delivery::New(
                self.relay_or_release(headers, body, pending, arrived)
                    .await?,
            )),
            Delivery::Duplicate => Ok(Delivery::Duplicate),
        }
    }

    /// The bank's key the receiver holds now, if it has fetched one. Does no I/O.
    #[must_use]
    pub fn cached_key(&self) -> Option<ServerKey> {
        self.inner.keys.cached().map(|key| key.key().key.clone())
    }

    /// The relay of this receiver: its targets and [`shutdown`](Relay::shutdown). A
    /// receiver without targets has one too, with none.
    #[must_use]
    pub fn relay(&self) -> &Relay {
        &self.inner.relay
    }

    /// Registers `url` as where events go, with the receiver's
    /// [`source`](ReceiverBuilder::source): the bank, or a relay.
    ///
    /// `POST /personal/webhook` with `{"webHookUrl": url}`, at the bank
    /// ([`Source::Bank`], as [`Client::set_webhook`](crate::Client::set_webhook) does)
    /// or at the relay's API base URL with the relay key ([`Source::Relay`]).
    /// [Official docs](https://api.monobank.ua/docs/index.html#tag/Kliyentski-personalni-dani/paths/~1personal~1webhook/post).
    /// Either one first sends a GET to `url`, which must answer 200. The bank's key
    /// that checks the events comes from the bank whichever the source is.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidRequest`]: no source was set, or `url` is not an absolute
    ///   `https` URL (plain `http` only to this machine); nothing is sent.
    /// - The errors of [`Client::set_webhook`](crate::Client::set_webhook): the bank or
    ///   the relay refused (a relay answers the protocol's `errCode`s, such as `403
    ///   FORBIDDEN` for a key it does not accept), no answer, and so on.
    #[doc(alias = "/personal/webhook")]
    pub async fn register(&self, url: &str) -> Result<()> {
        self.registration()?.client.set_webhook(url).await
    }

    /// Registers `url` with a relay, asking only for the events that pass `filter`:
    /// [`register`](Self::register) with the protocol's `"filter"` field. The filter is
    /// always sent, so `register_filtered(url, &Filter::default())` sends `"filter": {}`
    /// and asks for every event the key's scope allows, replacing a narrower filter the
    /// relay held, while [`register`](Self::register) leaves out the field and keeps it. The relay
    /// narrows it further by the scope of the key; a filter outside that scope is
    /// refused (`403 OUT_OF_SCOPE`). Registering the same URL again without a filter
    /// keeps the filter it has.
    ///
    /// # Errors
    ///
    /// As [`register`](Self::register), and [`Error::InvalidRequest`] when the source
    /// is the bank, which filters nothing, or the filter breaks the protocol's rules
    /// (a value out of range, a list with no values, `minAmount` above `maxAmount`).
    #[doc(alias = "/personal/webhook")]
    pub async fn register_filtered(&self, url: &str, filter: &Filter) -> Result<()> {
        let registration = self.registration()?;
        if !registration.to_relay {
            return Err(invalid(
                "only a relay filters webhooks: register with the bank without a filter",
            ));
        }
        filter
            .check()
            .map_err(|_| invalid("the relay filter breaks the protocol's rules (BAD_FILTER): a value out of range, a list with no values, or minAmount above maxAmount"))?;
        registration
            .client
            .set_webhook_filtered(url, Some(filter))
            .await
    }

    fn registration(&self) -> Result<&Registration> {
        self.inner.source.as_ref().ok_or_else(|| {
            invalid("the receiver has no source to register with: set one with `source`")
        })
    }

    /// Everything before the deduper: shutdown, the bank's empty test POST, size,
    /// signature, parsing, the age check and the account check. `arrived`: when the
    /// delivery came in.
    async fn accepted_event(
        &self,
        headers: &HeaderMap,
        body: &[u8],
        arrived: Instant,
    ) -> std::result::Result<Accepted, WebhookError> {
        if self.inner.relay.is_shutting_down() {
            return Err(WebhookError::ShuttingDown);
        }
        // The bank checks a new corporate webhook URL with a POST that has no body and
        // no signature (spec `v261113`, 5 s). No event can be empty, so this is no
        // forgery either: it is answered 200 before the signature and the key (a test
        // costs no fetch), and never reaches the deduper, the relay or the handler.
        if body.is_empty() {
            tracing::debug!(
                "monobank: a webhook POST without a body (the bank's test of a new URL) was \
                 answered 200 without the handler"
            );
            return Ok(Accepted::Test);
        }
        let event = self.verified_event(headers, body, arrived).await?;
        if self.is_too_old(&event) {
            tracing::warn!(
                "monobank: a webhook event older than max_event_age was ignored (a replay, \
                 or a delivery that took that long)"
            );
            return Ok(Accepted::Stale(event));
        }
        if self.is_other_account(&event) {
            tracing::debug!(
                "monobank: a webhook event of an account outside `accounts` was answered \
                 200 without the handler"
            );
            return Ok(Accepted::OtherAccount(event));
        }
        Ok(Accepted::Fresh(event))
    }

    /// Whether `accounts` is set and the event's account is not in it. A type the SDK
    /// does not know yet names no account it can read, and is not checked (as in
    /// go-monobank-sdk); an empty `account` is in no set.
    ///
    /// An unparsed body: its `data.account` is read from the body as the relay reads it
    /// (a string, in a `StatementItem` event, not repeated). One that is read and not
    /// in the set is another account's. One that cannot be read goes to the handler:
    /// nothing tells whose it is, and leaving it out would lose it (maintainer,
    /// 2026-12-18, the same in go-monobank-sdk).
    fn is_other_account(&self, event: &WebhookEvent) -> bool {
        let Some(accounts) = &self.inner.accounts else {
            return false;
        };
        match event {
            WebhookEvent::StatementItem(event) => !accounts.contains(&event.account),
            WebhookEvent::Unknown(_) => false,
            WebhookEvent::Unparsed(event) => {
                let raw = RawEvent::from_body(event.unseen_body());
                raw.account
                    .is_some_and(|account| !accounts.contains(&AccountId::from(account.as_ref())))
            }
        }
    }

    /// An event `accounts` left out: relayed if the relay's own rules want it (the
    /// relay decides what is forwarded, `accounts` what the handler gets). Never
    /// claimed in the deduper. A failed relay is answered as for any event.
    async fn relay_other_account(
        &self,
        headers: &HeaderMap,
        body: &[u8],
        event: &WebhookEvent,
        arrived: Instant,
    ) -> std::result::Result<(), WebhookError> {
        // No claim to release on failure: the relay's own record keeps the bank's
        // redelivery from being relayed twice.
        self.inner
            .relay
            .relay(headers, body, Some(event), self.inner.lease, arrived)
            .await
    }

    /// Gives an event `accounts` left out to `on_other_account`, for `handle` (and so
    /// `into_router`); `receive` returns it as `Delivery::OtherAccount` instead.
    fn call_on_other_account(&self, event: &WebhookEvent) {
        if let Some(hook) = &self.inner.on_other_account {
            // A panicking hook must not turn the 200 into an error: the bank switches
            // the webhook off after three failed deliveries. AssertUnwindSafe: the hook
            // only sees `event`, and nothing of ours is used after a panic in it.
            if std::panic::catch_unwind(AssertUnwindSafe(|| hook(event))).is_err() {
                tracing::warn!(
                    "monobank webhook: the on_other_account hook panicked; the answer is \
                     unchanged"
                );
            }
        }
    }

    /// Whether the event is older than `max_event_age`, by the time it carries: a
    /// transaction's `statementItem.time`; for a type the SDK does not know yet, and
    /// for a body it cannot parse (read from the body as the relay reads it),
    /// `data.statementItem.time` or `data.time` in Unix seconds, if there is one. An
    /// event without a time cannot be checked; its dedup key still filters replays
    /// for as long as the deduper remembers it.
    fn is_too_old(&self, event: &WebhookEvent) -> bool {
        let time = match event {
            WebhookEvent::StatementItem(event) => Some(event.statement_item.time),
            WebhookEvent::Unknown(event) => time_in(event.data()),
            WebhookEvent::Unparsed(event) => event_time(event.unseen_body())
                .and_then(|seconds| Timestamp::from_second(seconds).ok()),
        };
        self.is_older_than_allowed(time)
    }

    /// Whether an event at `time` is older than `max_event_age`; an event without a
    /// time is not.
    fn is_older_than_allowed(&self, time: Option<Timestamp>) -> bool {
        let (Some(max_age), Some(time)) = (self.inner.max_event_age, time) else {
            return false;
        };
        let age = Timestamp::now().duration_since(time);
        SignedDuration::try_from(max_age).is_ok_and(|max_age| age > max_age)
    }

    /// Queues a new event for the relay targets; on failure releases its claim, so the
    /// bank's redelivery is processed.
    async fn relay_or_release<D: Deduper>(
        &self,
        headers: &HeaderMap,
        body: &[u8],
        pending: Pending<WebhookEvent, D>,
        arrived: Instant,
    ) -> std::result::Result<Pending<WebhookEvent, D>, WebhookError> {
        let relayed = self
            .inner
            .relay
            .relay(
                headers,
                body,
                Some(pending.event()),
                self.inner.lease,
                arrived,
            )
            .await;
        match relayed {
            Ok(()) => Ok(pending),
            Err(error) => {
                if let Err(release_error) = pending.release().await {
                    tracing::warn!(
                        error = %release_error,
                        "monobank: the event could not be relayed and its claim could not \
                         be released; the redelivery will be processed once the lease runs out"
                    );
                }
                Err(error)
            }
        }
    }

    /// Size, signature and parsing; everything but the deduper.
    async fn verified_event(
        &self,
        headers: &HeaderMap,
        body: &[u8],
        arrived: Instant,
    ) -> std::result::Result<WebhookEvent, WebhookError> {
        check_body_size(body, self.inner.max_body)?;
        // Before the key: a request that cannot verify must not cause a fetch.
        let x_sign = header(headers, "x-sign")?.ok_or(SignatureError::Missing)?;
        let x_sign = XSign::parse(x_sign)?;
        let key_id = header(headers, "x-key-id")?;
        let key = self.key(key_id).await?;
        if let Err(error) = x_sign.verify(&VerifyingKey::from(&key.key().key.public_key), body) {
            // Only the bank's current key is accepted (maintainer, 2026-12-16). A key
            // whose fetch started after this delivery arrived is the bank's key of that
            // moment, so a webhook naming another is 401, whether forged or signed with
            // a retired key. An older key (the fetch was throttled, failed, or had
            // started before the delivery arrived and may predate a rotation) proves
            // nothing: 503, so the redelivery is checked with a newer key.
            let fresh = key.key().fetch_started >= arrived;
            if !fresh && key_id.is_some_and(|id| key.id() != Some(id)) {
                return Err(KeyUnavailable::new().into());
            }
            return Err(error.into());
        }
        // `headers` and `body` are only borrowed: after this point they are still the
        // bank's exact bytes and its `X-Sign` and `X-Key-Id`, as a relay that forwards
        // the event unchanged needs them.
        // The bank signed it, so it is the bank's even when the SDK cannot read it: an
        // error answer would only bring it back and, after three, switch the webhook
        // off (maintainer, 2026-12-17). It goes on as any event, by its body.
        Ok(parse(body).unwrap_or_else(|_| {
            let event = UnparsedEvent::from_body(body);
            tracing::warn!(
                reason = event.unseen_reason(),
                "monobank: a signed webhook event this SDK could not read is passed on as \
                 WebhookEvent::Unparsed"
            );
            WebhookEvent::Unparsed(event)
        }))
    }

    /// The key named `key_id`, or the cached one; waits at most `key_timeout`.
    async fn key(
        &self,
        key_id: Option<&str>,
    ) -> std::result::Result<Arc<BankKey<StampedKey>>, WebhookError> {
        let keys = &self.inner.keys;
        let wait = async {
            match key_id {
                Some(id) => keys.refresh_if(id).await,
                None => keys.get().await,
            }
        };
        // A fetch this delivery stops waiting for stays in the cache, and the next
        // delivery carries it on.
        match tokio::time::timeout(self.inner.key_timeout, wait).await {
            Ok(key) => Ok(key?),
            Err(_elapsed) => Err(KeyUnavailable::new().into()),
        }
    }
}

/// The time an event's `data` carries, for a type the SDK does not know:
/// `statementItem.time` or `time`, in Unix seconds.
fn time_in(data: &serde_json::Value) -> Option<Timestamp> {
    data.pointer("/statementItem/time")
        .or_else(|| data.get("time"))
        .and_then(serde_json::Value::as_i64)
        .and_then(|seconds| Timestamp::from_second(seconds).ok())
}

/// The bank's key and when the fetch that got it started: a key fetched after a
/// webhook arrived is the bank's key of that moment, so a signature that fails with it
/// is not the bank's.
struct StampedKey {
    key: ServerKey,
    fetch_started: Instant,
}

/// A verified event, by the age and account checks.
enum Accepted {
    /// A POST with an empty body, which the bank sends to test a new webhook URL:
    /// answered 200, no event.
    Test,
    Fresh(WebhookEvent),
    /// Older than `max_event_age`: answered 200, neither processed nor relayed.
    Stale(WebhookEvent),
    /// Of an account outside `accounts`: answered 200, not handled, not claimed.
    OtherAccount(WebhookEvent),
}

/// The relay record a receiver keeps unless given one.
fn memory() -> Arc<dyn Deduper> {
    Arc::new(MemoryDeduper::new())
}

fn invalid(message: &'static str) -> Error {
    Error::InvalidRequest(InvalidRequest::new(message))
}

/// A header as text: `None` if it is absent or empty.
fn header<'a>(
    headers: &'a HeaderMap,
    name: &str,
) -> std::result::Result<Option<&'a str>, SignatureError> {
    match headers.get(name) {
        None => Ok(None),
        Some(value) => match value.to_str() {
            Ok("") => Ok(None),
            Ok(text) => Ok(Some(text)),
            Err(_) => Err(SignatureError::Malformed),
        },
    }
}

/// Changes the defaults of a [`Receiver`]; made by [`Receiver::builder`].
#[must_use]
pub struct ReceiverBuilder {
    key_client: Option<PublicClient>,
    dedup: Option<Arc<dyn Deduper>>,
    lease: Duration,
    max_body: usize,
    min_refresh: Duration,
    key_timeout: Duration,
    /// Static relay targets, checked by `build`.
    targets: Vec<(String, Rule)>,
    allow_insecure_targets: bool,
    relay_record: Option<Arc<dyn Deduper>>,
    max_event_age: Option<Duration>,
    source: Option<Source>,
    /// Accounts relayed besides the owner's.
    relay_accounts: Vec<AccountId>,
    relay_any_account: bool,
    relay_api: Option<RelayApi>,
    /// `None`: every account; `Some`, even empty: the ones listed (checked by `build`).
    accounts: Option<Vec<AccountId>>,
    on_other_account: Option<OtherAccountHook>,
    #[cfg(feature = "axum")]
    on_rejected: Option<RejectedHook>,
}

impl fmt::Debug for ReceiverBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceiverBuilder")
            .field("key_client", &self.key_client)
            .field("dedup_lease", &self.lease)
            .field("max_body_bytes", &self.max_body)
            .field("min_key_refresh_interval", &self.min_refresh)
            .field("key_timeout", &self.key_timeout)
            .field("relay_targets", &self.targets.len())
            .field("allow_insecure_relay_targets", &self.allow_insecure_targets)
            .field("max_event_age", &self.max_event_age)
            .field("source", &self.source)
            .field("relay_accounts", &self.relay_accounts.len())
            .field("relay_any_account", &self.relay_any_account)
            .field("relay_api", &self.relay_api)
            .field("accounts", &self.accounts.as_ref().map(Vec::len))
            .finish_non_exhaustive()
    }
}

impl ReceiverBuilder {
    /// Where redeliveries are remembered. Default: a [`MemoryDeduper`] of the last
    /// 10 000 events, lost when the process restarts.
    ///
    /// The keys it gets are the events' [`DedupKey`](monobank_core::webhook::DedupKey)
    /// (`account|id` for a transaction), never `X-Sign`, which differs between
    /// deliveries of one event.
    ///
    /// How long a processed event is remembered is the deduper's choice: the bank
    /// redelivers within about 11 minutes, so it must hold at least that long. In
    /// production, and with several instances of the service, give one over a store
    /// they share. To keep a handle to it, pass an [`Arc`] (it implements
    /// [`Deduper`] too).
    pub fn deduper(mut self, deduper: impl Deduper + 'static) -> Self {
        self.dedup = Some(Arc::new(deduper));
        self
    }

    /// How long a new event is claimed while it is processed: from 1 to 59 s
    /// ([`MIN_LEASE`](monobank_core::webhook::MIN_LEASE) to
    /// [`MAX_LEASE`](monobank_core::webhook::MAX_LEASE)), checked by
    /// [`build`](Self::build). Default: [`DEFAULT_LEASE`] (30 s).
    ///
    /// While the lease holds, another delivery of the event is answered 503
    /// ([`WebhookError::InProgress`]). When processing ends, the event is confirmed or
    /// released; if it never ends (a crash, a dropped request), the lease runs out and
    /// the next delivery is processed. Keep it longer than your handler takes. It must
    /// end before the bank's first redelivery, 60 s after the first delivery, or a
    /// claim left by a crash makes that redelivery fail too: since the claim is made
    /// after the key, which can take up to [`key_timeout`](Self::key_timeout),
    /// `build` also refuses a lease plus key timeout of 60 s or more (the defaults,
    /// 30 s + 3 s, are well inside). Under 1 s, a store's expiry (Redis `PX`) cannot
    /// hold it.
    #[doc(alias = "lease")]
    pub fn dedup_lease(mut self, lease: Duration) -> Self {
        self.lease = lease;
        self
    }

    /// The largest body accepted, in bytes. Default:
    /// [`DEFAULT_MAX_BODY_BYTES`] (1 MiB); an event is a few kilobytes.
    ///
    /// Set the same limit in your framework, so a larger body is refused while it is
    /// read rather than after; `Receiver::into_router` (feature `axum`) does.
    pub fn max_body_bytes(mut self, max: usize) -> Self {
        self.max_body = max;
        self
    }

    /// The client the bank's key is fetched with (`GET /bank/sync`). Default:
    /// [`PublicClient::new`], which asks `https://api.monobank.ua`.
    ///
    /// Give one for other HTTP settings (a proxy, timeouts), retries, a rate limiter,
    /// or a test server. It must reach the bank's own `/bank/sync`: the key decides
    /// which events are genuine, so never point it at anything that also forwards or
    /// receives events.
    pub fn key_client(mut self, client: PublicClient) -> Self {
        self.key_client = Some(client);
        self
    }

    /// The shortest time between two fetches of the key. Default:
    /// [`DEFAULT_MIN_REFRESH_INTERVAL`] (30 s).
    ///
    /// Shorter picks up a new key of the bank sooner, but lets forged requests cause
    /// more calls to the bank; a delivery that came inside the interval with a new key
    /// is answered 503 and delivered again a minute later anyway.
    pub fn min_key_refresh_interval(mut self, interval: Duration) -> Self {
        self.min_refresh = interval;
        self
    }

    /// How long a delivery waits for the key to be fetched before it is answered 503.
    /// Default: [`DEFAULT_KEY_TIMEOUT`] (3 s). The fetch itself goes on for the next
    /// delivery. Together with [`dedup_lease`](Self::dedup_lease) it must stay under
    /// 60 s (checked by [`build`](Self::build)).
    pub fn key_timeout(mut self, timeout: Duration) -> Self {
        self.key_timeout = timeout;
        self
    }

    /// Passes every new event that `filter` lets through on to `url`, byte for byte with
    /// the bank's signature (see [`relay`](super::relay)). Add as many targets as you
    /// need; each has its own queue.
    ///
    /// `url` must be `https`, or plain `http` to this machine or with
    /// [`allow_insecure_relay_targets`](Self::allow_insecure_relay_targets); no user name
    /// or password, no fragment. It is checked by [`build`](Self::build), with the
    /// filter's ranges. `Debug` never shows its path or query.
    ///
    /// Relaying turns on the age check ([`max_event_age`](Self::max_event_age), 24 h).
    pub fn relay_to(mut self, url: impl Into<String>, filter: Filter) -> Self {
        self.targets.push((url.into(), Rule::Filter(filter)));
        self
    }

    /// Passes every new transaction for which `wants` returns `true` on to `url`: as
    /// [`relay_to`](Self::relay_to), with a choice made in code instead of a
    /// [`Filter`]. Events of a `type` other than `StatementItem`, and those the SDK
    /// cannot parse, are not sent to it.
    ///
    /// `wants` runs inside the receiver's call, before your handler: keep it quick and
    /// do not block in it.
    pub fn relay_to_with<F>(mut self, url: impl Into<String>, wants: F) -> Self
    where
        F: Fn(&StatementEvent) -> bool + Send + Sync + 'static,
    {
        self.targets
            .push((url.into(), Rule::Predicate(Arc::new(wants))));
        self
    }

    /// Lets relay targets use plain `http` to other machines, such as
    /// `http://budget:8080/hook` on a container network. Default: `false`, `http` only
    /// to this machine. The events then cross that network unencrypted.
    pub fn allow_insecure_relay_targets(mut self, allow: bool) -> Self {
        self.allow_insecure_targets = allow;
        self
    }

    /// Where the relay records the events it queued, so that the bank's redelivery of
    /// an event whose handler failed is not relayed again. Default: a
    /// [`MemoryDeduper`] of the last 10 000 events, lost when the process restarts.
    ///
    /// The keys are the receiver's dedup keys prefixed with `relay|`, so this may be
    /// the same store as the [`deduper`](Self::deduper). Keep its confirmed keys at
    /// least [`max_event_age`](Self::max_event_age) (Redis `SET key done EX 86400`).
    ///
    /// A persistent record protects targets from duplicates and replays across
    /// restarts; it does not make delivery to them survive a crash. The queue is in
    /// memory, and an event is recorded once queued: if the process dies before the
    /// targets got it, the bank's redelivery (if any) is not relayed again. See
    /// [`relay`](super::relay), "Events relayed once".
    pub fn relay_record(mut self, record: impl Deduper + 'static) -> Self {
        self.relay_record = Some(Arc::new(record));
        self
    }

    /// Ignores events older than this, by `statementItem.time` (for a type the SDK does
    /// not know yet, or a body it cannot parse, `data.statementItem.time` or `data.time`
    /// if it has one): answered
    /// 200, not processed, not relayed; `receive` gives them as [`Delivery::Stale`].
    /// Default: [`DEFAULT_MAX_EVENT_AGE`] (24 h) when the receiver has relay targets
    /// or a relay [`source`](Self::source), otherwise no check. Setting it turns the
    /// check on in any case.
    ///
    /// Someone who captured a signed event can replay it once the deduper has
    /// forgotten it; this bounds how old such a replay can be. Keep the deduper's
    /// confirmed keys at least this long. The bank redelivers within about 11 minutes,
    /// so its own redeliveries are never this old.
    pub fn max_event_age(mut self, max_age: Duration) -> Self {
        self.max_event_age = Some(max_age);
        self
    }

    /// Calls `hook` with every error [`Receiver::into_router`] answers a POST with (a
    /// bad signature or body, no key, the deduper, your handler, shutting down), for
    /// metrics or alerts. The router also logs each one (`debug` for what a stranger
    /// can cause, `warn` otherwise), naming the kind only, never the body, URL or ids.
    /// The error's `Display` carries none of them either.
    ///
    /// Called once per rejected request. Not called for axum's own 413 (a body over
    /// [`max_body_bytes`](Self::max_body_bytes), refused before the receiver sees it),
    /// nor for a panic outside your handler. The hook runs in the request's task: keep
    /// it quick. A panic in it is caught and logged, and the answer stays as it was
    /// (401 stays 401, not 500).
    #[cfg(feature = "axum")]
    pub fn on_rejected<F>(mut self, hook: F) -> Self
    where
        F: Fn(&WebhookError) + Send + Sync + 'static,
    {
        self.on_rejected = Some(Arc::new(hook));
        self
    }

    /// Also relays the events of these accounts or jars (`AccountId::from(jar_id)`):
    /// the cards others shared with you and the jars of others you follow, which
    /// client-info does not list. Adds to the ids given before.
    ///
    /// By default a relay passes on only the events of the owner's own accounts and
    /// jars, read from client-info with a [`Source::Bank`] client, plus these. Events of
    /// any other account are processed here as usual but not relayed.
    pub fn relay_accounts<I>(mut self, accounts: I) -> Self
    where
        I: IntoIterator,
        I::Item: Into<AccountId>,
    {
        self.relay_accounts
            .extend(accounts.into_iter().map(Into::into));
        self
    }

    /// Relays the events of every account the webhook carries, the owner's or not, and
    /// events of types the SDK does not know yet (which name no account it can check).
    /// Without it, see [`relay_accounts`](Self::relay_accounts).
    pub fn relay_any_account(mut self) -> Self {
        self.relay_any_account = true;
        self
    }

    /// Hands your handler only the events of these accounts and jars
    /// (`AccountId::from(jar_id)`). Adds to the ids given before. Default: not set,
    /// every account.
    ///
    /// An event whose `account` is not among them is answered 200 and never reaches
    /// your handler: [`handle`](Receiver::handle) and `into_router` return `Ok` without
    /// running it, [`receive`](Receiver::receive) returns [`Delivery::OtherAccount`]
    /// with the event, and with `handle` [`on_other_account`](Self::on_other_account)
    /// gets it. The check runs after the signature and before the deduper, so such an
    /// event never takes a place in the deduper. It is logged at `debug`, without ids.
    /// It is never answered with an error status, unless relaying it fails, as for any
    /// event (see below): the bank switches the webhook off after three failed
    /// deliveries.
    ///
    /// Take the ids from client-info ([`ClientInfo::accounts`](crate::ClientInfo::accounts)
    /// and [`ClientInfo::jars`](crate::ClientInfo::jars)). Cards others shared with you
    /// and auxiliary jars send events under ids that client-info does not list: add
    /// them here if the app needs their events. [`AccountId::DEFAULT`] (`"0"`) is not an
    /// id that events carry.
    ///
    /// When to use it: an app that handles one jar or a few accounts. The bank signs the
    /// events of every customer with one key, so the signature shows that the bank sent
    /// an event, not whose account it is about; an app that acts on money arriving
    /// checks that the account is its own (here, or in the handler), matches the amount
    /// and comment to its own order, and deduplicates.
    ///
    /// Events of a type the SDK does not know yet ([`WebhookEvent::Unknown`]) are not
    /// checked, as in go-monobank-sdk: they name no account the SDK can read. A
    /// [`WebhookEvent::Unparsed`] body is checked by its `data.account`, read from the
    /// body as the relay reads it: one outside the list is left out like any other
    /// account's event ([`Delivery::OtherAccount`]); one that cannot be read (missing,
    /// not a string, repeated, or a body that is not a `StatementItem` event) reaches
    /// your handler as `Unparsed`, since nothing tells whose it is and leaving it out
    /// would lose it. Check `data.account` in its body yourself if it matters.
    ///
    /// The relay has its own rule: [`relay_accounts`](Self::relay_accounts) decides
    /// which events are passed on to relay targets, `accounts` which ones your handler
    /// gets. An event left out here is still relayed when the relay's rules let it
    /// through; if relaying it fails, the answer is that error (503 or 500), as for any
    /// event, so the bank delivers it again.
    ///
    /// [`build`](Self::build) refuses an empty list (`accounts([])`) and an empty id:
    /// to handle every account, do not call it.
    ///
    /// ```
    /// use monobank_personal::AccountId;
    /// use monobank_personal::webhook::Receiver;
    ///
    /// # fn run() -> monobank_personal::Result<()> {
    /// // The id of the jar from client-info, not the short id of its link.
    /// let receiver = Receiver::builder()
    ///     .accounts([AccountId::new("jar id from client-info")])
    ///     .build()?;
    /// # let _ = receiver;
    /// # Ok(())
    /// # }
    /// ```
    pub fn accounts<I>(mut self, accounts: I) -> Self
    where
        I: IntoIterator,
        I::Item: Into<AccountId>,
    {
        self.accounts
            .get_or_insert_with(Vec::new)
            .extend(accounts.into_iter().map(Into::into));
        self
    }

    /// Calls `hook` with every event that [`accounts`](Self::accounts) leaves out,
    /// before the answer 200: for metrics, or a log of your own. Called from
    /// [`handle`](Receiver::handle) and `into_router`, as `on_rejected` is; never
    /// without `accounts`. [`receive`](Receiver::receive) does not call it: it returns
    /// such an event as [`Delivery::OtherAccount`].
    ///
    /// Such events are not recorded in the deduper, so one event can come to the hook
    /// more than once. The hook runs inside the request: keep it quick. A panic in it
    /// is caught and logged, and the answer stays 200.
    pub fn on_other_account<F>(mut self, hook: F) -> Self
    where
        F: Fn(&WebhookEvent) + Send + Sync + 'static,
    {
        self.on_other_account = Some(Arc::new(hook));
        self
    }

    /// Where [`Receiver::register`] registers the receiver's URL: the bank
    /// ([`Source::Bank`]) or a relay ([`Source::Relay`]). Default: none, and `register`
    /// returns an error (call [`Client::set_webhook`](crate::Client::set_webhook)
    /// yourself).
    ///
    /// The bank's key is fetched with the [`key_client`](Self::key_client) whatever the
    /// source is: a relay never supplies it. A relay source turns on the age check
    /// ([`max_event_age`](Self::max_event_age), 24 h).
    pub fn source(mut self, source: Source) -> Self {
        self.source = Some(source);
        self
    }

    /// Switches on the relay's HTTP API ([`RelayApi`]): relay keys over HTTP, served by
    /// [`Relay::serve`](super::relay::Relay::serve). With a [`Source::Bank`] client,
    /// the API's account-token check reads the owner's `clientId` with it (sharing the
    /// account rule's reads of client-info). See "HTTP API" in [`relay`](super::relay).
    pub fn relay_api(mut self, api: RelayApi) -> Self {
        self.relay_api = Some(api);
        self
    }

    /// Makes the receiver. Does no network I/O: the key is fetched by the first
    /// delivery. With a [`RelayApi::state_file`], reads that file.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidRequest`](monobank_core::Error::InvalidRequest), with a message
    /// that names the limit and why:
    ///
    /// - [`dedup_lease`](Self::dedup_lease) is outside 1 to 59 s;
    /// - `dedup_lease` plus [`key_timeout`](Self::key_timeout) is 60 s or more. The
    ///   claim is made after the key, which can take up to `key_timeout`, and must end
    ///   before the bank's redelivery 60 s after the first delivery.
    /// - a relay target's URL is not valid (see [`relay_to`](Self::relay_to)), or its
    ///   filter breaks the protocol's rules (a value out of range, a list with no values,
    ///   `minAmount` above `maxAmount`);
    /// - relay targets with no way to tell whose events to relay: none of a
    ///   [`Source::Bank`], [`relay_accounts`](Self::relay_accounts) and
    ///   [`relay_any_account`](Self::relay_any_account);
    /// - a [`Source::Relay`] whose `api_url` is not a valid base URL;
    /// - [`accounts`](Self::accounts) with no ids, or with an empty id;
    /// - [`relay_api`](Self::relay_api) options out of bounds: an ingress URL that is not
    ///   an absolute URL, an admin secret under 32 characters or in the form of a relay
    ///   key, an account-token check with no way to know the account's `clientId`, a
    ///   trusted proxy that is not an address or network, `max_keys` of 0, or a state
    ///   file that cannot be read (the message says why, never the path).
    ///
    /// [`Error::InsecureUrl`](monobank_core::Error::InsecureUrl) for a target or relay
    /// source with plain `http` to another machine, and
    /// [`Error::Transport`](monobank_core::Error::Transport) if the HTTP client of the
    /// relay could not be built (the TLS library did not start).
    pub fn build(mut self) -> Result<Receiver> {
        check_lease(self.lease)?;
        if let Some(accounts) = &self.accounts {
            if accounts.is_empty() {
                return Err(invalid(
                    "webhook accounts: the list is empty, so no event would reach the \
                     handler; to handle every account, do not set accounts",
                ));
            }
            if accounts.iter().any(|id| id.as_str().is_empty()) {
                return Err(invalid("webhook accounts: an account id is empty"));
            }
        }
        if self.lease.saturating_add(self.key_timeout) >= BANK_REDELIVERY {
            return Err(InvalidRequest::new(
                "the webhook dedup lease plus the key timeout must be under 60 seconds: \
                 the claim is made after the key is fetched and must end before the \
                 bank's redelivery 60 s after the first delivery",
            )
            .into());
        }
        let mut targets = Vec::with_capacity(self.targets.len());
        for (url, rule) in std::mem::take(&mut self.targets) {
            if let Rule::Filter(filter) = &rule {
                filter.check().map_err(|_| {
                    invalid("a relay target's filter breaks the protocol's rules (BAD_FILTER): a value out of range, a list with no values, or minAmount above maxAmount")
                })?;
            }
            targets.push(Target::new(
                TargetUrl::parse(&url, self.allow_insecure_targets)?,
                rule,
            ));
        }
        let sender = if targets.is_empty() {
            None
        } else {
            Some(Sender::http()?)
        };
        let record = self.relay_record.take().unwrap_or_else(memory);
        let owner = match &self.source {
            Some(Source::Bank(client)) => Some(Arc::new(OwnerAccounts::new(client.clone()))),
            _ => None,
        };
        let api = self
            .relay_api
            .take()
            .map(|api| api.build(owner.clone()))
            .transpose()?;
        let accounts = if self.relay_any_account {
            Accounts::Any
        } else {
            if !targets.is_empty() && owner.is_none() && self.relay_accounts.is_empty() {
                return Err(invalid(
                    "relay targets need the accounts whose events they get: a \
                     Source::Bank client (the owner's accounts and jars), relay_accounts, or \
                     relay_any_account",
                ));
            }
            Accounts::listed(&self.relay_accounts, owner)
        };
        let relay = Relay::new(targets, sender, record)
            .with_accounts(accounts)
            .with_api(api);
        let source = self
            .source
            .take()
            .map(Source::into_registration)
            .transpose()?;
        Ok(Receiver::from_builder(self, relay, source))
    }
}

#[cfg(feature = "axum")]
mod with_axum {
    use axum::Router;
    use axum::body::Bytes;
    use axum::extract::DefaultBodyLimit;
    use axum::routing::get;
    use http::{HeaderMap, StatusCode};
    use tracing::Level;

    use super::Receiver;
    use crate::webhook::{WebhookError, WebhookEvent};

    type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;

    /// What the relay API's router reads of a body: one byte past the API's limit, so
    /// the API sees that it is too large.
    const API_BODY_CAP: usize = (64 << 10) + 1;

    /// The body, read up to `cap` bytes; a body that breaks off is what came of it.
    async fn read_capped(body: axum::body::Body, cap: usize) -> Vec<u8> {
        use futures_util::StreamExt as _;
        let mut stream = body.into_data_stream();
        let mut out = Vec::new();
        while out.len() < cap {
            match stream.next().await {
                Some(Ok(chunk)) => {
                    let room = cap - out.len();
                    out.extend_from_slice(chunk.get(..room.min(chunk.len())).unwrap_or_default());
                }
                _ => break,
            }
        }
        out
    }

    /// Logs a POST the router answers with an error: the variant and status only,
    /// never the body, URL or ids.
    fn rejected(error: &WebhookError) {
        let (variant, status) = (error.log_name(), error.status().as_u16());
        if error.log_level() == Level::WARN {
            tracing::warn!(variant, status, "monobank webhook rejected");
        } else {
            tracing::debug!(variant, status, "monobank webhook rejected");
        }
    }

    impl Receiver {
        /// A ready [`axum::Router`] for the webhook URL: GET answers 200 (the bank's
        /// check of the URL), POST runs [`handle`](Self::handle) with `handler`. A POST
        /// without a body (the bank's test of a corporate webhook's URL) is answered 200
        /// without the handler.
        ///
        /// The route is `/`: mount it where the webhook URL points with
        /// [`Router::nest`], at a path with a secret segment (see
        /// [the module docs](super::super#the-url)).
        /// `nest("/webhooks/monobank/personal/<secret>", ..)` answers that path but not
        /// the path with a trailing slash, so set the webhook's URL without one. Bodies over
        /// [`max_body_bytes`](super::ReceiverBuilder::max_body_bytes) are refused
        /// with 413 while they are read. A handler error answers 500 and the event is
        /// released, so the bank delivers it again; other failures answer
        /// [`WebhookError::status`] with a short fixed text (503 for a delivery of an
        /// event another one is processing). Other methods get 405.
        ///
        /// Each POST runs in a task of its own (`tokio::spawn`), so the handler finishes
        /// even when the bank hangs up after 5 s and axum drops the request, and is not
        /// stopped halfway. If the handler panics, the answer is 500 and the event is
        /// released, so the redelivery runs it again.
        ///
        /// Needs the `axum` feature.
        ///
        /// ```no_run
        /// use monobank_personal::webhook::{Receiver, WebhookEvent};
        ///
        /// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
        /// let secret = std::env::var("MONOBANK_PERSONAL_WEBHOOK_PATH_SECRET")?;
        /// let webhook = Receiver::new().into_router(|event: WebhookEvent| async move {
        ///     if let Some(event) = event.as_statement_item() {
        ///         println!("{} kopiyky", event.statement_item.amount);
        ///     }
        ///     Ok::<_, std::convert::Infallible>(())
        /// });
        /// let app =
        ///     axum::Router::new().nest(&format!("/webhooks/monobank/personal/{secret}"), webhook);
        /// # let _ = app;
        /// # Ok(())
        /// # }
        /// ```
        pub fn into_router<F, Fut, E>(self, handler: F) -> Router
        where
            F: Fn(WebhookEvent) -> Fut + Clone + Send + Sync + 'static,
            Fut: Future<Output = Result<(), E>> + Send + 'static,
            E: Into<Box<dyn std::error::Error + Send + Sync + 'static>> + Send + 'static,
        {
            let limit = self.inner.max_body;
            let post = move |headers: HeaderMap, body: Bytes| {
                let receiver = self.clone();
                let handler = handler.clone();
                async move {
                    // A task of its own: axum dropping the request does not stop it.
                    let task = tokio::spawn(async move {
                        // The handler runs in a task of its own too, from the call that
                        // makes its future: a panic there or while it runs comes back
                        // as a `JoinError`, a handler error, so `handle` releases the
                        // claim by its token, as for any failure.
                        let handler = move |event| async move {
                            match tokio::spawn(async move { handler(event).await }).await {
                                Ok(result) => result.map_err(Into::into),
                                Err(join_error) => Err(BoxError::from(join_error)),
                            }
                        };
                        let result = receiver.handle(&headers, &body, handler).await;
                        if let Err(error) = &result {
                            rejected(error);
                            if !error.notify(receiver.inner.on_rejected.as_deref()) {
                                tracing::warn!(
                                    "monobank webhook: the on_rejected hook panicked; \
                                     the answer is unchanged"
                                );
                            }
                        }
                        result
                    });
                    match task.await {
                        Ok(result) => result.map(|()| StatusCode::OK),
                        // Only a panic outside the handler gets here (the handler's own
                        // comes back above); the claim then runs out with its lease.
                        Err(join_error) => {
                            let error = WebhookError::handler(join_error);
                            rejected(&error);
                            Err(error)
                        }
                    }
                }
            };
            Router::new()
                .route("/", get(async || StatusCode::OK).post(post))
                .layer(DefaultBodyLimit::max(limit))
        }

        /// A ready [`axum::Router`] for the relay's HTTP API ([`RelayApi`]): every
        /// request goes to [`Relay::serve`](crate::webhook::relay::Relay::serve), with
        /// the client address from axum's `ConnectInfo<SocketAddr>` when the server
        /// was made with `into_make_service_with_connect_info` (otherwise none, and all
        /// clients share one counter of failed credentials; see
        /// [`RelayApi::trusted_proxies`] behind a proxy).
        ///
        /// It answers every path (a fallback): serve it as the router of the API host,
        /// and nest the webhook in it if the ingress is on the same host. Bodies are read
        /// up to the API's limit of 64 KiB and one byte more, so a larger body gets the
        /// API's own `400 BAD_REQUEST`.
        ///
        /// Needs the `axum` feature.
        ///
        /// [`RelayApi`]: crate::webhook::relay::RelayApi
        /// [`RelayApi::trusted_proxies`]: crate::webhook::relay::RelayApi::trusted_proxies
        ///
        /// ```no_run
        /// use monobank_personal::webhook::relay::RelayApi;
        /// use monobank_personal::webhook::{Receiver, WebhookEvent};
        ///
        /// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
        /// let receiver = Receiver::builder()
        ///     .relay_any_account()
        ///     .relay_api(RelayApi::new("https://relay.example/mono/hook"))
        ///     .build()?;
        /// let app = receiver.relay_api_router().nest(
        ///     "/mono/hook",
        ///     receiver.clone().into_router(|_: WebhookEvent| async {
        ///         Ok::<_, std::convert::Infallible>(())
        ///     }),
        /// );
        /// let listener = tokio::net::TcpListener::bind("0.0.0.0:8443").await?;
        /// axum::serve(
        ///     listener,
        ///     app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        /// )
        /// .await?;
        /// # Ok(())
        /// # }
        /// ```
        pub fn relay_api_router(&self) -> Router {
            let receiver = self.clone();
            let api = move |request: axum::extract::Request| {
                let receiver = receiver.clone();
                async move {
                    let peer = request
                        .extensions()
                        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
                        .map(|info| info.0.ip());
                    let (parts, body) = request.into_parts();
                    let target = parts
                        .uri
                        .path_and_query()
                        .map_or_else(|| parts.uri.path().to_owned(), |pq| pq.as_str().to_owned());
                    let body = read_capped(body, API_BODY_CAP).await;
                    let answer = receiver
                        .relay()
                        .serve(parts.method, &target, &parts.headers, &body, peer)
                        .await;
                    answer.map(axum::body::Body::from)
                }
            };
            Router::new()
                .fallback(api)
                .layer(DefaultBodyLimit::disable())
        }
    }
}
