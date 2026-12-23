//! The webhook relay: passing the bank's verified events on to other programs, and
//! registering a receiver with a relay instead of with the bank (protocol `relay/1`,
//! the same as go-monobank-sdk's relay).
//!
//! monobank keeps one webhook URL per personal token, and people run more than one
//! program on one account. A [`Receiver`](super::Receiver) with relay targets forwards
//! each new event it verified to other URLs, each with its own [`Filter`]:
//!
//! ```no_run
//! use std::time::Duration;
//!
//! use monobank_personal::Client;
//! use monobank_personal::webhook::relay::{Direction, Filter, Source};
//! use monobank_personal::webhook::{Receiver, WebhookEvent};
//!
//! # async fn run() -> monobank_personal::Result<()> {
//! let receiver = Receiver::builder()
//!     // The account's client: only events of its own accounts and jars are relayed.
//!     .source(Source::Bank(Client::new(std::env::var("MONO_TOKEN").unwrap_or_default())))
//!     // Money in, to the budget app.
//!     .relay_to(
//!         "https://budget.example/mono",
//!         Filter::default().direction(Direction::Credit),
//!     )
//!     // Spending over 1000 UAH, to a notifier, chosen in code.
//!     .relay_to_with("https://notifier.example/hook", |event| {
//!         event.statement_item.amount <= -1000_00
//!     })
//!     .build()?;
//!
//! // In the webhook's POST handler, as without a relay: the event is queued for the
//! // targets, then your handler runs.
//! # let (headers, body) = (monobank_personal::webhook::HeaderMap::new(), Vec::<u8>::new());
//! receiver
//!     .handle(&headers, &body, |event: WebhookEvent| async move {
//!         let _ = event;
//!         Ok::<_, std::convert::Infallible>(())
//!     })
//!     .await
//!     .ok();
//!
//! // When the app stops: no more events, and the queued deliveries get 10 s.
//! receiver.relay().shutdown(Duration::from_secs(10)).await;
//! # Ok(())
//! # }
//! ```
//!
//! # What a target gets
//!
//! The bank's request **as it came**: the body byte for byte, with the bank's `X-Sign`
//! and `X-Key-Id`, so every target checks the event against the bank's own key, exactly
//! as if the bank had sent it, and any receiver that checks the bank's signature works
//! as a target unchanged. The relay cannot forge or change an event. It adds
//! `X-Mono-Relay-Hops` ([`HOPS_HEADER`]), `Content-Type: application/json` and
//! `User-Agent: monobank-relay/<version>`. A target that receives through a relay must
//! still fetch the bank's key from `https://api.monobank.ua`, never from the relay,
//! which is what [`Receiver`](super::Receiver) does whatever its [`Source`].
//!
//! Filters read that body too, not the SDK's typed event ([`Filter`]). An event the bank
//! signed that the SDK cannot parse (a field missing or `null`, a fractional amount) is
//! still relayed to the targets whose filter does not test the broken key, and your
//! handler gets it as [`WebhookEvent::Unparsed`]; the
//! bank's redeliveries of it are not relayed again.
//!
//! The targets see the personal data in the events their filter lets through: say so
//! to whoever runs them.
//!
//! # Whose events
//!
//! The webhook of a token also carries events of accounts that are not the owner's:
//! cards others shared with the owner, jars of others the owner follows. A relay passes
//! on only the owner's own accounts and jars (read from client-info with the
//! [`Source::Bank`] client, at most once a minute, when an event names an account it does
//! not know yet) and the ids listed with
//! [`relay_accounts`](super::ReceiverBuilder::relay_accounts). An event of any other
//! account, or of a type the SDK does not know yet, is processed by your handler as
//! usual and answered 200, but not relayed (a `debug` event without ids says so).
//! [`relay_any_account`](super::ReceiverBuilder::relay_any_account) relays all of them.
//! A receiver with targets and none of the three does not build.
//!
//! When the list cannot be read, the event is not relayed, and it is still answered 200
//! (an error answer could make the bank switch the webhook off), so the bank never
//! delivers it again. Reads share the token's limit of one client-info call a minute:
//! if your app read client-info less than a minute ago, the relay's read gets 429, the
//! list stays empty, and for up to a minute **no** event is relayed, the owner's
//! included. Later, a read under a minute after the last one is skipped, so the first
//! events of a brand-new account or jar can be missed the same way. When no event may
//! be missed, list the owner's ids with `relay_accounts` too: listed ids need no read.
//! Give the source a [`Client`] of its own, not a clone that shares a
//! rate limiter with your app: a read the relay stops waiting for (3 s after the
//! delivery arrived) still holds the limiter's slot and delays your app's next call.
//!
//! An id a read did not list is remembered as someone else's (up to 1024 of them), so
//! events of a shared card or a followed jar do not cause a read a minute. Several
//! receivers built from one token each read client-info on their own.
//!
//! # Delivery
//!
//! - A POST with a 5 s timeout ([`DELIVERY_TIMEOUT`]) for the connection, TLS and the
//!   status line; the answer's body is read up to 4 KiB and dropped.
//! - `2xx` is delivered. A network error, a timeout, `408`, `429` or `5xx` is tried
//!   again: each event has its own schedule, the second attempt 60 s after the first
//!   ended and the third 600 s after the second ([`RETRY_DELAYS`], the bank's own
//!   timing). Any other answer, or a third failure, drops the event for that target
//!   (a `warn` event names the host only).
//! - At most 4 deliveries in flight per target ([`MAX_IN_FLIGHT`]), in no particular
//!   order (the bank promises none either), and at most 1024 waiting
//!   ([`MAX_QUEUED`]); past that the oldest is dropped.
//! - Redirects are never followed, and the proxies of the environment (`HTTP_PROXY`,
//!   `HTTPS_PROXY`) are never used.
//! - Targets are trusted (they are in your code): any address, `https`, or plain `http`
//!   to this machine or with
//!   [`allow_insecure_relay_targets`](super::ReceiverBuilder::allow_insecure_relay_targets)
//!   (a container network like `http://budget:8080/hook`).
//!
//! The queue is in memory: deliveries not sent when the process stops are lost.
//!
//! # Background work
//!
//! The rest of the SDK starts no tasks. A relay does: each target has one task that
//! sends its deliveries, started on the tokio runtime the receiver is called from by
//! the first event for it (and again if that runtime has gone away). Stop them with
//! [`Relay::shutdown`]: the receiver then answers every delivery 503
//! ([`WebhookError::ShuttingDown`]), so the bank
//! delivers again later, and the queued deliveries get until the timeout.
//!
//! # Events relayed once
//!
//! - Forged events, duplicates, and the bank's validation GET are never relayed.
//! - If your handler fails, the receiver releases the event so the bank's redelivery
//!   runs it again; that redelivery is not relayed again. The relay keeps its own
//!   record of events it queued, with the same key as the receiver's deduper prefixed
//!   with `relay|`, in a [`Deduper`]
//!   ([`relay_record`](super::ReceiverBuilder::relay_record); a
//!   [`MemoryDeduper`](super::MemoryDeduper) unless you give one).
//! - With relay targets, or registered with a relay, the receiver ignores events older
//!   than [`max_event_age`](super::ReceiverBuilder::max_event_age) (24 h) by the time
//!   they carry: answered 200, not processed, not relayed. So someone who captured a
//!   signed event cannot replay it after the deduper has forgotten it. Keep your
//!   deduper's and the relay record's confirmed keys at least that long; the in-memory
//!   ones are bounded by count, not time, and forget everything on a restart.
//! - The record is replay protection, not a delivery guarantee. An event is recorded
//!   once it is queued, and the queue is in memory. If the process stops after that
//!   but before the targets got the event, they may never get it: the bank delivers
//!   again only if your receiver had not answered 200 yet, and then a persistent
//!   record makes that redelivery skip the targets, while an in-memory one has
//!   forgotten the event and relays it again. Neither gives at-least-once delivery to
//!   targets across a crash; a persistent record keeps duplicates and replays out at
//!   the cost of that loss. On a planned stop call [`Relay::shutdown`], which drains
//!   the queue.
//! - `X-Mono-Relay-Hops` counts the relays an event went through: absent is 0, and a
//!   relay sends the value it got plus 1. A malformed value, or one of
//!   [`MAX_HOPS`] (4) or more, means the event is processed here and not relayed, so
//!   relays pointed at each other cannot loop.
//!
//! # HTTP API
//!
//! With [`relay_api`](super::ReceiverBuilder::relay_api), the relay also answers the
//! `/relay/v1` endpoints of protocol `relay/1` ([`Relay::serve`], or with the `axum`
//! feature [`Receiver::relay_api_router`](super::Receiver::relay_api_router)), and
//! issues keys in code ([`Relay::issue_key`]). Bodies are JSON; times are unix
//! seconds, `null` when unset. Every answer carries `X-Mono-Relay: 1`
//! ([`PROTOCOL_HEADER`]) and `Cache-Control: no-store`.
//!
//! | Method and path | Who | Answer |
//! |---|---|---|
//! | `GET /relay/v1/info` | anyone | `200 {"protocol":"relay/1"}` |
//! | `GET /relay/v1/whoami` | any credential | `200 {"kind","id","name","scope","maxTargets","expiresAt"}` |
//! | `GET /relay/v1/keys` | account, admin | `200 {"keys":[…]}`, no secrets |
//! | `POST /relay/v1/keys` | account, admin | `{"name","scope","maxTargets","expiresAt"}`, all optional → `200 {"id","key"}`; the key is shown only here |
//! | `PATCH /relay/v1/keys/<id>` | account, admin | the fields to change → `200` with the key |
//! | `DELETE /relay/v1/keys/<id>` | account, admin | `204`, no body |
//!
//! A key is `{"id","name","scope","maxTargets","expiresAt","createdAt","lastUsedAt"}`.
//! `whoami` of the admin is `kind`, `id` and `name` `"admin"` with `maxTargets` `null`;
//! of the account, `"account"` with `maxTargets` 1; both have the scope `{}`.
//!
//! Credentials come in `X-Token`:
//!
//! - a relay key, `mrk_` + 10 characters of `[a-z2-7]` + `_` + 43 of `[A-Za-z0-9_-]`
//!   (only its SHA-256 is kept, in memory or in
//!   [`state_file`](RelayApi::state_file));
//! - the admin secret, if set (at least 32 characters, not in the key form);
//! - the account's own monobank token, if
//!   [`account_token_check`](RelayApi::account_token_check) is on: the relay asks the
//!   bank's `GET /personal/client-info` and compares the `clientId` (the owner's, read
//!   with the [`Source::Bank`] client, or
//!   [`account_client_id`](RelayApi::account_client_id)). The relay asks the bank at
//!   most once per 5 s, except for a token it accepted within a day; only the bank's
//!   401 and 403 refuse a token. The token is never stored or logged.
//!
//! Errors have the bank's shape, `{"errCode","errText"}`:
//!
//! | Status | `errCode` | When |
//! |---|---|---|
//! | 400 | `BAD_REQUEST` | Not one JSON object, a repeated or unknown field, a wrong type, a name over 256 bytes, `expiresAt` past, `maxTargets` out of 1..=2147483647, a body over 64 KiB |
//! | 400 | `BAD_FILTER` | `scope` is not a valid [`Filter`] |
//! | 401 | `UNAUTHORIZED` | No `X-Token`, or an empty one |
//! | 403 | `FORBIDDEN` | The credential is not accepted, or may not do this |
//! | 404 | `NOT_FOUND` | No such key or path; any `/bank/*` path, always |
//! | 405 | `METHOD_NOT_ALLOWED` | The path does not take the method; `Allow` lists those it takes |
//! | 409 | `TOO_MANY_KEYS` | [`max_keys`](RelayApi::max_keys) are issued |
//! | 429 | `RATE_LIMITED` | 10 failed credentials a minute from the address; `Retry-After` |
//! | 500 | `INTERNAL_ERROR` | The state file could not be written; nothing changed |
//! | 503 | `BANK_UNAVAILABLE` | The bank could not check an account token; `Retry-After` |
//! | 503 | `SHUTTING_DOWN` | After [`Relay::shutdown`] |
//!
//! Only a refused credential counts toward the limit, so a valid key still works from
//! an address that is limited. Behind a reverse proxy, give its address to
//! [`trusted_proxies`](RelayApi::trusted_proxies): `X-Forwarded-For` is read only from
//! those. An error text names nothing of the request but an unknown field, and that
//! only to the account or the admin: the body is read after the credential.
//!
//! Registering targets over HTTP, the bank-compatible `/personal/webhook` and
//! `/personal/client-info`, and taking over an existing webhook are not built yet.
//!
//! # Registering with a relay
//!
//! A receiver whose [`Source`] is [`Source::Relay`] registers with the relay's API
//! instead of with the bank ([`Receiver::register`](super::Receiver::register)): the
//! same `POST /personal/webhook`, with its relay key in `X-Token`. The relay validates
//! the URL with a GET, as the bank does.

mod accounts;
mod api;
mod deliver;
mod filter;
mod raw;
#[cfg(test)]
mod tests;

use std::borrow::Cow;
use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use http::{HeaderMap, HeaderValue};
use monobank_core::webhook::{DedupKey, Deduper, Delivery, WebhookError, claim};
use monobank_core::{Error, InvalidRequest, Result, Secret, ensure_secure_url};
use sha2::{Digest as _, Sha256};
use tokio::runtime::Handle;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use url::Url;

pub(crate) use accounts::Accounts;
pub(crate) use accounts::OwnerAccounts;
pub(crate) use api::Api;
pub use api::{
    DEFAULT_MAX_KEYS, IssuedKey, KeyError, KeyId, KeyInfo, KeyRequest, KeyUpdate, PROTOCOL_HEADER,
    RelayApi,
};
pub use filter::{Direction, Filter, FilterError};

pub(crate) use self::deliver::Sender;
pub(crate) use self::raw::RawEvent;
pub(crate) use self::raw::{body_text, event_time};
use super::{StatementEvent, WebhookEvent};
use crate::client::Client;

/// The header that counts the relays an event went through: `X-Mono-Relay-Hops`.
pub const HOPS_HEADER: &str = "x-mono-relay-hops";

/// The hop limit: an event that has been through this many relays is processed but
/// not relayed again.
pub const MAX_HOPS: u32 = 4;

/// How old an event may be before a receiver with relay targets, or registered with a
/// relay, ignores it: 24 h. See [`max_event_age`](super::ReceiverBuilder::max_event_age).
pub const DEFAULT_MAX_EVENT_AGE: Duration = Duration::from_secs(24 * 60 * 60);

/// The longest a target has to accept a connection, finish TLS and send its status
/// line: 5 s, as the bank gives its webhooks.
pub const DELIVERY_TIMEOUT: Duration = Duration::from_secs(5);

/// When a failed delivery is tried again: the second attempt 60 s after the first one
/// ended, the third 600 s after the second. Then the event is dropped for the target.
pub const RETRY_DELAYS: [Duration; 2] = [Duration::from_secs(60), Duration::from_secs(600)];

/// Deliveries to one target at the same time.
pub const MAX_IN_FLIGHT: usize = 4;

/// Deliveries waiting for one target (new ones and retries); past it the oldest is
/// dropped.
pub const MAX_QUEUED: usize = 1024;

/// The `User-Agent` of deliveries: `monobank-relay/<version>`.
const RELAY_USER_AGENT: &str = concat!("monobank-relay/", env!("CARGO_PKG_VERSION"));

/// Where a [`Receiver`](super::Receiver) registers its URL with
/// [`register`](super::Receiver::register).
///
/// Registering with a relay differs from registering with the bank only by the address
/// and the credential. Either way the receiver checks events with the bank's key from
/// `https://api.monobank.ua` (its [`key_client`](super::ReceiverBuilder::key_client)),
/// never with anything the source serves.
///
/// `Debug` shows only the origin of a relay's `api_url` (its path may carry a secret)
/// and never the key.
#[derive(Clone)]
#[non_exhaustive]
pub enum Source {
    /// The bank: `POST /personal/webhook` with this client and its account token.
    Bank(Client),
    /// A relay: `POST /personal/webhook` at the relay's API base URL, with a relay key
    /// it issued (or the account token) in `X-Token`.
    Relay {
        /// The relay's API base URL, such as `https://relay-api.example`: the
        /// bank-compatible endpoints are at the root of its host. `https`, or plain
        /// `http` to this machine.
        api_url: String,
        /// The relay key (`mrk_...`) or the account token.
        key: Secret,
    },
}

/// What [`Source`] became when the receiver was built: the client that registers.
#[derive(Debug, Clone)]
pub(crate) struct Registration {
    pub(crate) client: Client,
    pub(crate) to_relay: bool,
}

impl fmt::Debug for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bank(client) => f.debug_tuple("Bank").field(client).finish(),
            Self::Relay { api_url, .. } => {
                let origin = Url::parse(api_url).map_or_else(
                    |_| "<not a URL>".to_owned(),
                    |url| format!("{}/***", url.origin().ascii_serialization()),
                );
                f.debug_struct("Relay")
                    .field("api_url", &format_args!("{origin}"))
                    .field("key", &"***")
                    .finish()
            }
        }
    }
}

impl Source {
    pub(crate) fn into_registration(self) -> Result<Registration> {
        match self {
            Self::Bank(client) => Ok(Registration {
                client,
                to_relay: false,
            }),
            Self::Relay { api_url, key } => Ok(Registration {
                client: Client::builder(key).base_url(api_url).build()?,
                to_relay: true,
            }),
        }
    }
}

/// Which events a static target gets.
#[derive(Clone)]
pub(crate) enum Rule {
    Filter(Filter),
    Predicate(Arc<dyn Fn(&StatementEvent) -> bool + Send + Sync>),
}

impl Rule {
    /// `raw`: the keys of the body as the bank sent it; `event`: the body as the SDK
    /// parsed it, `None` when it could not.
    fn wants(&self, raw: &RawEvent<'_>, event: Option<&WebhookEvent>) -> bool {
        match self {
            Self::Filter(filter) => filter.matches_raw(raw),
            // A code predicate reads transactions the SDK could parse; other events go
            // only to filters.
            Self::Predicate(wants) => event
                .and_then(WebhookEvent::as_statement_item)
                .is_some_and(|e| wants(e)),
        }
    }
}

/// A target's URL. `Debug` shows only the scheme, host and port: the path and the query
/// of a webhook URL are often its secret.
#[derive(Clone)]
pub(crate) struct TargetUrl(Url);

impl TargetUrl {
    /// Checks a static target's URL: absolute, with a host, no user name or password, no
    /// fragment; `https`, or `http` to this machine or when `allow_insecure`.
    pub(crate) fn parse(url: &str, allow_insecure: bool) -> Result<Self> {
        let parsed = Url::parse(url).map_err(|_| invalid("a relay target is not a valid URL"))?;
        if parsed.host_str().is_none_or(str::is_empty) {
            return Err(invalid("a relay target has no host"));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(invalid(
                "a relay target must not carry a user name or password",
            ));
        }
        if parsed.fragment().is_some() {
            return Err(invalid("a relay target must not have a fragment"));
        }
        ensure_secure_url(&parsed, allow_insecure)?;
        Ok(Self(parsed))
    }

    fn host(&self) -> &str {
        self.0.host_str().unwrap_or("")
    }
}

impl fmt::Debug for TargetUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/***", self.0.origin().ascii_serialization())
    }
}

/// One event to forward, shared by the targets that get it.
pub(crate) struct Forward {
    body: Vec<u8>,
    x_sign: HeaderValue,
    x_key_id: Option<HeaderValue>,
    /// The value of `X-Mono-Relay-Hops` to send: what came in plus one.
    hops: u32,
}

/// A delivery of one event to one target.
pub(crate) struct Job {
    forward: Arc<Forward>,
    /// Attempts made so far.
    attempts: u8,
    not_before: Instant,
}

#[derive(Default)]
struct TargetState {
    waiting: VecDeque<Job>,
    in_flight: usize,
    delivered: u64,
    dropped: u64,
    worker: Option<JoinHandle<()>>,
}

/// A static target with its queue.
pub(crate) struct Target {
    url: TargetUrl,
    rule: Rule,
    state: Mutex<TargetState>,
    /// Wakes the target's task: a new delivery, or shutdown.
    wake: Notify,
}

impl Target {
    pub(crate) fn new(url: TargetUrl, rule: Rule) -> Self {
        Self {
            url,
            rule,
            state: Mutex::new(TargetState::default()),
            wake: Notify::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, TargetState> {
        // Nothing panics while the lock is held; if something ever did, the counters
        // are still usable.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queues a job, dropping the oldest waiting one when the queue is full.
    fn push(&self, state: &mut TargetState, job: Job) {
        if state.waiting.len() >= MAX_QUEUED && state.waiting.pop_front().is_some() {
            state.dropped += 1;
            tracing::warn!(
                host = self.url.host(),
                "monobank relay: the queue of a target is full; its oldest delivery was dropped"
            );
        }
        state.waiting.push_back(job);
    }
}

impl fmt::Debug for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let rule = match &self.rule {
            Rule::Filter(filter) => format!("{filter:?}"),
            Rule::Predicate(_) => "<code>".to_owned(),
        };
        f.debug_struct("Target")
            .field("url", &self.url)
            .field("rule", &rule)
            .finish_non_exhaustive()
    }
}

/// How one relay target is doing, from [`Relay::targets`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TargetStatus {
    /// The target's host (never its path or query, which may be secret).
    pub host: String,
    /// Deliveries waiting: new ones and retries not due yet.
    pub queued: usize,
    /// Deliveries being sent now (at most [`MAX_IN_FLIGHT`]).
    pub in_flight: usize,
    /// Events the target accepted with `2xx` since the receiver was built.
    pub delivered: u64,
    /// Events dropped for the target: failed three times, refused with an answer that
    /// is not retried, pushed out of a full queue, or not sent by
    /// [`shutdown`](Relay::shutdown) in time.
    pub dropped: u64,
}

/// The relay of a [`Receiver`](super::Receiver): its targets, their queues, and
/// [`shutdown`](Self::shutdown). Get it with
/// [`Receiver::relay`](super::Receiver::relay).
///
/// `Debug` shows each target's scheme, host and port, never its path or query.
pub struct Relay {
    targets: Vec<Arc<Target>>,
    /// `None` only without targets.
    sender: Option<Sender>,
    /// Whose events are passed on.
    accounts: Accounts,
    /// Set by `shutdown`; read on every delivery and by the target tasks.
    stop: Arc<Stop>,
    /// Read from the stop check of a delivery to its last `enqueue` (synchronous code
    /// only); written by `shutdown` once the flag is set, so it knows every delivery
    /// that got past the check is queued before it takes the target tasks.
    gate: tokio::sync::RwLock<()>,
    /// One `shutdown` at a time: a second one waits for the first, instead of
    /// counting the queue the first is still draining as lost.
    shutting_down: tokio::sync::Mutex<()>,
    record: Arc<dyn Deduper>,
    /// The HTTP API; `None` without `relay_api`.
    api: Option<Api>,
}

/// The shutdown state the target tasks read.
#[derive(Default)]
pub(crate) struct Stop {
    flag: AtomicBool,
    /// When the running `shutdown` stops waiting. Set only once `shutdown` holds the
    /// gate, so no delivery can queue anything more: a task that ended on the flag
    /// alone could leave behind an event a delivery still inside the gate queues.
    deadline: Mutex<Option<Instant>>,
}

impl Stop {
    fn is_set(&self) -> bool {
        // SeqCst: a plain flag for the deliveries' stop check; the gate orders it
        // against their enqueues, and the target tasks read the deadline instead.
        self.flag.load(Ordering::SeqCst)
    }

    /// Whether a target task may end with `waiting` left: `shutdown` holds the gate
    /// (nothing more can be queued) and none of them is due before it stops waiting
    /// (those are dropped then).
    pub(crate) fn lets_end(&self, waiting: &VecDeque<Job>) -> bool {
        let deadline = *self.deadline.lock().unwrap_or_else(PoisonError::into_inner);
        deadline.is_some_and(|deadline| waiting.iter().all(|job| job.not_before > deadline))
    }
}

impl fmt::Debug for Relay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Relay")
            .field("targets", &self.targets)
            .field("shutting_down", &self.is_shutting_down())
            .finish_non_exhaustive()
    }
}

impl Relay {
    pub(crate) fn new(
        targets: Vec<Target>,
        sender: Option<Sender>,
        record: Arc<dyn Deduper>,
    ) -> Self {
        Self {
            targets: targets.into_iter().map(Arc::new).collect(),
            sender,
            accounts: Accounts::Any,
            stop: Arc::new(Stop::default()),
            gate: tokio::sync::RwLock::new(()),
            shutting_down: tokio::sync::Mutex::new(()),
            record,
            api: None,
        }
    }

    /// The relay with its HTTP API.
    pub(crate) fn with_api(mut self, api: Option<Api>) -> Self {
        self.api = api;
        self
    }

    /// The relay with `accounts` as the accounts whose events it passes on.
    pub(crate) fn with_accounts(mut self, accounts: Accounts) -> Self {
        self.accounts = accounts;
        self
    }

    /// Whether the relay has any targets.
    pub(crate) fn has_targets(&self) -> bool {
        !self.targets.is_empty()
    }

    /// Whether [`shutdown`](Self::shutdown) has been called: the receiver then answers
    /// every delivery 503.
    #[must_use]
    pub fn is_shutting_down(&self) -> bool {
        self.stop.is_set()
    }

    /// How each target is doing, in the order the targets were added.
    #[must_use]
    pub fn targets(&self) -> Vec<TargetStatus> {
        self.targets
            .iter()
            .map(|target| {
                let state = target.lock();
                TargetStatus {
                    host: target.url.host().to_owned(),
                    queued: state.waiting.len(),
                    in_flight: state.in_flight,
                    delivered: state.delivered,
                    dropped: state.dropped,
                }
            })
            .collect()
    }

    /// Stops the relay: the receiver answers every delivery from now on with 503
    /// ([`WebhookError::ShuttingDown`]), so the bank delivers it again later (to the
    /// next instance of your app), and the deliveries already queued get up to
    /// `timeout` to be sent. What is not sent by then is dropped (counted in
    /// [`TargetStatus::dropped`], with a `warn` event per target). Retries due after
    /// the timeout are not hurried: they are dropped too.
    ///
    /// A delivery the receiver is relaying while `shutdown` starts is either queued
    /// before `shutdown` takes the queues (and gets the timeout like the rest) or
    /// answered 503. It returns early when everything is sent, or when all that is
    /// left are retries due after the timeout.
    ///
    /// Call it when your app stops, before the tokio runtime goes away. A second call
    /// waits for the first one to end, then finds nothing left to wait for. A receiver
    /// without relay targets stops accepting events too.
    pub async fn shutdown(&self, timeout: Duration) {
        let _one_at_a_time = self.shutting_down.lock().await;
        let deadline = Instant::now() + timeout;
        self.stop.flag.store(true, Ordering::SeqCst);
        // Every delivery that passed the stop check before the flag was set holds the
        // gate until its events are queued; once the gate is ours, all of them are,
        // and the target tasks may end (they are woken below).
        let gate = self.gate.write().await;
        *self
            .stop
            .deadline
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(deadline);
        drop(gate);
        let workers: Vec<_> = self
            .targets
            .iter()
            .map(|target| {
                target.wake.notify_one();
                target.lock().worker.take()
            })
            .collect();
        for (target, worker) in self.targets.iter().zip(workers) {
            if let Some(mut worker) = worker
                && tokio::time::timeout_at(deadline, &mut worker)
                    .await
                    .is_err()
            {
                worker.abort();
                // Wait for the abort to land, so the task no longer touches the counts.
                let _ = worker.await;
            }
            // Whatever is left was not sent: the task ran out of time, or its runtime
            // went away before it could.
            let mut state = target.lock();
            let lost = state.waiting.len() + state.in_flight;
            state.waiting.clear();
            state.in_flight = 0;
            if lost > 0 {
                state.dropped += u64::try_from(lost).unwrap_or(u64::MAX);
                tracing::warn!(
                    host = target.url.host(),
                    lost,
                    "monobank relay: deliveries not sent before the shutdown timeout were dropped"
                );
            }
        }
    }

    /// Queues `event` for every target that wants it, once per event: what a receiver
    /// does with a new event before its handler runs.
    ///
    /// `headers` and `body` are the bank's request, already verified; `event` is the
    /// body as the SDK parsed it, or `None` when it could not. Filters read the body
    /// itself (protocol `relay/1`), so an event the SDK cannot parse still goes to the
    /// targets whose filter does not test the key it cannot read.
    pub(crate) async fn relay(
        &self,
        headers: &HeaderMap,
        body: &[u8],
        event: Option<&WebhookEvent>,
        lease: Duration,
        arrived: Instant,
    ) -> std::result::Result<(), WebhookError> {
        if self.targets.is_empty() {
            return Ok(());
        }
        let Some(hops) = incoming_hops(headers).filter(|&hops| hops < MAX_HOPS) else {
            tracing::debug!(
                "monobank relay: an event at the hop limit, or with a malformed hop count, \
                 was processed but not relayed"
            );
            return Ok(());
        };
        let raw = RawEvent::from_body(body);
        let targets: Vec<&Arc<Target>> = self
            .targets
            .iter()
            .filter(|target| target.rule.wants(&raw, event))
            .collect();
        if targets.is_empty() {
            return Ok(());
        }
        // The receiver checked the signature, so `X-Sign` is there.
        let Some(x_sign) = headers.get("x-sign").cloned() else {
            return Ok(());
        };
        if !self.accounts.allow(raw.account.as_deref(), arrived).await {
            tracing::debug!(
                "monobank relay: an event of an account outside the relayed accounts was \
                 processed but not relayed"
            );
            return Ok(());
        }
        let runtime = Handle::try_current().map_err(|_| WebhookError::handler(NoRuntime))?;
        if self.is_shutting_down() {
            return Err(WebhookError::ShuttingDown);
        }
        // Recorded so that a redelivery after a failed handler is not relayed again.
        // Claimed outside the gate: the record's store may hang, and `shutdown` must not
        // wait for it past its timeout.
        // An event the SDK could not parse keeps the record key it had before it reached
        // the handler: one store may already hold it.
        let key = match event {
            Some(WebhookEvent::Unparsed(_)) | None => Relayed::Unparsed(body),
            Some(event) => Relayed::Event(event),
        };
        let record = match claim(&*self.record, key, lease).await {
            Ok(Delivery::New(record)) => record,
            // Relayed already, or being relayed by another delivery right now.
            Ok(Delivery::Duplicate) | Err(WebhookError::InProgress) => return Ok(()),
            Err(error) => return Err(error),
        };
        let forward = Arc::new(Forward {
            body: body.to_vec(),
            x_sign,
            x_key_id: headers.get("x-key-id").cloned(),
            hops: hops + 1,
        });
        // Held from the stop check to the last `enqueue`, with no await in between:
        // `shutdown` takes the write side after setting the flag, so an event never
        // lands in a queue nobody drains, and it waits only for synchronous code.
        let gate = self.gate.read().await;
        if self.is_shutting_down() {
            drop(gate);
            // Not queued: free the record, so the bank's redelivery is relayed.
            if let Err(error) = record.release().await {
                tracing::warn!(
                    %error,
                    "monobank relay: the relay record of an event refused while shutting \
                     down could not be released; its redelivery is relayed once the lease \
                     runs out"
                );
            }
            return Err(WebhookError::ShuttingDown);
        }
        for target in targets {
            self.enqueue(target, &forward, &runtime);
        }
        drop(gate);
        record.confirm().await;
        Ok(())
    }

    fn enqueue(&self, target: &Arc<Target>, forward: &Arc<Forward>, runtime: &Handle) {
        let Some(sender) = &self.sender else {
            return;
        };
        let job = Job {
            forward: Arc::clone(forward),
            attempts: 0,
            not_before: Instant::now(),
        };
        let mut state = target.lock();
        target.push(&mut state, job);
        // A task whose runtime went away (or that ended) is started again.
        if state.worker.as_ref().is_none_or(JoinHandle::is_finished) {
            state.worker = Some(runtime.spawn(deliver::run(
                Arc::clone(target),
                sender.clone(),
                Arc::clone(&self.stop),
            )));
        }
        drop(state);
        target.wake.notify_one();
    }
}

/// The relay's record key of an event: the receiver's dedup key prefixed with
/// `relay|`, so one store can hold both. An event the SDK could not parse
/// ([`WebhookEvent::Unparsed`]) is `relay-body|<hex SHA-256 of the body>`, so the bank's
/// redeliveries of it are not relayed again.
enum Relayed<'a> {
    Event(&'a WebhookEvent),
    Unparsed(&'a [u8]),
}

impl DedupKey for Relayed<'_> {
    fn dedup_key(&self) -> Option<Cow<'_, str>> {
        match self {
            Self::Event(event) => event
                .dedup_key()
                .map(|key| Cow::Owned(format!("relay|{key}"))),
            Self::Unparsed(body) => Some(Cow::Owned(format!(
                "relay-body|{}",
                super::event::hex(&Sha256::digest(body))
            ))),
        }
    }
}

/// `X-Mono-Relay-Hops` as it came: absent is 0; `None` when it is malformed (not
/// decimal digits, repeated, too large).
fn incoming_hops(headers: &HeaderMap) -> Option<u32> {
    let mut values = headers.get_all(HOPS_HEADER).iter();
    let Some(value) = values.next() else {
        return Some(0);
    };
    if values.next().is_some() {
        return None;
    }
    let text = value.to_str().ok()?;
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn invalid(message: &'static str) -> Error {
    Error::InvalidRequest(InvalidRequest::new(message))
}

/// The relay was called outside a tokio runtime, so it cannot start its tasks.
#[derive(Debug)]
struct NoRuntime;

impl fmt::Display for NoRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the webhook relay needs a tokio runtime to deliver events")
    }
}

impl std::error::Error for NoRuntime {}
