//! Credentials of the HTTP API: who sent a request (a relay key, the admin secret, the
//! account's own token checked with the bank), the client address, and the limit on
//! failed credentials.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use http::{HeaderMap, HeaderValue, StatusCode};
use monobank_core::{ApiRequest, Authorizer, Error, RetryClass, SignableRequest, TokenAuth};
use tokio::time::Instant;

use super::super::accounts::OwnerAccounts;
use super::keys::{Digest, KeyInfo, sha256};
use crate::client::Client;
use crate::client_info::ClientId;

/// Failed credentials per [`FAILURE_WINDOW`] from one client address; past it the
/// address gets 429.
pub(super) const FAILURE_LIMIT: usize = 10;
pub(super) const FAILURE_WINDOW: Duration = Duration::from_secs(60);
/// The addresses the limiter remembers. When it is full, the one whose last failure is
/// oldest is forgotten.
pub(super) const MAX_FAILURE_CLIENTS: usize = 10_000;
/// How many clients with an attempt in progress a full table steps over to find one to
/// forget.
const EVICT_SCAN: usize = 16;

/// The relay's own limit on asking the bank about account tokens: one call per 5 s for
/// the whole relay, so tokens nobody holds cannot make it call the bank often. A token
/// the bank accepted lately does not wait for it.
pub(super) const BANK_CHECK_INTERVAL: Duration = Duration::from_secs(5);
/// One bank call, and the read of the owner's `clientId`.
pub(super) const BANK_CHECK_TIMEOUT: Duration = Duration::from_secs(5);
/// How long an answer about a token is kept, by the token's SHA-256.
pub(super) const ACCEPTED_FOR: Duration = Duration::from_secs(10 * 60);
pub(super) const REFUSED_FOR: Duration = Duration::from_secs(60);
/// The longest the relay waits before asking the bank about a token again after an
/// answer the bank could not give, whatever `Retry-After` it sent.
pub(super) const MAX_BANK_WAIT: Duration = Duration::from_secs(5 * 60);
/// The answers kept.
pub(super) const MAX_CHECK_CACHE: usize = 1024;
/// How long a token the bank accepted is remembered (in memory only), and how many are.
pub(super) const KNOWN_FOR: Duration = Duration::from_secs(24 * 60 * 60);
pub(super) const MAX_KNOWN_TOKENS: usize = 1024;

/// An accepted `X-Token`.
#[derive(Debug, Clone)]
pub(super) enum Credential {
    /// A relay key, as it was when it was checked.
    Key(Box<KeyInfo>),
    Admin,
    Account,
}

impl Credential {
    /// Whether it may manage keys: the account and the admin.
    pub(super) fn manages(&self) -> bool {
        matches!(self, Self::Admin | Self::Account)
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Nothing panics while these locks are held; if something ever did, the tables are
    // still usable: at worst a counter is off by one.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A network of trusted proxies: an address and how many leading bits count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct IpNet {
    addr: IpAddr,
    len: u8,
}

impl IpNet {
    /// Reads `"10.0.0.0/8"`, `"fd00::/8"` or a bare address.
    pub(super) fn parse(text: &str) -> Option<Self> {
        let (addr, len) = match text.split_once('/') {
            Some((addr, len)) => (addr, Some(len)),
            None => (text, None),
        };
        let addr = addr.parse::<IpAddr>().ok()?.to_canonical();
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let len = match len {
            None => max,
            Some(len) if !len.is_empty() && len.bytes().all(|b| b.is_ascii_digit()) => {
                len.parse::<u8>().ok().filter(|&len| len <= max)?
            }
            Some(_) => return None,
        };
        Some(Self {
            addr: mask(addr, len),
            len,
        })
    }

    fn contains(&self, addr: IpAddr) -> bool {
        addr.is_ipv4() == self.addr.is_ipv4() && mask(addr, self.len) == self.addr
    }
}

/// `addr` with only its first `len` bits.
fn mask(addr: IpAddr, len: u8) -> IpAddr {
    match addr {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let keep = u32::MAX
                .checked_shl(32 - u32::from(len.min(32)))
                .unwrap_or(0);
            IpAddr::V4(Ipv4Addr::from(bits & keep))
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let keep = u128::MAX
                .checked_shl(128 - u32::from(len.min(128)))
                .unwrap_or(0);
            IpAddr::V6(Ipv6Addr::from(bits & keep))
        }
    }
}

/// Who the client of a request is, for the limit on failed credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ClientAddr {
    Known(IpAddr),
    /// A trusted proxy (this one) named the client in a form that is not an address.
    UnknownVia(IpAddr),
    /// The program did not pass an address.
    Unknown,
}

/// The address of the client: the direct peer, or, when the peer is a trusted proxy, the
/// right-most address in `X-Forwarded-For` that is not a trusted proxy (every hop
/// trusted: the left-most one).
pub(super) fn client_addr(
    peer: Option<IpAddr>,
    headers: &HeaderMap,
    proxies: &[IpNet],
) -> ClientAddr {
    let Some(peer) = peer.map(|peer| peer.to_canonical()) else {
        return ClientAddr::Unknown;
    };
    let trusted = |addr: IpAddr| proxies.iter().any(|net| net.contains(addr));
    if !trusted(peer) {
        return ClientAddr::Known(peer);
    }
    let hops: Vec<Option<&str>> = headers
        .get_all("x-forwarded-for")
        .iter()
        .flat_map(|value| match value.to_str() {
            Ok(text) => text.split(',').map(Some).collect::<Vec<_>>(),
            Err(_) => vec![None],
        })
        .collect();
    let mut last = peer;
    for hop in hops.iter().rev() {
        let Some(addr) = hop.and_then(parse_hop) else {
            return ClientAddr::UnknownVia(last);
        };
        if !trusted(addr) {
            return ClientAddr::Known(addr);
        }
        last = addr;
    }
    ClientAddr::Known(last)
}

/// An address with or without a port: `1.2.3.4`, `1.2.3.4:80`, `2001:db8::1`,
/// `[2001:db8::1]:443`; a zone is dropped.
fn parse_hop(text: &str) -> Option<IpAddr> {
    let text = text.trim();
    let unzoned = match text.find('%') {
        Some(at) if text.starts_with('[') => {
            let end = text.get(at..)?.find(']')? + at;
            format!("{}{}", text.get(..at)?, text.get(end..)?)
        }
        Some(at) => text.get(..at)?.to_owned(),
        None => text.to_owned(),
    };
    unzoned
        .parse::<SocketAddr>()
        .map(|socket| socket.ip())
        .or_else(|_| unzoned.parse::<IpAddr>())
        .ok()
        .map(|addr| addr.to_canonical())
}

/// The counter of a client in the failure limiter: its address, an IPv6 address by its
/// /64, `unknown@<proxy>` for a client a trusted proxy named in another form, or `""`
/// for every request without an address.
pub(super) fn client_key(addr: ClientAddr) -> String {
    match addr {
        ClientAddr::Unknown => String::new(),
        ClientAddr::UnknownVia(proxy) => format!("unknown@{proxy}"),
        ClientAddr::Known(IpAddr::V4(v4)) => v4.to_string(),
        ClientAddr::Known(v6 @ IpAddr::V6(_)) => format!("{}/64", mask(v6, 64)),
    }
}

/// Counts failed credentials per client. An attempt counts while it is checked, so
/// parallel attempts cannot pass the limit together; one that succeeds is taken back.
///
/// It holds only clients with an attempt in progress or a failure in the last minute,
/// so a client whose attempts succeed takes no room. Clients with failures are kept in
/// the order of their last failure: a full table forgets the one whose last failure is
/// oldest, without a scan of the table.
#[derive(Debug, Default)]
pub(super) struct FailureLimiter {
    clients: HashMap<String, Failures>,
    /// The clients with failures, by the number of their last failure.
    by_last_failure: BTreeMap<u64, String>,
    next: u64,
}

#[derive(Debug, Default)]
struct Failures {
    /// Within the window, oldest first.
    times: VecDeque<Instant>,
    pending: usize,
    /// The client's place in `by_last_failure`; `None` without failures.
    order: Option<u64>,
}

impl FailureLimiter {
    /// Starts an attempt of `client`, or says how long it has to wait.
    pub(super) fn begin(&mut self, client: &str, now: Instant) -> Result<(), Duration> {
        if !self.clients.contains_key(client) {
            if self.clients.len() >= MAX_FAILURE_CLIENTS {
                self.evict();
            }
            // When every client in the table has an attempt in progress, the table
            // grows past its bound by those attempts, which end soon.
            self.clients.insert(client.to_owned(), Failures::default());
        }
        let Self {
            clients,
            by_last_failure,
            ..
        } = self;
        let Some(failures) = clients.get_mut(client) else {
            return Ok(());
        };
        expire(failures, now, by_last_failure);
        if failures.times.len() + failures.pending >= FAILURE_LIMIT {
            let wait = failures
                .times
                .front()
                .map_or(Duration::from_secs(1), |first| {
                    (*first + FAILURE_WINDOW)
                        .saturating_duration_since(now)
                        .max(Duration::from_secs(1))
                });
            return Err(wait);
        }
        failures.pending += 1;
        Ok(())
    }

    /// Ends an attempt `begin` let through.
    pub(super) fn end(&mut self, client: &str, failed: bool, now: Instant) {
        let Self {
            clients,
            by_last_failure,
            next,
        } = self;
        let Some(failures) = clients.get_mut(client) else {
            return;
        };
        if failures.pending == 0 {
            return;
        }
        failures.pending -= 1;
        if failed {
            failures.times.push_back(now);
            if let Some(old) = failures.order.take() {
                by_last_failure.remove(&old);
            }
            by_last_failure.insert(*next, client.to_owned());
            failures.order = Some(*next);
            *next += 1;
        }
        expire(failures, now, by_last_failure);
        if failures.times.is_empty() && failures.pending == 0 {
            clients.remove(client);
        }
    }

    /// Forgets the client whose last failure is oldest and that has no attempt in
    /// progress, looking at no more than [`EVICT_SCAN`] clients.
    fn evict(&mut self) {
        let victim = self
            .by_last_failure
            .iter()
            .take(EVICT_SCAN)
            .find(|(_, client)| self.clients.get(*client).is_some_and(|f| f.pending == 0))
            .map(|(order, client)| (*order, client.clone()));
        if let Some((order, client)) = victim {
            self.by_last_failure.remove(&order);
            self.clients.remove(&client);
        }
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.clients.len()
    }

    #[cfg(test)]
    pub(super) fn holds(&self, client: &str) -> bool {
        self.clients.contains_key(client)
    }
}

/// Forgets the failures older than the window.
fn expire(failures: &mut Failures, now: Instant, by_last_failure: &mut BTreeMap<u64, String>) {
    while failures
        .times
        .front()
        .is_some_and(|&first| now >= first + FAILURE_WINDOW)
    {
        failures.times.pop_front();
    }
    if failures.times.is_empty()
        && let Some(order) = failures.order.take()
    {
        by_last_failure.remove(&order);
    }
}

/// An attempt in the failure limiter. Dropped without [`finish`](Self::finish) (the
/// request was cancelled), it ends as not failed, so a cancelled check never holds a
/// place in the limit.
pub(super) struct Attempt<'a> {
    limiter: &'a Mutex<FailureLimiter>,
    client: String,
    done: bool,
}

impl<'a> Attempt<'a> {
    pub(super) fn begin(
        limiter: &'a Mutex<FailureLimiter>,
        client: String,
        now: Instant,
    ) -> Result<Self, Duration> {
        lock(limiter).begin(&client, now)?;
        Ok(Self {
            limiter,
            client,
            done: false,
        })
    }

    pub(super) fn finish(mut self, failed: bool) {
        self.done = true;
        lock(self.limiter).end(&self.client, failed, Instant::now());
    }
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        if !self.done {
            lock(self.limiter).end(&self.client, false, Instant::now());
        }
    }
}

/// What the bank says about a token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Outcome {
    Accepted,
    Refused,
    /// The bank could not be asked, or could not answer: 503 `BANK_UNAVAILABLE`.
    Unavailable,
}

/// The tokens the bank accepted lately, by their SHA-256, in memory only.
#[derive(Debug, Default)]
pub(super) struct KnownTokens {
    by_digest: HashMap<Digest, (Instant, u64)>,
    /// Oldest first.
    by_age: BTreeMap<u64, Digest>,
    next: u64,
}

impl KnownTokens {
    /// Remembers `digest` for [`KNOWN_FOR`], as the newest; the oldest goes when full.
    pub(super) fn add(&mut self, digest: Digest, now: Instant) {
        self.remove(&digest);
        if self.by_digest.len() >= MAX_KNOWN_TOKENS
            && let Some((_, oldest)) = self.by_age.pop_first()
        {
            self.by_digest.remove(&oldest);
        }
        self.by_digest.insert(digest, (now + KNOWN_FOR, self.next));
        self.by_age.insert(self.next, digest);
        self.next += 1;
    }

    pub(super) fn remove(&mut self, digest: &Digest) {
        if let Some((_, age)) = self.by_digest.remove(digest) {
            self.by_age.remove(&age);
        }
    }

    /// Whether `digest` is remembered; forgets it once its time is over.
    pub(super) fn has(&mut self, digest: &Digest, now: Instant) -> bool {
        match self.by_digest.get(digest) {
            Some(&(until, _)) if now < until => true,
            Some(_) => {
                self.remove(digest);
                false
            }
            None => false,
        }
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.by_digest.len()
    }
}

#[derive(Debug, Clone, Copy)]
struct Cached {
    outcome: Outcome,
    until: Instant,
}

/// What the account check remembers between requests.
#[derive(Debug, Default)]
pub(super) struct CheckState {
    cache: HashMap<Digest, Cached>,
    last_call: Option<Instant>,
    known: KnownTokens,
}

impl CheckState {
    /// The answer kept about a token, and for [`Outcome::Unavailable`] how long until
    /// the bank may be asked again.
    pub(super) fn cached(&mut self, digest: &Digest, now: Instant) -> Option<(Outcome, Duration)> {
        let cached = *self.cache.get(digest)?;
        if now >= cached.until {
            self.cache.remove(digest);
            return None;
        }
        Some(match cached.outcome {
            Outcome::Unavailable => (cached.outcome, cached.until.saturating_duration_since(now)),
            outcome => (outcome, Duration::ZERO),
        })
    }

    /// Takes the relay's next bank call, or says how long until it may. A token the
    /// bank accepted lately needs no turn, so tokens nobody holds do not keep the owner
    /// waiting; how often the bank is asked about it is bounded by the answer kept.
    pub(super) fn reserve(&mut self, digest: &Digest, now: Instant) -> Duration {
        if self.known.has(digest, now) {
            return Duration::ZERO;
        }
        if let Some(last) = self.last_call {
            let wait = (last + BANK_CHECK_INTERVAL).saturating_duration_since(now);
            if !wait.is_zero() {
                return wait;
            }
        }
        self.last_call = Some(now);
        Duration::ZERO
    }

    /// Keeps an answer about a token. One the bank could not give is kept for `wait`
    /// only, and changes nothing in what is known about the token.
    pub(super) fn store(&mut self, digest: Digest, outcome: Outcome, wait: Duration, now: Instant) {
        if self.cache.len() >= MAX_CHECK_CACHE {
            self.cache.retain(|_, cached| now < cached.until);
        }
        if self.cache.len() >= MAX_CHECK_CACHE {
            // Still full of live answers: drop any one. Each took a bank call, at most
            // one per 5 s, so this is rare.
            if let Some(any) = self.cache.keys().next().copied() {
                self.cache.remove(&any);
            }
        }
        let keep = match outcome {
            Outcome::Accepted => {
                self.known.add(digest, now);
                ACCEPTED_FOR
            }
            Outcome::Refused => {
                self.known.remove(&digest);
                REFUSED_FOR
            }
            Outcome::Unavailable => wait,
        };
        self.cache.insert(
            digest,
            Cached {
                outcome,
                until: now + keep,
            },
        );
    }

    #[cfg(test)]
    pub(super) fn cache_len(&self) -> usize {
        self.cache.len()
    }

    #[cfg(test)]
    pub(super) fn known(&mut self) -> &mut KnownTokens {
        &mut self.known
    }
}

/// What a bank status other than 200 says about a token: only 401 and 403 refuse it.
/// Anything else (a 404 from a wrong base URL, a 400, a redirect, 429, 5xx) tells
/// nothing about the token: wait for `Retry-After`, from 5 s to 5 minutes.
pub(super) fn status_outcome(
    status: StatusCode,
    retry_after: Option<Duration>,
) -> (Outcome, Duration) {
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        return (Outcome::Refused, Duration::ZERO);
    }
    let wait = retry_after
        .unwrap_or(Duration::ZERO)
        .clamp(BANK_CHECK_INTERVAL, MAX_BANK_WAIT);
    (Outcome::Unavailable, wait)
}

/// The `clientId` of a client-info answer: a string member of the top-level object, not
/// repeated.
pub(super) fn client_id_of(body: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(body).ok()?;
    let members: super::body::RawMembers<'_> = serde_json::from_str(text).ok()?;
    let mut found = members.0.iter().filter(|(key, _)| key == "clientId");
    let (_, value) = found.next()?;
    if found.next().is_some() {
        return None;
    }
    serde_json::from_str::<String>(value.get()).ok()
}

/// One check per token at a time; the others then find its answer kept.
#[derive(Debug, Default)]
struct TokenLocks {
    locks: Mutex<HashMap<Digest, Arc<tokio::sync::Mutex<()>>>>,
}

/// A token's turn: frees the lock's entry when no one else waits for it.
struct TokenTurn<'a> {
    guard: Option<tokio::sync::OwnedMutexGuard<()>>,
    lock: Arc<tokio::sync::Mutex<()>>,
    digest: Digest,
    locks: &'a TokenLocks,
}

impl TokenLocks {
    async fn turn(&self, digest: Digest) -> TokenTurn<'_> {
        let lock = Arc::clone(lock(&self.locks).entry(digest).or_default());
        let guard = Arc::clone(&lock).lock_owned().await;
        TokenTurn {
            guard: Some(guard),
            lock,
            digest,
            locks: self,
        }
    }
}

impl Drop for TokenTurn<'_> {
    fn drop(&mut self) {
        drop(self.guard.take());
        let mut locks = lock(&self.locks.locks);
        // The table's Arc and ours: nobody else waits.
        if Arc::strong_count(&self.lock) <= 2 {
            locks.remove(&self.digest);
        }
    }
}

/// Sends the value checked as it came, as `X-Token`.
struct RawToken(HeaderValue);

impl Authorizer for RawToken {
    fn authorize(&self, request: &mut SignableRequest<'_>) -> monobank_core::Result<()> {
        let mut value = self.0.clone();
        value.set_sensitive(true);
        request.headers_mut().insert(TokenAuth::HEADER, value);
        Ok(())
    }
}

/// The check of the account's own token with the bank.
pub(super) struct AccountCheck {
    /// Its base URL and HTTP client call the bank; its token is never sent.
    client: Client,
    client_id: Option<ClientId>,
    owner: Option<Arc<OwnerAccounts>>,
    /// Set once a `client_id` that is not the owner's has been reported.
    mismatch_reported: AtomicBool,
    locks: TokenLocks,
    state: Mutex<CheckState>,
    /// One bank call, and the wait for the owner's `clientId`.
    timeout: Duration,
    /// How far the tests moved the check's clock.
    #[cfg(test)]
    skew: Mutex<Duration>,
}

impl std::fmt::Debug for AccountCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountCheck")
            .field("client_id", &self.client_id)
            .field("owner", &self.owner.is_some())
            .finish_non_exhaustive()
    }
}

impl AccountCheck {
    pub(super) fn new(
        client: Client,
        client_id: Option<ClientId>,
        owner: Option<Arc<OwnerAccounts>>,
    ) -> Self {
        Self {
            client,
            client_id,
            owner,
            mismatch_reported: AtomicBool::new(false),
            locks: TokenLocks::default(),
            state: Mutex::new(CheckState::default()),
            timeout: BANK_CHECK_TIMEOUT,
            #[cfg(test)]
            skew: Mutex::new(Duration::ZERO),
        }
    }

    fn now(&self) -> Instant {
        let now = Instant::now();
        #[cfg(test)]
        let now = now + *lock(&self.skew);
        now
    }

    /// Whether `token` is the account's, and for [`Outcome::Unavailable`] how long to
    /// wait.
    pub(super) async fn check(&self, token: &HeaderValue) -> (Outcome, Duration) {
        let digest = sha256(token.as_bytes());
        let cached = lock(&self.state).cached(&digest, self.now());
        if let Some(cached) = cached {
            return cached;
        }
        let _turn = self.locks.turn(digest).await;
        let cached = lock(&self.state).cached(&digest, self.now());
        if let Some(cached) = cached {
            return cached;
        }
        let Some(want) = self.account_id().await else {
            return (Outcome::Unavailable, BANK_CHECK_INTERVAL);
        };
        let wait = lock(&self.state).reserve(&digest, self.now());
        if !wait.is_zero() {
            return (Outcome::Unavailable, wait);
        }
        let (outcome, wait) = self.ask(token, &want).await;
        lock(&self.state).store(digest, outcome, wait, self.now());
        (outcome, wait)
    }

    /// The `clientId` a token must have: the configured one, or the owner's. `None` when
    /// the owner's cannot be read now, or differs from the configured one.
    async fn account_id(&self) -> Option<String> {
        let Some(owner) = &self.owner else {
            return self.client_id.as_ref().map(|id| id.as_str().to_owned());
        };
        let owners = tokio::time::timeout(self.timeout, owner.client_id())
            .await
            .ok()
            .flatten()?;
        if let Some(configured) = &self.client_id
            && !ids_equal(configured.as_str(), &owners)
        {
            // SeqCst: a plain once-flag; it guards nothing else.
            if !self.mismatch_reported.swap(true, Ordering::SeqCst) {
                tracing::warn!(
                    "monobank relay: the configured account client id is not the client id \
                     of the Source::Bank client; account tokens are refused"
                );
            }
            return None;
        }
        Some(owners)
    }

    /// Calls the bank's client-info with `token` and accepts it when the answer's
    /// `clientId` is `want`.
    async fn ask(&self, token: &HeaderValue, want: &str) -> (Outcome, Duration) {
        let request = ApiRequest::get("/personal/client-info").retry(RetryClass::Never);
        let auth = RawToken(token.clone());
        let answer = tokio::time::timeout(
            self.timeout,
            self.client.transport().execute_bytes(request, &auth),
        )
        .await;
        match answer {
            Ok(Ok(response)) => match client_id_of(&response.body) {
                Some(id) if ids_equal(&id, want) => (Outcome::Accepted, Duration::ZERO),
                Some(_) => (Outcome::Refused, Duration::ZERO),
                None => {
                    tracing::warn!(
                        "monobank relay: the bank's client-info answer has no clientId; \
                         account tokens cannot be checked now"
                    );
                    (Outcome::Unavailable, BANK_CHECK_INTERVAL)
                }
            },
            Ok(Err(Error::Api(error))) => {
                let (outcome, wait) = status_outcome(error.status(), error.retry_after());
                if outcome == Outcome::Unavailable {
                    tracing::warn!(
                        status = error.status().as_u16(),
                        "monobank relay: the bank could not check an account token"
                    );
                }
                (outcome, wait)
            }
            // Not logged as it is: the error may hold the request.
            Ok(Err(_)) | Err(_) => {
                tracing::warn!(
                    "monobank relay: the bank could not be reached to check an account token"
                );
                (Outcome::Unavailable, BANK_CHECK_INTERVAL)
            }
        }
    }

    #[cfg(test)]
    pub(super) fn state(&self) -> MutexGuard<'_, CheckState> {
        lock(&self.state)
    }

    /// Moves the check's clock forward, so tests need not wait for its intervals.
    #[cfg(test)]
    pub(super) fn skip(&self, by: Duration) {
        *lock(&self.skew) += by;
    }

    #[cfg(test)]
    pub(super) fn now_for_tests(&self) -> Instant {
        self.now()
    }

    #[cfg(test)]
    pub(super) fn set_timeout(&mut self, timeout: Duration) {
        self.timeout = timeout;
    }
}

fn ids_equal(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq as _;
    a.as_bytes().ct_eq(b.as_bytes()).into()
}
