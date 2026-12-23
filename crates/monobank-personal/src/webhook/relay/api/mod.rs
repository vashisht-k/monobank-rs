//! The relay's HTTP API (protocol `relay/1`): relay keys and the credentials programs
//! call it with. See [`RelayApi`] and "HTTP API" in [the relay's docs](super).

mod body;
mod credentials;
mod keys;
mod state;
#[cfg(test)]
mod tests;

use std::borrow::Cow;
use std::fmt;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode, header};
use monobank_core::{Error, InvalidRequest, Result, Secret};
use serde::Serialize;
use tokio::time::Instant;

pub use self::keys::{IssuedKey, KeyError, KeyId, KeyInfo, KeyRequest, KeyUpdate};

use self::body::{BodyError, read_key_fields};
use self::credentials::{
    AccountCheck, Attempt, Credential, FailureLimiter, IpNet, Outcome, client_addr, client_key,
};
use self::keys::{Clock, Digest, KeyStore, digests_equal, parse_key, sha256, system_clock};
use super::accounts::OwnerAccounts;
use super::filter::Filter;
use super::{Relay, TargetUrl};
use crate::client::Client;
use crate::client_info::ClientId;

/// The header on every answer of the relay's HTTP API, `X-Mono-Relay`, with the value
/// `1`: the protocol's major version.
pub const PROTOCOL_HEADER: &str = "x-mono-relay";

/// How many keys a relay holds unless [`RelayApi::max_keys`] says otherwise.
pub const DEFAULT_MAX_KEYS: usize = 256;

/// What `GET /relay/v1/info` names.
const PROTOCOL: &str = "relay/1";
/// The shortest admin secret, in characters.
const MIN_ADMIN_SECRET: usize = 32;

/// The relay's HTTP API, switched on with
/// [`ReceiverBuilder::relay_api`](crate::webhook::ReceiverBuilder::relay_api): programs
/// get relay keys over HTTP and call the relay with the same `X-Token` header as the
/// bank, so any monobank SDK talks to it unchanged. Serve it with
/// [`Relay::serve`](super::Relay::serve) (or, with the `axum` feature,
/// `Receiver::relay_api_router`) at the root of a host of its own: monobank SDKs drop a
/// base URL's path.
///
/// ```
/// use monobank_personal::Secret;
/// use monobank_personal::webhook::Receiver;
/// use monobank_personal::webhook::relay::RelayApi;
///
/// # fn run() -> monobank_personal::Result<()> {
/// let receiver = Receiver::builder()
///     .relay_api(
///         RelayApi::new("https://relay.example/mono/hook")
///             .admin_secret(Secret::new("an operator secret of 32 characters or more"))
///             .state_file("/var/lib/relay/state.json"),
///     )
///     .build()?;
/// # let _ = receiver;
/// # Ok(())
/// # }
/// ```
///
/// `Debug` shows only the ingress URL's origin and whether the secrets and the state
/// file are set.
#[derive(Clone)]
pub struct RelayApi {
    ingress_url: String,
    admin_secret: Option<Secret>,
    account_check: Option<Client>,
    account_client_id: Option<ClientId>,
    state_file: Option<PathBuf>,
    trusted_proxies: Vec<String>,
    max_keys: usize,
}

impl fmt::Debug for RelayApi {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let origin = url::Url::parse(&self.ingress_url).map_or_else(
            |_| "<not a URL>".to_owned(),
            |url| format!("{}/***", url.origin().ascii_serialization()),
        );
        f.debug_struct("RelayApi")
            .field("ingress_url", &format_args!("{origin}"))
            .field("admin_secret", &self.admin_secret.is_some())
            .field("account_check", &self.account_check.is_some())
            .field("account_client_id", &self.account_client_id)
            .field("state_file", &self.state_file.is_some())
            .field("trusted_proxies", &self.trusted_proxies.len())
            .field("max_keys", &self.max_keys)
            .finish()
    }
}

impl RelayApi {
    /// The API of a relay whose ingress, the URL the bank posts events to (this
    /// receiver's webhook URL), is `ingress_url`. With nothing else set, only relay
    /// keys are accepted, keys are issued only in code
    /// ([`Relay::issue_key`](super::Relay::issue_key)), and they live in memory.
    pub fn new(ingress_url: impl Into<String>) -> Self {
        Self {
            ingress_url: ingress_url.into(),
            admin_secret: None,
            account_check: None,
            account_client_id: None,
            state_file: None,
            trusted_proxies: Vec::new(),
            max_keys: DEFAULT_MAX_KEYS,
        }
    }

    /// The operator's credential: everything over `/relay/v1` without the bank token.
    /// At least 32 characters and not in the form of a relay key; the relay keeps only
    /// its SHA-256. An empty secret is no secret.
    #[must_use]
    pub fn admin_secret(mut self, secret: Secret) -> Self {
        self.admin_secret = Some(secret);
        self
    }

    /// Accepts the account's own monobank token, checked with the bank (off by
    /// default). The relay calls `GET /personal/client-info` with the token it got,
    /// through `client`'s base URL and HTTP client (never with `client`'s own token),
    /// once, without retries, and accepts the token when the answer's `clientId` is the
    /// account's: [`account_client_id`](Self::account_client_id), or else the
    /// `clientId` of the receiver's [`Source::Bank`](super::Source::Bank) client.
    ///
    /// The token is never stored or logged. The answer is kept by the token's SHA-256:
    /// 10 minutes for a token accepted, 1 minute for one refused. The relay asks the
    /// bank at most once per 5 s; a token the bank accepted in the last 24 hours
    /// (remembered in memory, at most 1024) does not wait for that, until the bank
    /// refuses it. Only the bank's 401 and 403 refuse a token: when the relay may not
    /// ask yet, or the bank gives another answer or none, the request gets 503
    /// `BANK_UNAVAILABLE` with `Retry-After`, and the relay does not ask about that
    /// token again for as long as the bank's `Retry-After` says, from 5 s to 5 minutes.
    ///
    /// Give `client` no [rate limiter](crate::ClientBuilder::rate_limiter): the relay
    /// has its own limit, and a limiter would make a request wait for it.
    #[must_use]
    pub fn account_token_check(mut self, client: Client) -> Self {
        self.account_check = Some(client);
        self
    }

    /// The `clientId` of the relay's own account, for
    /// [`account_token_check`](Self::account_token_check). Without it the relay reads
    /// the `clientId` of the [`Source::Bank`](super::Source::Bank) client at the first
    /// check. With both, the two must agree: while they differ, every account token
    /// gets 503 (and a `warn` event says why), because a relay must not accept the
    /// token of an account it does not serve.
    #[must_use]
    pub fn account_client_id(mut self, client_id: ClientId) -> Self {
        self.account_client_id = Some(client_id);
        self
    }

    /// Where keys are kept between restarts: JSON with their SHA-256 (never the keys),
    /// replaced atomically (a temporary file, fsync, rename) with mode 0600. Without
    /// it, keys live in memory only.
    ///
    /// The receiver's `build` reads it, makes it 0600 if others may read or write it,
    /// removes the temporary files an interrupted write left next to it, and drops the
    /// keys that have expired by the system clock. Each write replaces the file by
    /// rename, so a symlink at this path becomes a regular file. One process per file:
    /// two relays sharing it overwrite each other.
    #[must_use]
    pub fn state_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.state_file = Some(path.into());
        self
    }

    /// The reverse proxies in front of the API, as addresses or networks
    /// (`"10.0.0.0/8"`, `"fd00::/8"`, `"192.0.2.1"`). Only when a request comes from
    /// one of them is `X-Forwarded-For` read, for the client address the limit on
    /// failed credentials counts by: the right-most address in it that is not a trusted
    /// proxy. A hop may carry a port; a hop that is not an address (such as `unknown`)
    /// is counted per proxy that sent it. Without this option every client behind a
    /// proxy shares the proxy's counter.
    #[must_use]
    pub fn trusted_proxies<I>(mut self, proxies: I) -> Self
    where
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        self.trusted_proxies = proxies.into_iter().map(|p| p.as_ref().to_owned()).collect();
        self
    }

    /// How many keys the relay holds at most: [`DEFAULT_MAX_KEYS`] (256) unless set.
    #[must_use]
    pub fn max_keys(mut self, max_keys: usize) -> Self {
        self.max_keys = max_keys;
        self
    }

    /// Checks the options and reads the state file.
    pub(crate) fn build(self, owner: Option<Arc<OwnerAccounts>>) -> Result<Api> {
        self.build_with(owner, system_clock())
    }

    fn build_with(self, owner: Option<Arc<OwnerAccounts>>, clock: Clock) -> Result<Api> {
        TargetUrl::parse(&self.ingress_url, true).map_err(|_| {
            invalid(
                "relay_api: the ingress URL must be an absolute URL with a host, without a \
                 user name, password or fragment",
            )
        })?;
        if self.max_keys == 0 {
            return Err(invalid("relay_api: max_keys must be at least 1"));
        }
        let admin = match self.admin_secret {
            Some(secret) if !secret.is_empty() => {
                let value = secret.expose_secret();
                if value.chars().count() < MIN_ADMIN_SECRET {
                    return Err(invalid(
                        "relay_api: the admin secret is shorter than 32 characters",
                    ));
                }
                if parse_key(value.as_bytes()).is_some() {
                    return Err(invalid(
                        "relay_api: the admin secret has the form of a relay key",
                    ));
                }
                Some(sha256(value.as_bytes()))
            }
            _ => None,
        };
        let check = match self.account_check {
            Some(client) => {
                if self.account_client_id.is_none() && owner.is_none() {
                    return Err(invalid(
                        "relay_api: account_token_check needs the account's clientId: \
                         account_client_id, or a Source::Bank client to read it with",
                    ));
                }
                Some(AccountCheck::new(client, self.account_client_id, owner))
            }
            None => None,
        };
        let mut proxies = Vec::with_capacity(self.trusted_proxies.len());
        for (n, proxy) in self.trusted_proxies.iter().enumerate() {
            proxies.push(IpNet::parse(proxy).ok_or_else(|| {
                invalid(format!(
                    "relay_api: trusted proxy {n} is not an IP address or network"
                ))
            })?);
        }
        let keys = match &self.state_file {
            Some(path) => state::load(path, clock())
                .map_err(|why| invalid(format!("relay_api: the state file: {}", why.0)))?,
            None => std::collections::HashMap::new(),
        };
        Ok(Api {
            admin,
            check,
            proxies,
            failures: Mutex::new(FailureLimiter::default()),
            keys: Arc::new(KeyStore::new(keys, self.state_file, self.max_keys, clock)),
        })
    }
}

fn invalid(message: impl Into<Cow<'static, str>>) -> Error {
    Error::InvalidRequest(InvalidRequest::new(message))
}

/// The state of the HTTP API.
pub(crate) struct Api {
    admin: Option<Digest>,
    check: Option<AccountCheck>,
    proxies: Vec<IpNet>,
    failures: Mutex<FailureLimiter>,
    keys: Arc<KeyStore>,
}

impl fmt::Debug for Api {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Api")
            .field("admin_secret", &self.admin.is_some())
            .field("account_check", &self.check)
            .field("trusted_proxies", &self.proxies.len())
            .field("keys", &self.keys)
            .finish_non_exhaustive()
    }
}

/// An answer other than 2xx: the bank's `{"errCode", "errText"}`.
#[derive(Debug)]
struct Refusal {
    status: StatusCode,
    code: &'static str,
    text: Cow<'static, str>,
    retry_after: Option<Duration>,
    /// `Allow`, for 405.
    allow: Option<&'static str>,
}

impl Refusal {
    fn new(status: StatusCode, code: &'static str, text: impl Into<Cow<'static, str>>) -> Self {
        Self {
            status,
            code,
            text: text.into(),
            retry_after: None,
            allow: None,
        }
    }

    fn no_endpoint() -> Self {
        Self::new(StatusCode::NOT_FOUND, "NOT_FOUND", "no such endpoint")
    }

    fn bad_request(text: impl Into<Cow<'static, str>>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "BAD_REQUEST", text)
    }

    fn forbidden() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            "the credential is not accepted",
        )
    }

    fn not_allowed() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "FORBIDDEN",
            "the credential may not do this",
        )
    }

    fn waiting(mut self, wait: Duration) -> Self {
        self.retry_after = Some(wait);
        self
    }
}

impl From<BodyError> for Refusal {
    fn from(error: BodyError) -> Self {
        match error {
            BodyError::Request(text) => Self::bad_request(text),
            BodyError::Filter(error) => {
                Self::new(StatusCode::BAD_REQUEST, "BAD_FILTER", error.to_string())
            }
        }
    }
}

impl From<KeyError> for Refusal {
    fn from(error: KeyError) -> Self {
        match error {
            KeyError::Invalid(text) => Self::bad_request(text),
            KeyError::Scope(error) => {
                Self::new(StatusCode::BAD_REQUEST, "BAD_FILTER", error.to_string())
            }
            KeyError::NotFound => Self::new(StatusCode::NOT_FOUND, "NOT_FOUND", "no such key"),
            KeyError::TooManyKeys => Self::new(
                StatusCode::CONFLICT,
                "TOO_MANY_KEYS",
                "the relay holds as many keys as it may",
            ),
            error @ (KeyError::NoApi | KeyError::State(_)) => {
                let cause = std::error::Error::source(&error).map(ToString::to_string);
                tracing::warn!(
                    error = cause.as_deref().unwrap_or("none"),
                    "monobank relay: a key change could not be saved in the state file; \
                     it was undone"
                );
                Self::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "INTERNAL_ERROR",
                    "the change could not be saved",
                )
            }
        }
    }
}

/// What an answer of the API is.
#[derive(Debug)]
enum Answer {
    Json(Vec<u8>),
    NoContent,
    Refused(Refusal),
}

impl Answer {
    fn json(value: &impl Serialize) -> Self {
        match serde_json::to_vec(value) {
            Ok(body) => Self::Json(body),
            Err(_) => Self::Refused(Refusal::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR",
                "the answer could not be written",
            )),
        }
    }

    fn into_response(self) -> Response<Bytes> {
        let (status, body, refusal) = match self {
            Self::Json(body) => (StatusCode::OK, Some(body), None),
            Self::NoContent => (StatusCode::NO_CONTENT, None, None),
            Self::Refused(refusal) => {
                #[derive(Serialize)]
                #[serde(rename_all = "camelCase")]
                struct ErrorBody<'a> {
                    err_code: &'a str,
                    err_text: &'a str,
                }
                let body = serde_json::to_vec(&ErrorBody {
                    err_code: refusal.code,
                    err_text: &refusal.text,
                })
                .unwrap_or_default();
                (refusal.status, Some(body), Some(refusal))
            }
        };
        let has_body = body.is_some();
        let mut response = Response::new(Bytes::from(body.unwrap_or_default()));
        *response.status_mut() = status;
        let headers = response.headers_mut();
        headers.insert(PROTOCOL_HEADER, HeaderValue::from_static("1"));
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if has_body {
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
        }
        if let Some(refusal) = refusal {
            if let Some(wait) = refusal.retry_after {
                let seconds = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
                headers.insert(header::RETRY_AFTER, HeaderValue::from(seconds.max(1)));
            }
            if let Some(allow) = refusal.allow {
                headers.insert(header::ALLOW, HeaderValue::from_static(allow));
            }
        }
        response
    }
}

/// The endpoints of the API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Route<'a> {
    Info,
    Whoami,
    Keys,
    /// `/relay/v1/keys/<id>`, with any id that is not empty and has no `/`.
    Key(&'a str),
}

impl Route<'_> {
    fn read(path: &str) -> Option<Route<'_>> {
        match path {
            "/relay/v1/info" => Some(Route::Info),
            "/relay/v1/whoami" => Some(Route::Whoami),
            "/relay/v1/keys" => Some(Route::Keys),
            _ => path
                .strip_prefix("/relay/v1/keys/")
                .filter(|id| !id.is_empty() && !id.contains('/'))
                .map(Route::Key),
        }
    }

    /// The methods it takes, as `Allow` lists them.
    fn allow(self) -> &'static str {
        match self {
            Self::Info | Self::Whoami => "GET",
            Self::Keys => "GET, POST",
            Self::Key(_) => "PATCH, DELETE",
        }
    }

    fn takes(self, method: &Method) -> bool {
        self.allow().split(", ").any(|m| m == method.as_str())
    }
}

/// The path of a request target, without the query, percent-decoded as an HTTP server
/// decodes it; `None` for a `%` not followed by two hex digits.
fn decode_path(path_and_query: &str) -> Option<String> {
    let raw = path_and_query
        .split_once('?')
        .map_or(path_and_query, |(path, _)| path);
    if !raw.contains('%') {
        return Some(raw.to_owned());
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut bytes = raw.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let pair = [bytes.next()?, bytes.next()?];
            if !pair.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            let text = std::str::from_utf8(&pair).ok()?;
            out.push(u8::from_str_radix(text, 16).ok()?);
        } else {
            out.push(byte);
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// The answer of `GET /relay/v1/whoami`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct WhoamiAnswer<'a> {
    kind: &'static str,
    id: &'a str,
    name: &'a str,
    scope: &'a Filter,
    /// `null` for the admin, who has no limit.
    max_targets: Option<u32>,
    expires_at: Option<i64>,
}

/// A key in the answers of `GET` and `PATCH /relay/v1/keys`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct KeyAnswer<'a> {
    id: &'a str,
    name: &'a str,
    scope: &'a Filter,
    max_targets: u32,
    expires_at: Option<i64>,
    created_at: i64,
    last_used_at: Option<i64>,
}

impl<'a> From<&'a KeyInfo> for KeyAnswer<'a> {
    fn from(key: &'a KeyInfo) -> Self {
        Self {
            id: key.id.as_str(),
            name: &key.name,
            scope: &key.scope,
            max_targets: key.max_targets,
            expires_at: key.expires_at.map(jiff::Timestamp::as_second),
            created_at: key.created_at.as_second(),
            last_used_at: key.last_used_at.map(jiff::Timestamp::as_second),
        }
    }
}

fn whoami(credential: &Credential) -> Answer {
    let everything = Filter::default();
    let answer = match credential {
        Credential::Key(key) => WhoamiAnswer {
            kind: "key",
            id: key.id.as_str(),
            name: &key.name,
            scope: &key.scope,
            max_targets: Some(key.max_targets),
            expires_at: key.expires_at.map(jiff::Timestamp::as_second),
        },
        // The account token has one slot, shared by every program using it.
        Credential::Account => WhoamiAnswer {
            kind: "account",
            id: "account",
            name: "account",
            scope: &everything,
            max_targets: Some(1),
            expires_at: None,
        },
        Credential::Admin => WhoamiAnswer {
            kind: "admin",
            id: "admin",
            name: "admin",
            scope: &everything,
            max_targets: None,
            expires_at: None,
        },
    };
    Answer::json(&answer)
}

impl Api {
    /// Answers one request to a path that is not `/bank/*`.
    async fn answer(
        &self,
        method: &Method,
        path: &str,
        headers: &HeaderMap,
        body: &[u8],
        peer: Option<IpAddr>,
    ) -> Answer {
        let Some(route) = Route::read(path) else {
            return Answer::Refused(Refusal::no_endpoint());
        };
        // Before the credential is looked at.
        if !route.takes(method) {
            let mut refusal = Refusal::new(
                StatusCode::METHOD_NOT_ALLOWED,
                "METHOD_NOT_ALLOWED",
                "the endpoint does not take this method",
            );
            refusal.allow = Some(route.allow());
            return Answer::Refused(refusal);
        }
        if route == Route::Info {
            return Answer::json(&serde_json::json!({ "protocol": PROTOCOL }));
        }
        let credential = match self.authenticate(headers, peer).await {
            Ok(credential) => credential,
            Err(refusal) => return Answer::Refused(refusal),
        };
        if route != Route::Whoami && !credential.manages() {
            return Answer::Refused(Refusal::not_allowed());
        }
        // The body is read only now: its error texts, which may quote a field's name,
        // go only to the account and the admin.
        let done = match (route, method) {
            (Route::Whoami | Route::Info, _) => return whoami(&credential),
            (Route::Keys, &Method::GET) => {
                let keys = self.keys.list();
                let keys: Vec<KeyAnswer<'_>> = keys.iter().map(KeyAnswer::from).collect();
                return Answer::json(&serde_json::json!({ "keys": keys }));
            }
            (Route::Keys, _) => match read_key_fields(body) {
                Ok(fields) => self.keys.issue(fields).await.map(|issued| {
                    #[derive(Serialize)]
                    struct Issued<'a> {
                        id: &'a str,
                        key: &'a str,
                    }
                    Answer::json(&Issued {
                        id: issued.info.id.as_str(),
                        key: issued.key.expose_secret(),
                    })
                }),
                Err(error) => return Answer::Refused(error.into()),
            },
            (Route::Key(id), &Method::PATCH) => match read_key_fields(body) {
                Ok(fields) => match KeyId::parse(id) {
                    Some(id) => self
                        .keys
                        .update(id, fields)
                        .await
                        .map(|key| Answer::json(&KeyAnswer::from(&key))),
                    None => Err(KeyError::NotFound),
                },
                Err(error) => return Answer::Refused(error.into()),
            },
            (Route::Key(id), _) => match KeyId::parse(id) {
                Some(id) => self.keys.revoke(id).await.map(|()| Answer::NoContent),
                None => Err(KeyError::NotFound),
            },
        };
        done.unwrap_or_else(|error| Answer::Refused(error.into()))
    }

    /// Recognizes the `X-Token` of a request, in the order of `relay/1`: a relay key,
    /// the admin secret, the account's token. A credential not accepted counts toward
    /// the client address's limit. An address over it still gets in with a valid relay
    /// key, checked in memory as always, so a program does not lose its relay because
    /// others share its address; anything else from it gets 429 before it is looked at,
    /// without a bank call and without counting.
    async fn authenticate(
        &self,
        headers: &HeaderMap,
        peer: Option<IpAddr>,
    ) -> std::result::Result<Credential, Refusal> {
        let values: Vec<&HeaderValue> = headers.get_all("x-token").iter().collect();
        match values.as_slice() {
            [] => return Err(unauthorized()),
            [only] if only.is_empty() => return Err(unauthorized()),
            _ => {}
        }
        let client = client_key(client_addr(peer, headers, &self.proxies));
        let attempt = match Attempt::begin(&self.failures, client, Instant::now()) {
            Ok(attempt) => attempt,
            Err(wait) => {
                if let [only] = values.as_slice()
                    && let Some(id) = parse_key(only.as_bytes())
                    && let Some(key) = self.keys.check(&id, only.as_bytes(), self.keys.now())
                {
                    return Ok(Credential::Key(Box::new(key)));
                }
                return Err(Refusal::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    "RATE_LIMITED",
                    "too many failed credentials; try again later",
                )
                .waiting(wait));
            }
        };
        let recognized = self.recognize(&values).await;
        let failed = recognized
            .as_ref()
            .is_err_and(|refusal| refusal.code == "FORBIDDEN");
        attempt.finish(failed);
        recognized
    }

    async fn recognize(&self, values: &[&HeaderValue]) -> std::result::Result<Credential, Refusal> {
        let [value] = values else {
            return Err(Refusal::forbidden());
        };
        let bytes = value.as_bytes();
        if let Some(id) = parse_key(bytes) {
            return self
                .keys
                .check(&id, bytes, self.keys.now())
                .map(|key| Credential::Key(Box::new(key)))
                .ok_or_else(Refusal::forbidden);
        }
        // Digests of equal length: the comparison tells nothing about the secret's
        // length either.
        if let Some(admin) = &self.admin
            && digests_equal(&sha256(bytes), admin)
        {
            return Ok(Credential::Admin);
        }
        if let Some(check) = &self.check {
            match check.check(value).await {
                (Outcome::Accepted, _) => return Ok(Credential::Account),
                (Outcome::Unavailable, wait) => {
                    return Err(Refusal::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "BANK_UNAVAILABLE",
                        "the bank could not check the token now; try again later",
                    )
                    .waiting(wait));
                }
                (Outcome::Refused, _) => {}
            }
        }
        Err(Refusal::forbidden())
    }
}

fn unauthorized() -> Refusal {
    Refusal::new(
        StatusCode::UNAUTHORIZED,
        "UNAUTHORIZED",
        "X-Token is missing",
    )
}

/// Answers a request to the API: what [`Relay::serve`] does.
async fn serve(
    api: Option<&Api>,
    stopping: bool,
    method: &Method,
    path_and_query: &str,
    headers: &HeaderMap,
    body: &[u8],
    peer: Option<IpAddr>,
) -> Answer {
    let Some(path) = decode_path(path_and_query) else {
        return Answer::Refused(Refusal::bad_request("the path has a malformed escape"));
    };
    // A relay never serves the bank's key: targets fetch it from the bank.
    if path == "/bank" || path.starts_with("/bank/") {
        return Answer::Refused(Refusal::no_endpoint());
    }
    let Some(api) = api else {
        return Answer::Refused(Refusal::no_endpoint());
    };
    if stopping {
        return Answer::Refused(Refusal::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "SHUTTING_DOWN",
            "the relay is stopping",
        ));
    }
    api.answer(method, &path, headers, body, peer).await
}

impl Relay {
    /// Answers a request to the relay's HTTP API (protocol `relay/1`), for any HTTP
    /// server: `method`, the request target's path and query (`/relay/v1/keys?x=1`),
    /// its headers and body, and the client's address (the direct peer; `None` when
    /// your server does not know it, then all such requests share one counter of failed
    /// credentials). The answer always carries `X-Mono-Relay: 1` and
    /// `Cache-Control: no-store`.
    ///
    /// Serve it at the root of the API host (monobank SDKs drop a base URL's path); it
    /// may be the ingress's host, with the webhook on its own path. Without
    /// [`relay_api`](crate::webhook::ReceiverBuilder::relay_api) every path is 404;
    /// any `/bank/*` path always is (a relay never serves the bank's key); after
    /// [`shutdown`](Self::shutdown) every other path is 503 `SHUTTING_DOWN`. The
    /// endpoints and their answers are in [the relay's docs](super#http-api).
    ///
    /// ```no_run
    /// use monobank_personal::webhook::{HeaderMap, Receiver};
    /// use monobank_personal::webhook::relay::RelayApi;
    ///
    /// # async fn run() -> monobank_personal::Result<()> {
    /// let receiver = Receiver::builder()
    ///     .relay_api(RelayApi::new("https://relay.example/mono/hook"))
    ///     .build()?;
    /// // In your server, for every request to the API host:
    /// let answer = receiver
    ///     .relay()
    ///     .serve(http::Method::GET, "/relay/v1/info", &HeaderMap::new(), b"", None)
    ///     .await;
    /// assert_eq!(answer.status(), 200);
    /// # Ok(())
    /// # }
    /// ```
    // The relay's own paths, not calls to the bank: without the leading `/`, so the
    // site's map of the bank's endpoints leaves them out.
    #[doc(alias = "relay/v1/info")]
    #[doc(alias = "relay/v1/whoami")]
    pub async fn serve(
        &self,
        method: Method,
        path_and_query: &str,
        headers: &HeaderMap,
        body: &[u8],
        client_addr: Option<IpAddr>,
    ) -> Response<Bytes> {
        serve(
            self.api.as_ref(),
            self.is_shutting_down(),
            &method,
            path_and_query,
            headers,
            body,
            client_addr,
        )
        .await
        .into_response()
    }

    fn api(&self) -> std::result::Result<&Api, KeyError> {
        self.api.as_ref().ok_or(KeyError::NoApi)
    }

    /// Issues a relay key and saves it in the [state file](RelayApi::state_file) when
    /// there is one. The key in the result is shown only here. `POST /relay/v1/keys`
    /// does the same over HTTP.
    ///
    /// ```no_run
    /// use monobank_personal::webhook::Receiver;
    /// use monobank_personal::webhook::relay::{Direction, Filter, KeyRequest, RelayApi};
    ///
    /// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
    /// let receiver = Receiver::builder()
    ///     .relay_api(RelayApi::new("https://relay.example/mono/hook"))
    ///     .build()?;
    /// let request = KeyRequest::new("family bot")
    ///     .scope(Filter::default().direction(Direction::Credit));
    /// let issued = receiver.relay().issue_key(request).await?;
    /// // Give `issued.key.expose_secret()` to the program; the relay cannot show it again.
    /// println!("issued {}", issued.info.id);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// [`KeyError::NoApi`] without `relay_api`; [`KeyError::Invalid`] or
    /// [`KeyError::Scope`] for a request out of bounds; [`KeyError::TooManyKeys`]
    /// when the relay holds [`max_keys`](RelayApi::max_keys) keys;
    /// [`KeyError::State`] when the state file could not be written (no key is held).
    #[doc(alias = "relay/v1/keys")]
    pub async fn issue_key(&self, request: KeyRequest) -> std::result::Result<IssuedKey, KeyError> {
        self.api()?.keys.issue(request.into()).await
    }

    /// The keys the relay holds, without their secrets, oldest first; expired keys are
    /// left out, as revoked ones are. `GET /relay/v1/keys` does the same over HTTP.
    ///
    /// # Errors
    ///
    /// [`KeyError::NoApi`] without `relay_api`.
    pub fn keys(&self) -> std::result::Result<Vec<KeyInfo>, KeyError> {
        Ok(self.api()?.keys.list())
    }

    /// Changes a key without reissuing it, and saves the change in the state file. The
    /// key keeps working as before. `PATCH /relay/v1/keys/<id>` does the same over
    /// HTTP.
    ///
    /// # Errors
    ///
    /// [`KeyError::NoApi`]; [`KeyError::NotFound`] for a key the relay does not hold
    /// (an expired key is gone, as a revoked one is); [`KeyError::Invalid`] or
    /// [`KeyError::Scope`]; [`KeyError::State`] when the state file could not be
    /// written (the key is unchanged).
    #[doc(alias = "relay/v1/keys/{id}")]
    pub async fn update_key(
        &self,
        id: &KeyId,
        update: KeyUpdate,
    ) -> std::result::Result<KeyInfo, KeyError> {
        self.api()?.keys.update(id.clone(), update.into()).await
    }

    /// Revokes a key: from then on it is refused, at once, even while the state file is
    /// being written. The removal is then saved, also when the caller stops waiting.
    /// `DELETE /relay/v1/keys/<id>` does the same over HTTP.
    ///
    /// # Errors
    ///
    /// [`KeyError::NoApi`]; [`KeyError::NotFound`] for a key the relay does not hold;
    /// [`KeyError::State`] when the state file could not be written: the key works
    /// again, as the file still has it.
    pub async fn revoke_key(&self, id: &KeyId) -> std::result::Result<(), KeyError> {
        self.api()?.keys.revoke(id.clone()).await
    }
}
