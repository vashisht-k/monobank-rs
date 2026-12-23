# Architecture

How `monobank-rs` is built and why. This is a living document: it describes the code as
it is. When code or a live check shows something else, update this file in the same
branch. Changing a *decision* here (public API shape, wire behaviour, security, scope)
needs the maintainer first.

Status: approved by the maintainer on 2026-12-16. Implemented: the transport of
`monobank-core` (#3), its webhook building blocks (#4); the public endpoints and jars
of `monobank-personal` (#5), its personal API and statement stream (#6), its webhook
receiver (#7) and the first steps of its webhook relay (#55: static targets, the source
option; #56: the HTTP API's credentials and keys); the whole of `monobank-corporate` (#8); the `/api/merchant` endpoints
and models of `monobank-acquiring` (#10), its webhook receiver, polling, basket and
reconciliation (#11); the whole of `monobank-installment` (#12), its webhook receiver
(#103); the corp-api calls of
`monobank-business` (#9); the whole of `monobank-openbanking` (#13); the provider,
config and client singletons of `monobank-laravel` (#85), its webhook routes and events
(#86).

## What this is

An unofficial, async Rust SDK for every public monobank API. It is a rewrite of
[go-monobank-sdk](https://github.com/OlexiyOdarchuk/go-monobank-sdk) (v2.3.0), not a port:
the Go code is the source of domain knowledge (what the API really does, where the
spec is wrong or silent), the Rust code follows Rust idioms. The Go code also has bugs:
each one found is fixed in Rust, not carried over, and the pull request lists it.

| API | Spec (pinned in `specs/checksums.json`) | Crate |
|---|---|---|
| Public: rates, bank key, jars (no token) | api.monobank.ua/docs (`v250818`); jars: no spec, go-monobank-sdk and observed behaviour | `monobank-personal` |
| Personal Open API (X-Token) + webhooks | api.monobank.ua/docs (`v250818`) | `monobank-personal` |
| Corporate / providers (ECDSA secp256k1) + monoКЕП | api.monobank.ua/docs/corporate.html (**`v261113`**, Go covers `v260831`) | `monobank-corporate` |
| corp-api for legal entities | corp-api.monobank.ua (`1.0.2`, revised after Go's check) | `monobank-business` |
| Acquiring `/api/merchant/*` + webhooks (ECDSA P-256) | monobank.ua/api-docs/acquiring (portal, pinned page by page; ReDoc `v2410` lags) | `monobank-acquiring` |
| Покупка частинами (HMAC-SHA256) | monobank.ua/api-docs/chast (`1`) | `monobank-installment` |
| Open Banking PSD2 (mTLS, QWAC) | ob.mono.bank (`2026.11.10`) | `monobank-openbanking` |

Spec drift found on 2026-12-16 against the Go SDK's last check (2026-11-16):

- corporate `v261113` adds `POST /personal/auth/registration/cancel`,
  `POST /personal/corp/grants/revoke`, `POST /personal/corp/rename`,
  `POST /personal/corp/rename/cancel`, `POST /personal/corp/update`.
- corp-api adds `POST /ext/v1/webhooks` and
  `POST /ext/v2/payments/salary/registries/recipients/search`; other fields may have
  changed (the file hash changed), so `monobank-business` is checked field by field.
- personal, acquiring, installment, open banking: unchanged.

Planned for 1.0.0 (maintainer, 2026-12-17), not built yet: a blocking client (ureq 3,
feature `blocking`) and a device front-end for ESP32 with embassy (`monobank-embassy`),
both on a public layer of calls that build requests and parse answers without I/O.
Design: `plans/embedded-and-blocking.md`.

### Out of scope (each has an issue for votes and pull requests)

- actix-web integration for webhooks. Issue: "actix-web handlers".
- Request/response hooks and a separate OpenTelemetry crate: replaced by `tracing`
  spans (OpenTelemetry through `tracing-opentelemetry`) and by passing your own
  `reqwest::Client`.

## Crates

```
monobank                facade: re-exports the crates below behind features
├── monobank-types      Money, Currency (ISO 4217), Mcc + Category. No I/O.
├── monobank-core       HTTP transport, errors, auth trait, retry, rate limits,
│                       webhook building blocks (key cache, dedup), serde helpers
├── monobank-personal   public endpoints (rates, bank key, jars), personal API, webhooks
├── monobank-corporate  providers API, request signing, monoКЕП   (→ personal models)
├── monobank-business   corp-api
├── monobank-acquiring  acquiring, webhooks, polling, basket, reconciliation
├── monobank-installment Покупка частинами, HMAC, callbacks
├── monobank-openbanking PSD2 over mTLS
└── monobank-testkit    test support: mock server helpers, webhook signers, fixtures

monobank-laravel        Laravel for Rust package: provider, config, client singletons,
                        webhook routes and events
                        (→ the facade; its own version line, see below)
```

Rules:

- Dependencies point down only: API crates depend on `monobank-core` and
  `monobank-types`, never on each other, with one exception: `monobank-corporate` uses
  the ids, jars and statement rows of `monobank-personal` and its statement stream (the
  same endpoints with another auth; the stream through the hidden
  `monobank_personal::__private`). Its client info is its own type: balances depend on
  the permissions and there is `isAdult`. No cycles, no shared "utils" crate.
- `monobank-types` has no I/O and no async; `serde` is an optional feature there (on in
  every API crate). Everything else needs serde anyway.
- The facade has a feature per API (`personal`, `corporate`, `business`, `acquiring`,
  `installment`, `openbanking`), `axum` for webhook handlers, `rustls` (default) or
  `native-tls`, and `reqwest-0_13` (see "Public dependencies"). Default features:
  `personal` + `rustls`. Users write
  `cargo add monobank --features acquiring` and `use monobank::acquiring::Client`.
  The facade is wired from the start (2026-12-16): a crate's own pull request adds its
  feature and re-export to `crates/monobank/` (and its `rustls`/`native-tls`/`axum`
  passthrough with `?`), so the docs and examples always use `monobank`.
- All crates share one version and are released together (workspace version), except
  `monobank-laravel` (maintainer, 2026-12-17; `plans/laravel.md`). It sits on top of
  the facade, with the facade's API features forwarded, so `Inject<monobank::x::Client>`
  in an app is the type it registers. Its version follows `laravel-rust`'s minor (0.5.x
  for `laravel-rust` 0.5), because each 0.x minor of the framework may break the traits
  its types implement; it is published by the same release run, right after the facade.
  It is not a facade feature while `laravel-rust` is 0.x: a `cargo update` that moved
  the feature to the next framework minor would break apps on the previous one. Its
  `rust-version` is the framework's (1.99), so the `msrv` CI job leaves it out.
- `monobank-testkit` is a dev-dependency of the API crates and a public crate for users.

## Dependencies

Policy: a dependency must be worth more than the code it replaces. A few lines we can
test well are written by hand; parsers of untrusted input and cryptography are not.

| Dependency | Why |
|---|---|
| `reqwest` 0.13 (rustls, json) | HTTP/1.1+2, pooling, TLS, mTLS identity for Open Banking. Only `monobank-core` depends on it (the personal webhook relay reaches it through core's hidden path), and no reqwest type is public unless the user turns on `reqwest-0_13` (see "Public dependencies"). The TLS backend is a feature of each crate that makes HTTP calls (`rustls` by default, `native-tls`), not of the workspace entry, so it can be switched. reqwest 0.13's `rustls` uses aws-lc-rs (aws-lc-sys), which builds C code: it needs a C compiler on the build machine (CMake only for special builds such as FIPS). |
| `tokio` (`time`, `sync`) | Sleeping for retries/limits, locks for the key cache. No runtime is started by the SDK. `monobank-personal` also takes `rt`: the webhook relay's delivery tasks, the one place the SDK runs work in the background (see "Webhooks"), and, with the relay's HTTP API, the tasks that finish a key change or the owner's client-info read when the request that started it is dropped. `monobank-acquiring` and `monobank-installment` take `rt` only with their `axum` feature, for the router's `tokio::spawn` of each POST (installment has no other use of tokio at run time: its receiver fetches no key). |
| `serde`, `serde_json` | JSON from the network, including webhooks from anyone on the internet: a hand-written parser is a security risk, and users' code interoperates with serde types. `monobank-types` has `serde_json` only as a dev-dependency, for its serde tests. `monobank-installment` turns on its `raw_value` feature to read a decimal's digits as sent (`arbitrary_precision` would change number handling for the whole tree). `monobank-business` turns it on too: corp-api sends balances as decimal JSON numbers, and reading their text keeps every digit, where `f64` would not. |
| `jiff` 1.x | Time in the public API: `Timestamp` for unix times, `civil::Date` for dates, `Europe/Kyiv` where the API speaks local time. |
| `thiserror` 2 | Error enums. |
| `http` 1 | `Method`, `StatusCode`, `HeaderMap`: in errors, responses and the framework-agnostic webhook APIs. reqwest uses the same types, so nothing is converted. |
| `futures-util` | `Stream` for paginators. |
| `h2` 0.4 (core) | Only to recognise the HTTP/2 refusals (`REFUSED_STREAM`, graceful `GOAWAY`) in reqwest's error chain, for the retry rule forced after `configure_reqwest_0_13`. Already in the tree through reqwest's `http2`. Not public. |
| `tracing` | One span per request; no tokens or bodies at any level. The webhook receivers log a rejected delivery by its variant and status only. |
| `k256` | secp256k1: corporate request signing, personal webhook verification. |
| `p256` | P-256: acquiring webhook verification. |
| `sha1`, `sha2`, `hmac` | Corporate key id (SHA-1 of the public key, the bank's choice), SHA-256 (also the dedup key of personal webhook events of an unknown type, over their raw `data`, read with `serde_json`'s `raw_value` feature, the dedup key of acquiring webhooks without `modifiedDate`, over the verified body, the SHA-256 fingerprint by which Open Banking's `Debug` names the client certificate, and the digests the personal relay keeps of its keys, its admin secret and the account tokens it checked), installment HMAC with constant-time compare. |
| `subtle` 2 (personal) | Constant-time comparison of the relay's key and admin-secret digests and of the account's `clientId`; a hand-written loop can be turned back into an early exit by the optimizer. Already in the tree through the crypto crates. |
| `base64` | Already in the tree through reqwest, so it costs nothing to use. Open Banking's test-certificate desk takes the CSR as base64 of its PEM. |
| `url` | `Url` and its `Host` (loopback check of base URLs, the proxy URL, links the API crates parse; in `monobank-laravel`, the origin the `monobank:webhook` command shows, read as the bank reads the URL, not by scanning the string); reqwest is built on it, so it costs nothing. Not public. |
| `getrandom` | Randomness for UUIDs, jitter, webhook claim tokens (`ClaimToken::random`) and the personal relay's keys and state-file temp names (already in the tree through the crypto crates). Corporate signatures need none: they are deterministic (RFC 6979). Also a dev-dependency of the facade: the order codes of the `jar_payments` example. |
| `sec1` | Reads the corporate key's SEC1 structure, to say why a key is refused (wrong curve, public key not matching). Already in the tree through `k256`. |
| `laravel-rust` 0.5 (`monobank-laravel` only, no default features) | The framework that crate plugs into (`ServiceProvider`, `Section`, the container). Default features off, so the package does not force Inertia and MiniJinja on apps. Needs Rust 1.99, hence the crate's own `rust-version`. |
| `axum` 0.8 (optional) | Ready webhook handlers. In `monobank-core` only for `impl IntoResponse for WebhookError` (the orphan rule puts it next to the type). Optional in `monobank-personal`, `monobank-acquiring` and `monobank-installment` for `Receiver::into_router` (and personal's `Receiver::relay_api_router`, which turns on axum's `tokio` feature: the client address comes in `ConnectInfo`, which exists only with it; an app that serves with `axum::serve` has it on anyway); a dev-dependency of those crates (the router's tests serve it) and of the facade, whose `jar_payments` and `acquiring_axum` examples serve the webhook with it. |
| `wiremock` (testkit, dev) | Mock HTTP server for tests. |
| `percent-encoding` (testkit) | Decode the statement account as one path segment, including escaped slashes. Already in the tree through url. |
| `proptest` (dev) | Property tests for money, parsing and signatures. |
| `criterion` 0.8 (`monobank-personal`, dev, no default features) | The decoding benchmark of a 500-row statement page, a row and a webhook event (`cargo bench -p monobank-personal`). A dev-dependency only, so no user's build sees it; without its default features there are no plots and no rayon. Not run in CI: a shared runner's numbers say nothing. |
| `zeroize` (core, with `rustls`; `monobank-laravel`, with `corporate` or `openbanking`) | Wipes the temporary certificate-plus-key buffer `tls::backend_identity` builds for reqwest (not `Secret`, and not reqwest's own copy); already in the tree through rustls. `monobank-laravel` wipes the buffer a key or certificate file is read into, before the key goes into its `Secret`. |
| `rcgen`, `tokio-rustls` (openbanking, dev) | A test CA, server and client certificates made in the test, and a local TLS server that requires a client certificate: the mTLS identity is checked over real TLS with each backend, with no key committed. Both use aws-lc-rs, already in the tree through reqwest's rustls. |

TLS features: the workspace entries of `reqwest`, `monobank-core` and the API crates
have no TLS backend and no default features. Every crate that depends on `monobank-core`, and the
facade, declares:

```toml
[features]
default = ["rustls"]
rustls = ["monobank-core/rustls"]
native-tls = ["monobank-core/native-tls"]
```

so `default-features = false, features = ["native-tls"]` on the facade really drops
rustls.

A crate that reqwest or the crypto crates already pull in costs nothing extra and is used
as is. Written by hand: UUID v4 (corp-api recommends v4 for `Idempotency-Key`), retry
backoff with jitter, interval rate limiter, bounded dedup set, string-or-number serde
helpers, the redacting `Secret` type.

## Public dependencies

A type of another crate in a public signature makes that crate's version part of ours:
its breaking release would be ours too. So the public API names only crates that are
1.x (or as stable), decided by the maintainer on 2026-12-17 (#72):

| Crate | Where it is public | Why it may be |
|---|---|---|
| `http` 1 | `Method`, `StatusCode`, `HeaderMap` in errors, responses and webhook receivers | The common vocabulary of Rust HTTP; 1.x since 2023. |
| `bytes` 1 | `Bytes` of the installment PDF documents and of the personal relay API's answers (`http::Response<Bytes>`) | 1.x; what HTTP bodies are made of. |
| `serde` 1, `serde_json` 1 | `Serialize`/`Deserialize` of the models, `Value` in a few | 1.x; users interoperate with serde anyway. |
| `jiff` 1 | `Timestamp`, `civil::Date` | 1.x; time in the API. |
| `futures-core` 0.3 | `Stream` of the paginators | 0.x, but the ecosystem's stream trait, unchanged since 2019; there is no 1.x to use instead. |
| `axum` 0.8 | `Router`, `IntoResponse`, only with the `axum` feature | Opt-in; the feature is what the user asks for. |
| `k256` 0.14 | `PublicKey` of the personal webhook key and the corporate signing key | 0.x and public today; whether to hide it before 1.0 is open. |
| `laravel-rust` 0.5 (`laravel`) | `monobank-laravel` only: `ServiceProvider`, `Inject`, `Router`, `Config` | It is a package for laravel-rust, and its own version line follows laravel-rust's minor, so a laravel-rust break is a new minor of `monobank-laravel`, not of the SDK. It names no reqwest type. |

reqwest is 0.x, so it is not public: `Error::Transport` holds `TransportError` (opaque,
`#[non_exhaustive]`, with `is_timeout`, `is_connect`, `is_request`, `is_body`; reqwest's
error only as `source()`), and the client builders take timeouts, a proxy URL and PEM
roots, not reqwest types. The feature `reqwest-0_13` adds `configure_reqwest_0_13` to
every builder: a closure over reqwest 0.13's `ClientBuilder`. A later reqwest gets a
feature of its own (`reqwest-0_14`), so upgrading reqwest is not a breaking change of
the SDK. The same shape fits the blocking (ureq) and device transports of
`plans/embedded-and-blocking.md`: their failures become a `TransportError` too.

`scripts/public-deps.py` checks it: it builds rustdoc's JSON of every crate with all
features but the `reqwest-*` ones (nightly), reads every path the public items name,
and fails on a crate outside its list; the `public-deps` CI job runs it. Hidden items
(`#[doc(hidden)]`, the glue between our crates) are not public API and are not read:
an API crate that sends requests of its own (the personal webhook relay) reaches reqwest
through core's hidden `__private::reqwest` and wraps its errors with the hidden
`TransportError::from_reqwest`, so the URL is removed the same way.

## monobank-core

### Clients

Each API crate has its own `Client`: cheap to clone (`Arc` inside), `Send + Sync`, one
connection pool per client and its clones.

```rust
let client = monobank::personal::Client::new(token);            // defaults
let client = monobank::personal::Client::builder(token)
    .timeout(Duration::from_secs(20))      // default 60 s; connect_timeout: 10 s
    .proxy("http://proxy.internal:3128")   // else the environment's HTTPS_PROXY etc.
    .root_certificate(pem)                 // extra trusted CA, PEM
    .base_url("http://127.0.0.1:9000")     // tests; plain http only for loopback
    .retry(RetryPolicy::default())
    .rate_limiter(IntervalLimiter::per_key(Duration::from_secs(60)))
    .build()?;
```

`Client::new` never fails, never panics and does no I/O (maintainer, 2026-12-16): the
SDK's HTTP client is built on the first request, once, and shared by all clones; if that
build fails (TLS start-up), the call returns `Error::Transport` and the next call tries
again. Anything else `new` could reject (a token a header cannot carry) is likewise that
call's `Error::InvalidRequest`. `builder()...build()` returns `Result` only for what the
user configured explicitly (an invalid or insecure base URL). Setters never fail:
`base_url` stores the text and `build` checks it, as in reqwest, so a builder chain has
one `?` (maintainer, 2026-12-16); `build` also parses the proxy URL and the roots. No
runtime is needed to make a client.

With the `reqwest-0_13` feature, `configure_reqwest_0_13(|b| ..)` adjusts the reqwest
client for what the builder does not offer. It takes a builder, not a finished client
(maintainer, 2026-12-17): the SDK applies its own settings first (timeouts, TLS backend,
proxy, roots, Open Banking's identity), then the closure, then forces back what the
closure may not change (maintainer, 2026-12-17):

- certificate and host name checks on (`tls_danger_accept_invalid_certs(false)`,
  `tls_danger_accept_invalid_hostnames(false)`);
- reqwest's own retries limited to its default rule: resend only an HTTP/2 request the
  server refused before processing it (`REFUSED_STREAM`, graceful `GOAWAY`). reqwest
  0.13 has no public constructor for that rule, so core builds it by hand
  (`protocol_nacks_only`, with `h2` to read the error); the SDK's `RetryPolicy` decides
  everything else, so a payment is not resent by the HTTP library;
- redirects off, last: a redirect would carry the credential headers (`X-Token`,
  `X-Sign`, `PSU-*`...) to another host.

Everything else the closure sets is used as given, and the docs name the settings that
weaken the connection (`tls_certs_only`, `tls_version_min`, `tls_sslkeylogfile`,
`connection_verbose`, which logs raw bytes with the token at trace level). What cannot be
forced back is a whole TLS configuration passed with reqwest's
`tls_backend_preconfigured`: it is used as is, and the docs say the app owns that risk.
The price of a builder: the SDK's clients cannot share a connection pool with the
app's own reqwest client. With the closure the client is built by `build`, so a TLS
start-up failure shows up when the app starts (`Error::Transport`). Whatever the
client, the transport refuses an answer whose URL is not the request's
(`TransportError`, not read, not repeated).

```rust
let client = monobank::personal::Client::builder(token)
    .configure_reqwest_0_13(|http| http.pool_max_idle_per_host(4))
    .build()?;                                  // the client is built here
```

Internally every API crate calls one transport. A request is built from the route, the
path template of the spec, which also names it in logs:

```rust
let request = ApiRequest::get("/personal/statement/{account}/{from}/{to}")
    .param("account", account.as_str())     // percent-encoded; "", "." and ".." refused
    .param("from", from).param("to", to)
    .query_opt("cursor", cursor)
    .limiter_key(account.as_str());         // default: none
// POST: .json(&body)?, .expect(&[StatusCode::CREATED]), .idempotency_key(key)
// (RetryClass::Idempotent); GET/HEAD are RetryClass::Safe, others (DELETE too) Never;
// .retry(RetryClass::Safe) opts a DELETE in. .max_body(n) raises the answer limit.
transport.execute::<T>(request, &authorizer).await      // -> ApiResponse { status, headers, body }
transport.execute_bytes(request, &authorizer).await     // PDFs
```

The `Client::builder` of each crate holds a `TransportBuilder` and gets `base_url`,
`allow_insecure_base_url`, `retry`, `rate_limiter`, `timeout`, `connect_timeout`,
`proxy`, `root_certificate` (and `configure_reqwest_0_13` with the feature) from the
`transport_builder_methods!` macro; its `new` uses the infallible `Transport::new`.
Whether that last method exists is decided by `monobank-core`'s feature (the macro calls
a helper macro of core defined per feature), not by the API crate's, which only passes
the feature on. Inside core, settings of the HTTP client are `Fn` adjustments of
reqwest's builder, run at the lazy build and again after a failed one; redirects are
turned off after all of them. Open Banking's mTLS identity goes through
`TransportBuilder::client_identity` and `root_certificate`, which build the
`reqwest::Identity` and roots in `monobank-core`, where the features are known after
unification. Whenever `rustls` is compiled in, the client with an identity uses rustls
(`client_identity`'s adjustment calls `tls_backend_rustls()` after the default client
picked native-tls), also next to `native-tls`: native-tls cannot present a PEM identity
on Windows (schannel: "The credentials supplied to the package were not recognized")
and reads only RSA keys on macOS (maintainer, 2026-12-17). With native-tls alone the key
must be PKCS#8, RSA on macOS, and Windows refuses the identity at `build()`. Extra roots
are parsed at once (a trial rustls client), so a bad one fails at `build()`. Only the
temporary certificate-plus-key buffer that `tls::backend_identity` hands to reqwest is
zeroized; `Secret` (a `Box<str>`) is not wiped on drop, and reqwest and rustls keep
their own copy as long as the client lives. Errors never quote the key; without a TLS
backend these calls always fail, saying which feature to turn on. These pieces are
`#[doc(hidden)]`: users of the SDK never call them.

### Authentication

```rust
pub trait Authorizer: Send + Sync {
    fn authorize(&self, req: &mut SignableRequest<'_>) -> Result<(), Error>;
}
```

`SignableRequest` exposes method, path (percent-encoded, without the query and without a
base URL prefix), query, body bytes and mutable headers: enough for every scheme. X-Token
(personal, business, acquiring), corporate ECDSA over
`X-Time | X-Request-Id or X-Permissions | path`, installment HMAC over the body. It is
synchronous: signing is CPU work, and it runs again on each retry, so a retried corporate
request gets a fresh `X-Time`. A header that must stay the same across retries (Open
Banking's `X-Request-ID`, which go-monobank-sdk keeps per call) goes into the request's
own headers, not into the authorizer.

Secrets live in `Secret` (`Debug` prints `***`, no `Display`). Types with personal data
(client name, IBAN, card masks, INN) have a hand-written `Debug` that masks them, so
`tracing::debug!(?info)` does not leak them.

### Errors

One error type for the whole family, re-exported by each crate as `monobank_x::Error`:

```rust
#[non_exhaustive]
pub enum Error {
    Api(ApiError),               // the bank answered with an unexpected status
    Transport(TransportError),   // connect, TLS, timeout, broken answer (opaque)
    Decode(DecodeError),         // success status, body of another shape
    ResponseTooLarge(ResponseTooLarge), // answer past the size limit; rest not read
    InvalidRequest(InvalidRequest), // rejected locally before sending
    InsecureUrl(String),
    Signature(SignatureError),   // webhook or callback did not verify
    RateLimiter(Box<dyn std::error::Error + Send + Sync>), // own limiter failed; nothing sent
    Deduper(Box<dyn std::error::Error + Send + Sync>),     // own webhook deduper failed
    PageOverflow(PageOverflow),  // a page's worth of rows in one second: some may be missing
}
```

`ApiError` has status, method, route (the path template, shown by `Display`/`Debug`),
path (filled in, no query; only through `path()`, as ids can identify a person), `description`
(`errorDescription` / `errText` / `message`), `code` (`errorCode` / `errCode`),
`trace_id` (the `Trace-Id` header; installment sends it), `retry_after`, and the raw body
truncated to 4 KiB. `Display` shows `description` and `code` with control characters,
line and paragraph separators, every Unicode `Default_Ignorable_Code_Point`
(bidirectional and zero-width marks, the soft hyphen, variation selectors, tag
characters...) and the backslash escaped (`\n`, `\u{202e}`, `\\`), so the
bank's text stays one log line and an escape cannot be faked; the accessors return it as
sent. Open Banking's spec (`2026.11.10`) sends `apiClientMessages`
(`category`, `code`, `text`), not the Berlin Group `tppMessages`; both are read (first
message). Helpers: `is_unauthorized()`, `is_forbidden()`, `is_not_found()`,
`is_rate_limited()` (429, or code `TMR`), `is_vpn_blocked()` (400 with `VPN_BLOCKED`;
which field carries it is not confirmed, so the code and the description are both
checked) and `is_edge_block()` (403 with HTML, a possible IP block). Neither block is
retried. `Display` and `Debug` of the errors leave out the
body and the query string, so logging an error is safe; the body is reachable through
`ApiError::body()` and `DecodeError::body()`. `DecodeError` is opaque like `ApiError`:
method, route template, status, serde's category, line and column; serde's own message
quotes the offending value (an IBAN, a name), so it is only behind
`DecodeError::serde_error()` and not in the `source()` chain.

Values the bank may extend (statuses, types) are enums with an `Unknown(String)` variant
from a small `string_enum!` macro, so a new value from the bank is not a decode error.
Response structs are `#[non_exhaustive]` so new fields are not a breaking change.
Request types have a constructor that takes the required fields and chained setters
for the optional ones, written by hand (no builder crate; maintainer, 2026-12-16).

### Response size

The transport never holds more of an answer than it is told to. The body is read piece
by piece (`reqwest::Response::chunk`), not whole, and the read stops at a limit chosen
from the status: an expected status gets 8 MiB, or the request's own `max_body(n)` (a
hidden setting for the crates whose endpoints return documents, such as the installment
PDFs); any other status gets 64 KiB, whatever `max_body` says. A proxy, a captive portal
or a wrong base URL can stream a body without end; the 60 s timeout limits time, not
size, and the limit also counts what a user's HTTP client decompresses.

- Past the limit of an expected answer: `Error::ResponseTooLarge` (method, route
  template, status and limit; nothing of the body), not retried (a repeat meets the same
  answer). A `Content-Length` over the limit fails at once without reading; without one
  (chunked, or a host that lies) the count decides.
- Past 64 KiB of an error answer: the first 64 KiB are kept (of which `ApiError::body`
  shows 4 KiB), and the answer is classified by its status as always, so a 502 behind a
  huge page is still retried. No message is parsed from a body of 64 KiB or more (the
  transport cannot tell exactly 64 KiB from a cut one, and no bank writes one so large).
- In both cases the rest is not read, and the response is dropped, which discards it:
  on HTTP/1.1 hyper closes a connection whose body was not read to its end, so it does
  not go back to the pool; on HTTP/2 the stream is reset (`RST_STREAM`) and the
  connection stays pooled. Memory stays bounded either way: flow control limits what
  the host can send before the reset arrives.

### Retries and rate limits

- Retried: transport errors before a response, 429, 500, 502, 503, 504. Never 4xx
  otherwise. A connection that breaks while the body is read is not retried
  (`TransportError::is_body`): the host has the request.
- Every retry class, including `Never`, can retry a connection failure before sending
  (DNS, connection refused, TLS handshake). This requires `is_connect()` and excludes
  `is_timeout()`. The usual attempt limit and backoff apply.
- For timeouts and failures after sending, only `Safe` requests (GET/HEAD by default),
  a request with an `Idempotency-Key`, or one marked idempotent by its crate may be
  retried. A POST without a key is not resent: a 502 can come after the bank already
  did the work. Nor is a DELETE, unless its crate opts in per endpoint
  (`.retry(RetryClass::Safe)`, with a comment why a repeat is harmless and a test): when
  the bank applied a DELETE and a proxy answered 502, the retry gets 404 ("already
  cancelled") and the caller sees an error for something that worked (go-monobank-sdk
  repeats every DELETE and shows it). An endpoint that answers success for an object
  already gone may opt in.
- Backoff: exponential with full jitter (base 500 ms), honours `Retry-After` and
  corp-api's `X-Rate-Limit-Retry-After-Seconds`, each wait capped (default 30 s), default
  3 attempts. If the bank asks for a longer wait than the cap, the SDK does not wait a
  shorter time (it would only get another 429): it returns the `ApiError` with
  `retry_after`. `RetryPolicy::none()` turns retries off.
- Rate limiter: `trait RateLimiter { fn acquire(&self, call: RateLimitContext<'_>) -> BoxFuture<Result<()>> }`
  (maintainer, 2026-12-16): the context (`#[non_exhaustive]`, read through methods) has
  the method, the route template and the optional key, and can grow; a limiter that
  cannot decide (a shared store is down) returns `Error::RateLimiter` and nothing is
  sent. Called once per logical request (not per retry). Built in: `IntervalLimiter` (minimum
  interval, optionally per key, idle keys dropped lazily on access, no background task).
- Personal statements: the bank allows one call per 60 s. Range iterators wait between
  their own pages (`statement_pacing`, default 60 s, `Duration::ZERO` turns it off).

### Why the SDK does not fan out requests on its own

Most monobank limits are per token and tight (personal: 1 call per 60 s). Parallel
requests from inside the SDK would only turn into 429s. Concurrency belongs to the
caller (`join!` over several clients or merchants), and the SDK is built for it: clients
are `Clone + Send + Sync`, the limiter and the key cache are shared and safe under
concurrent use. Inside the SDK concurrency appears where it helps: coalescing key
refreshes, and webhook handlers serving requests in parallel.

### Pagination

Paginators return `impl Stream<Item = Result<T, Error>>` (lazy, stop on drop, no
background task). Personal and corporate statements: 31-day windows, at most 500 rows per
answer, newest first, no cursor; the stream re-anchors `to` at the oldest row and drops
duplicates by id (observed by the Go SDK and now in the personal spec). corp-api statements
have no cursor either: the stream narrows the period past each full answer (see
`monobank-business` below). Salary contacts follow offsets and `hasMore`;
subscriptions have their own cursors.

The personal statement stream (`monobank-personal`, `pages.rs`) works in whole Unix
seconds, both ends included, and walks windows of at most 31 days (an hour under the
spec's maximum, which nobody has confirmed the bank accepts) from the newest to the
oldest, so it yields newest first throughout (each answer is sorted by time). It
relies on one observed behaviour: an answer with more matches than it holds keeps the
**newest** 500 rows. A lone second `s` (the bank refuses `to == from`) is asked as
`(s - 1, s)`, so the extra second is the older one and is the one cut from a full
answer; an answer that reaches below the window's `from` is complete whatever its
length. The oldest row of a full answer is found by time, not by position. A full
answer with nothing new (500 or more rows in one second, so some may be missing) ends
the stream with `Error::PageOverflow`, instead of looping; older rows can be fetched
with a range ending a second before it. `to = None` is resolved when the stream is
first polled, and a `from` after it is `InvalidRequest`. At most one answer and the
ids of one second are held. A property test against a fake bank (any answer order,
bursts of rows at window edges) checks that every row comes once, or the overflow is
real.

### Webhooks

Framework-agnostic pieces in `monobank-core::webhook`, used by personal and acquiring:

- `KeyCache<K>`: holds the bank's public key (`BankKey<K>`: the parsed key and its
  optional id), fetched by a closure the receiver gives it. `get()`, `refresh_if(key_id)`
  when `X-Key-Id` names another key, `refresh_after_failure(&key)` when a signature
  failed (acquiring has no key id); one fetch at a time (others wait for it, a
  `tokio::sync::Mutex`), at most one started per 30 s (configurable), so a flood of
  forged requests cannot amplify into calls to the bank. A failed fetch keeps the old
  key; with no key at all the caller gets `KeyUnavailable` (answered 503). The running
  fetch is kept in the cache, not in the caller's future: a dropped caller leaves it for
  the next one to carry on, so requests that disconnect can neither start extra fetches
  nor keep the key from being fetched (no background task needed). A fetch still running
  after a whole interval is given up and replaced; one that panicked is cleared, so the
  next allowed refresh starts anew.
- `trait Deduper { fn claim(&self, key: &str, lease: Duration) -> BoxFuture<Result<Claim>>;
  fn confirm(&self, key: &str) -> BoxFuture<Result<()>>; fn release(&self, key: &str,
  token: &ClaimToken) -> BoxFuture<Result<()>> }` (maintainer, 2026-12-16 and
  2026-12-17, #61). A claim is a lease: a free key (absent, released, or its lease ran
  out) becomes "in progress" until now + lease and `claim` returns
  `Claim::Claimed(ClaimToken)`, in one step, so two concurrent deliveries are not both
  processed. An unexpired claim returns `Claim::InProgress` (answered 503, the bank
  retries); a confirmed key returns `Claim::Done` (a `Duplicate`, answered 200). `Claim`
  is `#[non_exhaustive]`. On success the receiver `confirm`s (no token: a confirm from a
  holder whose lease ran out is still right, the event was processed; the key is done
  for the deduper's window). On failure it `release`s with the claim's token, which
  frees the key only if it still holds that claim, so a late release never frees a
  redelivery's claim and never undoes a confirm. A claim nobody confirms or releases
  (crash, dropped future) runs out with its lease, so the bank's redelivery is
  processed and the event is not lost. Tokens: `MemoryDeduper` counts (`u64`); a store
  shared by instances uses `ClaimToken::random()` (128 bits from the OS, made by the
  implementor's `claim`, since only it knows whether a counter is unique) and keeps it
  as the key's value while in progress (Redis `SET key <token> NX PX lease`, release by
  a compare-and-delete Lua script, confirm `SET key done PX window`; SQL: delete
  expired rows of the key, `INSERT ... ON CONFLICT DO NOTHING`, release by `DELETE ...
  WHERE key = ? AND token = ?`, plus a cleanup of expired rows). The lease is the
  receiver's (`DEFAULT_LEASE` 30 s, `dedup_lease` on the builder), within
  `MIN_LEASE`..=`MAX_LEASE` (1 to 59 s, checked by `check_lease` in `build()`): under
  1 s a store's expiry cannot hold it, at 60 s or more a claim left by a crash still
  blocks the bank's redelivery 60 s later. Since the claim is made after the key fetch,
  `build()` also refuses `lease + key_timeout >= 60 s` (maintainer, 2026-12-17). The dedup
  window is the deduper's: `MemoryDeduper` is bounded by count (default 10 000 keys,
  about 100 to 130 bytes plus the key each, oldest claim evicted first, leases measured
  on tokio's clock, expired ones found on access, no background task); a persistent one
  keeps done keys for a time, which is how the relay's 24 h `max_event_age` window fits
  (#55). A store failure is `Error::Deduper`, answered 503. Documented: in-memory loses
  state on restart; use a persistent one in production. go-monobank-sdk instead
  serialises deliveries per id in one process and records only after success.
- Body limit: `DEFAULT_MAX_BODY_BYTES` (1 MiB), `check_body_size`.
- `Delivery<T, S = Infallible, O = Infallible>` (`New(T)`, `Duplicate`, `Stale(S)` for
  an event past a receiver's age limit, and `OtherAccount(O)` for an event of an account
  the receiver was not told to handle; the deduper records neither) and `WebhookError` with
  `status()`: signature 401, invalid body 400, too large 413, key unavailable or
  deduper failed 503, handler failed 500. `InvalidBody` never quotes the body in `Display`/`Debug`.
  `KeyUnavailable::new()` lets a receiver answer 503 itself: for a webhook that names a
  key it could not fetch yet, or when it stopped waiting for the fetch.
  `WebhookError::InProgress` (503): another delivery holds the event's claim.

- `trait DedupKey { fn dedup_key(&self) -> Option<Cow<str>> }`, implemented by each
  API crate's event (no key: always new, never recorded); `claim(dedup, event, lease)`
  (ends `receive`) returns `Delivery<Pending<T, D>>`, where `Pending` (`#[must_use]`)
  owns the event, the key, the token and the deduper: `event()`, `into_event()`,
  `confirm(self)` (returns `()`), `release(self) -> Result`; dropped, its claim runs out
  with the lease (no async work in `Drop`). `handle_with(&dedup, event, lease,
  handler)` ends `handle`: claim, run, `confirm` on success, `release` by token on
  error. A failed confirm only logs a `warn` (no key, no body), in `Pending::confirm`
  and in `handle_with` alike, because an error answer would make the bank deliver
  again and, after the lease, process the event twice (maintainer, 2026-12-17). An empty key counts as no key.
  `Pending::handle(handler)` is the rest of `handle_with` after the claim (run,
  confirm or release), for a receiver that does something in between: the personal
  receiver queues the event for its relay targets there (#55).
  `WebhookError::ShuttingDown` (503): the receiver takes no more events (the personal
  relay after its `shutdown`), so the bank delivers again later.

Each API crate adds `verify(key, body, x_sign)`, `parse(body)` and a `Receiver` that
combines them. Its main way in is the closure form (maintainer, 2026-12-16):
`receiver.handle(&headers, &body, |event| async { .. }).await -> Result<(), WebhookError>`
claims the dedup key, runs the closure, confirms the key on success, and on an error
releases the claim and answers 500, so the bank's redelivery is processed; the user
never sees a token (the recommended path). `receiver.receive(&headers, &body).await ->
Result<Delivery<Pending<Event>, Event>, WebhookError>` is for full control: `Delivery` is
`New(pending)`, `Duplicate` or `Stale(event)`: an event older than the receiver's age
limit (acquiring's `max_age`; personal's `max_event_age`, on by default with relaying
or a relay source), the bare event, never claimed. `Stale`'s type is `Infallible` by
default, so a receiver without an age limit needs no arm for it. The caller then calls `pending.confirm()` after its
processing succeeded or `pending.release()` after it failed; without either, the claim
holds until the lease runs out (deliveries until then get 503, the next one is
processed). `WebhookError::status()` gives the
HTTP status to answer; 503 for an unavailable key, an event in progress or a failed
deduper (maintainer, 2026-12-16). With the `axum` feature,
`receiver.into_router(handler)` gives a ready `axum::Router`; it runs each POST in a
`tokio::spawn` task, so a bank that hangs up does not stop the handler halfway, and
runs the handler (the call that makes its future, and the future) in a spawned task of
its own, so a panic comes back as a `JoinError`, a handler error, and the claim is
released by its token like any failure.

Installment's receiver (`monobank_installment::webhook::Receiver`, #103; moved there from
`monobank-laravel`'s `InstallmentReceiver`, which now re-exports it) has the same shape
with less in it: no bank key (the store's own HMAC secret signs the callback, so it does
no I/O and needs no `KeyCache`), no age limit (a callback carries no time), so its
`receive` returns `Delivery<Pending<OrderStateInfo>>`. The builder has `deduper`,
`dedup_lease` (1 to 59 s, `build()` checks it), `max_body_bytes` (default 1 MiB, applied by
`Client::receive_callback_within`, which `receive_callback` calls with the default) and
`on_rejected`. The dedup key is `OrderStateInfo`'s `order_id|state|order_sub_state`; a
callback with an empty `order_id` has none, so it is always new and its handler runs on
every delivery (as it did in `InstallmentReceiver`; documented on `Receiver`, pinned by a test).

The personal receiver (and corporate's, the same type) can hand the handler only some
accounts: `ReceiverBuilder::accounts(ids)` (maintainer, 2026-12-17, #96; the same rules as
go-monobank-sdk's `Options.Accounts`). Unset means every account; an empty list or an
empty id fails `build()`. After the signature, parsing and the age check, and before the
deduper, an event whose `account` is not in the set is answered 200 (never an error status:
the bank switches the webhook off after three failed deliveries), never claimed and never
handled: `handle` returns `Ok`, `receive` returns `Delivery::OtherAccount(event)` (so its
type is `Delivery<Pending<WebhookEvent>, WebhookEvent, WebhookEvent>`), and
`on_other_account(hook)` sees it from `handle` and `into_router` only, as with
`on_rejected` (a panic in the hook is caught). It is logged at debug with no ids. Events of a type the SDK does not know yet are not checked, as in Go.
The check is a separate rule from the relay's (`relay_accounts`, a bank source,
`relay_any_account`): the relay decides what targets get, `accounts` what the handler gets,
so an event left out here is still relayed when the relay's rule wants it; a relay failure
then answers 503/500 as it does for any event (as in Go), the one exception to the 200.
A variant of `Delivery`, not only a hook, because `receive` must say what it got; a third type parameter defaulting to `Infallible`, so
acquiring's `Delivery<Pending<Invoice>, Invoice>` and every `match` on it are unchanged.
monoКЕП callbacks (corporate) come through `parse_callback`, carry no account and are not
filtered.

A POST with an empty body is the bank's test of a new corporate webhook URL (spec
`v261113`; the personal webhook is tested with a GET), unsigned, with 5 s. The receiver
answers it 200 before the signature, the key fetch, the deduper, the relay and the
handler (after the shutdown check, so a receiver shutting down still answers 503): `handle`
returns `Ok`, and `receive` returns `Delivery::Duplicate`, no new variant (maintainer,
2026-12-18: a variant would change every exhaustive `match` of acquiring's `Delivery` too;
`Duplicate`'s docs say it also stands for a request with no event, answered 200). An empty body is never an
event, so this lets through nothing that the signature check would stop; only a body of
exactly zero bytes counts. It is logged at debug with no data, and `on_rejected` is not
called. Docs and examples serve the webhook at `/webhooks/monobank/personal/<secret>`
(`MONOBANK_PERSONAL_WEBHOOK_PATH_SECRET`) and `/webhooks/monobank/acquiring/<secret>`
(`MONOBANK_ACQUIRING_WEBHOOK_PATH_SECRET`), the names of the Laravel packages; the secret
is at least 32 characters of `A-Z a-z 0-9 - _`, in the path, not the query.

### Fitting into applications and frameworks

The SDK is a library, not a framework: it must drop into axum, [Laravel for
Rust](https://laravel.com/rust/docs) (`laravel-rust`, built on axum 0.8, http 1 and
tokio 1, the same stack as ours), actix or a plain tokio program without glue code.
Rules that make this so:

- Clients and receivers are `Clone + Send + Sync + 'static`, hold no global state, and
  are built from plain values (`Client::new(token)`), so any configuration system and
  any service container can make them: in Laravel for Rust,
  `app.singleton(async |app| Ok(monobank::acquiring::Client::new(&config.token)))`
  and `Inject<monobank::acquiring::Client>` in a handler.
- Receivers take `(&http::HeaderMap, &[u8])`: what every framework gives (Laravel for
  Rust: `request.headers()` and `request.content().or_abort(400)?`, the body as sent:
  `content()` is an `Option`, `None` for a multipart body). No receiver needs a framework
  type.
- With the `axum` feature, `WebhookError` implements `axum::response::IntoResponse`, so
  an axum handler returns it as is; the ready axum `Router` is an extra for plain axum
  apps. Laravel for Rust does not take it: its `IntoResponse` is its own trait
  (`laravel::http::IntoResponse`) over a fixed list of types, so `Result<_,
  WebhookError>` is not a valid handler return type there. A Laravel handler returns
  `laravel::Result<StatusCode>` and maps the error: a 4xx to
  `laravel::abort_with(error.status(), "invalid request")` (Laravel shows a client error's
  message to the sender and does not report it), a 5xx to
  `laravel::Error::new(error.status(), error)`, which is reported as a failure.
- Errors implement `std::error::Error + Send + Sync + 'static`, so they pass through
  `anyhow`, `thiserror` wrappers and frameworks' own error types.
- No tokio runtime is started by the SDK and nothing runs in the background, so it
  behaves the same inside any runtime the application owns. The one exception, opted
  into by adding relay targets to the personal receiver, is the relay's delivery
  tasks: spawned on the runtime the receiver is called from, bounded, and stopped by
  `shutdown(timeout)` (see the relay under "Per-API notes"). With the relay's HTTP API,
  a key change and the owner's client-info read also run in a task of their own, so a
  dropped request does not cut them short; each ends with its change or read (without
  a runtime, a key change runs inline).

Written against and checked with `laravel-rust` 0.5.0 (released 2026-12-22; Rust 1.99): each 0.x
minor may break these notes, so a new minor is a re-check of them and of
`monobank-laravel`'s tests (`tests/manual_pattern.rs` runs the same pattern as the
by-hand handlers of the receivers' docs). Laravel's own rules for a webhook handler, by hand:

- Run the receiver in `laravel::task::spawn`, not `tokio::spawn`: it keeps the app's
  context (`resolve`, `event::dispatch`, logging). Shutdown does not wait for such a task
  by itself, only while the handler is awaiting it.
- Put a body limit on the route (`monobank-laravel` uses 1 MiB,
  `LimitBody::bytes(DEFAULT_MAX_BODY_BYTES)`); the by-hand samples set none.
- Mount the route in a route file without a group (`routing.routes(..)`: no session, no
  CSRF check, none of the app's own `api` middleware), or in `routes/api.rs` (served
  under `/api`, with the `api` middleware). In the `web` group the CSRF check answers
  the bank 403 (`TokenMismatch`, since 0.3.0), unless the route has
  `.without_middleware::<PreventRequestForgery>()`.

The facade's guide shows the rules above with complete examples (#15). `monobank-laravel`
is the ready Laravel for Rust package (`plans/laravel.md`): a `MonobankServiceProvider`
(every API a feature, none on by default: maintainer, 2026-12-17)
that reads a `#[derive(Section)]` config from `MONOBANK_*` variables (one per
credential, no fallback between them; secrets parse into `Secret` through its
infallible `FromStr`), registers each API's client as a singleton only when all its
variables are set, maps `monobank::Error` to 502, and fails the app's boot (no network)
on a blank credential, half of the installment pair, half of the Open Banking config, an
Open Banking environment that is neither `production` nor `stage`,
`MONOBANK_ACQUIRING_TOKEN` and `MONOBANK_ACQUIRING_TEST_TOKEN` both set, or
`MONOBANK_ACQUIRING_TOKEN` equal to `MONOBANK_PERSONAL_TOKEN` (a test token in the
production slot), naming the variables. `MONOBANK_ACQUIRING_TEST_TOKEN` gives the
acquiring client built with `Mode::Test` (the mode travels with the credential, so no
flag can be left on in production; a test token equal to the personal token is what it
is, and allowed); the app starts, but logs a warning, when it is set while `APP_ENV` is
`production` (maintainer, 2026-12-17). The corporate client (`MONOBANK_CORPORATE_KEY_FILE`,
a PEM path) and the Open Banking client (`MONOBANK_OPENBANKING_CERT_FILE`,
`MONOBANK_OPENBANKING_KEY_FILE`, optional `MONOBANK_OPENBANKING_ENVIRONMENT` and
`MONOBANK_OPENBANKING_ROOT_CERT_FILE`) come from files, read relative to the app's base
path (`app.config().app.base_path`) unless absolute: the boot asks the container for
each one that is set, which reads its files, and a file that is missing, not UTF-8 or
not a usable key or certificate stops the start with the variable and the path in the
message and none of the file. On Unix, a private key file that the group or others can
read (mode `& 0o044`, read from the open file) logs a warning naming the variable and the
mode, and the app still starts (maintainer, 2026-12-23); certificates are public and are
not checked.
`webhook::personal_routes`, `acquiring_routes` and `installment_routes` (or
`monobank_laravel::webhooks`, every enabled API's) mount the webhook routes outside the
`web` and `api` groups (`web`'s CSRF check would answer the bank 403), with a 1 MiB
`LimitBody` on each route so nothing reads more before the signature check. The personal
and acquiring routes end in a secret segment (`/webhooks/monobank/personal/<secret>`,
`/webhooks/monobank/acquiring/<secret>`, from `MONOBANK_PERSONAL_WEBHOOK_PATH_SECRET` and
`MONOBANK_ACQUIRING_WEBHOOK_PATH_SECRET`, at least 32 characters of `A-Z a-z 0-9 - _`),
so the address is one outsiders cannot guess: mounted as a `{secret}` parameter that a
route middleware compares (time set by the expected length only), answering the same 404
for every wrong segment, so route listings show no value; `personal_path` and
`acquiring_path` return the full path as a `Secret`; laravel-rust 0.5 still records the
request's path in every log line of the request (5xx error reports included), the
access line and the OTel span; boot fails, naming the variable, when it is missing for a mounted route or not
of that form. A handler the app mounts at its own path has the address the app chose.
Installment's route has no secret segment (the store's secret signs the callback). The
receivers are singletons whenever their feature is on, built from the client in the
container, so an app's own client serves the routes too (installment's is
`monobank::installment::webhook::Receiver`, exported by the package as
`InstallmentReceiver`; to share a deduper, register one built with
`Receiver::builder(client).deduper(..)` in `with_services`). Each handler gives the raw body to the API's receiver and, for a new
delivery, dispatches `PersonalWebhook`, `AcquiringWebhook` or `InstallmentCallback`
inside `laravel::task::spawn`, so a bank that hangs up does not cut the listeners off. A
listener's error or panic answers 500 and releases the delivery for the redelivery. Boot
fails for a mounted route (at any path, one or more) whose receiver cannot be built or
whose event has no listener (the deliveries would be confirmed and lost). laravel-rust 0.5
gives a provider no route table, so "mounted" is read from `url::route`: only its "no
route" error means unmounted. With the `personal` feature the provider also registers
the command `monobank:webhook [url]`, a command struct added with `app.commands().add`
(not found by `app.discover`, which rests on linker sections: a linker may drop the
object file of a command nothing refers to, with no error). It calls `set_webhook` of the
personal client with `url`, or with `APP_URL` plus `personal_path` of the mounted route
(or the path of a handler the app mounted itself); a built URL that is not `https`
(`APP_URL` is `http://localhost` unless set) is refused, naming `APP_URL`, before
anything is sent. It fails with exit status 1, sending nothing, when the client or the
route is missing, and prints only the origin (`url::Url`, so a backslash or user info is
read as the bank's side reads it) of the address: the path holds the secret, and is
removed from the bank's own messages too. The README advises the form without `url`: an
argument lands in shell history and `ps`.

### Security rules

- Plain `http://` base URLs only for loopback, unless `allow_insecure_base_url(true)`.
  Same for the corporate callback URL (`ensure_secure_url`). Base URLs with a user name,
  password, query or fragment are refused.
- The SDK's own HTTP client does not follow redirects: a redirect would carry `X-Token`
  and signatures to wherever it points. A 3xx comes back as `ApiError`.
- Signature checks are mandatory in receivers; HMAC compared in constant time; ECDSA
  in the encodings the bank uses: personal webhooks raw `r||s` and DER, acquiring
  webhooks DER only.
- No `unsafe` (`#![forbid(unsafe_code)]` in every crate).
- Logs: no tokens, no bodies, no query strings, no personal data. One span per call,
  `monobank.request`, with the method, the route template (no ids), status and attempt;
  a `debug` event per retry. The HTTP library's error inside `TransportError` has its
  URL removed; `Display` and `Debug` of `TransportError` never show a URL.

### Money and time

- `Money { minor: i64, currency: Currency }`: checked `add`/`sub`/`mul` (overflow and
  currency mismatch are errors), `Display` uses the currency's decimals (UAH 2, JPY 0,
  BHD 3), `parse_major("0.10", UAH)` in integer maths.
- `parse_major` takes extra decimal digits only when they are zeros (`"1.500"` UAH is
  1.50); `"1.505"` is an error, because it would lose a value.
- `Currency` constants never disappear in a minor release. A code ISO withdraws keeps its
  row and constant, marked `#[deprecated]` ("withdrawn from ISO 4217 on <date>; kept so
  old statements still decode; may be removed in a major release"), so `alpha3` and
  `decimals` keep working on old data. The table has the codes withdrawn since 2017-01
  (monobank's first year). A change of a currency's minor units is a CHANGELOG entry.
- Wire structs keep the bank's fields (`amount: i64`, `currency_code: Currency`) and have
  `fn amount(&self) -> Money` accessors.
- Installment sends money as JSON decimals (`2499.99`): its fields are `Money` with a
  serde adapter that reads the number's digits (`serde_json::value::RawValue`), never
  through `f64`, and writes exactly two decimals. A non-zero digit past the kopecks is a
  decode error, not rounded. The adapter works only when `serde_json` reads or writes
  JSON text (what the SDK does), not through `serde_json::Value`. Guarantee-letter
  amounts keep the text as received too (`LetterAmount`), because the bank's signature
  covers it.
- Unix seconds → `jiff::Timestamp`; dates → `jiff::civil::Date`.

## Developer chat observations

Reports from monobank's developer chat (#71), separate from the API contracts:

- Personal tokens are for the owner's accounts only. Bank staff warned around
  2026-07-25 and on 2026-10-21 of sanctions against services using other people's
  tokens. Services should use the providers API with consent.
- Personal webhook registration (2026-08-01 and 2026-09-29/30): developers saw
  HTTP 200 without the documented validation GET or a saved URL. Check
  `client_info().web_hook_url` afterwards.
- Personal `client_info` (2026-10-22 to 2026-10-26): staff acknowledged a bank bug
  affecting one client (`ibus.DealsDepo 500`).
- Shared cards (2026-11-11 to 2026-12-16): staff confirmed events for accounts
  missing from client info. Handler and relay allowlists may need explicit ids.
  Developers reported no new events for later edits or hold settlement (2026-08-14
  to 2026-11-06), and auxiliary jar events despite empty `sendId` and statement
  errors (`400 invalid 'account'`, 2026-08-09 to 2026-10-24).
- Personal client info, statements and acquiring (2026-11-27 to 2026-12-11):
  developers reported HTTP 400 `VPN_BLOCKED` for proxy or hosting IPs. Switch
  networks. For corp-api one developer linked a 403 HTML page to a missing
  `User-Agent` (2026-09-18). An HTML 403 alone cannot establish the cause.
- Unofficial reports reviewed 2026-12-17: the provider agreement required a
  Ukrainian sole proprietor or legal entity and had no connection, monthly or
  per-call fee. Its form refers to the Corporate API. Acquiring excludes the
  physical POS terminal protocol.

## Per-API notes (details belong to each crate's issue)

- **personal**: `/bank/currency` + `Rates::convert` (direct pair or cross through UAH,
  buy/sell side by direction, rounded once; rates are per major unit, so the decimals
  of both currencies count: JPY has none); `/bank/sync` server key (secp256k1,
  uncompressed point). Public jars in their own module `monobank_personal::jar` with
  their own `JarClient` that needs no token: by long id (`/bank/jar/{id}`) and by short
  share link (`send.monobank.ua`, tighter limits: cache the long id). Rates and the bank
  key need no token either (`PublicClient`). Observed on 2026-12-16: an unknown long id
  answers 400 `{"errCode":"DEFAULT_ERROR","errText":"invalid alias"}` (not 404);
  `/bank/jar`'s `jarId` is the short id of the share link; `send.monobank.ua` sends the
  long id as `extJarId` and the currency as text (`"980"`), and some errors with
  HTTP 200 (read as `ApiError` with status 200). `JarClient` holds two transports
  made from one `TransportBuilder`: the clone shares the rate limiter; each transport
  builds its own HTTP client (two hosts, two pools).
  Jar calls give the jar's id as the limiter key. `/bank/jar` answered 429 `TMR` once
  on 2026-12-16, after two other `/bank/jar` calls about 12 minutes earlier (one for
  another id); its real limit is not measured yet.
  Jar pay link (`jar::JarPayLink`, made by `ShortJarId::pay_link()`; no call to the
  bank): `https://send.monobank.ua/jar/<id>?a=<amount>&t=<comment>`, the amount in
  hryvnias as `250` or `250.50` (from kopiyky, no float). `a` and `t` are not in any
  bank document: they are known from a production service that puts an order code in
  the comment, and from the page (observed 2026-12-17, its script and a headless
  browser): it lowercases the whole address (`window.location.href.toLowerCase()`)
  before it reads a parameter by name, turns `+` into a space and calls
  `decodeURIComponent`. So a capital written bare in the comment would reach the
  payer's form lowercase (`K7QF3M9T` becomes `k7qf3m9t`), while a letter written as
  `%4B` keeps its case through the lowercasing (`%4b` decodes to `K`; checked in a
  headless browser). Hence **every byte of the comment's UTF-8 is written as `%XX`**,
  letters and digits too (a space is `%20`, not `+`), by hand, no dependency, and
  capitals survive. The docs and the example still use lowercase codes from an
  alphabet without lookalikes (`abcdefghijkmnpqrstuvwxyz23456789`, easy to retype) and
  match without regard to case, because the payer may retype the code. The page ignores an amount outside 10 to 29 999 UAH (the field stays
  empty; the page data names it `config.minAmount`/`config.maxAmount`, 1000 and
  2999900 kopiyky); the link does not check that. The comment field has
  `maxlength="160"` (its HTML, 2026-12-17) and a longer value may be cut silently, so
  `to_url()` refuses more than 160 UTF-16 units (`str::encode_utf16().count()`, counted
  before encoding; relaxing it later breaks no caller). `to_url()` returns
  `InvalidRequest` (never a link with the bad part left out) for an amount that is not
  UAH or not above zero, a comment that is blank (whitespace, or only zero-width
  characters: the order code that went missing), has a control character (a text field
  drops line breaks) or is too long, and an id that is not letters and digits (the rule
  of `from_link`, so a link leads back to its id). `Debug` hides the comment. The docs
  tell the reader what a server must check for each transaction: that the event is
  signed (taken from the `Receiver`, never from a body only parsed), the jar, money in,
  the amount, the code, that the order is still open; late, partial or
  changed-price payments go to a person; the confirmation is one atomic step of the
  store, deduplicated by `statementItem.id`. Jars are for fundraising: goods and
  services go through acquiring.
  Personal API (`Client`, X-Token): the statement call's limiter key is the account
  id. The spec does not say whether its 1-per-60-s limit counts per account or per
  token; on 2026-12-16 four statement calls for four accounts, right after
  `client-info`, all succeeded within 0.6 s with no 429, so it counts per account (one
  observation, not a guarantee), and the docs recommend `IntervalLimiter::per_key` of
  60 s. `client-info` has no key. `statement_stream` paces its own calls
  (`statement_pacing`, measured from the end of the previous call) and also goes
  through the limiter. Statement money: `currencyCode` is the operation's currency
  (checked live 2026-12-16; the spec says account currency): on the one row of 82
  whose `currencyCode` differed from the account's, `amount != operationAmount`. So
  only `operationAmount` gets it (`operation_amount()`); `amount` and `balance` take
  the account's currency from the caller (`amount_in`), and cashback has no currency
  attached. `managedClients[].tin` is read as
  a string or a number (the spec's example is a number). `Debug` masks client,
  account, jar and send ids, IBANs (country + last 4), card masks (last 4), names
  (first letter), the webhook URL's path, the TIN, and a statement row's description,
  comment, receipt number and counterparty. `set_webhook` requires an `https` URL
  (the base-URL rule with a query allowed: absolute, a host, no user info or fragment,
  plain `http` only to loopback), because every transaction travels to it; removing
  the webhook with an empty string is documented by the bank but the setter
  still rejects empty URLs. `ClientInfo::is_adult` is present with grant `A` and
  redacted in `Debug`.
  Client payments require separate activation for the token. Creation, status
  and cancellation are POSTs with no automatic replay once sent. The callback
  URL follows webhook URL rules. Its payload is a payment status, distinct from
  statement events. Confirm it with `payment_status` before acting.
  Webhook signatures: the personal spec (`v250818`) documents no signature on webhook
  events, but a live check (2026-12-16, issue #7) showed every event signed: `X-Key-Id`
  equals `/bank/sync`'s `serverKeyId`, and `X-Sign` is base64 of a raw 64-byte `r||s`
  ECDSA signature (secp256k1, SHA-256 of the exact body). The validation GET is unsigned.
  So the receiver requires the signature; its docs say this comes from observation.
  Receiver (`monobank_personal::webhook`): `verify` takes raw `r||s` and DER and either
  `s` (k256 alone accepts only the low one, a generic signer gives the high one half the
  time); `parse` keeps an unknown `type` as `WebhookEvent::Unknown`; the dedup key is
  `account|id` (one transfer between own accounts gives two events, and nothing says
  their ids differ), and for an unknown type `unknown|<type>|<hex SHA-256 of the raw
  data>`, so replays of future types are not processed again (none without data or
  with an empty part). Order: body limit (413), `X-Sign` present and well-formed
  (401, before any key fetch), the key named by `X-Key-Id` through `KeyCache` (waited
  for at most 3 s, `key_timeout`; then 503), the signature (401), the body, the age
  check, `accounts`, the deduper. A signed body the typed parse refuses is not 400
  (the bank would bring it back twice and then switch the webhook off, maintainer
  2026-12-17, #109): it goes on as `WebhookEvent::Unparsed` (`webhook/unparsed.rs`)
  with the raw bytes and a reason, its time and account read from the body as the
  relay reads them, its dedup key `body|<hex SHA-256 of the body>`; the handler's
  error is 500, as for any event. With `accounts`, an unparsed body whose
  `data.account` the relay's reader reads and that is not in the list is
  `OtherAccount`; one whose account cannot be read reaches the handler (maintainer,
  2026-12-18, as in go-monobank-sdk: nothing tells whose it is, and leaving it out
  would lose it). `UnparsedEvent::from_body` builds one for an app's tests. The
  reason and `UnparsedEvent::report()` (a message and a link to the issue form
  `.github/ISSUE_TEMPLATE/undocumented.yml`, "Undocumented API behaviour", built by
  `monobank_core::report` for every kind of undocumented behaviour (#127), with the
  report rules shared with Go (maintainer, 2026-12-18): fields `sdk`
  (`monobank-rs <version>`), `platform`, `kind` (`unparsed`), `where`
  (`webhook:statement`, personal and corporate alike, as the receiver cannot tell
  them apart), `reason`, `shape`, the same ids as in Go; the link at most 6144
  bytes, the shape cut first, then other text, the reason last) hold no value from
  the body: the body is read again into a tree of its own and decoded from it with a
  deserializer whose error keeps only the kind, the path of known field names (it
  stops before an unknown key) and the JSON types expected and found, never
  `serde_json`'s message, a custom error's text or a model's type name. The shape is
  JSON with JSON type names as leaves (`{"amount":"number"}`), keys only when they
  are field names the models' derived `Deserialize` asks for (read once by a probe
  deserializer, so no list to keep up; any other key is `"?"`, as a key can be an
  account id) and the top-level `type` only when it is a type the SDK knows
  (`StatementItem`), as in Go. The title names the path only when it is known names
  joined by `.` (no positions). `handle` logs the report at `warn` when the handler
  returned `Ok` without looking at the event, once per body in the process (a short
  line after that). Only the bank's current key is accepted, with no grace period for a retired
  one (maintainer, 2026-12-16). A signature that fails while `X-Key-Id` names a key
  other than the one held is 401 if the key came from a fetch that started after the
  delivery arrived (each key is stamped with its fetch's start, as in acquiring), and
  503 otherwise (throttled, failed, timed out, or a fetch that started before the
  delivery arrived, which may predate a change of key), so the bank's redelivery a minute later is
  verified with the new key (go-monobank-sdk answers 401 in both cases). The key
  client is the receiver's own `PublicClient` (default `https://api.monobank.ua`,
  replaceable only explicitly with `key_client`), never derived from the client the
  webhook is set with, so a relay (plans/webhook-relay.md) cannot supply the key. The
  receiver only borrows the headers and body, so after verification they are still the
  bank's exact bytes, `X-Sign` and `X-Key-Id`, for a relay to forward. The
  `axum` feature adds `into_router(handler)`: GET 200, POST `handle`, body limit set on
  the router. Every POST it answers with an error is logged with its kind only (`debug`
  for signature, body, in progress and shutting down; `warn` for key, deduper and
  handler) and passed once to the optional `ReceiverBuilder::on_rejected` hook (a panic in
  it is caught with `catch_unwind` and logged; the answer stays as it was). Each POST runs `handle` in `tokio::spawn`: when the bank hangs up after
  5 s, axum drops the request future, and a handler dropped after the claim would
  leave its claim until the lease runs out. A panicking handler answers 500 and the
  claim is released by its token. The docs tell users of `handle` and `receive` in
  their own handlers to spawn too.
  Relay (`monobank_personal::webhook::relay`, protocol `relay/1` of
  plans/webhook-relay.md, #55; the HTTP API's credentials and keys, #56, are below;
  targets over HTTP, the bank-compatible endpoints and `adopt_existing`, #180, are not built
  yet). Options on the same
  receiver builder: `relay_to(url, Filter)` and `relay_to_with(url, predicate)` for
  static targets, `allow_insecure_relay_targets`, `relay_record(deduper)`,
  `max_event_age`, `source(Source::Bank(client) | Source::Relay { api_url, key })`;
  `Receiver::register(url)` and `register_filtered(url, &filter)` post
  `/personal/webhook` to the source (the relay's filter in the protocol's `"filter"`
  field). For each new verified event, after the receiver's claim and before the
  user's handler, the relay queues a delivery for every target whose filter matches;
  a failure there releases the claim. Filters read the bank's body (`relay/raw.rs`:
  only the keys of relay/1, a key missing, mistyped or repeated fails only the filters
  that test it), not the typed event, so a signed body the typed parse refuses
  (`Unparsed`) is relayed by its body, with the record key `relay-body|<SHA-256>`.
  Forwarding is byte-exact: the bank's body,
  `X-Sign` and `X-Key-Id`, plus `X-Mono-Relay-Hops` (incoming + 1; malformed or 4 and
  up: processed, not relayed), `Content-Type: application/json` and `User-Agent:
  monobank-relay/<version>`; reqwest adds `Accept: */*`. Its own reqwest client: no
  redirects, `no_proxy()`, 5 s for connect, TLS and the status line, then up to 4 KiB
  of the answer read in what is left of the 5 s. `2xx` delivered; network error,
  timeout, 408, 429, 5xx retried at +60 s and +600 s after the previous attempt ended
  (per event); other answers and the third failure drop the event for that target
  (`warn` with the host only). Per target: one tokio task, at most 4 attempts in
  flight (a `FuturesUnordered` inside the task, so a dead runtime takes them with it),
  at most 1024 waiting (oldest dropped). The task is spawned with
  `Handle::try_current()` by the first event for the target, and again when its
  `JoinHandle` is finished (its runtime went away); without a runtime the receiver
  returns `WebhookError::Handler` (500), never panics. `Relay::shutdown(timeout)` (one
  at a time, behind a `tokio::sync::Mutex`) sets the deadline and a flag (the receiver
  then answers `ShuttingDown`, 503), takes the write side of a `tokio::sync::RwLock`
  whose read side each delivery holds from its stop check to its last enqueue, after
  the record's claim and with no await inside (so no event lands in a queue nobody
  drains, and a hung record store cannot hold `shutdown` past its timeout; a delivery
  that finds the flag set there releases its record claim and answers 503), wakes the tasks, waits for them until the
  deadline (a task ends only once `shutdown` holds the gate, so nothing more can be queued to it, and early when what is left is due after the deadline; a multi-threaded stress test races deliveries against `shutdown`), aborts the rest (and
  awaits the abort) and counts what was left as dropped. The record is replay protection, not
  at-least-once delivery: an event is recorded once queued and the queue is in
  memory, so a crash before the targets got it loses it for them (a persistent record
  keeps the redelivery from being relayed).
  `Relay::targets()` reports host, queued, in flight, delivered, dropped. The record
  of relayed events is a core `Deduper` (default a `MemoryDeduper`; may share the
  receiver's store) claimed with the event's dedup key prefixed `relay|` and confirmed
  once queued, so a redelivery after a failed handler (`handle`, or `receive` +
  `release`) is processed but not relayed again. With targets or a relay source, an
  event whose `statementItem.time` is older than `max_event_age` (24 h) is answered
  200 and neither processed nor relayed (`receive` gives `Delivery::Stale` with the
  event; a type the SDK does not know yet is checked by `data.statementItem.time` or
  `data.time` if it has one). Static targets
  are trusted: `https`, `http` to loopback, or any `http` with
  `allow_insecure_relay_targets`; no user info or fragment; `Debug` shows only the
  origin. `Filter` follows the note's table and rules
  (unknown field, `null`, wrong type, out of range, an amount above `i64::MAX`,
  unknown category, a list with no values, `mcc` range with `from > to`, `minAmount >
  maxAmount`, a key repeated in any object: `FilterError`, `BAD_FILTER`, whose message
  names the field and never a value). Text is read through a `Deserialize` that
  builds the `serde_json::Value` and refuses a repeated key (serde_json keeps the
  last); there is no public way in from a `serde_json::Value`, which has already lost
  them (#56's HTTP API deserializes `Filter` directly). Filters built in code are
  checked by the same `check` when the receiver is built; `is_disjoint` for the scope check of
  #56. Only the owner's accounts are relayed (maintainer, 2026-12-17): the account
  and jar ids of client-info, read with the `Source::Bank` client when an event names an
  unknown account and the 60 s limit allows (one read at a time, until 3 s after the
  delivery arrived; an error or a throttled read means not relayed, still 200; the reads
  share the token's client-info limit with the app; ids a read that started after their
  event did not list are remembered as not the owner's, at most 1024), plus
  `relay_accounts`; `relay_any_account` turns
  it off. Other accounts' events, and event types without an account, are processed and
  answered 200 but not relayed (`debug`, no ids); targets with neither a bank source, a
  list nor the opt-out do not build. `Source`'s `Debug` shows only the origin of a
  relay's `api_url`. The bank's key always comes from the receiver's `key_client`, whatever the
  source; a test checks the relay API is never asked for `/bank/sync`.
  The relay's HTTP API (#56, `relay/api/`), its wire behaviour matched with
  go-monobank-sdk #231: `relay_api(RelayApi)` on the builder (the ingress URL, an
  optional admin secret of at least 32 characters not in the key form, kept only as its
  SHA-256; `account_token_check(client)` with `account_client_id` or a bank source;
  `state_file`, `trusted_proxies` as IPs or CIDR text, `max_keys`, 256 by default);
  `Relay::serve(method, path_and_query, &headers, &body, client_addr) ->
  http::Response<Bytes>`, framework-free, and with `axum` `Receiver::relay_api_router`
  (reads 64 KiB + 1 of the body and the peer from `ConnectInfo`); in code
  `Relay::issue_key`, `keys`, `update_key`, `revoke_key`, with their own `KeyError`
  (like `FilterError`, a value the caller acts on: `code()` is the protocol's
  `errCode`). Routes `/relay/v1/info`, `whoami`, `keys`, `keys/<id>`, in the order of
  plans/webhook-relay.md ("Serving"); every answer `X-Mono-Relay: 1`, `Cache-Control:
  no-store`. Credentials (`credentials.rs`): a key by position (`mrk_` + 10 of
  `[a-z2-7]` + `_` + 43 of base64url), looked up by id and compared by SHA-256 in
  constant time; then the admin secret's digest; then the account check. Failed
  credentials (only `403 FORBIDDEN` counts) are limited per address, 10 a minute, at
  most 10,000 addresses (the oldest last failure forgotten, scanning at most 16), IPv6
  by /64, `X-Forwarded-For` only from a trusted peer and then its right-most untrusted
  hop (one it cannot read counts as `unknown@<proxy>`); an attempt is a guard that
  counts as not failed when dropped, so a cancelled request holds no place. The account
  check calls `GET /personal/client-info` through the check client's transport with the
  value as a raw `X-Token`, no retries, 5 s; only 401 and 403 refuse; answers cached by
  digest (accepted 10 min, refused 1 min, a bank failure for its wait of max(`Retry-After`,
  5 s), at most 5 min: `503 BANK_UNAVAILABLE`); one check per token at a time, one bank
  call per 5 s for the relay except for tokens accepted within 24 h (at most 1024, in
  memory). The owner's `clientId` is read on a spawned task holding the owner's lock,
  with a 5 s timeout, so a dropped request does not cancel it. The body is read after
  the credential and the right to manage keys: one JSON object, no repeated key, no
  unknown field (named, cut to 64 characters and escaped), `scope` by the strict
  `Filter` reader on its own bytes, `maxTargets` 1..=2^31−1 as digits, `expiresAt`
  digits up to 253402300799 or `null`, `name` up to 256 bytes. Keys (`keys.rs`): only
  their SHA-256 is kept, in memory or in the state file (`state.rs`, `0600`, temp file,
  fsync, rename, fsync of the directory; loading tidies temps, refuses unknown fields
  and drops expired keys); changes are one at a time behind a tokio mutex held over
  the file write, run in a spawned task on the blocking pool so a dropped request
  cannot stop between the write and the change in memory; issue and update write
  first, revoke takes effect at once and comes back if the write fails (`500
  INTERNAL_ERROR`, the cause only in a `warn` after the lock is released). The
  receiver's `Debug` and `RelayApi`'s show no secret, URL path or client id; `KeyInfo`
  and the requests mask the key's name; `IssuedKey` holds the key in `Secret`.
- **corporate**: key from PEM, SEC1 (`EC PRIVATE KEY`) or PKCS#8 (`PRIVATE KEY`),
  secp256k1 only (a P-256 key is refused, go-monobank-sdk loads it silently); its
  `Debug` shows only the key id. `X-Key-Id` = hex(SHA-1(uncompressed public point));
  `X-Sign` = base64(DER ECDSA(SHA-256(`X-Time` + `X-Request-Id` or `X-Permissions` +
  path))), the path as sent, never the query; pinned with vectors signed and verified
  by go-monobank-sdk. Signatures are deterministic (RFC 6979). Which form of the path
  the bank checks (as sent or decoded, as go-monobank-sdk signs) is not known, so path
  parameters keep every RFC 3986 `pchar` as it is (`monobank-core`'s
  `encode_segment`): the two forms differ only for ids with `/ ? # %`, a space,
  controls or non-ASCII, which real ids do not have. A base URL with a path is
  refused (a proxy must serve the API at its root): the signed path must be the one
  the bank sees. A request id with spaces at its ends or control characters is
  refused before sending (the bank trims the header). The monoКЕП callback comes as
  `SignatureCallback`: its request id, and the rest only as `unverified_status()`.
  The registration calls go without `X-Key-Id` and carry `pubkey` (base64 of the
  public key's PEM text), as the spec says. `FAILED` from registration is an error.
  Auth pending is HTTP 401 `X-Request-Id unauthorized` (the spec) or `Request is
  unauthorized yet` (go-monobank-sdk): `AuthStatus::Pending`, not an error; every
  other 401 is one, read with `AccessDenied::of`. `KeyRefused::of` reads 403s,
  including `Key is not active: agreement is not signed`, which monobank staff
  described in the API developer chat (December 2026): since 2026-12-05 a key of a
  provider who has not signed the new agreement is refused although its application
  shows `Approved`, and signing it revives the key. Reads (settings, access status,
  client info, statements, registration status, signature status) are `Safe`;
  everything that changes something is `Never`. The statement stream is personal's,
  with no pacing by default (no documented limit). The company webhook is personal's
  receiver re-exported (same body and signature; the bank's test when it is set is a
  POST without a body, which the receiver answers 200, see "Webhooks"). The company's
  own calls (`settings`, `set_webhook`, `delete_webhook`) send no `X-Request-Id`: the
  spec lists only `X-Key-Id`, `X-Time` and `X-Sign` for them, and `X-Sign` covers
  `X-Time` and the path (its error examples still name `X-Request-Id` among the
  missing headers, copied from the client calls; the tests assert the header is
  absent). `delete_webhook` sends `{"webHookUrl": ""}`, which the spec documents as
  removal (`v261113`); `set_webhook` keeps refusing a URL that is not `https`.
  `AccountType` has the eleven values of the spec's `Account.type`.
  The monoКЕП callback is parsed only: monobank staff said in the developer chat on
  2026-12-14 that it carries no `X-Key-Id`/`X-Sign`, as now reflected in the spec,
  so it is unauthenticated and the docs say to confirm with
  `GET /personal/signature/status`. Five new endpoints of `v261113`.
- **business**: all 27 calls of spec `1.0.2`. Idempotency (maintainer, 2026-12-17): an
  `IdempotencyKey` is required only on the three operations whose spec declares
  `idempotency-key`: `POST /ext/v1/payment/prepare` (any 3 to 256 characters),
  `POST /ext/v1/payments/salary/registries` and `POST /ext/v2/payments/salary/registries`
  (`format: uuid`, checked before sending). Those are repeated with the same key; after
  a transport error, a 5xx that outlived the retries or an unreadable answer the
  caller calls again with the same key. No other changing call has a key. Once sent,
  these calls are never repeated, even where the spec calls a repeat harmless (payslip upload and
  delete, webhook settings); the recipient search is a `POST` that only reads and is
  repeated like a `GET`.
  Balances are decimal JSON numbers kept as their exact text (`DecimalAmount`, read
  through `serde_json`'s `RawValue`), never `f64`; requests take `Money` and refuse
  amounts outside 1..=10 000 000 000 minor units and amounts not in UAH. An empty or
  `{}` 200 answer to a call that returns an id is a decode error. Ids that the spec
  types as UUIDs are checked, so a value like `search` cannot turn
  `/salary-contacts/{id}` into another endpoint. A statement row needs only `id`,
  `time` and `amount`; an unknown or missing `currencyCode` or `status` is `None`, so
  one odd row cannot fail a page.
  `statement_stream` has no cursor to follow: it narrows the period past each full
  page of 500, re-asks the boundary second and drops ids it has yielded, and reads the
  order (oldest or newest first) from the answers rather than from `direction`
  (deprecated). No call spans more than 31 days, the two extra seconds included (the
  spec gives no limit; personal's is 31 days and 1 hour); a longer period is read in
  parts, oldest first. Whether `{from}` and `{to}` are included is not documented
  (the spec's example suggests `{to}` is), so the stream sends `from - 1` (0 stays 0)
  and `to + 1` and drops rows outside the period, which is right either way; a row at
  such a second shows the bank includes that bound, and from then on it is sent
  exactly (a full answer with such rows is asked again). It never sends `from == to`
  (go-monobank-sdk's B8: the bank answers 400): one second goes out with a
  neighbouring second whose rows are dropped; when a full answer holds only the
  neighbour and the bank's order is not known yet, the other neighbour is tried, and
  if that one fills the answer too the second is empty. A full answer within one
  second (500 or more rows there) makes it read both sides of that second and end
  with `PageOverflow` naming the first such second; later ones may be incomplete too.
  Not checked: an answer short of 500 is taken as all the bank has, and a bank that
  left out `{from}` would never return second 0. A property test against fake banks
  (either order, each bound included or not, rows of a second shuffled) checks that
  every row comes once, rows are missing only at seconds holding a page, and then
  the stream ends with `PageOverflow`.
  Contact streams follow `hasMore`, or without it go on while pages are full, and
  yield each contact id once.
  `Debug` masks IBANs (country + last 4), tax numbers, documents, names (first
  letter), card numbers, salary amounts, payment purposes, decline reasons and the
  webhook URLs' paths and secrets. Payslip calls send `X-Token` though the spec lists
  none for them. Webhook URLs must be `https` (the bank calls them; no loopback
  exception). Registering the webhook is implemented; verifying its events
  (HMAC-SHA256 `X-Bank-Signature`, Bearer token, ±5 min) is not, until a live check.
- **acquiring**: invoices, holds, QR, wallet/tokens, subscriptions, monopay keys, split,
  T2P, POS, statement, receipts. `poll_invoice` (the only way to see `expired`), basket
  builder with sum checks, statement reconciliation, subscription health
  classification.
  Webhook receiver (`monobank_acquiring::webhook`, #11): `WebhookKey` reads the
  `/api/merchant/pubkey` key (base64 of a PEM SPKI, P-256 only; a key the SDK cannot
  read is `Error::Decode` of that call); `verify` takes base64 DER only, as the portal's
  samples, both values of `s`; the body is verified as received and those same bytes
  are parsed. `Receiver::new(client)` fetches the key with the merchant's client.
  Order: body limit (413), `X-Sign` present and DER (401, before any key fetch), the
  key (`KeyCache`, waited for at most 3 s, `key_timeout`; then 503), the signature, the
  body (400), the optional `max_age` (200 with `Delivery::Stale`, off by default),
  the deduper (claimed for `dedup_lease`, 30 s; another delivery meanwhile is 503
  `InProgress`; `build` refuses a lease outside 1–59 s or lease plus `key_timeout` of
  60 s or more, the personal API's bound, as acquiring documents no retry timing).
  No key id exists, so a failed signature triggers `refresh_after_failure`
  (throttled, 30 s).
  Each cached key carries the time its fetch started: a signature that fails with a
  key fetched after the request arrived is 401; one that fails while no such key can
  be had (throttled, fetch failed, timed out) is 503, so a forged request that armed
  the throttle just before a real rotation cannot make the bank's webhooks count as
  forged (go-monobank-sdk answered 401). Forged floods therefore mostly get 503 and
  cause at most one fetch per interval. The dedup key is
  `invoiceId|modifiedDate|status|walletData.status|finalAmount|` plus
  `status@modifiedDate,` per `cancelList` entry (sorted), because `modifiedDate` has whole
  seconds and a refund may not change it (go-monobank-sdk's `invoiceId|modifiedDate`
  dropped such states). Without `modifiedDate` the key is `invoiceId|sha256:` plus the
  hex SHA-256 of the verified body, made by `parse` and kept in a field of `Invoice`
  that is not serialized and not compared: a redelivery repeats the body, another state
  changes it; an invoice read any other way has no such key (always new). That a
  redelivery is byte-identical is an assumption the bank does not document: one written
  in other bytes is processed again, so handlers must tolerate a repeat. An invoice
  older than `max_age` (by `modifiedDate`) is answered 200, not recorded by the deduper, and
  comes out of `receive` as `Delivery::Stale` for the app to reconcile or ignore
  (`handle` does not run its handler for it); one without `modifiedDate` is let
  through as new; both are logged as `warn`, age only (maintainer, 2026-12-17). The
  `axum` feature adds
  `into_router(handler)`: GET 200, POST `handle` in `tokio::spawn`, with the handler
  in a task of its own, as personal: a panicking handler answers 500 and its claim is
  released by token; body limit on the router. Every failure of `handle`, `receive`
  and the router (the router's own 413 included) is a `tracing` event with the variant
  and status only: `debug` for 401, 413 and the 503s of the key and of a claim in
  progress (anyone can cause them), `warn` for 400, a failed deduper and a failed
  handler; then it goes to the optional `on_rejected(|&WebhookError| ..)` hook of the
  builder, for metrics and alerts. A panic in the hook is caught and logged (no
  payload), so the answer stays and the hook runs once per failure.
  `Debug` of requests and responses shows a URL as its origin (`UrlOrigin`), hides
  `reference`, `destination`, `comment`, `extRef`, the goods' `header` and `footer` and
  the values of `metadata`, and shows a receipt's PDF as its size.
  `poll_invoice(id, PollOptions)`: a deadline from the call (at most 30 days), reads
  through the client (limiter and retries count against it), a read still running at
  the deadline is dropped and the result is `PollOutcome::TimedOut(last)`, never an
  error; a 429 is waited out (`Retry-After`, or twice the interval), a transport error
  or 5xx is read again after one interval, any other error ends the poll; a pause past
  the deadline (or past what `Instant` holds) ends it with `TimedOut(last)`. `Basket::build`
  computes totals in i128 from thousandths, fills a missing one half up, accepts a
  given one rounded either way, and compares the sum with the amount unless a
  discount is present. `reconcile` compares amount with currency, status (`reversed`
  matches a fully refunded `success`) and the summed `cancelList`, using the latest
  row by `date` when an invoice has several.
  Observed in monobank's developer chat (noted 2026-12-17) and written in the crate
  docs: EUR and USD invoices are settled, reported and refunded in UAH; split mode on
  a test token cannot be switched off; the bank answers 400 `VPN_BLOCKED` from hosts
  it takes for proxies or VPS, so there the receiver's key fetch fails and webhooks
  get 503; no webhook for `expired`, and after the 2026-11-25 key change the bank's
  repeated deliveries were signed with the new key.
  Test mode (`plans/acquiring-test-mode.md`, #105): `Client::builder(token).mode(Mode::Test)`
  declares that the token is a test token (from api.monobank.ua); `client.mode()` reads it
  back, `Mode::Production` is the default. The SDK cannot see the difference (nothing in
  the API marks a test merchant, and it does not guess from the token's length), so
  nothing on the wire changes: the same request goes out byte for byte in both modes. The
  mode is kept visible: `Debug` of the client and the builder shows `mode`, and every
  call runs in a `monobank.acquiring` span with a `mode` field (production or test),
  the parent of the transport's `monobank.request` span, so `monobank-core` needed no
  change. Never the token. A test client refuses with `Error::InvalidRequest`, before
  any other check and before sending, `split_receivers`, `split_receiver`, and
  `create_invoice`, `payment_direct` and `wallet_payment` when a line of
  `basketOrder` has a `split_receiver` (a blank id counts: it would be sent), unless
  the builder says `allow_split_on_test_token()` (any order of the two calls), and
  `receipt` and `send_receipt`, with no opt-out. The guards live in
  `monobank-acquiring/src/mode.rs`; the texts (what was refused and why, then
  `To test this: ...` and the guide link with `#split-payments` or `#receipts`) are the
  plan's. `sync_payment` is not guarded: its request has no basket, so it cannot name a
  split receiver (go-monobank-sdk's `SyncPayment` takes a `MerchantPaymInfo` and is
  guarded). `cancel_invoice` and `finalize_invoice` with split `items` are not guarded
  either: they act on an invoice that exists already. A production client has no
  guards, and the guards refuse on any mode but `Production`, so a mode added later is
  guarded until a change says otherwise. Live tests (`tests/live.rs`): two read
  `MONO_ACQUIRING_TEST_TOKEN` with a test client (`merchant_details`, one invoice, nothing
  else: the bank lists `statement` in its split section); `live_statement_and_qr_list`
  (read only) and `live_receipt` read `MONO_ACQUIRING_TOKEN`; `live_receipt` takes a real
  payment of 1 UAH and refunds it, and needs `MONO_ALLOW_REFUND=yes-refund-real-money`.
  The facade's `acquiring_split_live` example switches split mode on for a test token for
  good, and runs only with `MONO_ALLOW_SPLIT=yes-switch-split-on-for-good`.
  An amount never means "all" by being 0: a full refund is `CancelRequest::full`, and a
  partial refund, a hold capture, a POS refund or a subscription refund of 0 or less is
  refused before sending. `GET invoice/receipt` with `email` is never resent (each
  request mails the buyer); the other GETs are `Safe`, every POST `Never`. Basket
  quantities and percents are `Decimal` (thousandths, sent as a JSON number), not `f64`.
- **installment**: `store-id` + HMAC-SHA256 `signature` header over the exact body bytes
  (computed in the `Authorizer`, so a repeat carries the same bytes and signature); an
  empty secret is refused, before sending and when verifying. Environments: production
  `u2.monobank.com.ua`, sandbox and stage hosts of the docs. Every call is a POST: the
  reads (state, data, check paid, client validation, guarantee letters, report) are
  `Safe`, create/confirm/reject/return/QR `Never`. Callbacks: constant-time
  `verify_callback` (wrong length `Malformed`, wrong MAC `Mismatch`) and
  `receive_callback` over core's `WebhookError`; `OrderStateInfo` is a `DedupKey`
  (`order_id|state|sub_state`). Guarantee-letter signed string per the docs; checking
  the bank's ДСТУ 4145 signature itself is out of scope. The PDF is `Bytes`, up to
  50 MiB, with `Accept: application/pdf, application/json`. Timestamps without an
  offset (`2024-01-16T16:49:51`) are `Option<jiff::civil::DateTime>` (Kyiv time, not
  converted), read leniently: an empty, `Z`/offset or unreadable value is `None`, so one
  odd row does not fail a report; dates likewise. Money stays strict. A callback is a
  hint (its signature covers only the body, so it can be replayed): the crate docs tell
  stores to confirm with the bank before handing over goods. `webhook::Receiver` (see
  "Webhooks") is `receive_callback` plus a `Deduper`: size 413, `signature` 401, empty
  secret 500, not an order state 400, a state another delivery holds 503, a failed
  handler 500 (claim released, so the redelivery runs again). `monobank_installment::webhook`
  is the crate's own module, with the core items a receiver's user needs re-exported
  (as acquiring's); the rest of core's webhook module stays at `monobank::webhook`. The
  `axum` feature adds `into_router(handler)`: GET 200 (the docs describe no such
  request; it is for checking the URL), POST `handle` in `tokio::spawn`, the body limit
  set on the router, a handler panic answered 500 with the claim released, every failure
  logged by variant and status only (`debug` for 401, 413 and in progress, `warn` for the
  rest) and passed once to `on_rejected` (a panic in the hook is caught). `create_order` takes 201
  or 200 (a repeat of a `store_order_id`); the PDF answer must be a PDF.
  Requests are checked before sending (phone `+` and 1 to 15 digits, positive UAH
  amounts, 3 to 25 parts, field lengths of the spec).
- **openbanking**: mTLS via `reqwest::Identity` (QWAC PEM, given to
  `ClientBuilder::identity`); there is no `Client::new`: `build` needs a certificate or
  the user's own `reqwest::Client`. `Debug` shows the certificate's SHA-256
  fingerprint. Base URLs include `/ext` (the spec's servers), routes are the spec's
  paths. `X-Request-ID` is a fresh UUID v4 per call, set before the retry loop so
  repeats carry the same id; `Client::with_request_id` pins one (must be a UUID).
  The `PSU-*` headers are a typed `Psu` (address required where the spec requires it;
  `Client::with_psu_ip_address` adds it to account calls). Response headers
  (`ASPSP-SCA-Approach`, `Location`) are returned in the typed response structs, not
  through hooks. Once sent, create and delete calls are never repeated (the spec has no
  idempotency key); `GET`s and the desk's status `POST` are. Account calls give the
  consent id to the rate limiter as its key (`frequencyPerDay` is per consent).
  Statement pages follow `_links.next` by its `pageId`, each page with its own
  `X-Request-ID`; a cursor seen before (the starting one included) ends the stream,
  after that page's rows, with `Error::Decode` (a bank-side fault). `PSU-IP-Address`
  is IPv4 (`format: ipv4`; IPv4-mapped IPv6 is sent as IPv4, other IPv6 refused). The
  test-certificate desk is its own client, `CertificateDesk`, on its own host and
  without a certificate. The TLS backend of a client with a certificate: see "Clients".

## Failure behaviour

| What fails | What happens |
|---|---|
| Network / TLS | `Error::Transport`. Every method can retry a failed connection before sending. Timeouts and other failures before an answer require a request that is safe to repeat. |
| 429 | Retried with backoff if allowed; else `ApiError` with `retry_after`. |
| 403 with HTML | `is_edge_block()`, never retried. Check for an IP block or missing `User-Agent`. |
| 400 `VPN_BLOCKED` | `is_vpn_blocked()`, never retried. Try another network. |
| Response not JSON / new shape | `Error::Decode` with the truncated body; unknown enum values never fail. |
| Success body past the limit (8 MiB, or the request's `max_body`) | `Error::ResponseTooLarge`; reading stops and the rest is discarded (HTTP/1.1 closes the connection, HTTP/2 resets the stream), not retried. |
| Error body past 64 KiB | The first 64 KiB are kept, no message is parsed; classified by status as usual (a 5xx is still retried if allowed). |
| DELETE sent, then 502, 504 or no answer | No resend by default. The caller gets `Error::Api` or `Error::Transport` and checks the object. A crate may opt an endpoint into retries. |
| Bank key rotated | Key cache refreshes once, then verifies again; inside the 30 s throttle a webhook naming the new key gets 503 and is verified on redelivery. A webhook signed with the retired key gets 401 once a fetch shows the bank's current key (no grace period). |
| Forged webhook flood | Verification fails (401); key refresh throttled to one per 30 s, and forged requests naming unknown key ids inside the throttle get 503. |
| Key fetch fails | The old key stays (`warn` event); with no key yet, 503 and the bank redelivers. |
| Own deduper's store down | `Error::Deduper`; the receiver answers 503 and the bank redelivers. A failed confirm still answers 200 (the event was processed); a failed release leaves the claim until its lease runs out. |
| Two deliveries of one webhook at once | The first claims it; the second gets 503 (`InProgress`) while the first's lease holds, and the bank's next delivery is a duplicate (first succeeded) or processed (first failed). |
| Webhook handler dropped or process crashed mid-handler | Nothing is confirmed or released; the claim's lease (30 s) runs out and the bank's redelivery (60 s) is processed. |
| Webhook handler takes longer than its lease | A redelivery after the lease runs it again at the same time; the slow one's release (failure or panic) carries its own token and leaves the new claim alone. |
| Caller drops the future | Request cancelled; no background work left behind (a webhook claim expires with its lease). Relay deliveries already queued are sent by their target's task. |
| A relay target is down | Each event retried at +60 s and +600 s, then dropped for that target (`warn`, host only); at most 1024 waiting per target. |
| The app stops with relay deliveries queued | `Relay::shutdown(timeout)`: the receiver answers 503, the queue gets until the timeout, the rest is dropped and counted. Without it, they are lost with the process. |
| A relayed event comes back (handler failed, bank redelivers) | Processed again, not relayed again (the relay's record). |
| An old signed event replayed to a relaying receiver | Older than `max_event_age` (24 h): 200, not processed, not relayed. |
| A statement call fails mid-stream | The error is the stream's last item; the rows before it are correct, and a new stream can go on from the last row's time. |
| 500 or more rows in one second | `Error::PageOverflow` ends the stream (some rows of that second may be missing); no endless loop. |
| Process restarts | Memory dedup state lost (documented); persistent `Deduper` is the user's, and its unfinished claims run out with their leases. |

## Tests

- Unit and property tests in each crate (money, currency, UUID, backoff,
  signatures round-trip).
- Every endpoint: a `wiremock` test that checks method, path, query, headers, body JSON
  and decoding of the spec's example answer.
- Cross-language vectors: the Go SDK (available locally) produces signatures, key ids,
  HMACs and decoded examples; the Rust tests pin them.
- Webhook receivers: valid, forged, rotated key, duplicate, oversized, stale.
- Live tests behind `#[ignore]` and env vars (`MONO_TOKEN`; acquiring:
  `MONO_ACQUIRING_TEST_TOKEN`, a test token, with the client in `Mode::Test`, and
  `MONO_ACQUIRING_TOKEN` for `live_statement_and_qr_list` and `live_receipt`; the latter
  also needs the opt-in `MONO_ALLOW_REFUND=yes-refund-real-money` because it takes a real
  payment and refunds it, and the `acquiring_split_live` example needs
  `MONO_ALLOW_SPLIT=yes-switch-split-on-for-good`; Open Banking: `MONO_OB_CERT`, `MONO_OB_KEY`, `MONO_OB_PSU_IP`),
  run by hand; never in CI, never committed. The `acquiring_axum` example is run by hand too: it
  needs `MONOBANK_ACQUIRING_TEST_TOKEN` (it reads no other token), the address of a tunnel in
  `MONOBANK_PUBLIC_URL` and `MONOBANK_ACQUIRING_WEBHOOK_PATH_SECRET`.
- Benchmarks (`criterion`): `cargo bench -p monobank-personal` decodes a generated 500-row
  statement page, one row and a webhook event (`crates/monobank-personal/benches/decode.rs`).
  Run by hand, on a quiet machine, before and after a change to a model; never in CI, whose
  shared runners make the numbers meaningless. CI only compiles them (`clippy --all-targets`).
- Fuzz targets for webhook parsing/verification (later issue).

## Documentation

People and AI assistants learn the SDK from its docs (docs.rs, the source, this
repository), often without running anything. So the docs are part of the API, checked
like code.

Types that explain themselves:

- Newtypes for identifiers (`AccountId`, `InvoiceId`, `OrderId`, ...), made with
  core's `id_type!` (`#[no_debug]` for an id that is personal data, with a masking
  `Debug` written by hand), so a wrong id does not compile; enums instead of strings and `bool` flags; `Money` instead of bare
  `i64`; `jiff` types instead of integers for time.
- Required parameters are arguments or required builder fields: a request that the bank
  would reject for a missing field does not compile.
- Names follow the bank's concepts, in English (`Invoice`, `Hold`, `Statement`), and
  each item names its wire form.

What every public item's doc comment has:

- One summary line, then what it does in the bank's terms.
- For an API call: the HTTP method and path, a link to the official docs section, the
  rate limit if one is documented, and whether it is retried.
- `# Errors`: which `Error` variants, and which `ApiError` statuses/codes the spec
  lists, with what they mean.
- `#[doc(alias = "...")]` with the wire path and the bank's field or operation name
  (`"/api/merchant/invoice/create"`, `"invoiceId"`), so a search by what the bank's
  docs say finds the Rust item.
- Quirks found in practice (where the spec is wrong or silent), with where they come
  from ("observed", "community docs", "go-monobank-sdk").
- An example for each entry point (client constructors, the main call of each API,
  webhook receivers): a doc test that compiles (`no_run` where it needs the network).

Above the items:

- Each crate's root docs are a guide: what the API is for, how to get credentials, a
  complete first call, the typical flows (for acquiring: create, pay, webhook, refund),
  limits, and links to the items.
- The guides (webhooks, retries, rate limits, errors, money, testing) are on the
  documentation site (see "Site and Agent Skill"), not in the facade's rustdoc, so there is
  one place to keep right. The facade's root docs list the features and link to the site.
- `crates/monobank/examples/`: runnable programs, one per guide (see "Site and Agent
  Skill" below). They use the facade, as users do, and CI compiles them with everything
  else.
- `llms.txt`, `llms-full.txt` and `llms-small.txt`: generated by the documentation site
  from its English pages (see below), so they cannot drift from the guides. They link to
  docs.rs for the reference.

Checked in CI: `missing_docs` and `clippy::missing_errors_doc` are warnings and CI denies
warnings; `cargo doc` runs with `-D warnings` (broken intra-doc links fail); doc tests
run with the tests.

The facade's modules exist only with their features, so its docs must hold for every
build of it, not only for `--all-features`. An example that names `monobank::personal`
carries hidden `# #[cfg(feature = "personal")]` lines, which compile it to nothing without
the feature (not `ignore`, which shows readers a warning mark and checks nothing). The
crate docs name modules in code font, not as links: a link to a module that is not
compiled in fails `cargo doc`. The `facade-features` CI job (`scripts/facade-features.py`)
runs `cargo test --doc` and `cargo doc` with the defaults, with no features, with each
feature alone, with the defaults plus each feature, and with all features (the one set that
compiles the examples needing two optional features, such as `acquiring` and `axum`); it
reads the features from the manifest, so a new one is covered.

### Languages

The bank is Ukrainian, so the project's front doors are Ukrainian by default, with English
alongside (decided 2026-12-16):

- **Ukrainian first, English next to it:** the documentation site (Ukrainian at the root,
  English under `en/`), the root `README.md` (Ukrainian) and `README.en.md`, and the same
  pair in every `crates/*/README.md`, which crates.io shows. Each file starts with a language
  line (`🇺🇦 Українська · [🇬🇧 English](README.en.md)` and the reverse), as in
  go-monobank-sdk.
- **English only:** rustdoc (doc comments, so docs.rs), `llms.txt` and its siblings, the Agent
  Skill, `AGENTS.md`, `CONTRIBUTING.md`, `ARCHITECTURE.md` and the plans. docs.rs has
  one language, and Rust users and AI assistants expect English there; the assistants read
  the English files best.
- Code in the examples (identifiers and comments) stays English on every page.

## Site and Agent Skill

The guides live in a documentation site, `site/` (decisions and reasons: `plans/docs-site.md`).

| Path | What it is |
|---|---|
| `site/` | A Starlight (Astro) site with its own `package.json` and lock file; Node 22 (`site/.nvmrc`). Cargo does not see it. |
| `site/src/content/docs/` and `…/en/` | The pages: Ukrainian is the root locale (default, served at the site root), English is under `en/`, with the same file names. Interface strings are in `site/src/content/i18n/{en,uk}.json`. |
| `site/theme/` | The theme: CSS custom properties (one accent variable), `locales.mjs` (the two languages, shared by both sites), `sites.mjs` (the two sites: addresses, repositories, which one is a rewrite of which; the Go copy changes only `current`), the Rust \| Go header switch, the language link, the theme button (`ThemeToggle.astro`, in place of Starlight's theme menu), and `route-data.ts` (head tags that depend on the language and on `sites.mjs`: `og:locale`, the link-preview picture, JSON-LD). It copies into the Go SDK's site as it is. |
| `site/scripts/endpoints.mjs` | Scans Rust method aliases and rustdoc before a site build, writes `site/src/data/endpoints-rust.json` (and a copy in `site/public/`, served at `/rust/endpoints-rust.json`) and joins the Go snapshot for the bilingual endpoint map and the English text files. Matches on API, HTTP method and path. Missing peers produce CI warnings. |
| `site/scripts/build-llms.mjs` | Writes `llms.txt`, `llms-full.txt` and `llms-small.txt` from the English pages (before every build, into `site/public/`). |
| `site/scripts/check-translations.mjs` | Lists pages where one language was changed in git after the other, and pages that exist in one language only. A warning, not a failure. |
| `crates/monobank/examples/` | The code of the guides. A page never holds typed-in code: it names a region, `<Example example="monobank/rates#convert" />`, and the build copies the lines between `// region: convert` and `// endregion` (nested regions allowed, markers stripped). A missing example or region fails the build. |
| `skills/monobank/` | The Agent Skill (`SKILL.md` and `references/`): which module for which task, the rules that are easy to get wrong, and short examples taken from the same regions. |
| `scripts/check-skill.mjs` | Fails when the skill names a type or method that is not in `crates/*/src`, or when a code block in it differs from the example it says it came from (`--fix` rewrites it). A grep, not a compiler: it catches invented names; the compiled examples catch misplaced ones. |

The endpoint map groups helpers with the call they wrap. Keep the full wire path as
the first path alias, and put the method, path and official link first in the call's
rustdoc. Check the generated docs.rs URLs against `target/doc` when adding a client
type. Until the crates are on docs.rs, `rustLink` in `site/lib/endpoints.mjs` links
to the source. At the first release change it to use `entry.docs` for published calls
and update both endpoint pages.

`site/src/data/endpoints-go.json` is a vendored snapshot of
[go-monobank-sdk v2.3.0](https://github.com/OlexiyOdarchuk/go-monobank-sdk/tree/v2.3.0)
(commit `7470f05e8a213c975ed92d89b45d3520153ff42d`). That release has no generated
map. To refresh it, compare the exported client methods and request builders of each
package with the new tag. Keep `api`, `method`, `path` (template without query),
`package` and `item` (the pkg.go.dev anchor). Include Go-only routes. Update
`goVersion` in `site/lib/endpoints.mjs`. Once Go publishes its own JSON,
use that snapshot instead. Run `npm run build` in `site/` and check the warnings and
pkg.go.dev anchors against the new tag.

Why the examples are in `crates/monobank/examples/`: they use the same crate as users,
`cargo clippy --all-targets` and `cargo test` compile them with no CI change, and the
facade's `[[example]]` entries with `required-features` skip an example whose feature is
off. Live examples read `MONO_TOKEN` from the environment and print no personal data, with one
exception: `statement_csv` writes the descriptions of a statement to stdout, because an export
is for that. Nothing else leaves it: no token, no account id, no description in stderr or in
an error message.

One exception: the Laravel for Rust guide shows `crates/monobank-laravel/examples/guide.rs`
(`<Example example="monobank-laravel/guide#app" />`), because its code needs the `laravel`
crate, which the facade does not depend on. It is compiled the same way and never run (it
would start a web server). The guide names the tested `laravel-rust` version (0.5.0), as
the by-hand handlers in the receivers' docs do; a new minor of `laravel-rust` is a re-check
of all of them (`scripts/laravel-watch.py`, below).

`.github/workflows/site.yml` builds the site and runs the checks on pull requests that
touch the site, the examples, the skill or the code (the site build checks every internal
link). Deployment to GitHub Pages is in the same file but runs only when the repository
variable `DEPLOY_SITE` is `true` (and Pages' source is "GitHub Actions"): off until 0.1.0.

Address (decided 2026-12-16): one host for both SDKs, `https://monobank.ishawyha.dev`, with
this site under `/rust/` and the Go site under `/go/`. A Cloudflare Worker on the host serves
a shared hub page and `robots.txt` at `/` and proxies each path to the GitHub Pages build of
its repository. The pages reference `/rust/...`, so the GitHub Pages address alone does not
work, by design. Every address the site writes comes from `site/theme/sites.mjs`; the links
inside the pages are written with the base (`/rust/...`) because the link validator wants
absolute paths. The Worker is described under "Address and edge" below.

npm packages (all build-time; the published site ships no JavaScript of its own beyond
Starlight's):

| Package | Why |
|---|---|
| `astro`, `@astrojs/starlight` | The site generator and the documentation theme: sidebar, search (Pagefind, in the browser), i18n, dark mode, code blocks. |
| `starlight-links-validator` | Fails the build on a broken internal link or anchor. |

The pictures are the SVGs of `assets/brand/` (credits in `assets/brand/CREDITS.md`, shown
on the About page); `site/scripts/prepare.mjs` copies them on every build, so the site
holds no second copy. The pages use the `*-bare-light.svg` and `*-bare-dark.svg` variants,
with no plate behind the characters: a black card on the light theme, a white one on the
dark theme (the header logo through Starlight's `logo: { light, dark }`, the home page
through the hero's `image: { light, dark }`, other pages through
`site/src/components/Picture.astro`). The favicon is written by the same script from
`<sdk>-courier-bare.svg`: cut to a square around the character so it reads at 16 px, with
a `prefers-color-scheme: dark` rule that makes the card white. The link-preview pictures (1200x630) are rendered from the same SVGs
with headless Chrome by `npm run make-og` and committed, because chats and social networks do
not read SVG: `site/public/og-rust.png` and `og-go.png` (the courier with its signal and
motion lines, the name, one line; the site picks `og-<sites.current>.png`) and
`og-pair-uk.png` and `og-pair-en.png` for the "Rust and Go" page (`ogImage: pair` in its front
matter), the same on both sites.

Type (maintainer, 2026-12-17): Geologica for headings, text and interface, Roboto Mono for
code. Geologica is the family monobank.ua sets its own pages in, so the SDK's pages feel
familiar to people who know the bank. They do not pass as the bank's site: the palette, the
couriers and the "unofficial" line in the footer say whose they are. Geologica has full
Cyrillic (`ґ є і ї` and both apostrophes), and Roboto Mono has Cyrillic, a slashed zero
and a clear 1, l and I, which matters for ids, order codes and tokens. Geologica is wide and
heavy in running text, so the hub sets text and headings in 400 and small labels and links in
500; nothing is 600. Both are SIL OFL 1.1 without a Reserved Font Name and self-hosted from
`assets/fonts/` (sources, versions, hashes and how the files were cut in its README); the
Worker serves their licence texts next to them at `/fonts/`. No page loads a font from
another host. Only the hub uses them today; the two docs sites are still to take the same
files at build time.

`llms.txt` and its siblings are English whatever the default language is, so they are built
by `site/scripts/build-llms.mjs` from the English page sources, not by the
`starlight-llms-txt` plugin, which takes the default language's pages. The script understands
a small subset of MDX and fails on anything else (see its header), and the text says that the
pages are not the bank's documentation.

### Address and edge

The documentation lives at one host, `https://monobank.ishawyha.dev` (decided
2026-12-16): the Rust site under `/rust/`, the Go site (go-monobank-sdk) under `/go/`, and
a small shared hub page at `/` (Ukrainian) and `/en/` (English).

- Each site is built with base `/rust/` or `/go/` and published to its repository's GitHub
  Pages (`olexiyodarchuk.github.io/monobank-rs/`, `…/go-monobank-sdk/`). Opened there
  directly, its links point at the host above.
- A Cloudflare Worker, `monobank-docs` (`edge/`, plain JavaScript, no dependencies), owns
  the host through a Workers custom domain. It proxies `/rust/*` and `/go/*` to GitHub
  Pages (GET and HEAD only; no cookies or `Authorization` upstream; redirects rewritten so
  a visitor never lands on github.io; the sites' own 404 pages pass through), serves the hub
  from Workers static assets, and writes `/robots.txt` and `/llms.txt`, which only the root
  of a host can serve. Every response carries HSTS, `nosniff`, `Referrer-Policy`,
  `Permissions-Policy`, `X-Frame-Options: DENY` and a CSP that Starlight and Pagefind work
  under. Caching: `/_astro/` a year, pages five minutes, the hub's `/fonts/` a week, the rest
  as GitHub Pages says;
  upstream requests carry no query, `Range` or conditional headers, so the edge caches whole
  responses only and a random query cannot bypass it.
- The hub has a theme button like the docs': one round button in the header that shows
  a sun on the light theme and a moon on the dark one, and a click switches to the other
  theme (maintainer, 2026-12-17; there is no menu and no "Auto" entry). `edge/hub/theme.js`, a
  blocking script of the page's own origin, applies the theme before the first paint, so
  the CSP stays as it is. The choice is kept in `localStorage` under Starlight's key
  `starlight-theme` (`light` or `dark`; an empty string or nothing means follow the system,
  and the page follows the system as it changes until a click) and `data-theme` on
  `<html>` holds the resolved theme, so a choice made on the hub also applies under `/rust/`
  and the other way round. The docs' `site/theme/ThemeToggle.astro` replaces Starlight's
  `ThemeSelect` with the same button and the same rules. Without script the page follows the
  system theme and offers no button; with it, the button keeps its place in the header but
  is shown only once `hub.js` has wired it. The favicons tell the three places apart
  (maintainer, 2026-12-17): the hub shows the passing picture
  (Ferris, the card, the gopher; `assets/brand/passing-air-favicon.svg`, the black card in
  every browser theme), the Rust site Ferris, the Go site the gopher.
- The switch `GO_SITE_LIVE` (a variable in `edge/wrangler.toml`, `"false"` until the Go
  site is published) decides whether `/go/` is proxied or redirects to the Go repository's
  README, and whether robots.txt and llms.txt name the Go site.
- `mono.ishawyha.dev` (maintainer, 2026-12-17) is a second custom domain of the same
  Worker: every request there, whatever the method, gets a 301 to the same path and query on
  `monobank.ishawyha.dev`, so nothing is served twice.
- The maintainer deploys the Worker by hand from `edge/` with wrangler. CI runs only its
  tests (`.github/workflows/edge.yml`); no Cloudflare token or other secret is in either
  repository. Deploy, the Go switch and rollback: `edge/README.md`.

### Search and link previews

- Every page has its own title and description (120 to 160 characters, written for what a
  person searches: the API and the task), one `h1`, and headings that say what the section
  covers. The sidebar keeps the short names (`sidebar.label`).
- Starlight writes the canonical URL, the `hreflang` alternates for `uk` and `en` with
  `x-default` (the Ukrainian root), `og:title`, `og:description`, `og:site_name` and the
  sitemap link from `site`, `locales` and the front matter; `sitemap-index.xml` is built in
  `dist/`. `site/theme/route-data.ts` adds `og:locale` as `uk_UA`/`en_US` with the other as
  `og:locale:alternate`; `og:image`, `twitter:image` and their alt texts (the site's picture,
  or the pair picture on a page with `ogImage: pair`; the alt texts are strings of the i18n
  files). Each documentation page has one JSON-LD block with a `TechArticle` from
  its title, description, language and site. On both home pages the same graph includes
  `SoftwareSourceCode` with `relatedLink` to the other SDK's home page. The two SDKs are
  equals (maintainer, 2026-12-17). The site build checks the rendered JSON-LD.
  `<title>` is "page | monobank-rs", without the site's name when the page title
  already holds it or when it would make the title longer than 60 characters.
- The Worker serves `/sitemap.xml` with both hub pages and their language alternates.
  `/robots.txt` lists that sitemap, `/rust/sitemap-index.xml` and, once `GO_SITE_LIVE`
  is on, `/go/sitemap-index.xml` separately. Google rejects nested sitemap indexes.
  The sitemaps can also be submitted by hand in Google Search Console.
  To prove ownership there, set
  the repository variable `GOOGLE_SITE_VERIFICATION` to the token Search Console gives;
  `site.yml` passes it into the build and the pages then carry
  `<meta name="google-site-verification">`. Unset or empty, nothing is written.

## Tooling

- Editors: `.editorconfig` (UTF-8, LF, a final newline, no trailing spaces; 4 spaces for Rust,
  Python and TOML, 2 elsewhere), as `rustfmt` and the files already have it. Markdown, SVG and
  the vendored font licences keep their trailing spaces.
- Rust edition 2024; MSRV the lowest the dependencies allow, checked in CI.
- Coverage: `.github/workflows/coverage.yml` runs the workspace tests under `cargo llvm-cov` and
  writes the coverage per crate, and the files with the most uncovered lines, to the job summary
  (`scripts/coverage-summary.py`). No secret or outside service; not a required check, no minimum
  yet. Doc examples are not counted.
- Lints for every crate (workspace `[lints]`): `unwrap_used`, `expect_used`,
  `clone_on_ref_ptr` warn; `unsafe_code` forbid; `missing_docs` warn on public items. CI
  runs clippy with `-D warnings`.
- Spelling: `typos` (`_typos.toml`, `.github/workflows/typos.yml`) checks code, docs and the site
  on every pull request. A misspelling is fixed; an exception is only for a real word the
  dictionary lacks (a name from the bank's API or a standard) and carries a comment.
- CI: fmt, clippy (all features and no default features), tests (Linux, macOS, Windows),
  `cargo doc` with `-D warnings`, the facade's doc tests and docs under each feature set,
  MSRV, `cargo deny` (licences, advisories), weekly spec drift job. `scripts/spec-drift.py`
  downloads the specs into `specs/` (git-ignored, for reading while working) and compares
  their hashes with `specs/checksums.json` (committed).
  The acquiring pages of the portal, which are rendered from an unpublished
  spec, are pinned one by one as `acquiring-portal/<page>`: their text (not the markup
  around it) is saved in `specs/acquiring-portal/`, and a page that appears or disappears
  in the portal's navigation counts as a change. The pages for AI tools (`dev/ai-tools`) are
  not API documentation and are left out.
  A weekly `laravel-rust` watch job
  (`scripts/laravel-watch.py`, `.github/workflows/laravel-watch.yml`) asks crates.io for a
  stable version in a newer line than the one `monobank-laravel` depends on (a 0.N minor
  while `laravel-rust` is 0.x, a major from 1.0) and opens one issue per line, titled
  "laravel-rust 0.N is out: check monobank-laravel", that links the new version's
  `docs/upgrade.md`. An issue of that title, open or closed, stops a second one. A pull
  request or a manual run only reports, unless the manual run has `open_issue` set
  (`--open-issue` is what opens). The workflow's `check` job (`contents: read`) runs the
  script's tests (`scripts/test_laravel_watch.py`) and a dry run on every trigger; the
  `open` job (`issues: write`) runs only on the schedule or such a manual run.
- Licence: MIT OR Apache-2.0; LICENSE-MIT keeps the Go SDK's copyright lines.
- Workflow security: `zizmor` (`.github/workflows/actions-audit.yml`) audits the workflows and
  `dependabot.yml` when they change and weekly, and fails on a finding. Every action is pinned
  to a commit that is on a branch or tag of its repository, with the version in a comment; every
  checkout sets `persist-credentials: false`.

### Release checks

The SDK crates pin internal dependencies to exact versions. The corporate client uses
the personal crate's hidden statement pager, which may change in a minor release.
Laravel keeps its own version and uses only the facade's public API, so it has an
ordinary caret requirement on the facade's release line (`1.0` once that is released),
and a later SDK minor reaches its users without a new Laravel release. A release
collects one fragment per pull request. [RELEASING.md](RELEASING.md) covers manual first publication and
the protected `release` environment for GitHub OIDC on later tags.

The CI job `required` checks the results of every other job in `ci.yml`. Those include
a workspace publish dry run, `cargo hack` for isolated facade features, a native TLS
dependency check, and a stable docs.rs-style build. A weekly workflow updates the
lockfile in a disposable checkout, runs tests and opens an issue on failure.

`scripts/endpoints.py` compares the paths of the six specs and the acquiring portal
slugs with path aliases per API crate. A spec is checked only while the downloaded copy
matches its pin in `specs/checksums.json`, and the portal slugs come from the pinned page
names. A changed or unreachable spec gives a warning, not a failure: drift belongs to the
spec drift workflow. A path the SDK leaves out on purpose is listed in `EXCLUDED` with
the reason. The two public paths also in the corporate spec are checked in personal.
This covers paths, not verbs or query parameters. PyYAML
(`python3 -m pip install PyYAML==6.0.3`, CI and local tooling only) reads the
corp-api spec with `safe_load`. Run `python3 scripts/test_release.py` and
`python3 scripts/endpoints.py` after downloading the specs.

## How the work is done

Issues first (template: What and why / Design / Acceptance criteria / Where to look /
Dependencies), then one branch and pull request per issue, one independent review per
branch, merge when every CI job is green. See `plans/roadmap.md` for the issue list.
