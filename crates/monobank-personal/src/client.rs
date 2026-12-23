//! The client of the personal API with a token: client info, webhook, statements, payments.

use std::time::Duration;

use futures_util::Stream;
use jiff::Timestamp;
use monobank_core::{
    ApiRequest, Error, InvalidRequest, Result, Secret, TokenAuth, Transport, TransportBuilder,
    ensure_secure_url,
};
use serde::Serialize;
use url::Url;

use crate::client_info::{AccountId, ClientInfo};
use crate::pages::{self, ROUTE, check_window};
use crate::payment::{CreatedPayment, PaymentId, PaymentRequest, PaymentStatus};
use crate::public::API_BASE_URL;
use crate::statement::StatementItem;
use crate::webhook::relay::Filter;

/// How long [`Client::statement_stream`] waits between its own calls by default: the
/// bank allows one statement call per 60 s.
pub const DEFAULT_STATEMENT_PACING: Duration = Duration::from_secs(60);

/// A client of the personal API, for the person whose token it holds: their accounts,
/// jars, statements, payments and webhook.
///
/// Get a token at <https://api.monobank.ua/>. `new` never fails and does no I/O;
/// `builder` changes the defaults (see [`ClientBuilder`]). Cheap to clone: clones share
/// the connection pool and the rate limiter. `Debug` does not show the token.
///
/// The bank allows each of [`client_info`](Self::client_info) and
/// [`statement`](Self::statement) once per 60 s and answers more with HTTP 429. Keep
/// the [`ClientInfo`] instead of asking again, and give the client a
/// [rate limiter](ClientBuilder::rate_limiter) so it waits instead of failing.
///
/// ```no_run
/// use monobank_personal::{AccountId, Client, Currency};
///
/// # async fn run() -> monobank_personal::Result<()> {
/// let client = Client::new(std::env::var("MONO_TOKEN").unwrap_or_default());
/// let info = client.client_info().await?;
/// for account in info.accounts_by_currency(Currency::UAH) {
///     println!("{:?}: {}", account.account_type, account.balance());
/// }
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct Client {
    transport: Transport,
    auth: TokenAuth,
    statement_pacing: Duration,
}

impl Client {
    /// A client with the defaults: `https://api.monobank.ua`, the SDK's own HTTP client
    /// (built on the first call), [`RetryPolicy::default`](crate::RetryPolicy::default),
    /// no rate limiter, [`DEFAULT_STATEMENT_PACING`].
    ///
    /// An empty token, or one an HTTP header cannot carry, is reported by the first
    /// call as [`Error::InvalidRequest`].
    #[must_use]
    pub fn new(token: impl Into<Secret>) -> Self {
        Self {
            transport: Transport::new(API_BASE_URL),
            auth: TokenAuth::new(token.into()),
            statement_pacing: DEFAULT_STATEMENT_PACING,
        }
    }

    /// A builder to change the defaults: timeouts, a proxy, a test server, retries,
    /// a rate limiter, the pacing of statement streams.
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// use monobank_personal::{Client, IntervalLimiter};
    ///
    /// # fn run() -> monobank_personal::Result<()> {
    /// let client = Client::builder("token")
    ///     // One statement call per minute per account; the calls without a key
    ///     // (client info, webhook) share one more minute.
    ///     .rate_limiter(IntervalLimiter::per_key(Duration::from_secs(60)))
    ///     .build()?;
    /// # let _ = client;
    /// # Ok(())
    /// # }
    /// ```
    pub fn builder(token: impl Into<Secret>) -> ClientBuilder {
        ClientBuilder {
            transport: Transport::builder(API_BASE_URL),
            token: token.into(),
            statement_pacing: DEFAULT_STATEMENT_PACING,
        }
    }

    /// The transport, for the webhook relay's check of other tokens: its base URL and HTTP
    /// client, never this client's token.
    pub(crate) fn transport(&self) -> &Transport {
        &self.transport
    }

    /// The client: name, accounts, jars, the webhook URL, and the clients who gave
    /// them access as an accountant.
    ///
    /// `GET /personal/client-info`.
    /// [Official docs](https://api.monobank.ua/docs/index.html#tag/Kliyentski-personalni-dani/paths/~1personal~1client-info/get).
    ///
    /// The bank allows one call per 60 s (the spec): keep the answer. Retried after a
    /// temporary failure (it only reads). No limiter key: with
    /// [`IntervalLimiter::per_key`](crate::IntervalLimiter::per_key) it shares one
    /// interval with the other calls that have none.
    ///
    /// A persistent HTTP 500 with `ibus.DealsDepo 500` can affect just one client.
    /// Bank staff confirmed a bank-side incident in October 2026. Contact the bank
    /// if it persists after retries. Webhooks may still arrive.
    /// For HTTP 400 `VPN_BLOCKED`, see [`ApiError::is_vpn_blocked`](crate::ApiError::is_vpn_blocked).
    ///
    /// # Errors
    ///
    /// - [`Error::Api`]: HTTP 401 or 403 for a wrong or revoked token or denied access
    ///   ([`is_unauthorized`](crate::ApiError::is_unauthorized),
    ///   [`is_forbidden`](crate::ApiError::is_forbidden)); HTTP 429 when called more
    ///   than once in 60 s ([`is_rate_limited`](crate::ApiError::is_rate_limited)). The
    ///   spec lists no error responses.
    /// - [`Error::InvalidRequest`]: the token is empty or has characters a header
    ///   cannot carry.
    /// - [`Error::Transport`]: no answer (network, TLS, timeout).
    /// - [`Error::Decode`]: the answer has another shape.
    /// - [`Error::ResponseTooLarge`]: the answer is past the size limit the SDK reads (a
    ///   proxy or a wrong base URL, not the bank).
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use monobank_personal::{AccountId, Client};
    ///
    /// # async fn run() -> monobank_personal::Result<()> {
    /// let info = Client::new("token").client_info().await?;
    /// if let Some(card) = info.account_by_iban("UA733220010000026201234567890") {
    ///     println!("{}", card.balance());
    /// }
    /// # Ok(())
    /// # }
    /// ```
    #[doc(alias = "/personal/client-info")]
    #[doc(alias = "client-info")]
    pub async fn client_info(&self) -> Result<ClientInfo> {
        let request = ApiRequest::get("/personal/client-info");
        Ok(self.transport.execute(request, &self.auth).await?.body)
    }

    /// Creates a payment and sends a push for confirmation in the app.
    ///
    /// `POST /personal/payment/create`.
    /// [Official docs](https://api.monobank.ua/docs/index.html#tag/Platezhi-kliyenta/paths/~1personal~1payment~1create/post).
    ///
    /// Enable payments for the token at <https://api.monobank.ua/>. The bank chooses
    /// the source card. Confirmation expires after three minutes. The spec lists
    /// HTTP 429 without a rate. No limiter key.
    ///
    /// The call is never repeated automatically. After a timeout, a 5xx or an answer
    /// that cannot be decoded, the payment may exist. Repeating it with the same
    /// `externalId` is safe, because the bank checks that id for 24 hours; the second
    /// answer may then be a 400 for the duplicate, so confirm the outcome through
    /// [`Self::payment_status`].
    ///
    /// Without [`callback_url`](PaymentRequest::callback_url) the bank sends the final
    /// status to the token's webhook, where [`webhook::Receiver`](crate::webhook::Receiver)
    /// hands it over as [`WebhookEvent::Unparsed`](crate::webhook::WebhookEvent::Unparsed)
    /// (or answers 401 if it comes unsigned). How the bank signs these callbacks is
    /// unknown until a live check, so give a callback URL of its own.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidRequest`] for an invalid token header, amount below 1 UAH,
    /// other currency, invalid field lengths or malformed callback URL. The callback
    /// follows [`Self::set_webhook`] URL rules ([`Error::InsecureUrl`] for remote HTTP).
    /// [`Error::Api`] covers invalid fields, a duplicate external id within 24 hours,
    /// exceeded limits, another payment awaiting confirmation or push delivery
    /// failure (400), disabled payments or unknown client (403), unsupported method
    /// (405), throttling (429) or an internal or confirmation service error (500).
    /// After a 500, [`Error::Transport`], [`Error::Decode`] or [`Error::ResponseTooLarge`],
    /// the payment may exist: see above.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use monobank_personal::{Client, Currency, Money, Secret};
    /// use monobank_personal::payment::{ExternalId, Payee, PaymentRequest};
    ///
    /// # async fn run(client: &Client, phone: Secret) -> monobank_personal::Result<()> {
    /// let request = PaymentRequest::new(
    ///     ExternalId::new("order-2026-000123"),
    ///     Payee::Phone { phone },
    ///     Money::new(15_000, Currency::UAH),
    ///     "Оплата за послуги",
    /// ).callback_url("https://example.com/payment-callback");
    /// let payment = client.create_payment(&request).await?;
    /// # Ok(())
    /// # }
    /// ```
    #[doc(alias = "/personal/payment/create")]
    pub async fn create_payment(&self, payment: &PaymentRequest) -> Result<CreatedPayment> {
        let request = create_payment_request(payment)?;
        Ok(self.transport.execute(request, &self.auth).await?.body)
    }

    /// Reads a payment of the token owner, including debits from individual cards.
    ///
    /// `POST /personal/payment/status`.
    /// [Official docs](https://api.monobank.ua/docs/index.html#tag/Platezhi-kliyenta/paths/~1personal~1payment~1status/post).
    /// No automatic replay once sent. No limiter key or documented rate.
    ///
    /// # Errors
    ///
    /// [`Error::Api`] for an invalid request or an unknown or another client's id
    /// (400), disabled payments or unknown client (403), unsupported method (405),
    /// throttling (429) or an internal error (500).
    /// [`Error::InvalidRequest`] for an invalid token header.
    /// [`Error::Transport`], [`Error::Decode`] or [`Error::ResponseTooLarge`] if the
    /// reply is unavailable, malformed or over the limit.
    ///
    /// ```no_run
    /// # async fn run(client: &monobank_personal::Client, id: &monobank_personal::payment::PaymentId) -> monobank_personal::Result<()> {
    /// let payment = client.payment_status(id).await?;
    /// # Ok(())
    /// # }
    /// ```
    #[doc(alias = "/personal/payment/status")]
    pub async fn payment_status(&self, id: &PaymentId) -> Result<PaymentStatus> {
        self.payment_by_id("/personal/payment/status", id).await
    }

    /// Cancels a payment awaiting confirmation. The push remains in the app but
    /// confirmation after cancellation has no effect.
    ///
    /// `POST /personal/payment/cancel`.
    /// [Official docs](https://api.monobank.ua/docs/index.html#tag/Platezhi-kliyenta/paths/~1personal~1payment~1cancel/post).
    /// No automatic replay once sent. No limiter key or documented rate.
    ///
    /// # Errors
    ///
    /// [`Error::Api`] if the payment is unknown or no longer awaiting confirmation
    /// (400), payments are disabled or the client is unknown (403), the method is
    /// unsupported (405), or the bank reports throttling (429) or an internal error (500).
    /// [`Error::InvalidRequest`] for an invalid token header. After [`Error::Transport`],
    /// [`Error::Decode`] or [`Error::ResponseTooLarge`], check [`Self::payment_status`].
    ///
    /// ```no_run
    /// # async fn run(client: &monobank_personal::Client, id: &monobank_personal::payment::PaymentId) -> monobank_personal::Result<()> {
    /// let cancelled = client.cancel_payment(id).await?;
    /// # Ok(())
    /// # }
    /// ```
    #[doc(alias = "/personal/payment/cancel")]
    pub async fn cancel_payment(&self, id: &PaymentId) -> Result<PaymentStatus> {
        self.payment_by_id("/personal/payment/cancel", id).await
    }

    async fn payment_by_id(&self, route: &'static str, id: &PaymentId) -> Result<PaymentStatus> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Body<'a> {
            payment_id: &'a PaymentId,
        }

        let request = ApiRequest::post(route).json(&Body { payment_id: id })?;
        Ok(self.transport.execute(request, &self.auth).await?.body)
    }

    /// Sets the URL where the bank sends an event for every new transaction of the
    /// client's accounts and jars.
    ///
    /// `POST /personal/webhook` with `{"webHookUrl": url}`.
    /// [Official docs](https://api.monobank.ua/docs/index.html#tag/Kliyentski-personalni-dani/paths/~1personal~1webhook/post).
    ///
    /// The spec requires a validation `GET` to `url` that answers HTTP 200.
    /// Developers have reported HTTP 200 from registration even when the bank
    /// neither checked nor saved the URL. After success, compare
    /// [`ClientInfo::web_hook_url`] from [`client_info`](Self::client_info) with
    /// the URL you sent, respecting the one-call-per-minute limit.
    ///
    /// Then each event is a `POST` that must be answered with 200 within 5 s; the bank
    /// tries again after 60 and 600 s, and after the third failure turns the webhook
    /// off: call this again to turn it back on. Events of a managed client's accounts
    /// are not sent. Not retried.
    ///
    /// `url` must be `https`: every transaction of the client travels to it. It is
    /// checked like a base URL: absolute, with a host, no user name or password, no
    /// fragment, and plain `http` only to this machine (for local tests). A query is
    /// allowed. The SDK sends it as you wrote it. Serve the webhook at a path with a
    /// secret segment, such as `/webhooks/monobank/personal/<secret>` (see
    /// [`webhook`](crate::webhook#the-url)); to change the secret, call this again with
    /// the new URL. The bank documents an empty `webHookUrl` for removal. This
    /// method only sets URLs and rejects an empty string.
    ///
    /// # Errors
    ///
    /// - [`Error::Api`]: the bank refused, for example because `url` did not answer
    ///   its `GET` with 200, 401 or 403 for denied access, 429 when called too often.
    /// - [`Error::InvalidRequest`]: `url` is not an absolute `https` URL as above
    ///   (nothing is sent); the token is empty or not a valid header.
    /// - [`Error::InsecureUrl`]: `url` is plain `http` to another machine (nothing is
    ///   sent).
    /// - [`Error::Transport`]: no answer. The webhook may or may not be set: read
    ///   [`ClientInfo::web_hook_url`] to know.
    /// - [`Error::ResponseTooLarge`]: the answer is past the size limit the SDK reads (a
    ///   proxy or a wrong base URL, not the bank). The request was sent: the webhook
    ///   may be set.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run() -> monobank_personal::Result<()> {
    /// let client = monobank_personal::Client::new("token");
    /// // The secret segment from config: `MONOBANK_PERSONAL_WEBHOOK_PATH_SECRET`.
    /// # let secret = "kV2x9Qm4Tz7Lp0Rs8Wn3Yb6Hc1Jd5Fg-";
    /// let url = format!("https://example.com/webhooks/monobank/personal/{secret}");
    /// client.set_webhook(&url).await?;
    /// # Ok(())
    /// # }
    /// ```
    #[doc(alias = "/personal/webhook")]
    #[doc(alias = "webHookUrl")]
    pub async fn set_webhook(&self, url: &str) -> Result<()> {
        self.set_webhook_filtered(url, None).await
    }

    /// `set_webhook` with the relay protocol's optional `filter` field, for registering
    /// with a relay (`webhook::Receiver::register_filtered`).
    pub(crate) async fn set_webhook_filtered(
        &self,
        url: &str,
        filter: Option<&Filter>,
    ) -> Result<()> {
        check_webhook_url(url)?;
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Body<'a> {
            web_hook_url: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            filter: Option<&'a Filter>,
        }
        let body = Body {
            web_hook_url: url,
            filter,
        };
        let request = ApiRequest::post("/personal/webhook").json(&body)?;
        self.transport.execute_bytes(request, &self.auth).await?;
        Ok(())
    }

    /// The transactions of an account or jar from `from` to `to`, at most 31 days and
    /// 1 hour (2 682 000 s), as one call returns them. For longer periods, or more than
    /// 500 rows, use [`statement_stream`](Self::statement_stream).
    ///
    /// `GET /personal/statement/{account}/{from}/{to}`.
    /// [Official docs](https://api.monobank.ua/docs/index.html#tag/Kliyentski-personalni-dani/paths/~1personal~1statement~1{account}~1{from}~1{to}/get).
    ///
    /// - `account`: an [`AccountId`] or a jar's id (`AccountId::from(jar_id)`), or
    ///   [`AccountId::default_account`] (`"0"`).
    /// - `from`, `to`: both included, in whole seconds (a fraction is dropped).
    ///   `to = None` leaves `{to}` out, which the bank reads as now. The SDK checks
    ///   the period against the local clock. If the clocks differ, the SDK or the
    ///   bank may reject a period close to the limit that the other would accept.
    ///
    /// The spec limits an answer to 500 rows. In practice the bank returns the
    /// newest first and leaves older ones out. The bank allows one call
    /// per 60 s (the spec), and the limit counts per account: on 2026-12-16 four calls
    /// for four accounts within a second all succeeded (one observation, not a
    /// guarantee; the spec does not say). The account id is the limiter key, so
    /// [`IntervalLimiter::per_key`](crate::IntervalLimiter::per_key) of 60 s gives each
    /// account its own interval. Retried after a temporary failure (it only reads).
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidRequest`]: `to` is not after `from`, or more than 2 682 000 s
    ///   after it (nothing is sent); the token is empty or not a valid header.
    /// - [`Error::Api`]: 400 for an unknown account, a period the bank refuses or
    ///   [`VPN_BLOCKED`](crate::ApiError::is_vpn_blocked), 401 or 403 for denied access,
    ///   429 when called more than once in 60 s.
    /// - [`Error::Transport`]: no answer.
    /// - [`Error::Decode`]: the answer has another shape.
    /// - [`Error::ResponseTooLarge`]: the answer is past the size limit the SDK reads (a
    ///   proxy or a wrong base URL, not the bank).
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use jiff::{SignedDuration, Timestamp};
    /// use monobank_personal::{AccountId, Client};
    ///
    /// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
    /// let client = Client::new("token");
    /// let week_ago = Timestamp::now() - SignedDuration::from_hours(7 * 24);
    /// let rows = client
    ///     .statement(&AccountId::default_account(), week_ago, None)
    ///     .await?;
    /// for row in &rows {
    ///     println!("{} {}", row.time, row.operation_amount());
    /// }
    /// # Ok(())
    /// # }
    /// ```
    #[doc(alias = "/personal/statement/{account}/{from}/{to}")]
    pub async fn statement(
        &self,
        account: &AccountId,
        from: Timestamp,
        to: Option<Timestamp>,
    ) -> Result<Vec<StatementItem>> {
        let from = from.as_second();
        check_window(
            from,
            to.map(Timestamp::as_second),
            Timestamp::now().as_second(),
        )?;
        let Some(to) = to else {
            let request = ApiRequest::get("/personal/statement/{account}/{from}")
                .param("account", account.as_str())
                .param("from", from.to_string())
                .limiter_key(account.as_str());
            return Ok(self.transport.execute(request, &self.auth).await?.body);
        };
        self.statement_window(account, from, to.as_second()).await
    }

    /// One call for `[from, to]` in Unix seconds, `from < to`, within the bank's limit.
    async fn statement_window(
        &self,
        account: &AccountId,
        from: i64,
        to: i64,
    ) -> Result<Vec<StatementItem>> {
        let request = ApiRequest::get(ROUTE)
            .param("account", account.as_str())
            .param("from", from.to_string())
            .param("to", to.to_string())
            .limiter_key(account.as_str());
        Ok(self.transport.execute(request, &self.auth).await?.body)
    }

    /// Every transaction of an account or jar from `from` to `to`, over any period, one
    /// at a time, newest first.
    ///
    /// Calls `GET /personal/statement/{account}/{from}/{to}` (see
    /// [`statement`](Self::statement)) as often as needed:
    ///
    /// - The period is cut into windows of at most 31 days, the newest first.
    /// - When more rows match than an answer holds (500), the bank keeps the newest
    ///   and leaves older ones out (observed). Following the spec, the stream asks
    ///   the window again up to the oldest row's second and drops rows
    ///   already yielded by id. The order of the rows inside an answer is not relied
    ///   on.
    /// - Between its own calls it waits the client's
    ///   [`statement_pacing`](ClientBuilder::statement_pacing) (60 s by default), so a
    ///   year takes 12 calls or more and at least 11 minutes of waiting between them.
    ///   The calls also go through the client's rate limiter.
    ///
    /// `from` and `to` are included, in whole seconds. `to = None` means the moment the
    /// stream is first polled. Nothing is fetched until the stream is polled, at most
    /// one answer (500 rows) is held in memory, and dropping the stream stops it: no
    /// task keeps running.
    ///
    /// # Errors
    ///
    /// An error is the stream's last item; the rows before it are correct, so a new
    /// stream can go on from the time of the last row.
    ///
    /// - [`Error::InvalidRequest`]: `to` is before `from`, or `to = None` and `from`
    ///   is in the future (nothing is sent); or the token is not valid.
    /// - [`Error::PageOverflow`]: 500 or more rows share one second, so some rows of
    ///   that second may be missing. Older rows can be fetched with a stream that ends
    ///   a second before [`at`](crate::PageOverflow::at).
    /// - [`Error::ResponseTooLarge`]: an answer is past the size limit the SDK reads (a
    ///   proxy or a wrong base URL, not the bank).
    /// - The errors of [`statement`](Self::statement), from any of its calls.
    ///
    /// A runnable program that writes a statement to CSV with this stream:
    /// [`examples/statement_csv.rs`](https://github.com/OlexiyOdarchuk/monobank-rs/blob/main/crates/monobank/examples/statement_csv.rs).
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use futures_util::TryStreamExt;
    /// use jiff::{SignedDuration, Timestamp};
    /// use monobank_personal::{AccountId, Client};
    ///
    /// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
    /// let client = Client::new("token");
    /// let from = Timestamp::now() - SignedDuration::from_hours(90 * 24);
    /// let rows = client.statement_stream(&AccountId::default_account(), from, None);
    /// let mut rows = std::pin::pin!(rows);
    /// while let Some(row) = rows.try_next().await? {
    ///     println!("{} {}", row.time, row.operation_amount());
    /// }
    /// # Ok(())
    /// # }
    /// ```
    #[doc(alias = "/personal/statement/{account}/{from}/{to}")]
    pub fn statement_stream(
        &self,
        account: &AccountId,
        from: Timestamp,
        to: Option<Timestamp>,
    ) -> impl Stream<Item = Result<StatementItem>> + Send + 'static {
        let client = self.clone();
        let account = account.clone();
        pages::statement_rows(
            from.as_second(),
            to.map(Timestamp::as_second),
            self.statement_pacing,
            move |from, to| {
                let client = client.clone();
                let account = account.clone();
                async move { client.statement_window(&account, from, to).await }
            },
        )
    }
}

fn create_payment_request(payment: &PaymentRequest) -> Result<ApiRequest> {
    // The spec (`v250818`, `ClientPaymentCreateRequest.ccy`): "поки підтримується лише
    // гривня (980)" (only the hryvnia for now), and `amount` has `minimum: 100`.
    if payment.amount.currency() != crate::Currency::UAH || payment.amount.minor() < 100 {
        return Err(invalid("payment amount must be at least 1 UAH"));
    }
    if payment.external_id.as_str().chars().count() > 50 {
        return Err(invalid("externalId must have at most 50 characters"));
    }
    if !(3..=420).contains(&payment.purpose.chars().count()) {
        return Err(invalid("purpose must have 3 to 420 characters"));
    }
    let callback_url = payment.callback_url.as_ref().map(Secret::expose_secret);
    if let Some(url) = callback_url {
        if url.chars().count() > 2000 {
            return Err(invalid("callbackUrl must have at most 2000 characters"));
        }
        check_webhook_url(url)?;
    }

    use crate::payment::Payee;

    #[derive(Serialize)]
    #[serde(tag = "type", rename_all = "lowercase")]
    enum Destination<'a> {
        Iban {
            iban: &'a crate::Iban,
            #[serde(skip_serializing_if = "Option::is_none")]
            name: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            code: Option<&'a str>,
        },
        Card {
            card: &'a str,
        },
        Phone {
            phone: &'a str,
        },
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Body<'a> {
        external_id: &'a crate::payment::ExternalId,
        receiver: Destination<'a>,
        amount: i64,
        ccy: crate::Currency,
        purpose: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        callback_url: Option<&'a str>,
    }
    ApiRequest::post("/personal/payment/create").json(&Body {
        external_id: &payment.external_id,
        receiver: match &payment.payee {
            Payee::Iban(details) => Destination::Iban {
                iban: &details.iban,
                name: details.name.as_deref(),
                code: details.code.as_deref(),
            },
            Payee::Card { card } => Destination::Card {
                card: card.expose_secret(),
            },
            Payee::Phone { phone } => Destination::Phone {
                phone: phone.expose_secret(),
            },
        },
        amount: payment.amount.minor(),
        ccy: payment.amount.currency(),
        purpose: &payment.purpose,
        callback_url,
    })
}

/// The rule of base URLs, but with a query allowed, as the bank takes one. A webhook
/// URL's path holds its secret (the docs advise the path, not the query), so messages
/// never quote the URL.
fn check_webhook_url(url: &str) -> Result<()> {
    let parsed =
        Url::parse(url).map_err(|_| invalid("the webhook URL is not a valid absolute URL"))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host().is_none() {
        return Err(invalid("the webhook URL must be https, with a host"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(invalid(
            "the webhook URL must not contain a user name or password",
        ));
    }
    if parsed.fragment().is_some() {
        return Err(invalid("the webhook URL must not have a fragment"));
    }
    ensure_secure_url(&parsed, false)
}

fn invalid(message: &'static str) -> Error {
    Error::InvalidRequest(InvalidRequest::new(message))
}

/// Changes the defaults of a [`Client`]; made by [`Client::builder`].
///
/// Only [`build`](Self::build) can fail, for a base URL that is invalid or plain
/// `http` to another machine. `Debug` does not show the token.
#[derive(Debug, Clone)]
#[must_use]
pub struct ClientBuilder {
    transport: TransportBuilder,
    token: Secret,
    statement_pacing: Duration,
}

impl ClientBuilder {
    monobank_core::transport_builder_methods!(transport);

    /// How long [`Client::statement_stream`] waits between its own calls (default
    /// [`DEFAULT_STATEMENT_PACING`], 60 s: the bank's limit). `Duration::ZERO` turns
    /// the wait off, for a test server or when the rate limiter already spaces the
    /// calls.
    pub fn statement_pacing(mut self, pacing: Duration) -> Self {
        self.statement_pacing = pacing;
        self
    }

    /// Makes the client. Its HTTP client is built on the first call, or here with
    /// `configure_reqwest_0_13` (`reqwest-0_13` feature).
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidRequest`] if the base URL is not an absolute `http` or
    ///   `https` URL, or has a user name, password, query or fragment.
    /// - [`Error::InsecureUrl`] if the base URL is plain `http` to a host other than
    ///   this machine, without
    ///   [`allow_insecure_base_url`](Self::allow_insecure_base_url).
    pub fn build(self) -> Result<Client> {
        Ok(Client {
            transport: self.transport.build()?,
            auth: TokenAuth::new(self.token),
            statement_pacing: self.statement_pacing,
        })
    }
}
