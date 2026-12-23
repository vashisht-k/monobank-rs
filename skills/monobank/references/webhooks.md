# Webhooks

Rules, whichever framework you use:

1. **Verify the signature of every webhook** before you act on it. Anyone on the internet can
   post to your URL. The personal API signs events: `X-Key-Id` names the key (the `key_id` of
   `PublicClient::server_key`) and `X-Sign` is the base64 of a raw 64-byte `r||s` ECDSA signature
   (secp256k1, SHA-256 of the exact body). The spec does not document this; it was observed on
   2026-12-16. Verify against the exact bytes of the body, before any re-serialising.
2. **Answer fast.** The bank waits 5 s for a `200`. It retries after 60 s and 600 s and, after
   the third failure, turns the webhook off; `Client::set_webhook` turns it on again. Do the slow
   work later.
3. **Handle duplicates and redelivery.** The same event can arrive more than once. Record what you
   handled, by a key of the event, and record it in the same step as you check it.
4. **If your processing fails, say so** (answer an error), so the bank's redelivery is processed. Do
   not record an event as handled before it is.
5. **Limit the body** you read (1 MiB is `DEFAULT_MAX_BODY_BYTES`) in your framework, so a huge
   body is not read into memory.
6. **The URL is a secret too.** Serve the webhook at a path with a secret segment read from
   config, not in the query: `/webhooks/monobank/personal/<secret>` with the secret from
   `MONOBANK_PERSONAL_WEBHOOK_PATH_SECRET`, and `/webhooks/monobank/acquiring/<secret>` with
   `MONOBANK_ACQUIRING_WEBHOOK_PATH_SECRET` (the names the Laravel packages use). The secret is at
   least 32 characters of `A-Z a-z 0-9 - _`, for example
   `openssl rand -base64 32 | tr '+/' '-_' | tr -d '='`. To change the personal one, serve the new
   path, call `set_webhook` with the new URL, and keep the old path for about 11 minutes (the bank
   redelivers after 60 and 600 s). Acquiring has no `set_webhook`: each invoice carries its own
   `webHookUrl`, so give new invoices the new URL and keep the old path until the invoices that
   carry it are final. `Debug` of the SDK's types shows only the origin. Never log the URL.
7. A new event field or status must not crash the handler: unknown values are `Unknown(..)`.
   A signed personal event the SDK cannot parse at all reaches the handler as
   `WebhookEvent::Unparsed`: store `body()` and alert, and show the developer `report()` (a message
   with a prefilled issue link, no personal data in it). Never drop it in a `_ => Ok(())` arm.
8. **A signed event is not necessarily about your account.** One key signs every customer's
   events, so a signed event can be about an account that is not yours. An app
   that acts on money arriving checks that the account is its own, matches the amount and
   comment to its own order, and deduplicates. `ReceiverBuilder::accounts` does the first part
   (below).

## What the SDK gives you

- `Client::set_webhook` (personal): registers your `https` URL; see `personal.md`.
- `monobank::webhook` has the pieces a receiver is built from, for every API: `KeyCache` (the
  bank's key, refreshed when it rotates), `Deduper` with `MemoryDeduper` and `DedupKey` (redelivered
  events), `check_body_size` with `DEFAULT_MAX_BODY_BYTES`, `handle_with` (runs your handler and
  releases the event if it fails, so the redelivery is processed), `Delivery` and `WebhookError` (which knows the status to answer
  with; with the `axum` feature a handler can return it as is).
- The personal API has a ready receiver: `monobank::personal::webhook::Receiver` checks the
  signature, the body size and redelivery, and gives you a `WebhookEvent`; with the `axum` feature
  `Receiver::into_router` is a ready `axum::Router` (set the URL without a trailing slash). Run
  the receiver in a task of its own, as its docs say. Read `cargo doc -p monobank --all-features`
  for the exact signatures. Other APIs (acquiring) and other frameworks: look for a `webhook`
  module before you write one, use only what you find there and do not invent an API; if there is
  none, say so and build the receiver by hand from `monobank::webhook` and the rules above.
- Several programs on one account (the bank keeps one webhook URL per token): do not share the
  token. Add relay targets to the personal receiver: `ReceiverBuilder::relay_to` with a `Filter`,
  or `relay_to_with` with a function (`monobank::personal::webhook::relay`). Targets get the
  bank's request byte for byte and check its signature themselves; call `Relay::shutdown` when the
  app stops. Only the owner's accounts and jars are relayed: give `ReceiverBuilder::source` a
  `Source::Bank` client (they are read from client-info), add shared cards or others' jars with
  `ReceiverBuilder::relay_accounts`, or relay everything with `ReceiverBuilder::relay_any_account`;
  with none of these `build()` fails. Other accounts' events still reach the handler, just not
  the targets. A program can register with a relay instead of the bank: `Source::Relay` and
  `Receiver::register`. To give other programs their own keys instead of the token,
  `ReceiverBuilder::relay_api` with a `RelayApi` (admin secret, `account_token_check`,
  `state_file`, `trusted_proxies`), then `Relay::issue_key` with a `KeyRequest` (scope,
  `max_targets`, `expires_at`) and serve `/relay/v1` with `Relay::serve` or, with the `axum`
  feature, `Receiver::relay_api_router`. The relay does not take targets over HTTP yet. With the `axum` feature, `ReceiverBuilder::on_rejected` sees every error
  `into_router` answers.
- Only some accounts in the handler (personal and corporate receivers):
  `ReceiverBuilder::accounts` with the ids of the accounts and jars from client-info
  (`AccountId::from(jar_id)` for a jar). An event of any other account is answered 200, never
  reaches the handler and never takes a place in the deduper; `Receiver::receive` returns it as
  `Delivery::OtherAccount`, and with `handle` or `into_router` `ReceiverBuilder::on_other_account`
  is called with it. The only non-200 is a failed relay of it, as for any event. Unset means
  every account; `build()` refuses an empty list or an empty id. Cards others shared with you and
  auxiliary jars send events under ids that client-info does not list: add them if needed. Events
  of a type the SDK does not know yet are not checked. The relay is separate: `relay_accounts`
  decides what is passed on to relay targets, `accounts` what your handler gets. monoКЕП callbacks
  (corporate) carry no account and are not filtered.
- In a Laravel for Rust app, `monobank-laravel` does the receiving: its routes verify, deduplicate
  and answer, and a verified event reaches your `#[listener]`; see the guide at
  <https://monobank.ishawyha.dev/rust/en/guides/laravel/monobank-laravel/>. By hand, the receivers'
  module docs show the handler: it returns a `laravel::Result` (Laravel's own `IntoResponse` does
  not take `WebhookError`) and runs the receiver in `laravel::task::spawn`, not `tokio::spawn`.
- Payments into a jar are for fundraising: a ticket for a donation to a charity event fits.
  Selling goods or services through payments to a jar is not an official use, is regulated by
  the NBU, and should not be done; use acquiring for sales.
- A receiver must read the bank's public key (and refresh it when `X-Key-Id` changes, at most once
  per 30 s, so forged requests cannot make you call the bank), check the signature over the exact
  body bytes, limit the body size, and record handled events. In-memory records are lost on
  restart: use a database in production.
- Acquiring signs its webhooks with ECDSA (P-256) and has its own bank key (`Client::pubkey`).
