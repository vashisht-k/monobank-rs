//! Which accounts' events a relay passes on: the owner's, plus those listed.

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use tokio::runtime::Handle;
use tokio::time::{Instant, timeout};

use crate::client::Client;
use crate::client_info::{AccountId, ClientInfo};

/// The bank answers `/personal/client-info` once per 60 s.
const CLIENT_INFO_INTERVAL: Duration = Duration::from_secs(60);
/// How long after a delivery arrived it may still wait for the account list: the bank
/// hangs up after 5 s, and the key may have taken part of that already.
const ACCOUNTS_WAIT: Duration = Duration::from_secs(3);
/// How many ids known not to be the owner's are remembered.
const NOT_OWNER_LIMIT: usize = 1024;
/// How long the read of the owner's `clientId` for the HTTP API's account check may
/// take.
const CLIENT_ID_TIMEOUT: Duration = Duration::from_secs(5);

/// The accounts whose events a relay passes on (maintainer, 2026-12-17).
pub(crate) enum Accounts {
    /// Every account the token's webhook carries ([`relay_any_account`]).
    ///
    /// [`relay_any_account`]: crate::webhook::ReceiverBuilder::relay_any_account
    Any,
    /// The listed ones, and with a bank source the owner's accounts and jars from
    /// client-info.
    Listed {
        extra: HashSet<String>,
        owner: Option<Arc<OwnerAccounts>>,
    },
}

impl Accounts {
    pub(crate) fn listed(extra: &[AccountId], owner: Option<Arc<OwnerAccounts>>) -> Self {
        Self::Listed {
            extra: extra.iter().map(|id| id.as_str().to_owned()).collect(),
            owner,
        }
    }

    /// Whether the event's account, its `data.account` as the relay's filters read it,
    /// is one whose events are passed on. An event without a readable account (a type
    /// the SDK does not know yet, an `account` missing, repeated, not a string or
    /// empty) only with [`Accounts::Any`]. `arrived`: when the delivery came in.
    pub(crate) async fn allow(&self, account: Option<&str>, arrived: Instant) -> bool {
        let Self::Listed { extra, owner } = self else {
            return true;
        };
        let Some(account) = account.filter(|account| !account.is_empty()) else {
            return false;
        };
        if extra.contains(account) {
            return true;
        }
        match owner {
            Some(owner) => owner.contains(account, arrived).await,
            None => false,
        }
    }
}

/// The owner's account and jar ids from client-info, fetched when an event names an
/// account not in the list and the bank's limit allows a call; and the owner's
/// `clientId`, which the HTTP API's account check compares tokens with. Both come from
/// the same reads, under the same limit of one a minute.
pub(crate) struct OwnerAccounts {
    client: Client,
    state: Arc<tokio::sync::Mutex<OwnerState>>,
}

#[derive(Default)]
struct OwnerState {
    ids: HashSet<String>,
    /// The owner's `clientId`, once a read has succeeded.
    client_id: Option<String>,
    /// Ids a read did not list although it started after their event arrived: an id
    /// never changes owner, so they are not read for again.
    not_owner: Recent,
    last_attempt: Option<Instant>,
}

impl OwnerAccounts {
    pub(crate) fn new(client: Client) -> Self {
        Self {
            client,
            state: Arc::new(tokio::sync::Mutex::new(OwnerState::default())),
        }
    }

    /// The owner's `clientId`, read from client-info when no read has succeeded yet,
    /// under the same limit of one read a minute as the account rule; `None` when it
    /// could not be read. The read runs in a task of its own with a 5 s timeout: a
    /// caller that stops waiting does not stop it, because its answer also decides whose
    /// events are relayed and the next read is a minute away.
    pub(crate) async fn client_id(&self) -> Option<String> {
        let mut state = Arc::clone(&self.state).lock_owned().await;
        if let Some(id) = &state.client_id {
            return Some(id.clone());
        }
        let now = Instant::now();
        if state
            .last_attempt
            .is_some_and(|last| now.saturating_duration_since(last) < CLIENT_INFO_INTERVAL)
        {
            return None;
        }
        let runtime = Handle::try_current().ok()?;
        state.last_attempt = Some(now);
        let client = self.client.clone();
        let read = runtime.spawn(async move {
            match timeout(CLIENT_ID_TIMEOUT, client.client_info()).await {
                Ok(Ok(info)) => {
                    state.remember(&info);
                    state.client_id.clone()
                }
                _ => {
                    tracing::warn!(
                        "monobank relay: the owner's clientId could not be read from \
                         client-info; account tokens cannot be checked until a later read"
                    );
                    None
                }
            }
        });
        read.await.ok().flatten()
    }

    /// Whether `account` is the owner's. When it cannot be told (the list could not be
    /// fetched, or the last fetch was under 60 s ago), the answer is no: the event is
    /// processed but not passed on.
    async fn contains(&self, account: &str, arrived: Instant) -> bool {
        let deadline = arrived + ACCOUNTS_WAIT;
        // One fetch at a time; the others wait for its list.
        let Ok(mut state) = tokio::time::timeout_at(deadline, self.state.lock()).await else {
            return false;
        };
        if state.ids.contains(account) {
            return true;
        }
        if state.not_owner.contains(account) {
            return false;
        }
        let now = Instant::now();
        if state
            .last_attempt
            .is_some_and(|last| now.saturating_duration_since(last) < CLIENT_INFO_INTERVAL)
        {
            return false;
        }
        state.last_attempt = Some(now);
        match timeout(
            deadline.saturating_duration_since(now),
            self.client.client_info(),
        )
        .await
        {
            Ok(Ok(info)) => {
                state.remember(&info);
                if state.ids.contains(account) {
                    return true;
                }
                // A read that started before the event arrived may predate a jar made
                // just now; only a later one tells the id is someone else's.
                if now >= arrived {
                    state.not_owner.insert(account);
                }
                false
            }
            Ok(Err(error)) => {
                tracing::warn!(
                    %error,
                    "monobank relay: the owner's accounts could not be read from client-info; \
                     events of accounts not known yet are not relayed until a later read"
                );
                false
            }
            Err(_elapsed) => {
                tracing::warn!(
                    "monobank relay: reading the owner's accounts from client-info took too \
                     long; events of accounts not known yet are not relayed until a later read"
                );
                false
            }
        }
    }
}

impl OwnerState {
    /// Keeps what a read of client-info tells.
    fn remember(&mut self, info: &ClientInfo) {
        self.ids = info
            .accounts
            .iter()
            .map(|a| a.id.as_str().to_owned())
            .chain(info.jars.iter().map(|j| j.id.as_str().to_owned()))
            .collect();
        self.client_id = Some(info.client_id.as_str().to_owned());
    }
}

/// A set of at most [`NOT_OWNER_LIMIT`] ids; the oldest goes first.
#[derive(Default)]
pub(super) struct Recent {
    ids: HashSet<String>,
    order: VecDeque<String>,
}

impl Recent {
    pub(super) fn contains(&self, id: &str) -> bool {
        self.ids.contains(id)
    }

    pub(super) fn insert(&mut self, id: &str) {
        if !self.ids.insert(id.to_owned()) {
            return;
        }
        self.order.push_back(id.to_owned());
        if self.order.len() > NOT_OWNER_LIMIT
            && let Some(oldest) = self.order.pop_front()
        {
            self.ids.remove(&oldest);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::time::Instant;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::{NOT_OWNER_LIMIT, OwnerAccounts, Recent};
    use crate::client::Client;

    #[test]
    fn the_set_keeps_the_newest_ids() {
        let mut recent = Recent::default();
        for n in 0..=NOT_OWNER_LIMIT {
            recent.insert(&format!("id{n}"));
        }
        recent.insert("id5");
        assert!(!recent.contains("id0"));
        assert!(recent.contains("id1"));
        assert!(recent.contains(&format!("id{NOT_OWNER_LIMIT}")));
        assert_eq!(recent.order.len(), NOT_OWNER_LIMIT);
        assert_eq!(recent.ids.len(), NOT_OWNER_LIMIT);
    }

    async fn bank() -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/personal/client-info"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "clientId": "c1", "name": "N", "permissions": "psfj",
                "accounts": [{
                    "id": "mine", "sendId": "s", "balance": 0, "creditLimit": 0,
                    "type": "black", "currencyCode": 980, "cashbackType": "UAH",
                    "maskedPan": [], "iban": "UA733220010000026201234567890"
                }],
                "jars": []
            })))
            .mount(&server)
            .await;
        server
    }

    fn owner(server: &MockServer) -> OwnerAccounts {
        OwnerAccounts::new(
            Client::builder("token")
                .base_url(server.uri())
                .retry(monobank_core::RetryPolicy::none())
                .build()
                .unwrap(),
        )
    }

    async fn reads(server: &MockServer) -> usize {
        server.received_requests().await.unwrap().len()
    }

    #[tokio::test]
    async fn an_id_a_later_read_did_not_list_is_not_read_for_again() {
        let server = bank().await;
        let owner = owner(&server);
        assert!(!owner.contains("someone", Instant::now()).await);
        assert_eq!(reads(&server).await, 1);
        // Remembered: no read, even once the bank's minute has passed.
        owner.state.lock().await.last_attempt = None;
        assert!(!owner.contains("someone", Instant::now()).await);
        assert_eq!(reads(&server).await, 1);
        assert!(owner.contains("mine", Instant::now()).await);
        assert_eq!(reads(&server).await, 1);
    }

    #[tokio::test]
    async fn an_id_a_read_from_before_its_event_did_not_list_is_not_remembered() {
        let server = bank().await;
        let owner = owner(&server);
        // The event "arrived" after the read started: the jar may be newer than it.
        let later = Instant::now() + Duration::from_secs(1);
        assert!(!owner.contains("new-jar", later).await);
        assert!(!owner.state.lock().await.not_owner.contains("new-jar"));
        owner.state.lock().await.last_attempt = None;
        assert!(!owner.contains("new-jar", Instant::now()).await);
        assert_eq!(reads(&server).await, 2);
    }
}
