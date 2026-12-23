//! Relay keys: their grammar, what the relay keeps of them, and the changes made one at
//! a time with the state file.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jiff::Timestamp;
use monobank_core::Secret;
use sha2::{Digest as _, Sha256};
use tokio::runtime::Handle;

use super::super::filter::{Filter, FilterError};
use super::state::{self, StateKey, WriteError, Writer};

/// A relay key is `mrk_` + id + `_` + secret: the id is 10 characters of `[a-z2-7]`,
/// the secret 43 characters of `[A-Za-z0-9_-]` (32 random bytes, unpadded base64url),
/// 58 in all. It is read by position, never split on `_`: the secret may contain one.
const KEY_PREFIX: &[u8] = b"mrk_";
const KEY_ID_LEN: usize = 10;
const KEY_SECRET_LEN: usize = 43;
const KEY_LEN: usize = KEY_PREFIX.len() + KEY_ID_LEN + 1 + KEY_SECRET_LEN;
const KEY_ID_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
const KEY_SECRET_BYTES: usize = 32;

/// The most targets a key may have: what fits a 32-bit signed integer, so every
/// implementation of the protocol can hold it.
pub(super) const MAX_KEY_TARGETS: u32 = 2_147_483_647;
/// The longest key name, in bytes of UTF-8.
pub(super) const MAX_KEY_NAME: usize = 256;
/// The last second of the year 9999, in unix seconds: the latest expiry every date
/// library can read.
pub(super) const MAX_EXPIRY: i64 = 253_402_300_799;

/// A SHA-256 digest.
pub(super) type Digest = [u8; 32];

pub(super) fn sha256(bytes: &[u8]) -> Digest {
    Sha256::digest(bytes).into()
}

/// Compares two digests in constant time: equal lengths, so nothing about the
/// secrets leaks through the time it takes.
pub(super) fn digests_equal(a: &Digest, b: &Digest) -> bool {
    use subtle::ConstantTimeEq as _;
    a.ct_eq(b).into()
}

/// The id of a relay key: the 10 characters after `mrk_`. It is not secret: it names the
/// key in [`KeyInfo`], in `/relay/v1/keys/<id>` and as the `clientId` the relay shows the
/// key's program.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyId(String);

impl KeyId {
    /// Reads a key id: exactly 10 characters of `[a-z2-7]`, otherwise `None`.
    #[must_use]
    pub fn parse(id: &str) -> Option<Self> {
        valid_key_id(id.as_bytes()).then(|| Self(id.to_owned()))
    }

    /// The id as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyId({})", self.0)
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn valid_key_id(id: &[u8]) -> bool {
    id.len() == KEY_ID_LEN && id.iter().all(|c| KEY_ID_ALPHABET.contains(c))
}

/// The id of `value` when it has the relay-key form, read by position.
pub(super) fn parse_key(value: &[u8]) -> Option<KeyId> {
    if value.len() != KEY_LEN || !value.starts_with(KEY_PREFIX) {
        return None;
    }
    let id = value.get(KEY_PREFIX.len()..KEY_PREFIX.len() + KEY_ID_LEN)?;
    let separator = value.get(KEY_PREFIX.len() + KEY_ID_LEN)?;
    let secret = value.get(KEY_PREFIX.len() + KEY_ID_LEN + 1..)?;
    if *separator != b'_'
        || !valid_key_id(id)
        || !secret
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
    {
        return None;
    }
    // Only ASCII from here on.
    std::str::from_utf8(id).ok().map(|id| KeyId(id.to_owned()))
}

/// A new random id and the key made from it.
fn new_key() -> io::Result<(KeyId, String)> {
    let mut id_bytes = [0_u8; KEY_ID_LEN];
    let mut secret = [0_u8; KEY_SECRET_BYTES];
    getrandom::fill(&mut id_bytes)
        .and_then(|()| getrandom::fill(&mut secret))
        .map_err(|_| io::Error::other("the system's random number generator failed"))?;
    let id: String = id_bytes
        .iter()
        // Five bits pick one of the 32 letters; `get` never misses.
        .filter_map(|b| KEY_ID_ALPHABET.get(usize::from(b & 31)).copied())
        .map(char::from)
        .collect();
    let key = format!("mrk_{id}_{}", URL_SAFE_NO_PAD.encode(secret));
    Ok((KeyId(id), key))
}

/// A relay key to issue with [`Relay::issue_key`](super::super::Relay::issue_key) or
/// `POST /relay/v1/keys`.
///
/// `Debug` hides the name and the scope's account ids.
#[derive(Clone)]
pub struct KeyRequest {
    name: String,
    scope: Filter,
    max_targets: u32,
    expires_at: Option<Timestamp>,
}

impl KeyRequest {
    /// A key named `name`: free text for people, such as the program it is for, at most
    /// 256 bytes of UTF-8. The relay never logs it; the key's program sees it in
    /// client-info. By default the key gets every event (an empty scope), may have one
    /// target, and never expires.
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            scope: Filter::default(),
            max_targets: 1,
            expires_at: None,
        }
    }

    /// The most the key's programs may ever receive: each target registered with the
    /// key gets only the events that pass both this scope and its own filter.
    #[must_use]
    pub fn scope(mut self, scope: Filter) -> Self {
        self.scope = scope;
        self
    }

    /// How many targets the key may register: 1 to 2 147 483 647.
    #[must_use]
    pub fn max_targets(mut self, max_targets: u32) -> Self {
        self.max_targets = max_targets;
        self
    }

    /// When the key stops working, kept in whole seconds: in the future and no later
    /// than the end of the year 9999. An expired key is gone, as a revoked one is.
    #[must_use]
    pub fn expires_at(mut self, expires_at: Timestamp) -> Self {
        self.expires_at = Some(expires_at);
        self
    }
}

impl fmt::Debug for KeyRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyRequest")
            .field("name", &"***")
            .field("scope", &self.scope)
            .field("max_targets", &self.max_targets)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// A change of a relay key with [`Relay::update_key`](super::super::Relay::update_key)
/// or `PATCH /relay/v1/keys/<id>`. What is not set stays as it is.
///
/// `Debug` hides the name and the scope's account ids.
#[derive(Clone, Default)]
pub struct KeyUpdate {
    name: Option<String>,
    scope: Option<Filter>,
    max_targets: Option<u32>,
    expires_at: Option<Option<Timestamp>>,
}

impl KeyUpdate {
    /// A change of nothing yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A new name, with the bounds of [`KeyRequest::new`].
    #[must_use]
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// A new scope. It applies to the key's targets from the next event on.
    #[must_use]
    pub fn scope(mut self, scope: Filter) -> Self {
        self.scope = Some(scope);
        self
    }

    /// A new number of targets, with the bounds of [`KeyRequest::max_targets`].
    #[must_use]
    pub fn max_targets(mut self, max_targets: u32) -> Self {
        self.max_targets = Some(max_targets);
        self
    }

    /// A new expiry, with the bounds of [`KeyRequest::expires_at`]; `None` removes it.
    #[must_use]
    pub fn expires_at(mut self, expires_at: Option<Timestamp>) -> Self {
        self.expires_at = Some(expires_at);
        self
    }
}

impl fmt::Debug for KeyUpdate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyUpdate")
            .field("name", &self.name.as_ref().map(|_| "***"))
            .field("scope", &self.scope)
            .field("max_targets", &self.max_targets)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// A relay key without its secret, which the relay does not keep: it stores the key's
/// SHA-256 only.
///
/// `Debug` hides the name and the scope's account ids.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyInfo {
    /// The key's id, the part after `mrk_`. Not secret.
    pub id: KeyId,
    /// The name for people.
    pub name: String,
    /// The most the key's programs may receive; empty for everything.
    pub scope: Filter,
    /// How many targets the key may register.
    pub max_targets: u32,
    /// When the key stops working; `None` for never.
    pub expires_at: Option<Timestamp>,
    /// When it was issued.
    pub created_at: Timestamp,
    /// When it was last accepted; `None` for never. The state file gets it with the next
    /// change of a key, so after a restart it may be older than the last use.
    pub last_used_at: Option<Timestamp>,
}

impl fmt::Debug for KeyInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyInfo")
            .field("id", &self.id)
            .field("name", &"***")
            .field("scope", &self.scope)
            .field("max_targets", &self.max_targets)
            .field("expires_at", &self.expires_at)
            .field("created_at", &self.created_at)
            .field("last_used_at", &self.last_used_at)
            .finish()
    }
}

/// A key just issued by [`Relay::issue_key`](super::super::Relay::issue_key). The key is
/// shown only here: the relay keeps its SHA-256 and cannot show it again.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct IssuedKey {
    /// The key without its secret.
    pub info: KeyInfo,
    /// The relay key (`mrk_...`) the program sends as `X-Token`. `Debug` hides it.
    pub key: Secret,
}

/// Why a key method of the relay failed. [`code`](Self::code) is the protocol's
/// `errCode` the HTTP API answers for it.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum KeyError {
    /// The receiver was built without
    /// [`relay_api`](crate::webhook::ReceiverBuilder::relay_api).
    #[error("the relay's HTTP API is not configured (ReceiverBuilder::relay_api)")]
    NoApi,
    /// The relay holds no key with this id, or the key has expired.
    #[error("no such relay key")]
    NotFound,
    /// The relay holds as many keys as [`RelayApi::max_keys`](super::RelayApi::max_keys)
    /// allows.
    #[error("the relay holds as many keys as it may")]
    TooManyKeys,
    /// A name, number of targets or expiry out of its bounds. The message names the
    /// field, never its value.
    #[error("invalid key request: {0}")]
    Invalid(Cow<'static, str>),
    /// The scope breaks the filter rules of the protocol.
    #[error("invalid key scope: {0}")]
    Scope(FilterError),
    /// The state file could not be written (the change is undone), or the system's
    /// random number generator failed. The error says what failed, never the path.
    #[error("the relay's key change could not be saved")]
    State(#[source] io::Error),
}

impl KeyError {
    /// The protocol's `errCode` for this error: `NOT_FOUND`, `TOO_MANY_KEYS`,
    /// `BAD_REQUEST`, `BAD_FILTER`, or `INTERNAL_ERROR` (also for
    /// [`NoApi`](Self::NoApi), which the HTTP API never meets).
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotFound => "NOT_FOUND",
            Self::TooManyKeys => "TOO_MANY_KEYS",
            Self::Invalid(_) => "BAD_REQUEST",
            Self::Scope(_) => FilterError::CODE,
            Self::NoApi | Self::State(_) => "INTERNAL_ERROR",
        }
    }
}

/// What a key update may change.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(super) struct KeyMeta {
    pub(super) name: String,
    pub(super) scope: Filter,
    pub(super) max_targets: u32,
    /// Unix seconds; `None` for never.
    pub(super) expires_at: Option<i64>,
}

/// A key as the relay holds it.
#[derive(Debug)]
pub(super) struct StoredKey {
    pub(super) digest: Digest,
    /// Unix seconds.
    pub(super) created_at: i64,
    pub(super) meta: KeyMeta,
    /// Unix seconds, 0 for never. Atomic: requests set it holding only the read lock.
    pub(super) last_used: AtomicI64,
}

impl StoredKey {
    pub(super) fn expired(&self, now: i64) -> bool {
        self.meta.expires_at.is_some_and(|at| now >= at)
    }

    pub(super) fn last_used(&self) -> Option<i64> {
        // Relaxed: a plain counter of when the key was used; it publishes nothing else.
        Some(self.last_used.load(Ordering::Relaxed)).filter(|&s| s != 0)
    }

    fn copy(&self) -> Self {
        Self {
            digest: self.digest,
            created_at: self.created_at,
            meta: self.meta.clone(),
            last_used: AtomicI64::new(self.last_used.load(Ordering::Relaxed)),
        }
    }

    pub(super) fn info(&self, id: &KeyId) -> KeyInfo {
        KeyInfo {
            id: id.clone(),
            name: self.meta.name.clone(),
            scope: self.meta.scope.clone(),
            max_targets: self.meta.max_targets,
            expires_at: self.meta.expires_at.map(timestamp),
            created_at: timestamp(self.created_at),
            last_used_at: self.last_used().map(timestamp),
        }
    }

    pub(super) fn stored(&self, id: &KeyId) -> StateKey {
        StateKey {
            id: id.as_str().to_owned(),
            sha256: super::super::super::event::hex(&self.digest),
            name: self.meta.name.clone(),
            scope: self.meta.scope.clone(),
            max_targets: self.meta.max_targets,
            expires_at: self.meta.expires_at,
            created_at: self.created_at,
            last_used_at: self.last_used(),
        }
    }
}

/// A time the relay keeps, as a `Timestamp`. Times are checked to be in its range when
/// they are set or loaded.
fn timestamp(seconds: i64) -> Timestamp {
    Timestamp::from_second(seconds).unwrap_or(Timestamp::UNIX_EPOCH)
}

/// The fields of a key request, read from code or from a body: `None` is not sent.
#[derive(Default, Debug)]
pub(super) struct KeyFields {
    pub(super) name: Option<String>,
    pub(super) scope: Option<Filter>,
    pub(super) max_targets: Option<u32>,
    /// `Some(None)`: no expiry.
    pub(super) expires_at: Option<Option<i64>>,
}

impl From<KeyRequest> for KeyFields {
    fn from(request: KeyRequest) -> Self {
        Self {
            name: Some(request.name),
            scope: Some(request.scope),
            max_targets: Some(request.max_targets),
            expires_at: Some(request.expires_at.map(Timestamp::as_second)),
        }
    }
}

impl From<KeyUpdate> for KeyFields {
    fn from(update: KeyUpdate) -> Self {
        Self {
            name: update.name,
            scope: update.scope,
            max_targets: update.max_targets,
            expires_at: update.expires_at.map(|at| at.map(Timestamp::as_second)),
        }
    }
}

impl KeyFields {
    /// Checks the fields that are set against the protocol's bounds, `now` in unix
    /// seconds.
    pub(super) fn check(&self, now: i64) -> Result<(), KeyError> {
        if self.name.as_ref().is_some_and(|n| n.len() > MAX_KEY_NAME) {
            return Err(KeyError::Invalid(Cow::Borrowed(
                "name must be at most 256 bytes of UTF-8",
            )));
        }
        if self
            .max_targets
            .is_some_and(|n| !(1..=MAX_KEY_TARGETS).contains(&n))
        {
            return Err(KeyError::Invalid(Cow::Borrowed(
                "maxTargets must be from 1 to 2147483647",
            )));
        }
        if let Some(scope) = &self.scope {
            scope.check().map_err(KeyError::Scope)?;
        }
        if let Some(Some(at)) = self.expires_at {
            if at <= now {
                return Err(KeyError::Invalid(Cow::Borrowed(
                    "expiresAt must be in the future",
                )));
            }
            if at > MAX_EXPIRY {
                return Err(KeyError::Invalid(Cow::Borrowed(
                    "expiresAt must be at most 253402300799",
                )));
            }
        }
        Ok(())
    }

    /// The metadata of a new key: what is not set has its default.
    fn into_new_meta(self) -> KeyMeta {
        KeyMeta {
            name: self.name.unwrap_or_default(),
            scope: self.scope.unwrap_or_default(),
            max_targets: self.max_targets.unwrap_or(1),
            expires_at: self.expires_at.flatten(),
        }
    }

    /// `meta` with the fields that are set changed.
    fn apply(self, meta: &mut KeyMeta) {
        if let Some(name) = self.name {
            meta.name = name;
        }
        if let Some(scope) = self.scope {
            meta.scope = scope;
        }
        if let Some(max_targets) = self.max_targets {
            meta.max_targets = max_targets;
        }
        if let Some(expires_at) = self.expires_at {
            meta.expires_at = expires_at;
        }
    }
}

/// The wall clock in unix seconds; a field so tests can set the time.
pub(super) type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

pub(super) fn system_clock() -> Clock {
    Arc::new(|| Timestamp::now().as_second())
}

#[derive(Default)]
pub(super) struct KeyMap {
    pub(super) keys: HashMap<KeyId, StoredKey>,
    /// Keys no longer in `keys` whose removal is not in the state file yet.
    pub(super) revoked: HashMap<KeyId, StoredKey>,
}

impl KeyMap {
    /// Forgets the keys that have expired: an expired key is as good as revoked, so it
    /// cannot be changed back to life and does not count toward the limit. Called with
    /// the change lock held, so a key whose expiry is being changed is not dropped.
    fn drop_expired(&mut self, now: i64) {
        self.keys.retain(|_, key| !key.expired(now));
    }
}

/// The keys of a relay.
pub(super) struct KeyStore {
    /// Held for memory only, never while the state file is written.
    map: RwLock<KeyMap>,
    /// Held for the whole of a change, the write of the state file included, so changes
    /// are made one at a time: none can build on one that then fails, and the file gets
    /// them in order. Taken before `map`, never while `map` is held. Key checks do not
    /// take it, so a slow disk holds up other changes only.
    changing: Arc<tokio::sync::Mutex<()>>,
    file: Option<PathBuf>,
    writer: Writer,
    max_keys: usize,
    clock: Clock,
}

impl fmt::Debug for KeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyStore")
            .field("state_file", &self.file.is_some())
            .field("max_keys", &self.max_keys)
            .finish_non_exhaustive()
    }
}

impl KeyStore {
    pub(super) fn new(
        keys: HashMap<KeyId, StoredKey>,
        file: Option<PathBuf>,
        max_keys: usize,
        clock: Clock,
    ) -> Self {
        Self {
            map: RwLock::new(KeyMap {
                keys,
                revoked: HashMap::new(),
            }),
            changing: Arc::new(tokio::sync::Mutex::new(())),
            file,
            writer: state::atomic_writer(),
            max_keys,
            clock,
        }
    }

    #[cfg(test)]
    pub(super) fn set_writer(&mut self, writer: Writer) {
        self.writer = writer;
    }

    pub(super) fn now(&self) -> i64 {
        (self.clock)()
    }

    fn read(&self) -> RwLockReadGuard<'_, KeyMap> {
        // Nothing panics while the lock is held; if something ever did, the map is
        // still whole: every change of it is one insert or remove.
        self.map.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, KeyMap> {
        self.map.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// The key `value` (in the relay-key form, with this id) when the relay holds it and
    /// it has not expired; marks it used at `now`.
    pub(super) fn check(&self, id: &KeyId, value: &[u8], now: i64) -> Option<KeyInfo> {
        let digest = sha256(value);
        let map = self.read();
        let key = map.keys.get(id);
        // Compared even for an id the relay does not hold, so the time it takes does
        // not tell the two apart.
        let matches = digests_equal(&digest, key.map_or(&[0; 32], |key| &key.digest));
        let key = key.filter(|key| matches && !key.expired(now))?;
        // Relaxed: see `StoredKey::last_used`.
        key.last_used.store(now, Ordering::Relaxed);
        Some(key.info(id))
    }

    /// The keys, oldest first, without the expired ones.
    pub(super) fn list(&self) -> Vec<KeyInfo> {
        let now = self.now();
        let map = self.read();
        let mut keys: Vec<KeyInfo> = map
            .keys
            .iter()
            .filter(|(_, key)| !key.expired(now))
            .map(|(id, key)| key.info(id))
            .collect();
        drop(map);
        keys.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
        keys
    }

    pub(super) async fn issue(self: &Arc<Self>, fields: KeyFields) -> Result<IssuedKey, KeyError> {
        let now = self.now();
        fields.check(now)?;
        let meta = fields.into_new_meta();
        self.change(move |store, warnings| store.issue_now(meta, now, warnings))
            .await
    }

    fn issue_now(
        &self,
        meta: KeyMeta,
        created_at: i64,
        warnings: &mut Vec<io::Error>,
    ) -> Result<IssuedKey, KeyError> {
        let mut map = self.write();
        map.drop_expired(self.now());
        if map.keys.len() >= self.max_keys {
            return Err(KeyError::TooManyKeys);
        }
        let (id, key) = loop {
            let (id, key) = new_key().map_err(KeyError::State)?;
            if !map.keys.contains_key(&id) && !map.revoked.contains_key(&id) {
                break (id, key);
            }
        };
        drop(map);
        let stored = StoredKey {
            digest: sha256(key.as_bytes()),
            created_at,
            meta,
            last_used: AtomicI64::new(0),
        };
        let info = stored.info(&id);
        self.save(Some((&id, &stored)), warnings)?;
        self.write().keys.insert(id, stored);
        Ok(IssuedKey {
            info,
            key: Secret::new(key),
        })
    }

    pub(super) async fn update(
        self: &Arc<Self>,
        id: KeyId,
        fields: KeyFields,
    ) -> Result<KeyInfo, KeyError> {
        fields.check(self.now())?;
        self.change(move |store, warnings| store.update_now(&id, fields, warnings))
            .await
    }

    fn update_now(
        &self,
        id: &KeyId,
        fields: KeyFields,
        warnings: &mut Vec<io::Error>,
    ) -> Result<KeyInfo, KeyError> {
        let mut map = self.write();
        map.drop_expired(self.now());
        let mut changed = map.keys.get(id).ok_or(KeyError::NotFound)?.copy();
        drop(map);
        fields.apply(&mut changed.meta);
        self.save(Some((id, &changed)), warnings)?;
        let mut map = self.write();
        // Also when the key was revoked meanwhile: if that cannot be saved, the key
        // comes back as the file has it.
        let KeyMap { keys, revoked } = &mut *map;
        match keys.get_mut(id).or_else(|| revoked.get_mut(id)) {
            Some(key) => {
                key.meta = changed.meta;
                Ok(key.info(id))
            }
            None => Ok(changed.info(id)),
        }
    }

    /// Removes the key at once, then saves the removal; on a failed write the key comes
    /// back. The save runs to its end even when the caller stops waiting.
    pub(super) async fn revoke(self: &Arc<Self>, id: KeyId) -> Result<(), KeyError> {
        let now = self.now();
        // A block, not `drop`: the guard must be gone before the await for the future
        // to be `Send`.
        let expired = {
            let mut map = self.write();
            let key = map.keys.remove(&id).ok_or(KeyError::NotFound)?;
            // An expired key is removed here too, not left to `drop_expired`: a change of
            // its expiry may be on its way to the file.
            let expired = key.expired(now);
            map.revoked.insert(id.clone(), key);
            expired
        };
        self.change(move |store, warnings| {
            let mut map = store.write();
            map.drop_expired(store.now());
            // Otherwise another change's write saved the removal already.
            let unsaved = map.revoked.contains_key(&id);
            drop(map);
            if unsaved && let Err(error) = store.save(None, warnings) {
                let mut map = store.write();
                if let Some(key) = map.revoked.remove(&id) {
                    map.keys.insert(id, key);
                }
                return Err(error);
            }
            if expired {
                Err(KeyError::NotFound)
            } else {
                Ok(())
            }
        })
        .await
    }

    /// Runs `change` with the change lock held, on the blocking pool when there is a
    /// tokio runtime. It runs in a task of its own, so a caller that stops waiting does
    /// not stop it between the write of the file and the change in memory. Warnings (a
    /// directory that could not be synced) are logged once the lock is free.
    async fn change<T, F>(self: &Arc<Self>, change: F) -> Result<T, KeyError>
    where
        T: Send + 'static,
        F: FnOnce(&Self, &mut Vec<io::Error>) -> Result<T, KeyError> + Send + 'static,
    {
        let store = Arc::clone(self);
        let run = async move {
            let guard = Arc::clone(&store.changing).lock_owned().await;
            let mut warnings = Vec::new();
            let result = match Handle::try_current() {
                Ok(runtime) => runtime
                    .spawn_blocking(move || {
                        let result = change(&store, &mut warnings);
                        drop(guard);
                        (result, warnings)
                    })
                    .await
                    .unwrap_or_else(|_| (Err(panicked()), Vec::new())),
                Err(_) => {
                    let result = change(&store, &mut warnings);
                    drop(guard);
                    (result, warnings)
                }
            };
            let (result, warnings) = result;
            for warning in warnings {
                tracing::warn!(
                    error = %warning,
                    "monobank relay: the directory of the state file could not be synced; \
                     the key change is saved but might not outlive a power loss"
                );
            }
            result
        };
        match Handle::try_current() {
            Ok(runtime) => runtime.spawn(run).await.unwrap_or_else(|_| Err(panicked())),
            Err(_) => run.await,
        }
    }

    /// Writes the keys the relay holds to the state file, with `changed` in place of the
    /// key with its id or as a new one; the caller puts it in memory only once it is
    /// saved. An error means the file is as it was. The change lock is held.
    fn save(
        &self,
        changed: Option<(&KeyId, &StoredKey)>,
        warnings: &mut Vec<io::Error>,
    ) -> Result<(), KeyError> {
        let changed_id = changed.map(|(id, _)| id);
        let map = self.read();
        let mut keys: Vec<StateKey> = map
            .keys
            .iter()
            .filter(|(id, _)| Some(*id) != changed_id)
            .map(|(id, key)| key.stored(id))
            .collect();
        // The removals this write saves. One of the changed key came after the caller
        // read it, and is not among them.
        let revoked: Vec<KeyId> = map
            .revoked
            .keys()
            .filter(|id| Some(*id) != changed_id)
            .cloned()
            .collect();
        drop(map);
        if let Some((id, key)) = changed {
            keys.push(key.stored(id));
        }
        if let Some(path) = &self.file {
            let data = state::encode(keys).map_err(KeyError::State)?;
            match (self.writer)(path, &data) {
                Ok(()) => {}
                Err(WriteError::Unsynced(error)) => warnings.push(error),
                Err(WriteError::Failed(error)) => return Err(KeyError::State(error)),
            }
        }
        let mut map = self.write();
        for id in revoked {
            map.revoked.remove(&id);
        }
        Ok(())
    }
}

fn panicked() -> KeyError {
    KeyError::State(io::Error::other("the key change panicked"))
}
