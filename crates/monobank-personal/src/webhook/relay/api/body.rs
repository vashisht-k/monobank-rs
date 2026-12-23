//! Request bodies of the HTTP API, read as strictly as filters: one JSON object, no key
//! twice, no field the endpoint does not take.

use std::borrow::Cow;
use std::fmt;
use std::ops::Range;

use serde::Deserialize;
use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde_json::value::RawValue;

use super::super::filter::{Filter, FilterError};
use super::keys::{KeyFields, MAX_KEY_TARGETS};

/// The largest body the API reads. Bodies are a name and a filter; the bound also keeps
/// comparing a filter with a scope cheap.
pub(super) const MAX_BODY_BYTES: usize = 64 << 10;

/// Why a body is refused: `BAD_REQUEST` or, for the scope, `BAD_FILTER`. The texts name
/// fields, never values.
#[derive(Debug)]
pub(super) enum BodyError {
    Request(Cow<'static, str>),
    Filter(FilterError),
}

const DUPLICATE: &str = "the body has a key more than once";

/// One member of the body's object: the key unescaped, where its value is in the body.
struct Member {
    key: String,
    value: Range<usize>,
}

/// The members of a top-level object, in order; a key repeated is an error.
pub(super) struct RawMembers<'a>(pub(super) Vec<(String, &'a RawValue)>);

impl<'de: 'a, 'a> Deserialize<'de> for RawMembers<'a> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct MembersVisitor;

        impl<'de> Visitor<'de> for MembersVisitor {
            type Value = RawMembers<'de>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut members: Vec<(String, &'de RawValue)> = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    if members.iter().any(|(seen, _)| *seen == key) {
                        return Err(de::Error::custom(DUPLICATE));
                    }
                    members.push((key, map.next_value()?));
                }
                Ok(RawMembers(members))
            }
        }

        deserializer.deserialize_map(MembersVisitor)
    }
}

/// Reads the body's members. Bytes that are not UTF-8 stand in as `?` (one per byte,
/// so positions stay), so they make only the member they are in invalid, as a reader
/// that takes the body member by member would see it; outside a string they are a
/// syntax error.
fn members(body: &[u8]) -> Result<(Vec<Member>, Vec<Range<usize>>), BodyError> {
    let mut text = String::with_capacity(body.len());
    let mut invalid = Vec::new();
    for chunk in body.utf8_chunks() {
        text.push_str(chunk.valid());
        let start = text.len();
        text.extend(std::iter::repeat_n('?', chunk.invalid().len()));
        if start != text.len() {
            invalid.push(start..text.len());
        }
    }
    let members: RawMembers<'_> = serde_json::from_str(&text).map_err(|error| {
        BodyError::Request(Cow::Borrowed(
            if error.is_data() && error.to_string().starts_with(DUPLICATE) {
                DUPLICATE
            } else if text.trim_start().starts_with('{') {
                "the body is not valid JSON"
            } else {
                "the body must be a JSON object"
            },
        ))
    })?;
    let base = text.as_ptr().addr();
    let members = members
        .0
        .into_iter()
        .map(|(key, raw)| {
            // `raw` borrows from `text`, so its offset is its position in the body.
            let start = raw.get().as_ptr().addr().saturating_sub(base);
            Member {
                key,
                value: start..start + raw.get().len(),
            }
        })
        .collect();
    Ok((members, invalid))
}

/// The name of an unknown field as the error text quotes it: the sender's own text, cut
/// to 64 characters and escaped as a JSON string.
fn unknown_field(name: &str) -> BodyError {
    let cut: String = name.chars().take(64).collect();
    let quoted = serde_json::to_string(&cut).unwrap_or_else(|_| "\"\"".to_owned());
    BodyError::Request(Cow::Owned(format!("unknown field {quoted}")))
}

/// Reads the body of `POST /relay/v1/keys` and `PATCH /relay/v1/keys/<id>`.
pub(super) fn read_key_fields(body: &[u8]) -> Result<KeyFields, BodyError> {
    if body.len() > MAX_BODY_BYTES {
        return Err(BodyError::Request(Cow::Borrowed(
            "the body is larger than 65536 bytes",
        )));
    }
    let (members, invalid) = members(body)?;
    let mut fields = KeyFields::default();
    for member in members {
        let bytes = body.get(member.value.clone()).unwrap_or_default();
        let has_invalid = invalid
            .iter()
            .any(|bad| bad.start < member.value.end && member.value.start < bad.end);
        // Only valid UTF-8 from here on, except in `scope`, whose reader refuses it.
        let text = if has_invalid {
            None
        } else {
            std::str::from_utf8(bytes).ok()
        };
        match member.key.as_str() {
            "name" => {
                let name = text
                    .and_then(|text| serde_json::from_str::<String>(text).ok())
                    .ok_or(BodyError::Request(Cow::Borrowed(
                        "the field \"name\" must be a string",
                    )))?;
                fields.name = Some(name);
            }
            "scope" => fields.scope = Some(Filter::from_json(bytes).map_err(BodyError::Filter)?),
            "maxTargets" => {
                let n = text
                    .and_then(unsigned)
                    .and_then(|n| u32::try_from(n).ok())
                    .filter(|n| (1..=MAX_KEY_TARGETS).contains(n))
                    .ok_or(BodyError::Request(Cow::Borrowed(
                        "the field \"maxTargets\" must be an integer from 1 to 2147483647",
                    )))?;
                fields.max_targets = Some(n);
            }
            "expiresAt" => {
                let expires_at = match text {
                    Some("null") => None,
                    _ => Some(
                        text.and_then(unsigned)
                            .and_then(|n| i64::try_from(n).ok())
                            .ok_or(BodyError::Request(Cow::Borrowed(
                                "the field \"expiresAt\" must be unix seconds or null",
                            )))?,
                    ),
                };
                fields.expires_at = Some(expires_at);
            }
            other => return Err(unknown_field(other)),
        }
    }
    Ok(fields)
}

/// A JSON integer written with digits only: no sign, fraction or exponent.
fn unsigned(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}
