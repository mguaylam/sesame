//! The small subset of CBOR handling CTAP needs.
//!
//! Requests are built as [`Value`]s with their map keys already in CTAP2
//! canonical order; responses are decoded into [`Value`]s and read through
//! [`Fields`].

use ciborium::Value;

use crate::error::{Error, Result};

/// Encodes a request. ciborium writes definite lengths and the shortest
/// integer forms, which together with ordered keys is CTAP2 canonical CBOR.
pub(crate) fn encode(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).expect("writing to a Vec cannot fail");
    out
}

/// Decodes a response body.
pub(crate) fn decode(bytes: &[u8]) -> Result<Value> {
    ciborium::from_reader(bytes).map_err(|_| Error::Malformed("invalid CBOR"))
}

/// An integer value.
pub(crate) fn int(n: i64) -> Value {
    Value::Integer(n.into())
}

/// A byte string value.
pub(crate) fn bytes(b: &[u8]) -> Value {
    Value::Bytes(b.to_vec())
}

/// A map with integer keys. The keys must be given in canonical order.
pub(crate) fn map(entries: Vec<(i64, Value)>) -> Value {
    debug_assert!(
        entries.windows(2).all(|w| canonical_less(w[0].0, w[1].0)),
        "map keys out of canonical order"
    );
    Value::Map(entries.into_iter().map(|(k, v)| (int(k), v)).collect())
}

/// A map with text keys. The keys must be given in canonical order:
/// shorter keys first, then bytewise.
pub(crate) fn text_map(entries: Vec<(&str, Value)>) -> Value {
    debug_assert!(
        entries.windows(2).all(|w| (w[0].0.len(), w[0].0) < (w[1].0.len(), w[1].0)),
        "map keys out of canonical order"
    );
    Value::Map(entries.into_iter().map(|(k, v)| (Value::Text(k.to_owned()), v)).collect())
}

/// CTAP2 canonical order of integer keys: by encoded length, then bytewise.
/// For the small keys CTAP uses this is 0, 1, …, 23, then -1, -2, …, -24.
fn canonical_less(a: i64, b: i64) -> bool {
    let encode_key = |k: i64| encode(&int(k));
    let (a, b) = (encode_key(a), encode_key(b));
    (a.len(), a) < (b.len(), b)
}

/// Read access to a decoded CBOR map.
#[derive(Clone, Copy)]
pub(crate) struct Fields<'a>(&'a [(Value, Value)]);

impl<'a> Fields<'a> {
    pub(crate) fn of(value: &'a Value) -> Result<Self> {
        value
            .as_map()
            .map(|entries| Self(entries))
            .ok_or(Error::Malformed("expected a map"))
    }

    fn find(&self, matches: impl Fn(&Value) -> bool) -> Option<&'a Value> {
        self.0.iter().find(|(k, _)| matches(k)).map(|(_, v)| v)
    }

    /// The value under integer key `key`.
    pub(crate) fn get(&self, key: i64) -> Option<&'a Value> {
        self.find(|k| k.as_integer().is_some_and(|i| i128::from(i) == i128::from(key)))
    }

    /// The value under text key `key`.
    pub(crate) fn get_text_key(&self, key: &str) -> Option<&'a Value> {
        self.find(|k| k.as_text() == Some(key))
    }

    /// Every entry with a text key, in the order received.
    pub(crate) fn text_entries(&self) -> impl Iterator<Item = (&'a str, &'a Value)> {
        self.0.iter().filter_map(|(k, v)| Some((k.as_text()?, v)))
    }
}

/// Typed views of a single value.
pub(crate) trait ValueExt {
    fn uint(&self) -> Option<u64>;
    fn sint(&self) -> Option<i64>;
}

impl ValueExt for Value {
    fn uint(&self) -> Option<u64> {
        self.as_integer().and_then(|i| u64::try_from(i128::from(i)).ok())
    }

    fn sint(&self) -> Option<i64> {
        self.as_integer().and_then(|i| i64::try_from(i128::from(i)).ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_keys_are_ordered_positive_then_negative() {
        assert!(canonical_less(1, 3));
        assert!(canonical_less(23, -1));
        assert!(canonical_less(-1, -2));
        assert!(canonical_less(-24, 24));
    }

    #[test]
    fn maps_encode_canonically() {
        let value = map(vec![(1, int(2)), (2, bytes(&[0xaa]))]);
        assert_eq!(encode(&value), [0xa2, 0x01, 0x02, 0x02, 0x41, 0xaa]);
    }

    #[test]
    fn fields_find_integer_and_text_keys() {
        let value = Value::Map(vec![
            (int(1), int(7)),
            (Value::Text("id".into()), Value::Text("example.com".into())),
        ]);
        let fields = Fields::of(&value).unwrap();
        assert_eq!(fields.get(1).and_then(Value::uint), Some(7));
        assert_eq!(fields.get_text_key("id").and_then(Value::as_text), Some("example.com"));
        assert!(fields.get(2).is_none());
    }
}
