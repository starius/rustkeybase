//! msgpack helpers matching Keybase's go-codec usage (`MsgpackHandle{WriteExt: true}`).
//!
//! Encoding: `[]byte` is `bin`, strings are `str`, integers use the smallest representation (non-negative
//! values as uint formats), and struct maps have their keys sorted by codec name. Things we sign or hash
//! are built as [`rmpv::Value`] with [`map`], which sorts the keys, and serialized with [`encode`].
//!
//! Decoding is lenient where Go is: fixed byte arrays may arrive as `bin` or as an array of ints.

use crate::error::{Result, decode_err};
pub use rmpv::Value;
use serde::{Deserialize, Deserializer};

/// Serialize a value. rmpv already writes minimal-width integers and bin/str as given.
pub fn encode(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    rmpv::encode::write_value(&mut out, v).expect("writing to a Vec cannot fail");
    out
}

/// Decode exactly one value occupying the whole buffer.
pub fn decode(mut data: &[u8]) -> Result<Value> {
    let v = rmpv::decode::read_value(&mut data).map_err(decode_err)?;
    if !data.is_empty() {
        return Err(decode_err(format!(
            "{} trailing bytes after msgpack value",
            data.len()
        )));
    }
    Ok(v)
}

/// A msgpack map with string keys sorted by bytes (go-codec's struct-to-map order).
pub fn map<K: Into<String>>(entries: impl IntoIterator<Item = (K, Value)>) -> Value {
    let mut v: Vec<(String, Value)> = entries.into_iter().map(|(k, v)| (k.into(), v)).collect();
    v.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    Value::Map(v.into_iter().map(|(k, v)| (Value::from(k), v)).collect())
}

pub fn bin(b: impl Into<Vec<u8>>) -> Value {
    Value::Binary(b.into())
}

/// Look up a string key in a map value.
pub fn get<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.as_map()?
        .iter()
        .find(|(k, _)| k.as_str() == Some(key))
        .map(|(_, v)| v)
}

/// Like [`get`] but missing or nil is an error.
pub fn req<'a>(v: &'a Value, key: &str) -> Result<&'a Value> {
    match get(v, key) {
        Some(Value::Nil) | None => Err(decode_err(format!("missing field {key}"))),
        Some(x) => Ok(x),
    }
}

/// Bytes from either a `bin` or an array of small ints (go-codec writes `[N]byte` either way
/// depending on the code path).
pub fn as_bytes(v: &Value) -> Result<Vec<u8>> {
    match v {
        Value::Binary(b) => Ok(b.clone()),
        Value::Array(a) => a
            .iter()
            .map(|x| x.as_u64().and_then(|n| u8::try_from(n).ok()))
            .collect::<Option<Vec<u8>>>()
            .ok_or_else(|| decode_err("byte array has non-byte element")),
        _ => Err(decode_err("expected bin or byte array")),
    }
}

/// Fixed-size byte array from bin or array form.
pub fn as_array<const N: usize>(v: &Value) -> Result<[u8; N]> {
    as_bytes(v)?
        .try_into()
        .map_err(|b: Vec<u8>| decode_err(format!("expected {N} bytes, got {}", b.len())))
}

pub fn as_i64(v: &Value) -> Result<i64> {
    v.as_i64().ok_or_else(|| decode_err("expected integer"))
}

/// serde `deserialize_with` helper: `Vec<u8>` from bin or array.
pub fn de_bytes<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
    as_bytes(&Value::deserialize(d)?).map_err(serde::de::Error::custom)
}

/// serde `deserialize_with` helper: `[u8; N]` from bin or array.
pub fn de_array<'de, D: Deserializer<'de>, const N: usize>(d: D) -> Result<[u8; N], D::Error> {
    as_array(&Value::deserialize(d)?).map_err(serde::de::Error::custom)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimal_ints_and_sorted_keys() {
        let v = map([
            ("b", Value::from(200u64)),
            ("a", Value::from(-1i64)),
            ("ab", Value::from(127)),
        ]);
        // fixmap(3) "a" -1 "ab" 127 "b" uint8 200
        assert_eq!(encode(&v), hex::decode("83a161ffa261627fa162ccc8").unwrap());
        assert_eq!(
            encode(&Value::from(187200u64)),
            hex::decode("ce0002db40").unwrap()
        );
        assert_eq!(encode(&Value::from(34i64)), vec![34]);
        assert_eq!(
            encode(&Value::from(1_700_000_000i64)),
            hex::decode("ce6553f100").unwrap()
        );
    }

    #[test]
    fn bytes_either_form() {
        assert_eq!(
            as_bytes(&decode(&hex::decode("c4020102").unwrap()).unwrap()).unwrap(),
            vec![1, 2]
        );
        assert_eq!(
            as_array::<2>(&decode(&hex::decode("920102").unwrap()).unwrap()).unwrap(),
            [1, 2]
        );
        assert!(as_array::<3>(&decode(&hex::decode("920102").unwrap()).unwrap()).is_err());
        assert!(decode(&hex::decode("9201020304").unwrap()).is_err());
    }

    #[test]
    fn serde_helper() {
        #[derive(Deserialize)]
        struct S {
            #[serde(deserialize_with = "de_array")]
            n: [u8; 2],
            #[serde(deserialize_with = "de_bytes")]
            b: Vec<u8>,
        }
        let raw = encode(&map([
            ("n", bin(vec![7, 8])),
            ("b", Value::Array(vec![Value::from(9)])),
        ]));
        let s: S = rmp_serde::from_slice(&raw).unwrap();
        assert_eq!((s.n, s.b), ([7, 8], vec![9]));
    }
}
