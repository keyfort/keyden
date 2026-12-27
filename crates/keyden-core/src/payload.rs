//! Reading request bodies the way an attacker would hope we do not.
//!
//! Policy and approvers judge a body the broker parsed, while the API
//! acts on the bytes it received. Anything the two could read differently
//! is refused or treated as unknown.

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use std::fmt;

/// What the broker could make of a request body.
#[derive(Debug, Clone, PartialEq)]
pub enum Payload {
    /// There is no body.
    Empty,
    /// Fields that policy can test.
    Fields(Value),
    /// There is a body, and the broker cannot say what is in it.
    Opaque,
}

/// The same key appears twice in one object. Parsers disagree on which
/// value wins.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("the JSON body repeats the key '{0}'; send each key once")]
pub struct DuplicateKey(pub String);

const MARK: &str = "duplicate key: ";

impl Payload {
    /// Read a body using its content type, falling back to its shape: an
    /// API may parse JSON that is labelled as something else.
    pub fn parse(content_type: Option<&str>, body: &[u8]) -> Result<Self, DuplicateKey> {
        if body.is_empty() {
            return Ok(Self::Empty);
        }
        let content_type = content_type.unwrap_or("").to_ascii_lowercase();
        let first = body.iter().find(|b| !b.is_ascii_whitespace());
        if content_type.contains("json") || matches!(first, Some(b'{' | b'[')) {
            return match parse_json(body) {
                Ok(v) => Ok(Self::Fields(v)),
                Err(JsonError::Duplicate(d)) => Err(d),
                Err(JsonError::Invalid(_)) => Ok(Self::Opaque),
            };
        }
        if content_type.starts_with("application/x-www-form-urlencoded") {
            return Ok(parse_form(body).map_or(Self::Opaque, Self::Fields));
        }
        Ok(Self::Opaque)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum JsonError {
    #[error(transparent)]
    Duplicate(DuplicateKey),
    #[error("not valid JSON: {0}")]
    Invalid(serde_json::Error),
}

/// Parse JSON, refusing objects that repeat a key.
pub fn parse_json(body: &[u8]) -> Result<Value, JsonError> {
    serde_json::from_slice::<Unique>(body)
        .map(|u| u.0)
        .map_err(|e| {
            let text = e.to_string();
            match text.strip_prefix(MARK) {
                // serde_json appends " at line L column C".
                Some(rest) => JsonError::Duplicate(DuplicateKey(
                    rest.rsplit_once(" at line ")
                        .map_or(rest, |(key, _)| key)
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(64)
                        .collect(),
                )),
                None => JsonError::Invalid(e),
            }
        })
}

struct Unique(Value);

impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Unique;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("JSON")
            }
            fn visit_bool<E>(self, v: bool) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_i64<E>(self, v: i64) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_u64<E>(self, v: u64) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_f64<E>(self, v: f64) -> Result<Unique, E> {
                Ok(Unique(
                    Number::from_f64(v).map_or(Value::Null, Value::Number),
                ))
            }
            fn visit_str<E>(self, v: &str) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_string<E>(self, v: String) -> Result<Unique, E> {
                Ok(Unique(v.into()))
            }
            fn visit_unit<E>(self) -> Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Unique, A::Error> {
                let mut out = Vec::new();
                while let Some(Unique(v)) = seq.next_element()? {
                    out.push(v);
                }
                Ok(Unique(Value::Array(out)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Unique, A::Error> {
                let mut out = Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if out.contains_key(&key) {
                        return Err(de::Error::custom(format!("{MARK}{key}")));
                    }
                    let Unique(v) = map.next_value()?;
                    out.insert(key, v);
                }
                Ok(Unique(Value::Object(out)))
            }
        }
        d.deserialize_any(V)
    }
}

/// Fields of a form body. `metadata[order]=7` is `metadata.order`, and
/// plain numbers become numbers, so one rule covers JSON and form APIs.
/// `None` when a field repeats or the structure is ambiguous.
fn parse_form(body: &[u8]) -> Option<Value> {
    let text = std::str::from_utf8(body).ok()?;
    let mut root = Map::new();
    for pair in text.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let (key, value) = (form_decode(k)?, form_decode(v)?);
        let mut path = key.split('[');
        let mut segs = vec![path.next()?.to_string()];
        for seg in path {
            segs.push(seg.strip_suffix(']')?.to_string());
        }
        // `items[]=a` is a list whose length and order we do not model.
        if segs.iter().any(String::is_empty) || segs.len() > 16 {
            return None;
        }
        let last = segs.pop()?;
        let mut node = &mut root;
        for seg in segs {
            node = node
                .entry(seg)
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()?;
        }
        if node.insert(last, form_value(value)).is_some() {
            return None;
        }
    }
    Some(Value::Object(root))
}

fn form_value(text: String) -> Value {
    let digits = text.strip_prefix('-').unwrap_or(&text);
    let plain = !digits.is_empty()
        && digits.len() <= 18
        && digits.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && digits.bytes().filter(|b| *b == b'.').count() <= 1
        && !digits.starts_with('.')
        && !digits.ends_with('.');
    if plain {
        // `007` stays a number: an API may well read it as 7.
        if let Some(n) = text.parse::<f64>().ok().and_then(Number::from_f64) {
            return Value::Number(n);
        }
    }
    Value::String(text)
}

fn form_decode(s: &str) -> Option<String> {
    let mut out = Vec::with_capacity(s.len());
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        match b {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = |c: u8| (c as char).to_digit(16);
                let (hi, lo) = (hex(bytes.next()?)?, hex(bytes.next()?)?);
                out.push(u8::try_from(hi * 16 + lo).ok()?);
            }
            _ => out.push(b),
        }
    }
    String::from_utf8(out).ok()
}

/// Make characters that change how text is displayed visible, such as
/// right-to-left overrides and zero-width spaces. Without this, a request
/// can look different to an approver from what it is.
#[must_use]
pub fn reveal_hidden(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let hidden = matches!(c,
            '\u{00AD}' | '\u{034F}' | '\u{061C}' | '\u{115F}' | '\u{1160}' | '\u{17B4}' | '\u{17B5}'
            | '\u{180B}'..='\u{180F}' | '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}' | '\u{3164}' | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}'
            | '\u{FFA0}' | '\u{E0000}'..='\u{E0FFF}')
            || (c.is_control() && !matches!(c, '\n' | '\t'));
        if hidden {
            out.push_str(&format!("\\u{{{:X}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn json_is_recognized_whatever_it_is_labelled() {
        for ct in [
            Some("application/json; charset=utf-8"),
            Some("text/plain"),
            None,
        ] {
            assert_eq!(
                Payload::parse(ct, br#" {"a":1}"#),
                Ok(Payload::Fields(json!({"a":1})))
            );
        }
        assert_eq!(Payload::parse(None, b""), Ok(Payload::Empty));
        assert_eq!(
            Payload::parse(Some("application/json"), b"{"),
            Ok(Payload::Opaque)
        );
        assert_eq!(
            Payload::parse(Some("text/csv"), b"a,b"),
            Ok(Payload::Opaque)
        );
    }

    #[test]
    fn repeated_keys_are_named_at_any_depth_and_however_escaped() {
        for (body, key) in [
            (r#"{"amount":1,"amount":2}"#, "amount"),
            (r#"{"a":[{"b":1,"\u0062":2}]}"#, "b"),
        ] {
            assert_eq!(
                Payload::parse(None, body.as_bytes()),
                Err(DuplicateKey(key.into()))
            );
        }
        assert!(Payload::parse(None, br#"{"a":{"x":1},"b":{"x":1}}"#).is_ok());
    }

    #[test]
    fn form_bodies_become_the_same_fields_as_json() {
        let ct = Some("application/x-www-form-urlencoded");
        assert_eq!(
            Payload::parse(ct, b"amount=4200&metadata%5Border%5D=A+7&fee=-1.5"),
            Ok(Payload::Fields(
                json!({"amount": 4200.0, "metadata": {"order": "A 7"}, "fee": -1.5})
            ))
        );
        for ambiguous in ["a=1&a=2", "a=1&a[b]=2", "items[]=1", "a=%zz", "a[b=1"] {
            assert_eq!(
                Payload::parse(ct, ambiguous.as_bytes()),
                Ok(Payload::Opaque),
                "{ambiguous}"
            );
        }
    }

    #[test]
    fn display_tricks_become_visible() {
        assert_eq!(
            reveal_hidden("pay \u{202E}001\u{200B}"),
            "pay \\u{202E}001\\u{200B}"
        );
        assert_eq!(reveal_hidden("\x1b[2J"), "\\u{1B}[2J");
        assert_eq!(reveal_hidden("café 日本\n\tok"), "café 日本\n\tok");
    }
}
