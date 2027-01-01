use crate::errors::VerifyError;
use serde_json::Value;
use serde_json_canonicalizer::to_string as jcs_to_string;

pub const MAX_STATEMENT_BYTES: usize = 10 * 1024 * 1024;

/// A strictly-parsed JSON object: raw bytes + serde value.
#[derive(Debug, Clone)]
pub struct Statement {
    pub raw_json: Vec<u8>,
    pub value: Value,
}

pub fn parse_strict_statement(raw: &[u8]) -> Result<Statement, VerifyError> {
    if raw.len() > MAX_STATEMENT_BYTES {
        return Err(VerifyError::ResourceLimitError(format!(
            "payload exceeds {MAX_STATEMENT_BYTES} bytes"
        )));
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| VerifyError::ParseError("payload is not valid UTF-8".into()))?;
    check_no_duplicates(text)?;
    let raw_value: Value = serde_json::from_str(text)
        .map_err(|e| VerifyError::ParseError(format!("invalid JSON: {e}")))?;
    let object = raw_value
        .as_object()
        .ok_or_else(|| VerifyError::ParseError("payload is not a JSON object".into()))?
        .clone();
    if object.len() > MAX_STATEMENT_BYTES {
        return Err(VerifyError::ResourceLimitError(
            "excessive object size".into(),
        ));
    }
    reject_non_ijson(&raw_value)?;
    Ok(Statement {
        raw_json: raw.to_vec(),
        value: Value::Object(object),
    })
}

/// Strict duplicate-property detection over raw JSON text.
///
/// JSON-aware scanner: a string is a *key* only when it appears in object
/// position (immediately after `{` or `,`) AND is followed (after optional
/// whitespace) by `:`. Strings inside arrays or string values are ignored.
/// Handles escapes correctly.
pub fn check_no_duplicates(text: &str) -> Result<(), VerifyError> {
    let bytes = text.as_bytes();
    let mut idx = 0usize;
    // Stack of object key-sets; None entries mark array nesting levels.
    let mut stack: Vec<Option<std::collections::HashSet<Vec<u8>>>> = Vec::new();
    // After `{` or `,` inside an object we expect a key (or `}`).
    // Track "expect_key" per object level.
    let mut expect_key: Vec<bool> = Vec::new();

    // Skip whitespace helper
    let skip_ws = |mut i: usize| -> usize {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r') {
            i += 1;
        }
        i
    };

    // Read a JSON string starting at bytes[idx] == '"', return (raw bytes incl. quotes decoded key bytes, next idx).
    let read_string = |start: usize| -> Result<(Vec<u8>, usize), VerifyError> {
        let mut i = start + 1;
        let mut out: Vec<u8> = Vec::new();
        loop {
            if i >= bytes.len() {
                return Err(VerifyError::ParseError("unterminated string".into()));
            }
            let b = bytes[i];
            if b == b'"' {
                return Ok((out, i + 1));
            } else if b == b'\\' {
                i += 1;
                if i >= bytes.len() {
                    return Err(VerifyError::ParseError("unterminated escape".into()));
                }
                match bytes[i] {
                    b'"' => out.push(b'"'),
                    b'\\' => out.push(b'\\'),
                    b'/' => out.push(b'/'),
                    b'b' => out.push(0x08),
                    b'f' => out.push(0x0C),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'u' => {
                        if i + 4 >= bytes.len() {
                            return Err(VerifyError::ParseError("bad \\u escape".into()));
                        }
                        let hex = std::str::from_utf8(&bytes[i + 1..i + 5])
                            .map_err(|_| VerifyError::ParseError("bad \\u escape".into()))?;
                        let cp = u32::from_str_radix(hex, 16)
                            .map_err(|_| VerifyError::ParseError("bad \\u escape".into()))?;
                        // Handle surrogate pairs
                        let ch: char;
                        if (0xD800..0xDC00).contains(&cp) {
                            // high surrogate: expect \uDC00-\uDFFF
                            if i + 10 < bytes.len() && bytes[i + 5] == b'\\' && bytes[i + 6] == b'u'
                            {
                                let lo_hex = std::str::from_utf8(&bytes[i + 7..i + 11])
                                    .map_err(|_| VerifyError::ParseError("bad surrogate".into()))?;
                                let lo = u32::from_str_radix(lo_hex, 16)
                                    .map_err(|_| VerifyError::ParseError("bad surrogate".into()))?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err(VerifyError::ParseError("lone surrogate".into()));
                                }
                                let full = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                ch = char::from_u32(full).ok_or_else(|| {
                                    VerifyError::ParseError("bad codepoint".into())
                                })?;
                                i += 6; // consumed extra \uXXXX
                            } else {
                                return Err(VerifyError::ParseError("lone surrogate".into()));
                            }
                        } else if (0xDC00..0xE000).contains(&cp) {
                            return Err(VerifyError::ParseError("lone surrogate".into()));
                        } else {
                            ch = char::from_u32(cp)
                                .ok_or_else(|| VerifyError::ParseError("bad codepoint".into()))?;
                        }
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                        i += 4;
                    }
                    _ => {
                        return Err(VerifyError::ParseError("bad escape".into()));
                    }
                }
            } else if b < 0x20 {
                return Err(VerifyError::ParseError("unescaped control char".into()));
            } else {
                out.push(b);
            }
            i += 1;
        }
    };

    while idx < bytes.len() {
        idx = skip_ws(idx);
        if idx >= bytes.len() {
            break;
        }
        let b = bytes[idx];
        match b {
            b'{' => {
                stack.push(Some(std::collections::HashSet::new()));
                expect_key.push(true);
                idx += 1;
            }
            b'}' => {
                match stack.pop() {
                    Some(Some(_)) => {}
                    _ => return Err(VerifyError::ParseError("unbalanced object".into())),
                }
                expect_key.pop();
                // After closing, parent no longer expects a key
                if let Some(top) = expect_key.last_mut() {
                    *top = false;
                }
                idx += 1;
            }
            b'[' => {
                stack.push(None);
                idx += 1;
            }
            b']' => {
                match stack.pop() {
                    Some(None) => {}
                    _ => return Err(VerifyError::ParseError("unbalanced array".into())),
                }
                if let Some(top) = expect_key.last_mut() {
                    *top = false;
                }
                idx += 1;
            }
            b'"' => {
                let in_object_key_pos = !stack.is_empty()
                    && matches!(stack.last(), Some(Some(_)))
                    && *expect_key.last().unwrap_or(&false);
                let (decoded, next) = read_string(idx)?;
                if in_object_key_pos {
                    let j = skip_ws(next);
                    if j < bytes.len() && bytes[j] == b':' {
                        // It is a key: record duplicate
                        if let Some(Some(set)) = stack.last_mut() {
                            if !set.insert(decoded) {
                                return Err(VerifyError::ParseError(
                                    "duplicate property key".into(),
                                ));
                            }
                        }
                        idx = j + 1; // consume ':'
                        if let Some(top) = expect_key.last_mut() {
                            *top = false; // now parsing value
                        }
                        continue;
                    }
                }
                // string value
                idx = next;
                if let Some(top) = expect_key.last_mut() {
                    if matches!(stack.last(), Some(Some(_))) {
                        *top = false;
                    }
                }
            }
            b',' => {
                // After comma inside object -> expect key; inside array -> value
                if matches!(stack.last(), Some(Some(_))) {
                    if let Some(top) = expect_key.last_mut() {
                        *top = true;
                    }
                }
                idx += 1;
            }
            b':' => {
                return Err(VerifyError::ParseError("unexpected colon".into()));
            }
            _ => {
                // literals / numbers: skip token
                if let Some(top) = expect_key.last_mut() {
                    if matches!(stack.last(), Some(Some(_))) {
                        *top = false;
                    }
                }
                // Skip until a delimiter. Whitespace here must match `skip_ws`:
                // `is_ascii_whitespace` also stops at form feed, which nothing
                // else consumes, so the scan would never end.
                while idx < bytes.len()
                    && !matches!(
                        bytes[idx],
                        b',' | b'}' | b']' | b'"' | b'{' | b'[' | b' ' | b'\t' | b'\n' | b'\r'
                    )
                {
                    idx += 1;
                }
            }
        }
    }
    if !stack.is_empty() {
        return Err(VerifyError::ParseError("unbalanced JSON".into()));
    }
    Ok(())
}

/// Reject `null` anywhere (PLAN §2.13/§2.19: null prohibited unless schema
/// permits; no v1 field permits null). f64 non-finite is rejected by serde
/// already; all serde numbers are I-JSON compatible.
pub fn reject_non_ijson(value: &Value) -> Result<(), VerifyError> {
    match value {
        Value::Null => Err(VerifyError::SchemaError("null is not permitted".into())),
        Value::Number(_) => Ok(()),
        Value::String(_) => Ok(()),
        Value::Bool(_) => Ok(()),
        Value::Array(arr) => {
            for v in arr {
                reject_non_ijson(v)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for v in map.values() {
                reject_non_ijson(v)?;
            }
            Ok(())
        }
    }
}

pub fn jcs_canonicalize(value: &Value) -> Result<Vec<u8>, VerifyError> {
    let text = jcs_to_string(value)
        .map_err(|e| VerifyError::CanonicalityError(format!("JCS failed: {e}")))?;
    Ok(text.into_bytes())
}

pub fn is_canonical(raw: &[u8], value: &Value) -> bool {
    match jcs_canonicalize(value) {
        Ok(canonical) => canonical.as_slice() == raw,
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_duplicate_top_level_keys() {
        let bad = r#"{"a":1,"a":2}"#;
        assert!(check_no_duplicates(bad).is_err());
    }

    #[test]
    fn accepts_unique_keys() {
        let good = r#"{"a":1,"b":2}"#;
        assert!(check_no_duplicates(good).is_ok());
    }

    #[test]
    fn ignores_duplicate_string_values() {
        // Same string twice as VALUES must not trip duplicate detection.
        let good = r#"{"a":"x","b":"x"}"#;
        assert!(check_no_duplicates(good).is_ok());
        let arr = r#"{"a":["x","x"]}"#;
        assert!(check_no_duplicates(arr).is_ok());
    }

    #[test]
    fn rejects_nested_duplicates() {
        let bad = r#"{"a":{"b":1,"b":2}}"#;
        assert!(check_no_duplicates(bad).is_err());
    }

    #[test]
    fn form_feed_is_not_json_whitespace() {
        // Outside strings, the scanner used to loop forever on this byte.
        for raw in [
            "\u{c}",
            "{\"a\":1}\u{c}",
            "{\"a\":\u{c}1}",
            "{\"a\":1\u{c}}",
        ] {
            assert!(parse_strict_statement(raw.as_bytes()).is_err());
        }
    }

    #[test]
    fn rejects_null() {
        let value: Value = serde_json::from_str(r#"{"a":null}"#).unwrap();
        assert!(reject_non_ijson(&value).is_err());
    }

    #[test]
    fn canonical_roundtrip() {
        let value: Value = serde_json::from_str(r#"{"b":1,"a":2}"#).unwrap();
        let canonical = jcs_canonicalize(&value).unwrap();
        let recomputed =
            jcs_canonicalize(&serde_json::from_slice::<Value>(&canonical).unwrap()).unwrap();
        assert_eq!(canonical, recomputed);
    }

    #[test]
    fn canonical_sorts_keys() {
        let value: Value = serde_json::from_str(r#"{"b":1,"a":2}"#).unwrap();
        let canonical = jcs_canonicalize(&value).unwrap();
        assert_eq!(canonical, br#"{"a":2,"b":1}"#);
    }
}
