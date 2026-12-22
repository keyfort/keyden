//! GraphQL operation classification for single-endpoint APIs.
//!
//! A POST to `/graphql` is not enough for `access.actions`. Keyden reads
//! the executable document so policy can allow queries and gate mutations.
//! Classification looks only at top-level operation definitions. Field
//! names, fragments, strings, and comments cannot change the result.
//! Anything unreadable, ambiguous, or persisted without a document fails
//! closed as `mutation`.

use serde_json::Value;

/// Classify a GraphQL request body as `query`, `mutation`, or
/// `subscription`. Returns `None` when the body is not GraphQL.
/// Unparseable GraphQL fails closed as `mutation`.
#[must_use]
pub fn operation_kind(body: &[u8]) -> Option<&'static str> {
    let value: Value = serde_json::from_slice(body).ok()?;
    let query = value.get("query").and_then(Value::as_str)?;
    let operation_name = value.get("operationName").and_then(Value::as_str);
    Some(classify_document(query, operation_name))
}

/// Policy path for a GraphQL call: `/graphql` → `/graphql/mutation`.
#[must_use]
pub fn policy_path(http_path: &str, body: &[u8]) -> Option<String> {
    let kind = operation_kind(body)?;
    let trimmed = http_path.trim_end_matches('/');
    if trimmed.is_empty() {
        Some(format!("/{kind}"))
    } else {
        Some(format!("{trimmed}/{kind}"))
    }
}

fn classify_document(src: &str, operation_name: Option<&str>) -> &'static str {
    let mut lex = Lexer::new(src);
    let mut ops: Vec<(&'static str, Option<String>)> = Vec::new();
    loop {
        lex.skip_ignored();
        if lex.eof() {
            break;
        }
        if lex.eat_byte(b'{') {
            ops.push(("query", None));
            if !lex.skip_selection_set_body() {
                return "mutation";
            }
            continue;
        }
        let Some(word) = lex.ident() else {
            return "mutation";
        };
        match word.as_str() {
            "query" | "mutation" | "subscription" => {
                let kind = match word.as_str() {
                    "query" => "query",
                    "mutation" => "mutation",
                    _ => "subscription",
                };
                match lex.operation_tail() {
                    Some(name) => ops.push((kind, name)),
                    None => return "mutation",
                }
            }
            "fragment" => {
                if !lex.skip_fragment() {
                    return "mutation";
                }
            }
            _ => return "mutation",
        }
    }
    match ops.as_slice() {
        [] => "mutation",
        [(kind, _)] => kind,
        many => {
            let Some(want) = operation_name.filter(|s| !s.is_empty()) else {
                return "mutation";
            };
            many.iter()
                .find(|(_, name)| name.as_deref() == Some(want))
                .map(|(kind, _)| *kind)
                .unwrap_or("mutation")
        }
    }
}

struct Lexer<'a> {
    bytes: &'a [u8],
    i: usize,
}

impl<'a> Lexer<'a> {
    fn new(src: &'a str) -> Self {
        let bytes = src.as_bytes();
        let i = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
            3
        } else {
            0
        };
        Self { bytes, i }
    }

    fn eof(&self) -> bool {
        self.i >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.i).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.i += 1;
        Some(b)
    }

    fn eat_byte(&mut self, want: u8) -> bool {
        if self.peek() == Some(want) {
            self.i += 1;
            true
        } else {
            false
        }
    }

    fn skip_ignored(&mut self) {
        loop {
            match self.peek() {
                Some(b' ' | b'\t' | b'\n' | b'\r' | b',') => {
                    self.i += 1;
                }
                Some(b'#') => {
                    self.i += 1;
                    while let Some(b) = self.peek() {
                        self.i += 1;
                        if b == b'\n' {
                            break;
                        }
                    }
                }
                _ => break,
            }
        }
    }

    fn ident(&mut self) -> Option<String> {
        let start = self.i;
        match self.peek() {
            Some(b) if is_name_start(b) => self.i += 1,
            _ => return None,
        }
        while matches!(self.peek(), Some(b) if is_name_continue(b)) {
            self.i += 1;
        }
        std::str::from_utf8(&self.bytes[start..self.i])
            .ok()
            .map(str::to_string)
    }

    fn operation_tail(&mut self) -> Option<Option<String>> {
        self.skip_ignored();
        let name = if matches!(self.peek(), Some(b) if is_name_start(b)) {
            self.ident()
        } else {
            None
        };
        self.skip_ignored();
        if self.eat_byte(b'(') && !self.skip_balanced(b'(', b')') {
            return None;
        }
        if !self.skip_directives() {
            return None;
        }
        self.skip_ignored();
        if !self.eat_byte(b'{') || !self.skip_selection_set_body() {
            return None;
        }
        Some(name)
    }

    fn skip_fragment(&mut self) -> bool {
        self.skip_ignored();
        if self.ident().is_none() {
            return false;
        }
        self.skip_ignored();
        if self.ident().as_deref() != Some("on") {
            return false;
        }
        self.skip_ignored();
        if self.ident().is_none() {
            return false;
        }
        if !self.skip_directives() {
            return false;
        }
        self.skip_ignored();
        self.eat_byte(b'{') && self.skip_selection_set_body()
    }

    fn skip_directives(&mut self) -> bool {
        loop {
            self.skip_ignored();
            if !self.eat_byte(b'@') {
                return true;
            }
            if self.ident().is_none() {
                return false;
            }
            self.skip_ignored();
            if self.eat_byte(b'(') && !self.skip_balanced(b'(', b')') {
                return false;
            }
        }
    }

    fn skip_selection_set_body(&mut self) -> bool {
        self.skip_balanced(b'{', b'}')
    }

    fn skip_balanced(&mut self, open: u8, close: u8) -> bool {
        let mut depth = 1usize;
        while let Some(b) = self.bump() {
            match b {
                b'#' => {
                    while let Some(n) = self.bump() {
                        if n == b'\n' {
                            break;
                        }
                    }
                }
                b'"' => {
                    if !self.skip_string() {
                        return false;
                    }
                }
                x if x == open => depth += 1,
                x if x == close => {
                    depth -= 1;
                    if depth == 0 {
                        return true;
                    }
                }
                _ => {}
            }
        }
        false
    }

    fn skip_string(&mut self) -> bool {
        // The opening `"` has already been consumed.
        if self.bytes[self.i..].starts_with(b"\"\"") {
            self.i += 2;
            while self.i < self.bytes.len() {
                if self.bytes[self.i..].starts_with(b"\"\"\"") {
                    self.i += 3;
                    return true;
                }
                if self.peek() == Some(b'\\') {
                    self.i += 1;
                    let _ = self.bump();
                    continue;
                }
                self.i += 1;
            }
            return false;
        }
        while let Some(b) = self.bump() {
            match b {
                b'\\' => {
                    let _ = self.bump();
                }
                b'"' => return true,
                b'\n' => return false,
                _ => {}
            }
        }
        false
    }
}

fn is_name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_name_continue(b: u8) -> bool {
    is_name_start(b) || b.is_ascii_digit()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_query_mutation_and_anonymous() {
        assert_eq!(
            operation_kind(br#"{"query":"query { viewer { login } }"}"#),
            Some("query")
        );
        assert_eq!(
            operation_kind(br#"{"query":"mutation { deleteBoard { id } }"}"#),
            Some("mutation")
        );
        assert_eq!(
            operation_kind(br#"{"query":"{ viewer { login } }"}"#),
            Some("query")
        );
        assert_eq!(
            policy_path("/graphql", br#"{"query":"mutation { x }"}"#).as_deref(),
            Some("/graphql/mutation")
        );
    }

    #[test]
    fn ignores_keywords_inside_strings_comments_and_selection_sets() {
        assert_eq!(
            operation_kind(br##"{"query":"# mutation\nquery { field(arg: \"mutation\") }"}"##),
            Some("query")
        );
        assert_eq!(
            operation_kind(br#"{"query":"query { mutation }"}"#),
            Some("query")
        );
        assert_eq!(
            operation_kind(br#"{"query":"fragment F on T { mutation }\nquery { ...F }"}"#),
            Some("query")
        );
        assert_eq!(
            operation_kind(br#"{"query":"query { f(arg: \"\"\"mutation\"\"\") }"}"#),
            Some("query")
        );
    }

    #[test]
    fn multiple_operations_need_a_matching_name() {
        let body = br#"{"query":"query A { a } mutation B { b }","operationName":"A"}"#;
        assert_eq!(operation_kind(body), Some("query"));
        let unnamed = br#"{"query":"query A { a } mutation B { b }"}"#;
        assert_eq!(operation_kind(unnamed), Some("mutation"));
        let named_mutation = br#"{"query":"query A { a } mutation B { b }","operationName":"B"}"#;
        assert_eq!(operation_kind(named_mutation), Some("mutation"));
    }

    #[test]
    fn non_graphql_body_is_none() {
        assert_eq!(operation_kind(br#"{"amount":100}"#), None);
        assert_eq!(operation_kind(b"not-json"), None);
    }

    #[test]
    fn unreadable_document_fails_closed() {
        assert_eq!(
            operation_kind(br#"{"query":"mutation {"}"#),
            Some("mutation")
        );
        assert_eq!(
            operation_kind(br#"{"query":"not graphql"}"#),
            Some("mutation")
        );
    }
}
