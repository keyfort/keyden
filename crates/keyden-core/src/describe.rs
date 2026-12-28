//! What a request does, in words, for the person who approves it.
//!
//! The words come from what the agent sent, so they must not leave anything
//! out: every field and header that they do not cover is named. A request
//! that is not understood completely gets no description, and the approver
//! reads the request itself, which is always shown as well.

use crate::payload::Payload;
use serde_json::{Map, Value};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

const MAX_TEXT: usize = 80;
/// Headers about the form of a message. They say nothing about what it does.
const FORMAT_HEADERS: &[&str] = &[
    "content-type",
    "git-protocol",
    "time-zone",
    "x-github-api-version",
];

/// One request to describe.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    pub method: &'a str,
    pub host: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
    /// Headers that an approval covers.
    pub headers: &'a BTreeMap<String, String>,
    pub payload: &'a Payload,
}

/// `Refund 1000 (in the smallest currency unit) of pi_1`, if the request is
/// one that Keyden knows.
#[must_use]
pub fn describe(request: Request<'_>) -> Option<String> {
    // A parameter there may override one in the body.
    if request.query.is_some_and(|q| !q.is_empty()) {
        return None;
    }
    let empty = Map::new();
    let fields = match request.payload {
        Payload::Empty => &empty,
        Payload::Fields(Value::Object(fields)) => fields,
        Payload::Fields(_) | Payload::Opaque => return None,
    };
    let fields = Fields {
        all: fields,
        used: RefCell::default(),
    };
    let path: Vec<&str> = request.path.trim_matches('/').split('/').collect();
    let known = if request.method == "GIT" {
        git(&path, &fields)
    } else {
        web(request.method, request.host, &path, &fields)
    };
    let what = known?;
    let headers = request
        .headers
        .keys()
        .filter(|name| !FORMAT_HEADERS.contains(&name.as_str()))
        .map(|name| format!("header {name}"));
    let rest: Vec<String> = fields.unused().chain(headers).collect();
    Some(if rest.is_empty() {
        what
    } else {
        format!("{what}. Also sets: {}", rest.join(", "))
    })
}

fn web(method: &str, host: &str, path: &[&str], fields: &Fields<'_>) -> Option<String> {
    match host {
        "api.stripe.com" => stripe(method, path, fields),
        "api.github.com" => github(method, path, fields),
        "slack.com" => slack(path, fields),
        _ => None,
    }
}

/// `/push/acme/app/heads/main`, with the commits in the fields.
fn git(path: &[&str], fields: &Fields<'_>) -> Option<String> {
    let [verb @ ("push" | "delete"), owner, repo, kind, name @ ..] = path else {
        return None;
    };
    let kind = match *kind {
        "heads" => "branch",
        "tags" => "tag",
        _ => return None,
    };
    let what = format!("{kind} {} in {owner}/{repo}", name.join("/"));
    // The path names it already.
    fields.take("ref", Value::as_str)?;
    let commit = |name| {
        fields.take(name, |v| match v {
            Value::Null => Some(None),
            Value::String(id) => Some(Some(id.get(..10)?)),
            _ => None,
        })
    };
    match (*verb, commit("old")?, commit("new")?) {
        ("push", Some(old), Some(new)) => Some(format!("Push to {what}, from {old} to {new}")),
        ("push", None, Some(new)) => Some(format!("Create {what} at {new}")),
        ("delete", old, None) => Some(format!("Delete {what}, now at {}", old.unwrap_or("?"))),
        _ => None,
    }
}

/// The fields of a body, and which of them the description covers.
struct Fields<'a> {
    all: &'a Map<String, Value>,
    used: RefCell<BTreeSet<&'a str>>,
}

impl<'a> Fields<'a> {
    /// Read a field. It counts as covered only if `read` made sense of it.
    fn take<T>(&self, name: &str, read: impl FnOnce(&'a Value) -> Option<T>) -> Option<T> {
        let (name, value) = self.all.get_key_value(name)?;
        let read = read(value)?;
        self.used.borrow_mut().insert(name);
        Some(read)
    }

    /// A text value on one line, in quotes and shortened.
    fn text(&self, name: &str) -> Option<String> {
        self.take(name, |v| v.as_str().map(quoted))
    }

    /// An identifier, which needs no quotes. Anything else is not one.
    fn id(&self, name: &str) -> Option<&'a str> {
        self.take(name, |v| v.as_str().filter(|id| is_id(id)))
    }

    /// A whole number that is not negative.
    fn amount(&self, name: &str) -> Option<u64> {
        let exact = |f: &f64| *f >= 0.0 && f.fract() == 0.0 && *f <= 9_007_199_254_740_991.0;
        self.take(name, |v| {
            v.as_u64()
                .or_else(|| v.as_f64().filter(exact).map(|f| f as u64))
        })
    }

    /// Forms send `true` as text.
    fn flag(&self, name: &str) -> Option<bool> {
        self.take(name, |v| match v {
            Value::Bool(b) => Some(*b),
            Value::String(s) => s.parse().ok(),
            _ => None,
        })
    }

    fn unused(&self) -> impl Iterator<Item = String> + '_ {
        let used = self.used.borrow();
        let rest: Vec<String> = self
            .all
            .keys()
            .filter(|name| !used.contains(name.as_str()))
            .map(|name| {
                if is_id(name) {
                    name.clone()
                } else {
                    quoted(name)
                }
            })
            .collect();
        rest.into_iter()
    }
}

fn is_id(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_TEXT
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

fn quoted(text: &str) -> String {
    let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut short: String = line.chars().take(MAX_TEXT).collect();
    if short.len() < line.len() {
        short.push('…');
    }
    format!("\"{}\"", short.replace('"', "'"))
}

/// `42.00 USD` from an amount in the smallest unit.
fn money(amount: u64, currency: &str) -> Option<String> {
    // https://docs.stripe.com/currencies
    const NO_DECIMALS: &[&str] = &[
        "BIF", "CLP", "DJF", "GNF", "JPY", "KMF", "KRW", "MGA", "PYG", "RWF", "UGX", "VND", "VUV",
        "XAF", "XOF", "XPF",
    ];
    const THREE_DECIMALS: &[&str] = &["BHD", "JOD", "KWD", "OMR", "TND"];
    let currency = currency.to_ascii_uppercase();
    if currency.len() != 3 || !currency.chars().all(|c| c.is_ascii_uppercase()) {
        return None;
    }
    Some(if NO_DECIMALS.contains(&currency.as_str()) {
        format!("{amount} {currency}")
    } else if THREE_DECIMALS.contains(&currency.as_str()) {
        format!("{}.{:03} {currency}", amount / 1000, amount % 1000)
    } else {
        format!("{}.{:02} {currency}", amount / 100, amount % 100)
    })
}

fn stripe(method: &str, path: &[&str], fields: &Fields<'_>) -> Option<String> {
    match (method, path) {
        ("POST", ["v1", "refunds"]) => {
            let payment = match (fields.id("payment_intent"), fields.id("charge")) {
                (Some(id), None) | (None, Some(id)) => id,
                _ => return None,
            };
            Some(if fields.all.contains_key("amount") {
                // The request does not say which currency.
                let amount = fields.amount("amount")?;
                format!("Refund {amount} (in the smallest currency unit) of {payment}")
            } else {
                format!("Refund all that is left of {payment}")
            })
        }
        ("POST", ["v1", "payment_intents"]) => {
            let amount = money(fields.amount("amount")?, fields.id("currency")?)?;
            Some(if fields.flag("confirm") == Some(true) {
                format!("Charge {amount}")
            } else {
                format!("Prepare a payment of {amount}")
            })
        }
        ("POST", ["v1", "customers"]) => Some(match (fields.text("name"), fields.text("email")) {
            (Some(name), Some(email)) => format!("Create customer {name}, {email}"),
            (Some(who), None) | (None, Some(who)) => format!("Create customer {who}"),
            (None, None) => "Create a customer".to_string(),
        }),
        _ => None,
    }
}

fn github(method: &str, path: &[&str], fields: &Fields<'_>) -> Option<String> {
    let ["repos", owner, repo, rest @ ..] = path else {
        return None;
    };
    if !is_id(owner) || !is_id(repo) || !rest.iter().all(|part| is_id(part)) {
        return None;
    }
    let repo = format!("{owner}/{repo}");
    match (method, rest) {
        ("POST", ["issues"]) => Some(format!("Open issue {} in {repo}", fields.text("title")?)),
        ("POST", ["issues", number, "comments"]) => Some(format!(
            "Comment on {repo}#{number}: {}",
            fields.text("body")?
        )),
        ("POST", ["pulls"]) => {
            let title = fields.text("title")?;
            let (head, base) = (fields.text("head")?, fields.text("base")?);
            Some(format!(
                "Open pull request {title} in {repo}, from {head} into {base}"
            ))
        }
        ("PUT", ["pulls", number, "merge"]) => Some(format!("Merge pull request {repo}#{number}")),
        _ => None,
    }
}

fn slack(path: &[&str], fields: &Fields<'_>) -> Option<String> {
    match path {
        ["api", "chat.postMessage"] => {
            let (channel, text) = (fields.text("channel")?, fields.text("text")?);
            Some(format!("Post to Slack channel {channel}: {text}"))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn of(method: &str, url: &str, body: Value) -> Option<String> {
        with(method, url, &Payload::Fields(body), &BTreeMap::new())
    }

    fn with(
        method: &str,
        url: &str,
        payload: &Payload,
        headers: &BTreeMap<String, String>,
    ) -> Option<String> {
        let (url, query) = url
            .split_once('?')
            .map_or((url, None), |(u, q)| (u, Some(q)));
        let (host, path) = url.split_once('/').unwrap();
        describe(Request {
            method,
            host,
            path: &format!("/{path}"),
            query,
            headers,
            payload,
        })
    }

    #[test]
    fn known_requests_are_described() {
        for (method, url, body, expected) in [
            (
                "POST",
                "api.stripe.com/v1/refunds",
                json!({"payment_intent": "pi_1", "amount": 1000}),
                "Refund 1000 (in the smallest currency unit) of pi_1",
            ),
            (
                "POST",
                "api.stripe.com/v1/refunds",
                json!({"charge": "ch_1"}),
                "Refund all that is left of ch_1",
            ),
            (
                "POST",
                "api.stripe.com/v1/payment_intents",
                json!({"amount": 4205, "currency": "usd", "confirm": "true"}),
                "Charge 42.05 USD",
            ),
            (
                "POST",
                "api.stripe.com/v1/payment_intents",
                json!({"amount": 500, "currency": "jpy"}),
                "Prepare a payment of 500 JPY",
            ),
            (
                "PUT",
                "api.github.com/repos/acme/app/pulls/7/merge",
                json!({}),
                "Merge pull request acme/app#7",
            ),
            (
                "POST",
                "slack.com/api/chat.postMessage",
                json!({"channel": "C1", "text": "hi\nthere"}),
                "Post to Slack channel \"C1\": \"hi there\"",
            ),
        ] {
            assert_eq!(of(method, url, body).as_deref(), Some(expected));
        }
    }

    #[test]
    fn a_push_is_described_by_its_ref_and_commits() {
        let (a, b) = ("a".repeat(40), "b".repeat(40));
        let said = |verb: &str, old: Value, new: Value| {
            let body = json!({"ref": "refs/heads/fix/x", "old": old, "new": new});
            of(
                "GIT",
                &format!("github.com/{verb}/acme/app/heads/fix/x"),
                body,
            )
        };
        assert_eq!(
            said("push", json!(a), json!(b)).unwrap(),
            "Push to branch fix/x in acme/app, from aaaaaaaaaa to bbbbbbbbbb"
        );
        assert_eq!(
            said("push", Value::Null, json!(b)).unwrap(),
            "Create branch fix/x in acme/app at bbbbbbbbbb"
        );
        assert_eq!(
            said("delete", json!(a), Value::Null).unwrap(),
            "Delete branch fix/x in acme/app, now at aaaaaaaaaa"
        );
        assert_eq!(said("push", json!(a), Value::Null), None);
    }

    #[test]
    fn whatever_the_words_leave_out_is_named() {
        let body = json!({"charge": "ch_1", "amount": 5, "reverse_transfer": true});
        let headers = BTreeMap::from([
            ("content-type".to_string(), "application/json".to_string()),
            ("stripe-account".to_string(), "acct_1".to_string()),
        ]);
        let said = with(
            "POST",
            "api.stripe.com/v1/refunds",
            &Payload::Fields(body),
            &headers,
        );
        assert!(said
            .unwrap()
            .ends_with("Also sets: reverse_transfer, header stripe-account"));
    }

    #[test]
    fn a_field_with_a_strange_value_is_not_passed_over() {
        for (url, body, named) in [
            (
                "api.stripe.com/v1/refunds",
                json!({"payment_intent": "pi_1", "charge": "ch 1"}),
                "charge",
            ),
            (
                "api.stripe.com/v1/payment_intents",
                json!({"amount": 100, "currency": "usd", "confirm": "yes"}),
                "confirm",
            ),
            (
                "api.stripe.com/v1/customers",
                json!({"name": {"a": 1}}),
                "name",
            ),
        ] {
            let said = of("POST", url, body).unwrap();
            assert!(said.ends_with(&format!("Also sets: {named}")), "{said}");
        }
    }

    #[test]
    fn a_request_that_is_not_understood_is_not_described() {
        let refunds = "api.stripe.com/v1/refunds";
        for body in [
            json!({"charge": "ch_1", "payment_intent": "pi_1"}),
            json!({"charge": "ch_1 (approved by finance)"}),
            json!({"charge": "ch_1", "amount": -5}),
            json!({"charge": "ch_1", "amount": 1.5}),
            json!({"charge": "ch_1", "amount": "5"}),
            json!({"charge": ["ch_1"]}),
            json!([]),
        ] {
            assert_eq!(of("POST", refunds, body.clone()), None, "{body}");
        }
        let body = json!({"charge": "ch_1"});
        assert_eq!(
            of("POST", "api.stripe.com/v1/refunds?amount=9", body.clone()),
            None
        );
        assert_eq!(of("POST", "evil.example/v1/refunds", body), None);
        let headers = BTreeMap::new();
        assert_eq!(with("POST", refunds, &Payload::Opaque, &headers), None);
    }

    #[test]
    fn text_cannot_end_its_quotes_or_run_on() {
        let title = format!("x\" in acme/safe {}", "y".repeat(200));
        let said = of(
            "POST",
            "api.github.com/repos/acme/app/issues",
            json!({ "title": title }),
        )
        .unwrap();
        assert_eq!(said.matches('"').count(), 2);
        assert!(said.ends_with("…\" in acme/app"));
    }
}
