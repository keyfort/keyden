//! Starter policies written when a service is added.
//!
//! The defaults favour a safe first run: reads work, writes wait for a
//! person, and deletes are refused.

use keyden_types::SecretRef;

/// Role an approver needs in generated policies.
pub const OPERATOR_ROLE: &str = "operator";

/// Which defaults suit the API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StarterKind {
    /// Business APIs: a write changes real data, so a person approves it.
    Rest,
    /// GraphQL APIs: queries and mutations share one `POST` path, which
    /// the broker splits into `/graphql/query` and `/graphql/mutation`.
    Graphql,
    /// APIs whose method does not say whether a request writes. Each entry is
    /// a method and a path pattern. What is in no list is refused.
    Listed {
        reads: &'static [&'static str],
        writes: &'static [&'static str],
        deletes: &'static [&'static str],
    },
    /// Model APIs: every call is a `POST`, so approval would block all use.
    Model,
}

impl StarterKind {
    /// A git host: reading is free, and each push waits for a person.
    pub const GIT: Self = Self::Listed {
        reads: &["GIT fetch/*"],
        writes: &["GIT push/*"],
        deletes: &["GIT delete/*"],
    };
}

/// File name of the generated policy for a service.
#[must_use]
pub fn file_name(service: &str) -> String {
    format!("service-{service}.yaml")
}

/// Render the starter policy for one service. `path_prefix` is the
/// upstream's own path, empty for most APIs.
#[must_use]
pub fn render(
    service: &str,
    host: &str,
    path_prefix: &str,
    secret_ref: &SecretRef,
    kind: StarterKind,
) -> String {
    let base = format!("{host}{}", path_prefix.trim_end_matches('/'));
    let secret = secret_ref.as_full();
    let rule = |name: &str, effect: &str, actions: &[String], extra: &str| {
        let actions = actions
            .iter()
            .map(|a| format!("        - \"{a}\"\n"))
            .collect::<String>();
        format!(
            "  - name: {service}-{name}\n    effect: {effect}\n    when:\n      principal:\n        \
             type: agent\n    access:\n      secrets: [\"{secret}\"]\n      operations: [\"read\"]\n      \
             delivery: [\"proxy\"]\n      actions:\n{actions}{extra}"
        )
    };
    let on = |methods: &[&str]| -> Vec<String> {
        methods.iter().map(|m| format!("{m} {base}/*")).collect()
    };
    let listed = |entries: &[&str]| -> Vec<String> {
        entries
            .iter()
            .filter_map(|entry| entry.split_once(' '))
            .map(|(method, path)| format!("{method} {base}/{path}"))
            .collect()
    };
    let deletes = match kind {
        StarterKind::Listed { deletes, .. } => listed(deletes),
        _ => on(&["DELETE"]),
    };
    let deny = rule("deletes", "deny", &deletes, "");
    let (summary, rules) = match kind {
        StarterKind::Rest | StarterKind::Graphql | StarterKind::Listed { .. } => {
            let (reads, writes) = match kind {
                StarterKind::Graphql => (
                    vec![format!("POST {base}/graphql/query")],
                    vec![format!("POST {base}/graphql/mutation")],
                ),
                StarterKind::Listed { reads, writes, .. } => (listed(reads), listed(writes)),
                _ => (on(&["GET", "HEAD"]), on(&["POST", "PUT", "PATCH"])),
            };
            let summary = if matches!(kind, StarterKind::Listed { .. }) {
                "Agents may do what is listed as reads. Each write listed waits for you to\n# approve that exact request. Everything else is refused."
            } else {
                "Agents may read. Each write waits for you to approve that exact\n# request. Deletes are refused."
            };
            (
                summary,
                [
                    rule("reads", "allow", &reads, ""),
                    rule(
                        "writes",
                        "require_approval",
                        &writes,
                        &format!(
                            "      approvers: [\"role:{OPERATOR_ROLE}\"]\n      min_approvals: 1\n      ttl: 15m\n      approval_binding: exact_request\n"
                        ),
                    ),
                    deny,
                ]
                .concat(),
            )
        }
        StarterKind::Model => (
            "Agents may call the model API. Deletes are refused.",
            [
                rule("calls", "allow", &on(&["GET", "HEAD", "POST"]), ""),
                deny,
            ]
            .concat(),
        ),
    };
    format!(
        "# Starter policy for {service}, written by Keyden. Edit it to fit.\n# {summary}\npolicyVersion: 1\nname: service-{service}\nrules:\n{rules}"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{self, DecisionKind, Delivery, EvalContext};
    use keyden_types::{Operation, Principal, PrincipalType};

    fn decide(kind: StarterKind, ptype: PrincipalType, action: &str) -> DecisionKind {
        let secret = SecretRef::parse("keychain/stripe").unwrap();
        let yaml = render("stripe", "api.stripe.com", "", &secret, kind);
        let file: policy::PolicyFile = serde_yaml::from_str(&yaml).unwrap();
        let files = [file];
        assert_eq!(policy::lint(&files), Vec::<String>::new());
        let who = Principal {
            id: "p".into(),
            principal_type: ptype,
            attributes: Default::default(),
        };
        let eval = EvalContext::at(std::time::SystemTime::now(), None)
            .with_action(policy::parse_action(action).unwrap());
        policy::evaluate(
            &files,
            &who,
            &secret,
            Operation::Read,
            Some(Delivery::Proxy),
            &eval,
        )
        .kind
    }

    #[test]
    fn rest_reads_pass_writes_wait_and_deletes_are_refused() {
        let agent = |a| decide(StarterKind::Rest, PrincipalType::Agent, a);
        assert_eq!(
            agent("GET api.stripe.com/v1/customers/cus_1"),
            DecisionKind::Allow
        );
        assert_eq!(
            agent("POST api.stripe.com/v1/refunds"),
            DecisionKind::RequireApproval
        );
        assert_eq!(
            agent("DELETE api.stripe.com/v1/customers/cus_1"),
            DecisionKind::Deny
        );
        assert_eq!(agent("GET evil.example/v1/customers"), DecisionKind::Deny);
    }

    #[test]
    fn listed_writes_wait_whatever_the_method_and_the_rest_is_refused() {
        let kind = StarterKind::Listed {
            reads: &["GET conversations.list", "POST conversations.list"],
            writes: &["* chat.*"],
            deletes: &["* chat.delete"],
        };
        for method in ["GET", "POST"] {
            for (path, expected) in [
                ("conversations.list", DecisionKind::Allow),
                ("chat.postMessage", DecisionKind::RequireApproval),
                ("chat.delete", DecisionKind::Deny),
                ("admin.users.remove", DecisionKind::Deny),
            ] {
                let action = format!("{method} api.stripe.com/{path}");
                assert_eq!(
                    decide(kind, PrincipalType::Agent, &action),
                    expected,
                    "{action}"
                );
            }
        }
    }

    #[test]
    fn a_name_cannot_turn_a_push_into_a_fetch() {
        for (action, expected) in [
            ("fetch/acme/app", DecisionKind::Allow),
            ("push/acme/app/heads/main", DecisionKind::RequireApproval),
            ("push/x/fetch/heads/fetch", DecisionKind::RequireApproval),
            ("delete/acme/app/heads/main", DecisionKind::Deny),
        ] {
            let action = format!("GIT api.stripe.com/{action}");
            assert_eq!(
                decide(StarterKind::GIT, PrincipalType::Agent, &action),
                expected,
                "{action}"
            );
        }
    }

    #[test]
    fn graphql_queries_pass_and_mutations_wait() {
        let agent = |a| decide(StarterKind::Graphql, PrincipalType::Agent, a);
        assert_eq!(
            agent("POST api.stripe.com/graphql/query"),
            DecisionKind::Allow
        );
        assert_eq!(
            agent("POST api.stripe.com/graphql/mutation"),
            DecisionKind::RequireApproval
        );
    }

    #[test]
    fn model_calls_pass_and_only_agents_match() {
        assert_eq!(
            decide(
                StarterKind::Model,
                PrincipalType::Agent,
                "POST api.stripe.com/v1/messages"
            ),
            DecisionKind::Allow
        );
        assert_eq!(
            decide(
                StarterKind::Rest,
                PrincipalType::Workload,
                "GET api.stripe.com/v1/customers"
            ),
            DecisionKind::Deny
        );
    }
}
