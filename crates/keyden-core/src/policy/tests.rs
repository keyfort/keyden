use super::*;
use keyden_types::{Operation, Principal, PrincipalType, SecretRef};
use std::time::SystemTime;

#[test]
fn glob_basic() {
    assert!(wildcard_match(
        "aws-sm/prod/db/*",
        "aws-sm/prod/db/password"
    ));
    assert!(wildcard_match("*", "anything"));
    assert!(wildcard_match("worker-*", "worker-42"));
    assert!(!wildcard_match("aws-sm/prod/db/*", "aws-sm/dev/db/x"));
    assert!(wildcard_match("a?c", "abc"));
    assert!(!wildcard_match("abc", "abd"));
}

#[test]
fn deny_beats_allow() {
    let yaml = r#"
policyVersion: 1
name: test
rules:
  - name: allow-all
    effect: allow
    access:
      secrets: ["*"]
      operations: ["read"]
  - name: deny-one
    effect: deny
    access:
      secrets: ["aws-sm/prod/*"]
      operations: ["read"]
"#;
    let files = vec![serde_yaml::from_str::<PolicyFile>(yaml).unwrap()];
    let p = Principal {
        id: "w1".into(),
        principal_type: PrincipalType::Workload,
        attributes: Default::default(),
    };
    let r = SecretRef::parse("aws-sm/prod/db/x").unwrap();
    let d = evaluate(
        &files,
        &p,
        &r,
        Operation::Read,
        Some(Delivery::Inject),
        &EvalContext::now(),
    );
    assert_eq!(d.kind, DecisionKind::Deny);
    assert_eq!(d.matched_rule.as_deref(), Some("deny-one"));
}

#[test]
fn default_deny() {
    let files = vec![PolicyFile {
        policy_version: 1,
        name: "empty".into(),
        imports: vec![],
        globals: Default::default(),
        principals: vec![],
        rules: vec![],
        egress: None,
    }];
    let p = Principal {
        id: "w1".into(),
        principal_type: PrincipalType::Workload,
        attributes: Default::default(),
    };
    let r = SecretRef::parse("aws-sm/x").unwrap();
    let d = evaluate(
        &files,
        &p,
        &r,
        Operation::Read,
        Some(Delivery::Inject),
        &EvalContext::now(),
    );
    assert_eq!(d.kind, DecisionKind::Deny);
}

fn principal_with(attrs: &[(&str, &str)]) -> Principal {
    Principal {
        id: "w1".into(),
        principal_type: PrincipalType::Workload,
        attributes: attrs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    }
}

fn eval_yaml(yaml: &str) -> Vec<PolicyFile> {
    vec![serde_yaml::from_str::<PolicyFile>(yaml).unwrap()]
}

#[test]
fn delivery_mode_enforced() {
    // Rule allows inject only; proxy request must not match.
    let files = eval_yaml(
        r#"
policyVersion: 1
name: t
rules:
  - name: inject-only
    effect: allow
    access:
      secrets: ["vault/*"]
      operations: ["read"]
      delivery: ["inject"]
"#,
    );
    let p = principal_with(&[]);
    let r = SecretRef::parse("vault/secret/data/x").unwrap();
    let allow = evaluate(
        &files,
        &p,
        &r,
        Operation::Read,
        Some(Delivery::Inject),
        &EvalContext::now(),
    );
    assert_eq!(allow.kind, DecisionKind::Allow);
    let proxy = evaluate(
        &files,
        &p,
        &r,
        Operation::Read,
        Some(Delivery::Proxy),
        &EvalContext::now(),
    );
    assert_eq!(proxy.kind, DecisionKind::Deny);
    // List ops carry no delivery — delivery-restricted rules don't apply.
    let list = evaluate(&files, &p, &r, Operation::List, None, &EvalContext::now());
    assert_eq!(list.kind, DecisionKind::Deny); // no list rule at all
}

#[test]
fn env_attribute_match() {
    let files = eval_yaml(
        r#"
policyVersion: 1
name: t
rules:
  - name: dev-only
    effect: allow
    when:
      env: dev
    access:
      secrets: ["*"]
      operations: ["read"]
"#,
    );
    let r = SecretRef::parse("aws-sm/x").unwrap();
    let dev = principal_with(&[("env", "dev")]);
    let prod = principal_with(&[("env", "prod")]);
    assert_eq!(
        evaluate(&files, &dev, &r, Operation::Read, None, &EvalContext::now()).kind,
        DecisionKind::Allow
    );
    assert_eq!(
        evaluate(
            &files,
            &prod,
            &r,
            Operation::Read,
            None,
            &EvalContext::now()
        )
        .kind,
        DecisionKind::Deny
    );
}

#[test]
fn source_cidr_match() {
    let files = eval_yaml(
        r#"
policyVersion: 1
name: t
rules:
  - name: office-only
    effect: allow
    when:
      source_cidr: ["10.0.0.0/8"]
    access:
      secrets: ["*"]
      operations: ["read"]
"#,
    );
    let r = SecretRef::parse("aws-sm/x").unwrap();
    let p = principal_with(&[]);
    let inside = EvalContext::at(SystemTime::now(), Some("10.1.2.3".parse().unwrap()));
    let outside = EvalContext::at(SystemTime::now(), Some("8.8.8.8".parse().unwrap()));
    let unknown = EvalContext::now();
    assert_eq!(
        evaluate(&files, &p, &r, Operation::Read, None, &inside).kind,
        DecisionKind::Allow
    );
    assert_eq!(
        evaluate(&files, &p, &r, Operation::Read, None, &outside).kind,
        DecisionKind::Deny
    );
    // No source IP → CIDR clause can't match (fail-closed).
    assert_eq!(
        evaluate(&files, &p, &r, Operation::Read, None, &unknown).kind,
        DecisionKind::Deny
    );
}

#[test]
fn time_window_match() {
    let files = eval_yaml(
        r#"
policyVersion: 1
name: t
rules:
  - name: business-hours
    effect: allow
    when:
      time: "09:00-17:00"
    access:
      secrets: ["*"]
      operations: ["read"]
"#,
    );
    let r = SecretRef::parse("aws-sm/x").unwrap();
    let p = principal_with(&[]);
    // 2026-01-05 is a Monday; build timestamps at 10:00 and 23:00 UTC.
    let at = |h: u8, m: u8| {
        time::OffsetDateTime::parse(
            &format!("2026-01-05T{h:02}:{m:02}:00Z"),
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap()
        .into()
    };
    assert_eq!(
        evaluate(
            &files,
            &p,
            &r,
            Operation::Read,
            None,
            &EvalContext::at(at(10, 0), None)
        )
        .kind,
        DecisionKind::Allow
    );
    assert_eq!(
        evaluate(
            &files,
            &p,
            &r,
            Operation::Read,
            None,
            &EvalContext::at(at(23, 0), None)
        )
        .kind,
        DecisionKind::Deny
    );
}

#[test]
fn overnight_window_wraps() {
    assert!(time_window_matches("22:00-06:00", {
        time::OffsetDateTime::parse(
            "2026-01-05T23:30:00Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap()
        .into()
    }));
    assert!(time_window_matches("22:00-06:00", {
        time::OffsetDateTime::parse(
            "2026-01-05T03:00:00Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap()
        .into()
    }));
    assert!(!time_window_matches("22:00-06:00", {
        time::OffsetDateTime::parse(
            "2026-01-05T12:00:00Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap()
        .into()
    }));
    assert_eq!(parse_time_window("9am-5pm"), None);
    assert_eq!(parse_time_window("25:00-26:00"), None);
}

#[test]
fn duration_parsing() {
    assert_eq!(parse_duration_secs("90s"), Some(90));
    assert_eq!(parse_duration_secs("30m"), Some(1800));
    assert_eq!(parse_duration_secs("1h"), Some(3600));
    assert_eq!(parse_duration_secs("1h30m"), Some(5400));
    assert_eq!(parse_duration_secs("2d"), Some(172_800));
    assert_eq!(parse_duration_secs("1h30"), None); // trailing digits
    assert_eq!(parse_duration_secs(""), None);
    assert_eq!(parse_duration_secs("1x"), None);
    assert_eq!(parse_duration_secs("h"), None);
}

#[test]
fn upstream_allowlist_matching() {
    let list = vec!["api.example.com".to_string(), "*.internal".to_string()];
    assert!(upstream_allowed(&list, "api.example.com", 443));
    assert!(upstream_allowed(&list, "db.internal", 5432));
    assert!(!upstream_allowed(&list, "evil.com", 443));
    // Empty allowlist = unrestricted.
    assert!(upstream_allowed(&[], "anything.example", 1));
    // host:port patterns work too.
    let ported = vec!["api.example.com:8443".to_string()];
    assert!(upstream_allowed(&ported, "api.example.com", 8443));
    assert!(!upstream_allowed(&ported, "api.example.com", 443));
}

#[test]
fn governing_upstreams_follows_matched_rule() {
    let files = eval_yaml(
        r#"
policyVersion: 1
name: t
rules:
  - name: proxy-allow
    effect: allow
    access:
      secrets: ["aws-sm/prod/*"]
      operations: ["read"]
      delivery: ["proxy"]
      upstreams: ["api.example.com"]
"#,
    );
    let p = principal_with(&[]);
    let r = SecretRef::parse("aws-sm/prod/key").unwrap();
    let ups = governing_upstreams(
        &files,
        &p,
        &r,
        Operation::Read,
        Some(Delivery::Proxy),
        &EvalContext::now(),
        Effect::Allow,
    )
    .unwrap();
    assert_eq!(ups, &["api.example.com".to_string()]);
    // Inject delivery doesn't match this rule → no allow rule.
    assert!(governing_upstreams(
        &files,
        &p,
        &r,
        Operation::Read,
        Some(Delivery::Inject),
        &EvalContext::now(),
        Effect::Allow,
    )
    .is_none());
}

#[test]
fn explain_traces_every_rule_with_reasons() {
    let files = eval_yaml(
        r#"
policyVersion: 1
name: t
rules:
  - name: workload-static
    effect: allow
    when:
      principal:
        type: workload
    access:
      secrets: ["static/*"]
      operations: ["read"]
      delivery: ["inject"]
  - name: agent-approval
    effect: require_approval
    when:
      principal:
        type: agent
    access:
      secrets: ["aws-sm/prod/*"]
      operations: ["read"]
      delivery: ["proxy"]
      approvers: ["role:lead"]
      min_approvals: 1
"#,
    );
    let agent = Principal {
        id: "agent:ci".into(),
        principal_type: PrincipalType::Agent,
        attributes: Default::default(),
    };
    let r = SecretRef::parse("aws-sm/prod/key").unwrap();
    let (decision, trace) = explain(
        &files,
        &agent,
        &r,
        Operation::Read,
        Some(Delivery::Proxy),
        &EvalContext::now(),
    );
    assert_eq!(decision.kind, DecisionKind::RequireApproval);
    assert_eq!(trace.len(), 2);
    assert!(!trace[0].matched);
    assert!(trace[0].reason.contains("no secret pattern"));
    assert!(trace[1].matched);
    assert_eq!(trace[1].reason, "matched");
    assert_eq!(trace[1].effect, "require_approval");

    // Same inputs through evaluate() must agree.
    let direct = evaluate(
        &files,
        &agent,
        &r,
        Operation::Read,
        Some(Delivery::Proxy),
        &EvalContext::now(),
    );
    assert_eq!(direct.kind, decision.kind);
}

#[test]
fn action_patterns_match_method_host_path() {
    let files = eval_yaml(
        r#"
policyVersion: 1
name: t
rules:
  - name: stripe-reads
    effect: allow
    access:
      secrets: ["aws-sm/prod/stripe-key"]
      operations: ["read"]
      delivery: ["proxy"]
      actions: ["GET api.stripe.com/v1/customers/*"]
"#,
    );
    let p = principal_with(&[]);
    let r = SecretRef::parse("aws-sm/prod/stripe-key").unwrap();
    let ctx = |method: &str, path: &str| {
        EvalContext::now().with_action(Action {
            method: method.into(),
            host: "api.stripe.com".into(),
            path: path.into(),
        })
    };
    let allow = evaluate(
        &files,
        &p,
        &r,
        Operation::Read,
        Some(Delivery::Proxy),
        &ctx("GET", "/v1/customers/cus_123"),
    );
    assert_eq!(allow.kind, DecisionKind::Allow);
    // POST to the same path doesn't match the GET-only rule.
    let post = evaluate(
        &files,
        &p,
        &r,
        Operation::Read,
        Some(Delivery::Proxy),
        &ctx("POST", "/v1/customers"),
    );
    assert_eq!(post.kind, DecisionKind::Deny);
    // Different host doesn't match.
    let other = EvalContext {
        action: Some(Action {
            method: "GET".into(),
            host: "evil.example.com".into(),
            path: "/v1/customers".into(),
        }),
        ..ctx("GET", "/v1/customers")
    };
    assert_eq!(
        evaluate(
            &files,
            &p,
            &r,
            Operation::Read,
            Some(Delivery::Proxy),
            &other
        )
        .kind,
        DecisionKind::Deny
    );
    // No action context → action-restricted rules can't match.
    assert_eq!(
        evaluate(
            &files,
            &p,
            &r,
            Operation::Read,
            Some(Delivery::Proxy),
            &EvalContext::now()
        )
        .kind,
        DecisionKind::Deny
    );
}

#[test]
fn action_deny_wins_and_wildcard_target() {
    let files = eval_yaml(
        r#"
policyVersion: 1
name: t
rules:
  - name: allow-reads
    effect: allow
    access:
      secrets: ["aws-sm/prod/*"]
      operations: ["read"]
      delivery: ["proxy"]
      actions: ["GET api.stripe.com/*"]
  - name: block-deletes
    effect: deny
    access:
      secrets: ["aws-sm/prod/*"]
      operations: ["read"]
      delivery: ["proxy"]
      actions: ["DELETE *"]
"#,
    );
    let p = principal_with(&[]);
    let r = SecretRef::parse("aws-sm/prod/key").unwrap();
    let ctx = |method: &str, host: &str, path: &str| {
        EvalContext::now().with_action(Action {
            method: method.into(),
            host: host.into(),
            path: path.into(),
        })
    };
    // DELETE anywhere is denied even though an allow rule exists.
    let d = evaluate(
        &files,
        &p,
        &r,
        Operation::Read,
        Some(Delivery::Proxy),
        &ctx("DELETE", "api.stripe.com", "/v1/charges/ch_1"),
    );
    assert_eq!(d.kind, DecisionKind::Deny);
    assert_eq!(d.matched_rule.as_deref(), Some("block-deletes"));
    // GET on a different host: allow rule's action doesn't match → deny.
    let d = evaluate(
        &files,
        &p,
        &r,
        Operation::Read,
        Some(Delivery::Proxy),
        &ctx("GET", "other.example.com", "/x"),
    );
    assert_eq!(d.kind, DecisionKind::Deny);
}

#[test]
fn action_pattern_parsing() {
    assert_eq!(
        parse_action_pattern("GET api.stripe.com/v1/customers/*"),
        Some((
            "GET".to_string(),
            "api.stripe.com".to_string(),
            Some("/v1/customers/*".to_string())
        ))
    );
    assert_eq!(
        parse_action_pattern("DELETE *"),
        Some(("DELETE".to_string(), "*".to_string(), None))
    );
    assert_eq!(
        parse_action_pattern("* internal.example.com"),
        Some(("*".to_string(), "internal.example.com".to_string(), None))
    );
    assert_eq!(parse_action_pattern("GET"), None);
    assert_eq!(parse_action_pattern("GET "), None);
    assert_eq!(
        parse_action("POST api.stripe.com/v1/refunds"),
        Some(Action {
            method: "POST".into(),
            host: "api.stripe.com".into(),
            path: "/v1/refunds".into(),
        })
    );
}

#[test]
fn canonicalize_action_path_rejects_traversal_and_smuggling() {
    assert_eq!(canonicalize_action_path("/").unwrap(), "/");
    assert_eq!(canonicalize_action_path("").unwrap(), "/");
    assert_eq!(
        canonicalize_action_path("/v1//customers/cus_1/").unwrap(),
        "/v1/customers/cus_1/"
    );
    for bad in [
        "/v1/customers/../payouts",
        "/v1/customers/./payouts",
        "/v1/%2e%2e/payouts",
        "/v1/.%2E/payouts",
        "/v1/%2e/payouts",
        "/v1/a%2fb",
        "/v1/a%5cb",
        "/v1/a\\b",
        "/v1/a%00b",
        "/v1/a\nb",
        "/v1/a?x=1",
        "/v1/a#frag",
    ] {
        assert!(
            canonicalize_action_path(bad).is_err(),
            "expected traversal/smuggling path '{bad}' to be rejected"
        );
    }
}

#[test]
fn lint_rejects_misplaced_approval_binding() {
    let yaml = r#"
policyVersion: 1
name: bad
rules:
  - name: allow-with-binding
    effect: allow
    access:
      secrets: ["static/*"]
      operations: ["read"]
      delivery: ["proxy"]
      approval_binding: exact_request
"#;
    let p: PolicyFile = serde_yaml::from_str(yaml).unwrap();
    let errs = lint(&[p]);
    assert!(
        errs.iter()
            .any(|e| e.contains("effect is not require_approval")),
        "expected lint error, got: {errs:?}"
    );

    let inject_only = r#"
policyVersion: 1
name: bad2
rules:
  - name: exact-on-inject
    effect: require_approval
    access:
      secrets: ["static/*"]
      operations: ["read"]
      delivery: ["inject"]
      approvers: ["role:lead"]
      approval_binding: exact_request
"#;
    let p2: PolicyFile = serde_yaml::from_str(inject_only).unwrap();
    let errs2 = lint(&[p2]);
    assert!(
        errs2.iter().any(|e| e.contains("requires proxy delivery")),
        "expected proxy delivery lint error, got: {errs2:?}"
    );
}

#[test]
fn global_egress_allowlist_unions_across_files() {
    let yaml1 = r#"
policyVersion: 1
name: p1
egress:
  allow: ["api.stripe.com", "api.github.com:443"]
rules: []
"#;
    let yaml2 = r#"
policyVersion: 1
name: p2
egress:
  allow: ["*.example.com"]
rules: []
"#;
    let yaml3 = r#"
policyVersion: 1
name: p3
rules: []
"#;
    let p1: PolicyFile = serde_yaml::from_str(yaml1).unwrap();
    let p2: PolicyFile = serde_yaml::from_str(yaml2).unwrap();
    let p3: PolicyFile = serde_yaml::from_str(yaml3).unwrap();

    let p3b: PolicyFile = serde_yaml::from_str(yaml3).unwrap();
    assert_eq!(global_egress_allowlist(&[p3b]), None);
    let list = global_egress_allowlist(&[p1, p2, p3]).unwrap();
    assert!(upstream_allowed(&list, "api.stripe.com", 443));
    assert!(upstream_allowed(&list, "api.github.com", 443));
    assert!(upstream_allowed(&list, "x.example.com", 8443));
    assert!(!upstream_allowed(&list, "evil.com", 443));
}

#[test]
fn quota_spec_parsing() {
    assert_eq!(parse_quota_spec("5/hour"), Some((5, 3600)));
    assert_eq!(parse_quota_spec("100/minute"), Some((100, 60)));
    assert_eq!(parse_quota_spec("30/second"), Some((30, 1)));
    assert_eq!(parse_quota_spec("10/days"), Some((10, 86400)));
    assert_eq!(parse_quota_spec("0/hour"), None);
    assert_eq!(parse_quota_spec("5"), None);
    assert_eq!(parse_quota_spec("five/hour"), None);
    assert_eq!(parse_quota_spec("5/fortnight"), None);
}

#[test]
fn action_quota_resolves_on_decision() {
    let files = eval_yaml(
        r#"
policyVersion: 1
name: t
rules:
  - name: refund-rule
    effect: allow
    access:
      secrets: ["aws-sm/prod/stripe-key"]
      operations: ["read"]
      delivery: ["proxy"]
      actions: ["POST api.stripe.com/v1/refunds"]
      action_quotas:
        "POST api.stripe.com/v1/refunds": "5/hour"
        "* *": "1000/day"
"#,
    );
    let p = principal_with(&[]);
    let r = SecretRef::parse("aws-sm/prod/stripe-key").unwrap();
    let ctx = EvalContext::now().with_action(Action {
        method: "POST".into(),
        host: "api.stripe.com".into(),
        path: "/v1/refunds".into(),
    });
    let d = evaluate(&files, &p, &r, Operation::Read, Some(Delivery::Proxy), &ctx);
    assert_eq!(d.kind, DecisionKind::Allow);
    let q = d.action_quota.expect("quota should resolve");
    // Most specific pattern wins: the targeted refund quota (33
    // chars) beats the catch-all "* *" (3 chars).
    assert_eq!(q.pattern, "POST api.stripe.com/v1/refunds");
    assert_eq!((q.max, q.window_secs), (5, 3600));
}

#[test]
fn action_quota_lint_rejects_bad_specs() {
    let yaml = r#"
policyVersion: 1
name: t
rules:
  - name: bad-quota
    effect: allow
    access:
      secrets: ["*"]
      operations: ["read"]
      action_quotas:
        "badpattern": "5/hour"
        "GET *": "bogus"
"#;
    let files = vec![serde_yaml::from_str::<PolicyFile>(yaml).unwrap()];
    let errs = lint(&files);
    assert!(
        errs.iter().any(|e| e.contains("action_quotas key")),
        "{errs:?}"
    );
    assert!(
        errs.iter().any(|e| e.contains("action_quotas spec")),
        "{errs:?}"
    );
}

#[test]
fn mcp_action_patterns_normalize_shorthand_and_preserve_namespaces() {
    assert_eq!(
        parse_action_pattern("MCP mcp.stripe.internal/refund_charge"),
        Some((
            "MCP".into(),
            "mcp.stripe.internal".into(),
            Some("/tools/refund_charge".into()),
        ))
    );
    assert_eq!(
        parse_action_pattern("MCP mcp.stripe.internal/tools/delete_*"),
        Some((
            "MCP".into(),
            "mcp.stripe.internal".into(),
            Some("/tools/delete_*".into()),
        ))
    );
    assert_eq!(
        parse_action_pattern("MCP mcp.stripe.internal/resources/db://prod/*"),
        Some((
            "MCP".into(),
            "mcp.stripe.internal".into(),
            Some("/resources/db://prod/*".into()),
        ))
    );
    assert_eq!(
        parse_action_pattern("MCP mcp.stripe.internal/prompts/*"),
        Some((
            "MCP".into(),
            "mcp.stripe.internal".into(),
            Some("/prompts/*".into()),
        ))
    );
    assert_eq!(
        parse_action_pattern("MCP mcp.stripe.internal/*"),
        Some((
            "MCP".into(),
            "mcp.stripe.internal".into(),
            Some("/*".into()),
        ))
    );
    assert_eq!(
        parse_action("MCP mcp.stripe.internal/resources/db://prod/users"),
        Some(Action {
            method: "MCP".into(),
            host: "mcp.stripe.internal".into(),
            path: "/resources/db://prod/users".into(),
        })
    );
}

#[test]
fn when_body_predicates_and_mcp_discovery_visibility() {
    let yaml = r#"
policyVersion: 1
name: stripe-mcp
rules:
  - name: deny-destructive
    effect: deny
    access:
      secrets: ["aws-sm/prod/stripe-mcp"]
      operations: ["read"]
      delivery: ["proxy"]
      actions: ["MCP mcp.stripe.internal/delete_*"]
  - name: deny-huge-refund
    effect: deny
    when:
      body:
        args.amount: { gt: 100000 }
    access:
      secrets: ["aws-sm/prod/stripe-mcp"]
      operations: ["read"]
      delivery: ["proxy"]
      actions: ["MCP mcp.stripe.internal/refund_charge"]
  - name: approve-medium-refund
    effect: require_approval
    when:
      body:
        args.amount: { gt: 10000, lte: 100000 }
    access:
      secrets: ["aws-sm/prod/stripe-mcp"]
      operations: ["read"]
      delivery: ["proxy"]
      actions: ["MCP mcp.stripe.internal/refund_charge"]
      approvers: ["role:finance"]
      min_approvals: 1
      approval_binding: exact_request
  - name: allow-small-refund
    effect: allow
    when:
      body:
        args.amount: { lte: 10000 }
        args.currency: { in: ["usd", "eur"] }
    access:
      secrets: ["aws-sm/prod/stripe-mcp"]
      operations: ["read"]
      delivery: ["proxy"]
      actions: ["MCP mcp.stripe.internal/refund_charge"]
"#;
    let files = vec![serde_yaml::from_str::<PolicyFile>(yaml).unwrap()];
    assert!(lint(&files).is_empty());

    let p = principal_with(&[]);
    let r = SecretRef::parse("aws-sm/prod/stripe-mcp").unwrap();
    let refund_action = Action {
        method: "MCP".into(),
        host: "mcp.stripe.internal".into(),
        path: "/tools/refund_charge".into(),
    };
    let delete_action = Action {
        method: "MCP".into(),
        host: "mcp.stripe.internal".into(),
        path: "/tools/delete_customer".into(),
    };

    // Small refund → Allow
    let small = EvalContext::now()
        .with_action(refund_action.clone())
        .with_payload(crate::payload::Payload::Fields(
            serde_json::json!({ "args": { "amount": 5000, "currency": "usd" } }),
        ));
    assert_eq!(
        evaluate(
            &files,
            &p,
            &r,
            Operation::Read,
            Some(Delivery::Proxy),
            &small
        )
        .kind,
        DecisionKind::Allow
    );

    // Medium refund → RequireApproval
    let medium = EvalContext::now()
        .with_action(refund_action.clone())
        .with_payload(crate::payload::Payload::Fields(
            serde_json::json!({ "args": { "amount": 25000, "currency": "usd" } }),
        ));
    assert_eq!(
        evaluate(
            &files,
            &p,
            &r,
            Operation::Read,
            Some(Delivery::Proxy),
            &medium
        )
        .kind,
        DecisionKind::RequireApproval
    );

    // Huge refund → Deny
    let huge = EvalContext::now()
        .with_action(refund_action.clone())
        .with_payload(crate::payload::Payload::Fields(
            serde_json::json!({ "args": { "amount": 500000, "currency": "usd" } }),
        ));
    assert_eq!(
        evaluate(
            &files,
            &p,
            &r,
            Operation::Read,
            Some(Delivery::Proxy),
            &huge
        )
        .kind,
        DecisionKind::Deny
    );

    // Missing body fails closed
    let no_body = EvalContext::now().with_action(refund_action.clone());
    assert_eq!(
        evaluate(
            &files,
            &p,
            &r,
            Operation::Read,
            Some(Delivery::Proxy),
            &no_body
        )
        .kind,
        DecisionKind::Deny
    );

    // Discovery visibility: `refund_charge` stays visible (even though a
    // conditional `deny-huge-refund` exists!), while unconditionally denied
    // `delete_customer` is hidden.
    assert!(is_mcp_target_visible(
        &files,
        &p,
        &r,
        refund_action,
        &EvalContext::now()
    ));
    assert!(!is_mcp_target_visible(
        &files,
        &p,
        &r,
        delete_action,
        &EvalContext::now()
    ));
    assert!(has_mcp_service_access(
        &files,
        &p,
        &r,
        "mcp.stripe.internal",
        443,
        &EvalContext::now()
    ));
}

#[test]
fn has_mcp_service_access_respects_whole_service_deny() {
    let yaml = r#"
policyVersion: 1
name: blocked
rules:
  - name: allow-all
    effect: allow
    access:
      secrets: ["aws-sm/prod/stripe-mcp"]
      operations: ["read"]
      delivery: ["proxy"]
      actions: ["MCP mcp.stripe.internal/*"]
  - name: deny-all-on-service
    effect: deny
    access:
      secrets: ["aws-sm/prod/stripe-mcp"]
      operations: ["read"]
      delivery: ["proxy"]
      actions: ["MCP *"]
"#;
    let files = vec![serde_yaml::from_str::<PolicyFile>(yaml).unwrap()];
    let p = principal_with(&[]);
    let r = SecretRef::parse("aws-sm/prod/stripe-mcp").unwrap();
    assert!(!has_mcp_service_access(
        &files,
        &p,
        &r,
        "mcp.stripe.internal",
        443,
        &EvalContext::now()
    ));
}

fn parse_error(yaml: &str) -> String {
    serde_yaml::from_str::<PolicyFile>(yaml)
        .unwrap_err()
        .to_string()
}

#[test]
fn unknown_fields_are_refused_at_every_level() {
    let whole = |top: &str, rule: &str, when: &str, principal: &str, access: &str| {
        format!(
            "policyVersion: 1\nname: p\n{top}\nrules:\n  - name: r\n    effect: allow\n    {rule}\n    \
             when: {{ {when} principal: {{ type: agent {principal} }} }}\n    \
             access: {{ secrets: [\"static/x\"], operations: [\"read\"] {access} }}\n"
        )
    };
    assert!(serde_yaml::from_str::<PolicyFile>(&whole("", "", "", "", "")).is_ok());
    for (yaml, field) in [
        (whole("egres: {}", "", "", "", ""), "egres"),
        (whole("egress: { alow: [] }", "", "", "", ""), "alow"),
        (whole("", "wen: {}", "", "", ""), "wen"),
        (whole("", "", "source_cdir: [],", "", ""), "source_cdir"),
        (whole("", "", "", ", attribute: {}", ""), "attribute"),
        (
            whole("", "", "", "", ", action: [\"GET a.test/ok\"]"),
            "action",
        ),
    ] {
        let e = parse_error(&yaml);
        assert!(e.contains(&format!("unknown field `{field}`")), "{e}");
        // The message says what would have been right.
        assert!(e.contains("expected"), "{e}");
    }
}

#[test]
fn lint_rejects_duplicate_rule_names_and_principals() {
    let rule = "  - { name: r, effect: deny, access: { secrets: [\"*\"], operations: [\"*\"] } }\n";
    let p: PolicyFile = serde_yaml::from_str(&format!(
        "policyVersion: 1\nname: p\nprincipals: [{{ type: agent }}]\nrules:\n{rule}{rule}"
    ))
    .unwrap();
    let errors = lint(&[p]);
    assert!(errors.iter().any(|e| e.contains("two rules are named 'r'")));
    assert!(errors.iter().any(|e| e.contains("when.principal")));
    assert_eq!(errors.len(), 2, "{errors:?}");
}

/// Everything in `POLICY.md` and the policies in the repository work as shown.
#[test]
fn documented_policies_are_valid() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let doc = std::fs::read_to_string(root.join("POLICY.md")).unwrap();
    let blocks: Vec<&str> = doc
        .split("```yaml\n")
        .skip(1)
        .map(|b| b.split("```").next().unwrap())
        .collect();
    assert!(blocks.len() >= 3);
    for block in blocks {
        let yaml = if block.starts_with("policyVersion") {
            block.to_string()
        } else {
            format!("policyVersion: 1\nname: doc\nrules:\n{block}")
        };
        let p: PolicyFile = serde_yaml::from_str(&yaml).unwrap_or_else(|e| panic!("{e}\n{yaml}"));
        assert_eq!(lint(&[p]), Vec::<String>::new(), "{yaml}");
    }
    for dir in ["examples/policies", "deploy/test-policies"] {
        let files = load_policies(&root.join(dir)).unwrap();
        assert!(!files.is_empty());
        assert_eq!(lint(&files), Vec::<String>::new(), "{dir}");
    }
}

#[cfg(unix)]
#[test]
fn unreadable_policies_are_an_error() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let dir = std::env::temp_dir().join(format!("keyden-unreadable-{}", uuid::Uuid::now_v7()));
    let sub = dir.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    let policy = "policyVersion: 1\nname: p\nrules: []\n";
    std::fs::write(dir.join("a.yaml"), policy).unwrap();
    std::fs::write(sub.join("deny.yaml"), policy).unwrap();
    assert_eq!(load_policies(&dir).unwrap().len(), 2);

    let mode = |m| std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(m)).unwrap();
    mode(0o000);
    // Root can read it anyway, so there is nothing to test then.
    if std::fs::read_dir(&sub).is_err() {
        let e = load_policies(&dir).unwrap_err().to_string();
        assert!(e.contains("sub"), "{e}");
    }
    mode(0o700);

    symlink(dir.join("gone.yaml"), dir.join("link.yaml")).unwrap();
    let e = load_policies(&dir).unwrap_err().to_string();
    assert!(e.contains("link.yaml"), "{e}");

    std::fs::remove_dir_all(&dir).unwrap();
    assert!(load_policies(&dir).is_err());
}
