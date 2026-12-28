//! Rate limiter and idempotency store.

use super::*;

#[test]
fn rate_limiter_allows_up_to_limit_then_rejects() {
    let mut rl = RateLimiter::default();
    for _ in 0..5 {
        assert!(rl.hit("k", 5, Duration::from_secs(60)).is_ok());
    }
    let err = rl.hit("k", 5, Duration::from_secs(60)).unwrap_err();
    assert!((1..=60).contains(&err));
    // Different keys are independent.
    assert!(rl.hit("other", 5, Duration::from_secs(60)).is_ok());
}

#[test]
fn rate_limiter_reports_remaining() {
    let mut rl = RateLimiter::default();
    let (remaining, _) = rl.hit("k", 10, Duration::from_secs(60)).unwrap();
    assert_eq!(remaining, 9);
}

#[test]
fn idempotency_store_replays_and_isolates_by_principal() {
    let mut store = IdempotencyStore::default();
    store.insert("alice", "key1", 200, json!({"ok": true}));
    let got = store.get("alice", "key1").unwrap();
    assert_eq!(got.status, 200);
    assert_eq!(got.body["ok"], true);
    // Same key, different principal → miss.
    assert!(store.get("bob", "key1").is_none());
    assert!(store.get("alice", "key2").is_none());
}

#[test]
fn rate_limiter_bounded_eviction_preserves_active_quotas() {
    let mut rl = RateLimiter::with_capacity(3);
    // Exhaust a long-window quota key first.
    assert!(rl.hit("quota:long", 1, Duration::from_secs(3600)).is_ok());
    assert!(rl.check("quota:long", 1).is_err());

    // Fill remaining capacity with short-window keys, then exceed capacity.
    assert!(rl.hit("short:1", 5, Duration::from_secs(10)).is_ok());
    assert!(rl.hit("short:2", 5, Duration::from_secs(20)).is_ok());
    assert!(rl.hit("short:3", 5, Duration::from_secs(30)).is_ok());

    // Bounded eviction drops the soonest-expiring key (`short:1`),
    // NOT the entire table — `quota:long` MUST still be enforced!
    assert!(rl.check("quota:long", 1).is_err());
    assert!(rl.hit("quota:long", 1, Duration::from_secs(3600)).is_err());
}

#[test]
fn a_quota_survives_a_restart_and_a_damaged_file_stops_the_broker() {
    let dir = std::env::temp_dir().join(format!("keyden-quota-{}", uuid::Uuid::now_v7()));
    let path = dir.join("quotas.json");
    let hour = Duration::from_secs(3600);
    let mut store = QuotaStore::load(&path).unwrap();
    assert_eq!(store.hit("k", 2, hour).unwrap(), Ok(()));
    assert_eq!(store.hit("k", 2, hour).unwrap(), Ok(()));

    let mut store = QuotaStore::load(&path).unwrap();
    assert!(store.check("k", 2).is_err());
    assert!(store.hit("k", 2, hour).unwrap().is_err());
    assert_eq!(store.hit("other", 2, hour).unwrap(), Ok(()));

    std::fs::write(&path, "{").unwrap();
    assert!(QuotaStore::load(&path).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}
