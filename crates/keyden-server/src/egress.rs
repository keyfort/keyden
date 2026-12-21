//! Outbound HTTP egress hardening — SSRF / DNS-rebinding defense and
//! uniform redirect-disabled client construction.
//!
//! Why two layers are required:
//! 1. [`check_host_literal`] runs before dispatch for IP-literal hosts
//!    (e.g. `169.254.169.254`, `[::ffff:127.0.0.1]`), because `hyper`'s
//!    `HttpConnector` bypasses custom DNS resolvers when the URL host
//!    is already an IP address.
//! 2. [`SsrfSafeResolver`] implements [`reqwest::dns::Resolve`],
//!    resolving hostnames and validating EVERY returned IP address
//!    before handing the validated `SocketAddr`s directly to `hyper`.
//!    Because `hyper` connects to the returned addresses without
//!    re-resolving, DNS-rebinding TOCTOU attacks are structurally
//!    prevented.
//!
//! Cloud metadata / link-local / unspecified / multicast / broadcast
//! ranges are **unconditionally blocked**, even when
//! `allow_private_egress` is enabled for internal VPC upstreams or
//! local integration tests.

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

/// TCP + TLS connect timeout for outbound upstream calls.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Default per-read idle timeout for streaming upstream responses (and
/// total timeout for buffered `/v1/proxy` requests).
pub const DEFAULT_PROXY_TIMEOUT_SECS: u64 = 30;
/// Idle connection keepalive in upstream pools.
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Max idle connections retained per upstream host.
const POOL_MAX_IDLE_PER_HOST: usize = 32;

/// Controls whether RFC1918 / loopback / ULA / CGNAT addresses may be
/// contacted by outbound HTTP clients. Cloud metadata and link-local
/// addresses remain blocked under every policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressPolicy {
    /// Production default: public globally-routable IPs only.
    PublicOnly,
    /// Opt-in (`KEYDEN_ALLOW_PRIVATE_EGRESS=1` or per-service
    /// `allow_private_ip: true`): allows RFC1918/loopback/ULA for
    /// internal VPC services and local tests while still blocking
    /// cloud metadata (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`,
    /// `100.100.100.200`) and unspecified/multicast/broadcast IPs.
    AllowPrivate,
}

impl EgressPolicy {
    #[must_use]
    pub fn from_allow_private(allow_private: bool) -> Self {
        if allow_private {
            Self::AllowPrivate
        } else {
            Self::PublicOnly
        }
    }
}

/// Validate a single IP address against `policy`.
///
/// Canonicalizes IPv4-mapped IPv6 addresses (`::ffff:169.254.169.254`
/// → `169.254.169.254`) before checking so IPv6-mapped forms can never
/// bypass IPv4 SSRF blocks.
pub fn check_ip(raw: IpAddr, policy: EgressPolicy) -> Result<(), &'static str> {
    match raw.to_canonical() {
        IpAddr::V4(v4) => check_ipv4(v4, policy),
        IpAddr::V6(v6) => check_ipv6(v6, policy),
    }
}

fn check_ipv4(ip: Ipv4Addr, policy: EgressPolicy) -> Result<(), &'static str> {
    let o = ip.octets();
    // Unconditionally blocked (even with AllowPrivate):
    // - 0.0.0.0/8 ("this network" / unspecified)
    if o[0] == 0 {
        return Err("unspecified IPv4 address blocked");
    }
    // - 169.254.0.0/16 (link-local; AWS/GCP/Azure/DO IMDS 169.254.169.254, ECS 169.254.170.2)
    if ip.is_link_local() {
        return Err("link-local / cloud metadata IPv4 address blocked");
    }
    // - 100.100.100.200 (Alibaba Cloud IMDS)
    if ip == Ipv4Addr::new(100, 100, 100, 200) {
        return Err("cloud metadata IPv4 address blocked");
    }
    // - 224.0.0.0/4 (multicast) and 255.255.255.255 (broadcast)
    if ip.is_multicast() || ip.is_broadcast() {
        return Err("multicast/broadcast IPv4 address blocked");
    }

    if policy == EgressPolicy::AllowPrivate {
        return Ok(());
    }

    // Blocked under PublicOnly:
    // - 127.0.0.0/8 loopback
    if ip.is_loopback() {
        return Err("loopback IPv4 address blocked by egress policy");
    }
    // - RFC 1918 private (10/8, 172.16/12, 192.168/16)
    if ip.is_private() {
        return Err("private IPv4 address blocked by egress policy");
    }
    // - RFC 6598 shared / CGNAT (100.64.0.0/10)
    if o[0] == 100 && (o[1] & 0xc0) == 64 {
        return Err("CGNAT IPv4 address blocked by egress policy");
    }
    // - IETF protocol assignments (192.0.0.0/24), TEST-NETs, benchmarking (198.18.0.0/15),
    //   and reserved future use (240.0.0.0/4).
    if (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || ip.is_documentation()
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
        || o[0] >= 240
    {
        return Err("non-public reserved IPv4 address blocked by egress policy");
    }
    Ok(())
}

fn check_ipv6(ip: Ipv6Addr, policy: EgressPolicy) -> Result<(), &'static str> {
    let segs = ip.segments();
    // Unconditionally blocked:
    // - :: unspecified
    if ip.is_unspecified() {
        return Err("unspecified IPv6 address blocked");
    }
    // - fe80::/10 link-local
    if (segs[0] & 0xffc0) == 0xfe80 {
        return Err("link-local IPv6 address blocked");
    }
    // - AWS IPv6 IMDS fd00:ec2::254
    if ip == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254) {
        return Err("cloud metadata IPv6 address blocked");
    }
    // - ff00::/8 multicast
    if ip.is_multicast() {
        return Err("multicast IPv6 address blocked");
    }
    // - NAT64 well-known prefix 64:ff9b::/96 wrapping a blocked IPv4 address
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return check_ipv4(embedded, policy);
    }
    // - Deprecated IPv4-compatible IPv6 (::a.b.c.d, excluding :: and ::1)
    //   which `IpAddr::to_canonical()` does not unwrap.
    if segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
        && !ip.is_loopback()
    {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return check_ipv4(embedded, policy);
    }

    if policy == EgressPolicy::AllowPrivate {
        return Ok(());
    }

    // Blocked under PublicOnly:
    // - ::1 loopback
    if ip.is_loopback() {
        return Err("loopback IPv6 address blocked by egress policy");
    }
    // - fc00::/7 unique local (ULA)
    if (segs[0] & 0xfe00) == 0xfc00 {
        return Err("unique-local IPv6 address blocked by egress policy");
    }
    // - 2001:db8::/32 documentation
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return Err("documentation IPv6 address blocked by egress policy");
    }
    // - 100::/64 discard-only
    if segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
        return Err("discard IPv6 address blocked by egress policy");
    }
    // - 64:ff9b:1::/48 local-use NAT64
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return Err("local NAT64 IPv6 address blocked by egress policy");
    }
    Ok(())
}

/// Pre-dispatch check for IP-literal hosts (including bracketed IPv6
/// literals like `[::1]` or `[::ffff:169.254.169.254]`).
///
/// Hostnames return `Ok(())` here and are validated at resolution time
/// by [`SsrfSafeResolver`].
pub fn check_host_literal(host: &str, policy: EgressPolicy) -> Result<(), &'static str> {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
        .trim_end_matches('.');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return check_ip(ip, policy);
    }
    // Also reject non-canonical numeric IPv4 encodings (decimal/octal/hex
    // like `0x7f000001` or `2130706433` or `0177.0.0.1`) that some OS
    // resolvers accept — standard hostnames never consist solely of
    // hex/octal/decimal digits and dots.
    if is_ambiguous_numeric_host(bare) {
        return Err("ambiguous numeric IP host encoding is not allowed");
    }
    Ok(())
}

/// Detect legacy `inet_aton`-style numeric IPv4 host encodings (e.g.
/// `2130706433`, `0x7f000001`, `0177.0.0.1`, `127.1`) that fail
/// `IpAddr::parse` yet may be interpreted as IP addresses by system
/// resolvers.
fn is_ambiguous_numeric_host(host: &str) -> bool {
    if host.is_empty() || host.contains(':') {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.is_empty() || labels.len() > 4 {
        return false;
    }
    // If every dot-separated label is a decimal/octal/hex integer, the
    // string is an `inet_aton` numeric IP encoding, not a DNS hostname
    // (RFC 1123 TLDs cannot be all-numeric).
    labels.iter().all(|label| {
        if label.is_empty() {
            return false;
        }
        if let Some(hex) = label
            .strip_prefix("0x")
            .or_else(|| label.strip_prefix("0X"))
        {
            !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            label.bytes().all(|b| b.is_ascii_digit())
        }
    })
}

/// Custom `reqwest` DNS resolver that validates every resolved IP
/// against [`EgressPolicy`] before `hyper` dials it. Fail-closed: if
/// any resolved IP violates the policy, the entire lookup is rejected
/// so a dual-homed or rebinding DNS record cannot slip a private or
/// metadata address past the guard.
#[derive(Debug, Clone, Copy)]
pub struct SsrfSafeResolver {
    policy: EgressPolicy,
}

impl SsrfSafeResolver {
    #[must_use]
    pub fn new(policy: EgressPolicy) -> Self {
        Self { policy }
    }
}

impl Resolve for SsrfSafeResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let policy = self.policy;
        let host = name.as_str().to_string();
        Box::pin(async move {
            if let Err(reason) = check_host_literal(&host, policy) {
                return Err(Box::new(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("egress blocked for '{host}': {reason}"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            if addrs.is_empty() {
                return Err(Box::new(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!("no DNS records resolved for '{host}'"),
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            for addr in &addrs {
                if let Err(reason) = check_ip(addr.ip(), policy) {
                    return Err(Box::new(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("egress blocked for '{host}' ({}): {reason}", addr.ip()),
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
            }
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Build an outbound `reqwest::Client` with uniform security invariants:
/// - **Redirects disabled** (`Policy::none()`) — prevents credential
///   leakage or egress-policy bypass via 3xx responses.
/// - **DNS-pinning SSRF resolver** ([`SsrfSafeResolver`]).
/// - **Connect + per-read idle timeouts** — protects against hung TCP
///   connections and slowloris responses without killing long-lived
///   streaming responses (SSE / LLM tokens / large downloads).
/// - Optional mTLS client identity for services requiring mutual TLS.
pub fn build_upstream_client(
    policy: EgressPolicy,
    read_timeout: Duration,
    identity: Option<reqwest::Identity>,
) -> Result<reqwest::Client, reqwest::Error> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(DEFAULT_CONNECT_TIMEOUT)
        .read_timeout(read_timeout)
        .pool_idle_timeout(POOL_IDLE_TIMEOUT)
        .pool_max_idle_per_host(POOL_MAX_IDLE_PER_HOST)
        .dns_resolver(Arc::new(SsrfSafeResolver::new(policy)));
    if let Some(id) = identity {
        builder = builder.identity(id);
    }
    builder.build()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloud_metadata_always_blocked_even_with_allow_private() {
        let blocked = [
            "169.254.169.254",
            "169.254.170.2",
            "100.100.100.200",
            "::ffff:169.254.169.254",
            "::169.254.169.254",
            "fe80::1",
            "fd00:ec2::254",
            "64:ff9b::169.254.169.254",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "255.255.255.255",
        ];
        for raw in blocked {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(
                check_ip(ip, EgressPolicy::PublicOnly).is_err(),
                "{raw} must be blocked under PublicOnly"
            );
            assert!(
                check_ip(ip, EgressPolicy::AllowPrivate).is_err(),
                "{raw} must be blocked even under AllowPrivate"
            );
        }
    }

    #[test]
    fn private_and_loopback_blocked_by_default_allowed_on_opt_in() {
        let private = [
            "127.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "10.0.0.1",
            "172.16.0.5",
            "192.168.1.1",
            "100.64.0.1",
            "fc00::1",
            "fd12:3456:789a::1",
        ];
        for raw in private {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(
                check_ip(ip, EgressPolicy::PublicOnly).is_err(),
                "{raw} must be blocked under PublicOnly"
            );
            assert!(
                check_ip(ip, EgressPolicy::AllowPrivate).is_ok(),
                "{raw} must be allowed under AllowPrivate"
            );
        }
    }

    #[test]
    fn public_ips_pass_both_policies() {
        for raw in [
            "1.1.1.1",
            "8.8.8.8",
            "54.187.205.235",
            "2606:4700:4700::1111",
        ] {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(check_ip(ip, EgressPolicy::PublicOnly).is_ok(), "{raw}");
            assert!(check_ip(ip, EgressPolicy::AllowPrivate).is_ok(), "{raw}");
        }
    }

    #[test]
    fn host_literal_catches_brackets_and_ambiguous_numeric_encodings() {
        assert!(
            check_host_literal("[::ffff:169.254.169.254]", EgressPolicy::AllowPrivate).is_err()
        );
        assert!(check_host_literal("169.254.169.254.", EgressPolicy::AllowPrivate).is_err());
        assert!(check_host_literal("[::127.0.0.1]", EgressPolicy::PublicOnly).is_err());
        assert!(check_host_literal("127.0.0.1", EgressPolicy::PublicOnly).is_err());
        assert!(check_host_literal("[::1]", EgressPolicy::PublicOnly).is_err());
        assert!(check_host_literal("2130706433", EgressPolicy::PublicOnly).is_err());
        assert!(check_host_literal("0x7f000001", EgressPolicy::PublicOnly).is_err());
        assert!(check_host_literal("0177.0.0.1", EgressPolicy::PublicOnly).is_err());
        assert!(check_host_literal("127.1", EgressPolicy::PublicOnly).is_err());
        assert!(check_host_literal("api.stripe.com", EgressPolicy::PublicOnly).is_ok());
        assert!(check_host_literal("s3.us-east-1.amazonaws.com", EgressPolicy::PublicOnly).is_ok());
    }
}
