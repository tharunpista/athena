//! Endpoint validation and SSRF guards: dashboard rejection, blocked address ranges, a
//! DNS-rebinding-safe resolver, redirect and HTML-response checks.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};

use super::errors::{ErrorKind, ProviderError};

fn v4_blocked(ip: Ipv4Addr, allow_loopback: bool) -> bool {
    let o = ip.octets();
    if ip.is_loopback() {
        return !allow_loopback;
    }
    o[0] == 0 // 0.0.0.0/8
        || o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 169 && o[1] == 254) // link-local, incl. cloud metadata 169.254.169.254
        || (o[0] == 100 && (64..=127).contains(&o[1])) // CGNAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF protocol assignments
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15 benchmarking
        || o[0] >= 224 // multicast, reserved, broadcast
}

fn v6_blocked(ip: Ipv6Addr, allow_loopback: bool) -> bool {
    let seg = ip.segments();
    // IPv4-mapped (::ffff:a.b.c.d) and the deprecated IPv4-compatible (::a.b.c.d) forms.
    let embedded = ip.to_ipv4_mapped().or_else(|| {
        (seg[..6] == [0; 6] && seg[6] != 0).then(|| {
            let [a, b] = seg[6].to_be_bytes();
            let [c, d] = seg[7].to_be_bytes();
            Ipv4Addr::new(a, b, c, d)
        })
    });
    if let Some(v4) = embedded {
        return v4_blocked(v4, allow_loopback);
    }
    if ip.is_loopback() {
        return !allow_loopback;
    }
    ip.is_unspecified()
        || ip.is_multicast()
        || (seg[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local
        || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        || (seg[0] & 0xffc0) == 0xfec0 // fec0::/10 deprecated site-local
        || (seg[0] == 0x64 && seg[1] == 0xff9b && seg[2..6] == [0; 4]) // 64:ff9b::/96 NAT64
        || (seg[0] == 0x64 && seg[1] == 0xff9b && seg[2] == 1) // 64:ff9b:1::/48 local NAT64
        || seg[0] == 0x2002 // 2002::/16 6to4
}

/// True for private, loopback, link-local, multicast, unspecified and metadata addresses.
#[cfg(test)] // production code calls `is_blocked_ip_for` with the provider's loopback setting
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    is_blocked_ip_for(ip, false)
}

/// As `is_blocked_ip`; loopback passes when `allow_loopback` (providers marked local only).
pub fn is_blocked_ip_for(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => v4_blocked(v4, allow_loopback),
        IpAddr::V6(v6) => v6_blocked(v6, allow_loopback),
    }
}

/// Refuses the whole answer when any address is blocked, so a mixed public/private DNS reply
/// cannot be used to rebind. What remains is exactly what the socket may connect to.
pub fn check_addrs(addrs: Vec<SocketAddr>, allow_loopback: bool) -> io::Result<Vec<SocketAddr>> {
    check_with(addrs, |ip| is_blocked_ip_for(ip, allow_loopback))
}

fn check_with(
    addrs: Vec<SocketAddr>,
    blocked: impl Fn(IpAddr) -> bool,
) -> io::Result<Vec<SocketAddr>> {
    if addrs.is_empty() || addrs.iter().any(|a| blocked(a.ip())) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "destination address is not allowed",
        ));
    }
    Ok(addrs)
}

/// RFC 1918 IPv4 ranges: the only private addresses `--allow-lan` opens.
fn is_private_lan(ip: IpAddr) -> bool {
    let IpAddr::V4(v4) = ip else { return false };
    let o = v4.octets();
    o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168)
}

/// What a local endpoint may connect to: loopback always; with `allow_non_loopback`, also RFC 1918
/// ranges and public addresses. Link-local, metadata and every other blocked range stay blocked.
fn endpoint_blocked(ip: IpAddr, allow_non_loopback: bool) -> bool {
    if is_blocked_ip_for(ip, true) {
        return !(allow_non_loopback && is_private_lan(ip));
    }
    !allow_non_loopback && !ip.is_loopback()
}

/// Resolves, checks every address, and hands only checked addresses to ureq, so the check and
/// the connection use the same answer. Loopback is allowed only for local providers.
pub struct GuardedResolver<R> {
    inner: R,
    reach: Reach,
}

#[derive(Clone, Copy)]
enum Reach {
    /// Loopback allowed or not; every other blocked range stays blocked.
    Provider { allow_loopback: bool },
    /// A user-registered local endpoint: loopback only unless `allow_non_loopback`.
    Endpoint { allow_non_loopback: bool },
}

pub struct SystemResolver;

impl ureq::Resolver for SystemResolver {
    fn resolve(&self, netloc: &str) -> io::Result<Vec<SocketAddr>> {
        netloc.to_socket_addrs().map(Iterator::collect)
    }
}

impl<R: ureq::Resolver> GuardedResolver<R> {
    pub fn new(inner: R, allow_loopback: bool) -> Self {
        Self {
            inner,
            reach: Reach::Provider { allow_loopback },
        }
    }

    /// For a local endpoint: even a name such as `localhost` may only resolve to loopback unless
    /// `allow_non_loopback`, which still never opens link-local or metadata addresses.
    pub fn for_endpoint(inner: R, allow_non_loopback: bool) -> Self {
        Self {
            inner,
            reach: Reach::Endpoint { allow_non_loopback },
        }
    }
}

impl<R: ureq::Resolver> ureq::Resolver for GuardedResolver<R> {
    fn resolve(&self, netloc: &str) -> io::Result<Vec<SocketAddr>> {
        let addrs = self.inner.resolve(netloc)?;
        match self.reach {
            Reach::Provider { allow_loopback } => check_addrs(addrs, allow_loopback),
            Reach::Endpoint { allow_non_loopback } => {
                check_with(addrs, |ip| endpoint_blocked(ip, allow_non_loopback))
            }
        }
    }
}

/// `(scheme, host, port)` of an absolute URL; the host is lowercase, without brackets.
/// Userinfo is rejected by returning None.
pub fn split_origin(url: &str) -> Option<(String, String, Option<u16>)> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.contains('@') {
        return None;
    }
    let (host, port) = match authority.strip_prefix('[') {
        Some(v6) => {
            let (host, tail) = v6.split_once(']')?;
            (host, tail.strip_prefix(':'))
        }
        None => match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        },
    };
    let port = match port {
        Some(p) => Some(p.parse().ok()?),
        None => None,
    };
    (!host.is_empty()).then(|| (scheme.to_ascii_lowercase(), host.to_ascii_lowercase(), port))
}

/// Content type or a leading tag says the body is a web page.
pub fn looks_like_html(content_type: Option<&str>, body: &[u8]) -> bool {
    let typed = content_type.is_some_and(|c| {
        let c = c.to_ascii_lowercase();
        c.contains("text/html") || c.contains("application/xhtml")
    });
    let body = body.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(body);
    let start = body.trim_ascii_start();
    let tagged = start.first() == Some(&b'<')
        && start
            .get(1)
            .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'!');
    typed || tagged
}

const DASHBOARD_HOSTS: [&str; 7] = [
    "platform.openai.com",
    "console.anthropic.com",
    "build.nvidia.com",
    "aistudio.google.com",
    "console.groq.com",
    "platform.deepseek.com",
    "dashboard.cohere.com",
];
const DASHBOARD_SEGMENTS: [&str; 8] = [
    "settings",
    "dashboard",
    "console",
    "login",
    "api-keys",
    "apikeys",
    "docs",
    "account",
];

fn url_path(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let rest = rest.split(['?', '#']).next().unwrap_or("");
    rest.split_once('/')
        .map_or("", |(_, p)| p)
        .to_ascii_lowercase()
}

/// A known web dashboard host, or a dashboard/settings/login/api-keys path segment.
pub fn is_dashboard_url(url: &str) -> bool {
    let host_hit = split_origin(url).is_some_and(|(_, h, _)| DASHBOARD_HOSTS.contains(&h.as_str()));
    host_hit
        || url_path(url)
            .split('/')
            .any(|s| DASHBOARD_SEGMENTS.contains(&s))
}

/// Offline hint for `athena doctor`: a website, or no `/v1`-style segment, is not an API root.
pub fn base_url_looks_like_web_page(url: &str) -> bool {
    let versioned = |s: &str| {
        s.strip_prefix('v')
            .is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit()))
    };
    is_dashboard_url(url) || !url_path(url).split('/').any(versioned)
}

fn invalid(why: &str) -> ProviderError {
    ProviderError::new(ErrorKind::InvalidProviderUrl, why)
}

/// Offline check of a provider URL (built-in or custom). `local` marks providers that may use
/// plain http to a loopback address (ollama, lmstudio, a custom loopback endpoint).
/// Host names are checked at connect time by `GuardedResolver`; literal IPs are checked here.
pub fn validate_provider_url(url: &str, local: bool) -> Result<(), ProviderError> {
    let Some((scheme, host, _)) = split_origin(url) else {
        return Err(invalid("not an absolute URL without credentials"));
    };
    if scheme != "http" && scheme != "https" {
        return Err(invalid("only http and https are allowed"));
    }
    if is_dashboard_url(url) {
        return Err(invalid(
            "this is a web page, not an API root; use the provider's API base URL",
        ));
    }
    let ip = host.parse::<IpAddr>().ok();
    let loopback = host == "localhost" || ip.is_some_and(|i| i.is_loopback());
    if scheme == "http" && !(local && loopback) {
        return Err(invalid("plain http is only allowed for local providers"));
    }
    if loopback && !local {
        return Err(invalid("loopback is only allowed for local providers"));
    }
    if ip.is_some_and(|i| is_blocked_ip_for(i, local)) {
        return Err(invalid("destination address is not allowed"));
    }
    Ok(())
}

/// Offline check of a local endpoint URL. Plain http only to loopback, never to any other host;
/// without `allow_non_loopback` the host must be loopback; with it, RFC 1918 and named hosts pass
/// over https. Link-local, metadata and the other blocked ranges are refused whatever the flag.
/// Names are checked again at connect time by `GuardedResolver::for_endpoint`.
pub fn validate_local_endpoint_url(
    url: &str,
    allow_non_loopback: bool,
) -> Result<(), &'static str> {
    let Some((scheme, host, _)) = split_origin(url) else {
        return Err("not an absolute URL without credentials");
    };
    if scheme != "http" && scheme != "https" {
        return Err("only http and https are allowed");
    }
    if is_dashboard_url(url) {
        return Err("this is a web page, not an API root");
    }
    let ip = host.parse::<IpAddr>().ok();
    if ip.is_none() && host.contains(':') {
        return Err("destination address is not allowed");
    }
    let loopback = host == "localhost" || ip.is_some_and(|i| i.is_loopback());
    if scheme == "http" && !loopback {
        return Err("plain http is only allowed to a loopback address");
    }
    if !loopback && !allow_non_loopback {
        return Err("a non-loopback endpoint needs --allow-lan");
    }
    if ip.is_some_and(|i| endpoint_blocked(i, allow_non_loopback)) {
        return Err("destination address is not allowed");
    }
    Ok(())
}

/// Origins (`host:port`) of the local endpoints the user connected, with their `allow_non_loopback`
/// flag. Filled when a stored endpoint is loaded; `Agents::route` then sends only requests to such
/// an origin through the endpoint policy. Process-wide so every route site honours it unchanged.
static LOCAL_ENDPOINTS: std::sync::Mutex<std::collections::BTreeMap<String, bool>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

fn origin_key(url: &str) -> Option<String> {
    let (scheme, host, port) = split_origin(url)?;
    let port = port.unwrap_or(if scheme == "https" { 443 } else { 80 });
    Some(format!("{host}:{port}"))
}

pub fn register_local_endpoint(url: &str, allow_non_loopback: bool) {
    if let Some(key) = origin_key(url) {
        let mut map = LOCAL_ENDPOINTS.lock().unwrap_or_else(|e| e.into_inner());
        map.insert(key, allow_non_loopback);
    }
}

/// Forgets a removed endpoint's origin, so its URL no longer matches a local route.
pub fn unregister_local_endpoint(url: &str) {
    if let Some(key) = origin_key(url) {
        let mut map = LOCAL_ENDPOINTS.lock().unwrap_or_else(|e| e.into_inner());
        map.remove(&key);
    }
}

/// `Some(allow_non_loopback)` when `url` points at a connected local endpoint.
pub fn local_endpoint_flag(url: &str) -> Option<bool> {
    let key = origin_key(url)?;
    let map = LOCAL_ENDPOINTS.lock().unwrap_or_else(|e| e.into_inner());
    map.get(&key).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn blocked_ranges_are_blocked() {
        let blocked = [
            "169.254.169.254",
            "169.254.0.1",
            "10.0.0.1",
            "10.255.255.255",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "127.0.0.1",
            "127.255.255.255",
            "0.0.0.0",
            "0.1.2.3",
            "224.0.0.1",
            "239.255.255.250",
            "255.255.255.255",
            "100.64.0.1",
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "febf::1",
            "ff02::1",
            "fd00:ec2::254",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "::ffff:127.0.0.1",
            "::ffff:192.168.0.1",
            "::127.0.0.1",
            "64:ff9b::808:808",
            "64:ff9b::a00:1",
            "64:ff9b:1::1",
            "64:ff9b:1:ffff::1",
            "2002::1",
            "2002:a00:1::1",
            "192.0.0.1",
            "192.0.0.170",
            "198.18.0.1",
            "198.19.255.255",
            "240.0.0.1",
        ];
        for s in blocked {
            assert!(is_blocked_ip(ip(s)), "{s} should be blocked");
        }
    }

    #[test]
    fn public_and_boundary_addresses_pass() {
        let open = [
            "8.8.8.8",
            "1.1.1.1",
            "172.15.255.255",
            "172.32.0.1",
            "192.169.0.1",
            "100.63.255.255",
            "100.128.0.1",
            "223.255.255.255",
            "169.253.0.1",
            "2606:4700:4700::1111",
            "::ffff:8.8.8.8",
            "fe00::1",
            "192.0.1.1",
            "198.17.255.255",
            "198.20.0.1",
            "2001:4860:4860::8888",
            "2003::1",
            "64:ff9a::1",
        ];
        for s in open {
            assert!(!is_blocked_ip(ip(s)), "{s} should pass");
        }
    }

    #[test]
    fn loopback_exception_is_loopback_only() {
        for s in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            assert!(!is_blocked_ip_for(ip(s), true), "{s}");
        }
        for s in ["169.254.169.254", "10.0.0.1", "0.0.0.0", "::", "fe80::1"] {
            assert!(is_blocked_ip_for(ip(s), true), "{s}");
        }
    }

    struct Fixed(Vec<SocketAddr>);
    impl ureq::Resolver for Fixed {
        fn resolve(&self, _: &str) -> io::Result<Vec<SocketAddr>> {
            Ok(self.0.clone())
        }
    }

    fn sock(s: &str) -> SocketAddr {
        format!("{s}:443")
            .parse()
            .unwrap_or_else(|_| format!("[{s}]:443").parse().unwrap())
    }

    #[test]
    fn resolver_refuses_a_blocked_answer() {
        use ureq::Resolver;
        let rebinding = Fixed(vec![sock("8.8.8.8"), sock("169.254.169.254")]);
        let err = GuardedResolver::new(rebinding, false)
            .resolve("evil.test:443")
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        let private = Fixed(vec![sock("10.0.0.5")]);
        assert!(GuardedResolver::new(private, false)
            .resolve("x:443")
            .is_err());
        let empty = Fixed(vec![]);
        assert!(GuardedResolver::new(empty, false).resolve("x:443").is_err());
    }

    #[test]
    fn resolver_passes_only_checked_addresses() {
        use ureq::Resolver;
        let good = Fixed(vec![sock("8.8.8.8"), sock("2606:4700:4700::1111")]);
        let out = GuardedResolver::new(good, false).resolve("x:443").unwrap();
        assert_eq!(out.len(), 2);
        let local = Fixed(vec![sock("127.0.0.1")]);
        assert!(GuardedResolver::new(local, true).resolve("x:443").is_ok());
        let local = Fixed(vec![sock("127.0.0.1")]);
        assert!(GuardedResolver::new(local, false).resolve("x:443").is_err());
    }

    #[test]
    fn html_is_detected_by_type_or_leading_tag() {
        assert!(looks_like_html(Some("text/html; charset=utf-8"), b"{}"));
        assert!(looks_like_html(Some("Text/HTML"), b""));
        assert!(looks_like_html(None, b"  \n<!DOCTYPE html><html>"));
        assert!(looks_like_html(None, b"<html><body>login</body>"));
        assert!(looks_like_html(None, b"\xEF\xBB\xBF<div>"));
        assert!(!looks_like_html(
            Some("application/json"),
            br#"{"data":[]}"#
        ));
        assert!(!looks_like_html(None, b"data: {}"));
        assert!(!looks_like_html(None, b"< 5 is not a tag"));
        assert!(!looks_like_html(None, b""));
    }

    #[test]
    fn dashboard_urls_are_rejected() {
        let bad = [
            "https://platform.openai.com/v1",
            "https://console.anthropic.com/v1",
            "https://build.nvidia.com/settings",
            "https://example.com/v1/settings",
            "https://example.com/dashboard/v1",
            "https://example.com/console/v1",
            "https://example.com/login",
            "https://example.com/account/api-keys",
            "https://example.com/v1/api-keys?x=1",
        ];
        for url in bad {
            assert!(is_dashboard_url(url), "{url}");
            let err = validate_provider_url(url, false).unwrap_err();
            assert_eq!(err.kind, ErrorKind::InvalidProviderUrl, "{url}");
            assert!(base_url_looks_like_web_page(url), "{url}");
        }
    }

    #[test]
    fn api_roots_validate() {
        for url in [
            "https://api.openai.com/v1",
            "https://integrate.api.nvidia.com/v1",
            "https://api.example.com/api/paas/v4",
        ] {
            assert!(validate_provider_url(url, false).is_ok(), "{url}");
            assert!(!base_url_looks_like_web_page(url), "{url}");
        }
    }

    #[test]
    fn custom_urls_are_validated_like_built_ins() {
        let bad = [
            ("", false),
            ("not a url", false),
            ("ftp://api.example.com/v1", false),
            ("https://user:pw@api.example.com/v1", false),
            ("http://api.example.com/v1", false),
            ("https://169.254.169.254/v1", false),
            ("https://10.0.0.1/v1", false),
            ("https://[::1]/v1", false),
            ("https://127.0.0.1/v1", false),
            ("http://127.0.0.1:11434/v1", false),
            ("http://169.254.169.254/v1", true),
            ("http://192.168.1.2/v1", true),
            ("https://api.example.com:notaport/v1", false),
        ];
        for (url, local) in bad {
            assert!(validate_provider_url(url, local).is_err(), "{url}");
        }
        assert!(validate_provider_url("http://127.0.0.1:11434/v1", true).is_ok());
        assert!(validate_provider_url("http://localhost:1234/v1", true).is_ok());
        assert!(validate_provider_url("http://[::1]:1234/v1", true).is_ok());
    }

    #[test]
    fn invalid_url_error_never_echoes_the_url() {
        let err = validate_provider_url("https://u:sk-test-0001@x.example/v1", false).unwrap_err();
        assert!(!format!("{err} {err:?}").contains("sk-test-0001"));
    }

    #[test]
    fn local_endpoint_url_policy_table() {
        let always_ok = [
            "http://127.0.0.1:8000/v1",
            "http://[::1]:8000/v1",
            "http://localhost:11434/v1",
        ];
        let lan_only = [
            "https://10.0.0.5:8000/v1",
            "https://172.16.0.1/v1",
            "https://172.31.255.255/v1",
            "https://192.168.1.20:8000/v1",
        ];
        let never = [
            "http://169.254.169.254/v1",
            "https://169.254.169.254/v1",
            "http://169.254.0.1/v1",
            "http://[fe80::1]:8000/v1",
            "https://[fe80::1]:8000/v1",
            "http://example.com/v1",
            "http://192.168.1.20:8000/v1",
            "http://10.0.0.5/v1",
            "ftp://127.0.0.1/v1",
            "http://user:pw@127.0.0.1/v1",
            "https://0.0.0.0/v1",
            "https://[fe80::1%25eth0]/v1",
        ];
        for url in always_ok {
            assert!(validate_local_endpoint_url(url, false).is_ok(), "{url}");
            assert!(validate_local_endpoint_url(url, true).is_ok(), "{url}");
        }
        for url in lan_only {
            assert!(validate_local_endpoint_url(url, false).is_err(), "{url}");
            assert!(validate_local_endpoint_url(url, true).is_ok(), "{url}");
        }
        for url in never {
            assert!(validate_local_endpoint_url(url, false).is_err(), "{url}");
            assert!(validate_local_endpoint_url(url, true).is_err(), "{url}");
        }
        // A named host needs the flag (it is not loopback) and then https.
        assert!(validate_local_endpoint_url("https://gpu.lan/v1", false).is_err());
        assert!(validate_local_endpoint_url("https://gpu.lan/v1", true).is_ok());
    }

    #[test]
    fn endpoint_resolver_refuses_a_loopback_name_that_resolves_off_loopback() {
        use ureq::Resolver;
        let lan = || Fixed(vec![sock("192.168.1.5")]);
        let public = || Fixed(vec![sock("8.8.8.8")]);
        let loopback = || Fixed(vec![sock("127.0.0.1"), sock("::1")]);
        let metadata = || Fixed(vec![sock("169.254.169.254")]);
        assert!(GuardedResolver::for_endpoint(lan(), false)
            .resolve("localhost:80")
            .is_err());
        assert!(GuardedResolver::for_endpoint(public(), false)
            .resolve("localhost:80")
            .is_err());
        assert!(GuardedResolver::for_endpoint(loopback(), false)
            .resolve("localhost:80")
            .is_ok());
        assert!(GuardedResolver::for_endpoint(lan(), true)
            .resolve("localhost:80")
            .is_ok());
        // The flag never opens link-local or metadata addresses.
        assert!(GuardedResolver::for_endpoint(metadata(), true)
            .resolve("localhost:80")
            .is_err());
        let mixed = Fixed(vec![sock("192.168.1.5"), sock("169.254.169.254")]);
        assert!(GuardedResolver::for_endpoint(mixed, true)
            .resolve("localhost:80")
            .is_err());
    }
}
