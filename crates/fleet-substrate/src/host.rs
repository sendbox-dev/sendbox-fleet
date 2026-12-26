//! Destination host names and domain patterns, with the semantics SendBox
//! hosts use: names are compared lowercase without a trailing dot, and
//! `*.example.com` matches strict subdomains, never `example.com`.

use std::net::IpAddr;

const MAX_DOMAIN_BYTES: usize = 253;
const MAX_LABEL_BYTES: usize = 63;

/// The normalized host and the explicit port of an `:authority` value. IP
/// literals and malformed names return `None`.
#[must_use]
pub fn from_authority(authority: &str) -> Option<(String, Option<u16>)> {
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, Some(port.parse::<u16>().ok()?)),
        None => (authority, None),
    };
    let host = normalize(host).filter(|host| host.parse::<IpAddr>().is_err())?;
    Some((host, port))
}

fn normalize(name: &str) -> Option<String> {
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    let valid = name.len() <= MAX_DOMAIN_BYTES
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= MAX_LABEL_BYTES
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        });
    valid.then_some(name)
}

/// Whether a profile's domain pattern covers a normalized host. `None` when
/// the pattern itself is not a domain pattern.
#[must_use]
pub fn matches(pattern: &str, host: &str) -> Option<bool> {
    let pattern = pattern.trim();
    match pattern.strip_prefix("*.") {
        Some(suffix) => normalize(suffix).map(|suffix| {
            host.strip_suffix(suffix.as_str())
                .is_some_and(|rest| rest.len() > 1 && rest.ends_with('.'))
        }),
        None => normalize(pattern).map(|pattern| pattern == host),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorities_are_normalized_and_addresses_refused() {
        for (authority, host) in [
            ("API.Anthropic.com", Some("api.anthropic.com")),
            ("api.anthropic.com.", Some("api.anthropic.com")),
            ("api.anthropic.com:443", Some("api.anthropic.com")),
            ("10.0.0.1", None),
            ("10.0.0.1:443", None),
            ("[::1]:443", None),
            ("", None),
            ("user@api.anthropic.com", None),
            ("api.anthropic.com:", None),
            ("api.anthropic.com:443:443", None),
            ("a..b", None),
        ] {
            let parsed = from_authority(authority).map(|(host, _)| host);
            assert_eq!(parsed.as_deref(), host, "{authority}");
        }
        assert_eq!(
            from_authority("a.example.com:8443"),
            Some(("a.example.com".to_owned(), Some(8443)))
        );
    }

    #[test]
    fn wildcards_match_strict_subdomains_only() {
        assert_eq!(matches("*.example.com", "a.example.com"), Some(true));
        assert_eq!(matches("*.example.com", "a.b.example.com"), Some(true));
        assert_eq!(matches("*.example.com", "example.com"), Some(false));
        assert_eq!(matches("*.example.com", "evilexample.com"), Some(false));
        assert_eq!(matches("Example.com", "example.com"), Some(true));
        assert_eq!(matches("example.com", "a.example.com"), Some(false));
        assert_eq!(matches("*", "example.com"), None);
    }
}
