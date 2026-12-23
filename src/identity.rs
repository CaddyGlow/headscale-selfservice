//! Matching a signed-in person to their Headscale user.
//!
//! Headscale stores an OIDC user's `providerId` as the issuer and subject
//! joined by a slash, then cleaned (hscontrol/types/users.go,
//! `OIDCClaims.Identifier` and `CleanIdentifier`, Headscale 0.29). The panel
//! matches on that identifier, never on a username or email address, because
//! a person may be able to change those at the identity provider.

/// Port of Headscale's `OIDCClaims.Identifier`.
pub fn provider_identifier(issuer: &str, subject: &str) -> String {
    match (issuer.is_empty(), subject.is_empty()) {
        (true, true) => String::new(),
        (true, false) => clean_identifier(subject),
        (false, true) => clean_identifier(issuer),
        (false, false) => {
            let issuer = issuer.strip_suffix('/').unwrap_or(issuer);
            let subject = subject.strip_prefix('/').unwrap_or(subject);
            clean_identifier(&format!("{issuer}/{subject}"))
        }
    }
}

/// Port of Headscale's `CleanIdentifier` for the inputs the panel accepts:
/// trims whitespace, drops empty and whitespace-only path segments, and
/// lowercases a URL scheme.
pub fn clean_identifier(identifier: &str) -> String {
    let identifier = identifier.trim();
    if identifier.is_empty() {
        return String::new();
    }
    if let Some((scheme, rest)) = identifier.split_once("://")
        && is_scheme(scheme)
    {
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        let segments = clean_segments(path);
        let mut cleaned = format!("{}://{}", scheme.to_ascii_lowercase(), authority);
        if !segments.is_empty() {
            cleaned.push('/');
            cleaned.push_str(&segments.join("/"));
        }
        return cleaned;
    }
    clean_segments(identifier).join("/")
}

/// The panel only signs in subjects made of URL-unreserved characters. For
/// those, Headscale's URL re-encoding is the identity, so the port above is
/// exact. Rauthy and most providers use such subjects.
pub fn acceptable_subject(subject: &str) -> bool {
    !subject.is_empty()
        && subject != "."
        && subject != ".."
        && subject.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

fn clean_segments(path: &str) -> Vec<&str> {
    path.split('/').map(str::trim).filter(|part| !part.is_empty()).collect()
}

fn is_scheme(candidate: &str) -> bool {
    let mut chars = candidate.chars();
    chars.next().is_some_and(|first| first.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The cases from Headscale's TestOIDCClaimsIdentifier (v0.29.8).
    #[test]
    fn matches_headscale_test_vectors() {
        let cases = [
            (
                "https://oidc.example.com/",
                "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
                "https://oidc.example.com/xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
            ),
            (
                "https://oidc.example.com",
                "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
                "https://oidc.example.com/xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
            ),
            (
                "HTTPS://oidc.example.com/",
                "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
                "https://oidc.example.com/xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
            ),
            (
                "https://login.microsoftonline.com/v2.0/",
                "I-70OQnj3TogrNSfkZQqB3f7dGwyBWSm1dolHNKrMzQ",
                "https://login.microsoftonline.com/v2.0/I-70OQnj3TogrNSfkZQqB3f7dGwyBWSm1dolHNKrMzQ",
            ),
            (
                "https://login.microsoftonline.com/v2.0",
                "I-70OQnj3TogrNSfkZQqB3f7dGwyBWSm1dolHNKrMzQ",
                "https://login.microsoftonline.com/v2.0/I-70OQnj3TogrNSfkZQqB3f7dGwyBWSm1dolHNKrMzQ",
            ),
            ("oidc", "sub", "oidc/sub"),
            ("oidc/", "sub", "oidc/sub"),
            ("oidc/", "sub/", "oidc/sub"),
            ("   oidc/   ", "   sub   ", "oidc/sub"),
            ("\noidc/\n", "\nsub\n", "oidc/sub"),
            ("\toidc/\t", "\tsub\t", "oidc/sub"),
            ("", "sub", "sub"),
            ("https://oidc.example.com", "", "https://oidc.example.com"),
            ("", "", ""),
            (
                "https://login.microsoftonline.com//v2.0",
                "I-70OQnj3TogrNSfkZQqB3f7dGwyBWSm1dolHNKrMzQ",
                "https://login.microsoftonline.com/v2.0/I-70OQnj3TogrNSfkZQqB3f7dGwyBWSm1dolHNKrMzQ",
            ),
            ("ftp://example.com/directory", "resource", "ftp://example.com/directory/resource"),
        ];
        for (issuer, subject, expected) in cases {
            assert_eq!(provider_identifier(issuer, subject), expected, "{issuer:?} {subject:?}");
        }
    }

    #[test]
    fn rauthy_identifier_keeps_the_issuer_path() {
        assert_eq!(
            provider_identifier("https://auth.example.org/auth/v1", "a1B2c3"),
            "https://auth.example.org/auth/v1/a1B2c3"
        );
    }

    #[test]
    fn subjects_outside_the_unreserved_set_are_refused() {
        assert!(acceptable_subject("a1B2-c3_d.e~f"));
        for bad in ["", ".", "..", "a/b", "a b", "a%2Fb", "ä"] {
            assert!(!acceptable_subject(bad), "{bad:?}");
        }
    }
}
