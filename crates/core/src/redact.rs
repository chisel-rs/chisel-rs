//! Hiding secrets from `Debug` text and log lines (crs-wwxa.12): a `{:?}` of a config, a user or
//! a proxy in somebody's log must not print a password, a key or a header value.

use std::fmt;

/// Go's `subtle.ConstantTimeCompare`: whether `a` and `b` are equal, with no early exit on the
/// first differing byte.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The index of the first of `hashes` equal to `hash`, every one compared in constant time and
/// none skipped, so the time taken says nothing of where, or whether, a stored secret matched.
pub fn find_constant_time<'a>(
    hashes: impl IntoIterator<Item = &'a str>,
    hash: &str,
) -> Option<usize> {
    let mut found = None;
    for (i, stored) in hashes.into_iter().enumerate() {
        if constant_time_eq(stored.as_bytes(), hash.as_bytes()) && found.is_none() {
            found = Some(i);
        }
    }
    found
}

/// A secret string: `""` when unset, `"[redacted]"` when set, so a log still says whether it was.
pub struct Secret<'a>(pub &'a str);

impl fmt::Debug for Secret<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.0.is_empty() {
            "\"\""
        } else {
            "\"[redacted]\""
        })
    }
}

/// Headers with their names and no values, which may carry `Authorization`.
pub struct HeaderNames<'a>(pub &'a [(String, String)]);

impl fmt::Debug for HeaderNames<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.0.iter().map(|(name, _)| (name, Secret("x"))))
            .finish()
    }
}

/// `raw` with the password of its userinfo replaced by `xxxxx`, as Go's `URL.Redacted` does;
/// `raw` itself when it has none.
pub fn url(raw: &str) -> String {
    let Some((scheme, rest)) = raw.split_once("://") else {
        return raw.to_owned();
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    match authority
        .rsplit_once('@')
        .map(|(u, h)| (u.split_once(':'), h))
    {
        Some((Some((user, _)), host)) => format!("{scheme}://{user}:xxxxx@{host}{tail}"),
        _ => raw.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_show_only_whether_they_are_set() {
        assert_eq!(format!("{:?}", Secret("")), "\"\"");
        assert_eq!(format!("{:?}", Secret("hunter2")), "\"[redacted]\"");
    }

    #[test]
    fn headers_show_names_only() {
        let headers = [("Authorization".to_owned(), "Bearer hunter2".to_owned())];
        assert_eq!(
            format!("{:?}", HeaderNames(&headers)),
            "[(\"Authorization\", \"[redacted]\")]"
        );
    }

    #[test]
    fn a_url_loses_its_password_only() {
        assert_eq!(url("http://u:p@h:1/x?y=1"), "http://u:xxxxx@h:1/x?y=1");
        assert_eq!(url("http://u:@h:1"), "http://u:xxxxx@h:1");
        assert_eq!(url("http://u@h:1"), "http://u@h:1");
        assert_eq!(url("http://h:1/a@b:c"), "http://h:1/a@b:c");
        assert_eq!(url("h:1"), "h:1");
    }
}
