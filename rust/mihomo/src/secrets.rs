//! Masking of secrets (subscription URLs with bearer tokens, passwords)
//! before they reach logs, traces, or the UI.

/// Mask a subscription URL: keep scheme + host, hide userinfo and path/query
/// that may carry tokens.
pub fn mask_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_string();
    };
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let host = authority.rsplit('@').next().unwrap_or(authority);
    if auth_end < rest.len() {
        format!("{scheme}://{host}/***")
    } else if authority.contains('@') {
        format!("{scheme}://{host}")
    } else {
        url.to_string()
    }
}

/// Mask every URL inside an arbitrary log line, keeping scheme + host only.
pub fn mask_urls(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(pos) = find_url_start(rest) {
        out.push_str(&rest[..pos]);
        let tail = &rest[pos..];
        let end = tail
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | ',' | ';' | '}')
            })
            .unwrap_or(tail.len());
        out.push_str(&mask_url(&tail[..end]));
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

fn find_url_start(s: &str) -> Option<usize> {
    let a = s.find("https://");
    let b = s.find("http://");
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_url_hides_token_in_path_and_query() {
        let masked = mask_url("https://sub.example.com/api/v1/subscribe?token=SECRET");
        assert_eq!(masked, "https://sub.example.com/***");
        assert!(!masked.contains("SECRET"));
        assert!(!masked.contains("/api/v1/subscribe"));
    }

    #[test]
    fn mask_url_hides_userinfo() {
        let masked = mask_url("http://user:pw@proxy.example.com:8080/sub/TOKEN");
        assert_eq!(masked, "http://proxy.example.com:8080/***");
        assert!(!masked.contains("user:pw"));
        assert!(!masked.contains("TOKEN"));
    }

    #[test]
    fn mask_url_keeps_plain_host_only_url() {
        let masked = mask_url("https://example.com");
        assert_eq!(masked, "https://example.com");
    }

    #[test]
    fn mask_url_non_url_passthrough() {
        assert_eq!(mask_url("not a url"), "not a url");
    }

    #[test]
    fn mask_urls_hides_multiple_urls_in_line() {
        let line = "get https://a.example.com/sub?token=1 and http://user:pw@b.example.com/x";
        let masked = mask_urls(line);
        assert_eq!(
            masked,
            "get https://a.example.com/*** and http://b.example.com/***"
        );
        assert!(!masked.contains("token=1"));
        assert!(!masked.contains("user:pw"));
    }
}
