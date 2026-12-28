//! Request path normalization, so that routing (and therefore path blocking) cannot be
//! sidestepped with `%61dmin`, `//admin` or `/x/../admin`.

/// Percent-decode; invalid escapes are kept literally.
fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && let Some(v) = b
                .get(i + 1..i + 3)
                .filter(|h| h.iter().all(u8::is_ascii_hexdigit))
                .and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok())
        {
            out.push(v);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Merge repeated slashes and resolve `.` / `..` segments (also when written `%2e`).
/// The remaining segments keep their original encoding.
pub fn clean(path: &str) -> String {
    if !path.starts_with('/') {
        return path.to_string(); // "*" (OPTIONS) and the like
    }
    let mut out: Vec<&str> = Vec::new();
    let mut dir = false;
    for seg in path.split('/').skip(1) {
        dir = false;
        match decode(seg).as_str() {
            "" | "." => dir = true,
            ".." => {
                out.pop();
                dir = true;
            }
            _ => out.push(seg),
        }
    }
    let mut s = String::with_capacity(path.len());
    for seg in &out {
        s.push('/');
        s.push_str(seg);
    }
    if dir || s.is_empty() {
        s.push('/');
    }
    s
}

/// The form of an already `clean`ed path that routes are matched against: fully decoded,
/// then cleaned again (an encoded slash can hide further dot segments).
pub fn match_key(cleaned: &str) -> String {
    clean(&decode(cleaned))
}

/// Remove a route's path prefix from a cleaned path, segment by segment, so that an
/// encoded spelling of the prefix is stripped like the plain one.
pub fn strip_prefix(path: &str, prefix: &str) -> String {
    let n = prefix.split('/').filter(|s| !s.is_empty()).count();
    let mut rest = path;
    for _ in 0..n {
        let after = rest.strip_prefix('/').unwrap_or(rest);
        rest = after.find('/').map_or("", |i| &after[i..]);
    }
    if rest.is_empty() {
        "/".into()
    } else {
        rest.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disguised_paths_normalize() {
        for p in [
            "/_appboundry/admin",
            "/_appboundry/%61dmin",
            "//_appboundry//admin",
            "/x/../_appboundry/admin",
            "/x/%2e%2E/_appboundry/admin",
            "/./_appboundry/./admin",
            "/x%2F..%2F_appboundry%2Fadmin",
        ] {
            assert_eq!(match_key(&clean(p)), "/_appboundry/admin", "{p}");
        }
    }

    #[test]
    fn clean_keeps_encoding_and_trailing_slash() {
        assert_eq!(clean("/a%20b/c/"), "/a%20b/c/");
        assert_eq!(clean("/a/b/.."), "/a/");
        assert_eq!(clean("/../.."), "/");
        assert_eq!(clean("/a%2Fb/%zz"), "/a%2Fb/%zz");
        assert_eq!(clean("*"), "*");
    }

    #[test]
    fn prefix_stripping() {
        assert_eq!(strip_prefix("/api/x", "/api"), "/x");
        assert_eq!(strip_prefix("/%61pi/x/", "/api/"), "/x/");
        assert_eq!(strip_prefix("/api", "/api"), "/");
        assert_eq!(strip_prefix("/x", "/"), "/x");
    }
}
