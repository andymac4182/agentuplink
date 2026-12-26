//! HTTP connection metadata shared by the two forwarding paths.

use http::{HeaderMap, header};

/// Remove the headers named by Connection and the fixed connection fields
/// shared by both proxies. Each proxy handles its own credentials separately.
pub fn strip_connection_headers(headers: &mut HeaderMap) {
    // remove returns the first value and discards any others. Keep just
    // those extra lines, so a single line needs no intermediate allocation.
    let extra: Vec<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .skip(1)
        .cloned()
        .collect();
    if let Some(first) = headers.remove(header::CONNECTION) {
        for value in std::iter::once(first).chain(extra) {
            if let Ok(fields) = value.to_str() {
                for name in fields.split(',') {
                    // A borrowed lookup ignores invalid names and matches
                    // case-insensitively, without allocating a String per name.
                    headers.remove(name.trim());
                }
            }
        }
    }
    headers.remove("keep-alive");
    headers.remove("proxy-connection");
    headers.remove(header::TRANSFER_ENCODING);
    headers.remove(header::UPGRADE);
    headers.remove(header::TE);
    headers.remove(header::TRAILER);
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn repeated_lines_remove_all_values_of_each_named_field() {
        let mut headers = HeaderMap::new();
        headers.append(
            header::CONNECTION,
            HeaderValue::from_static(" X-A , x-b, ,"),
        );
        headers.append(
            header::CONNECTION,
            HeaderValue::from_static("x-a, X-C, Connection"),
        );
        headers.append(
            header::CONNECTION,
            HeaderValue::from_static("bad name, x-d"),
        );
        for name in ["x-a", "x-b", "x-c", "x-d", "x-a", "x-end"] {
            headers.append(name, HeaderValue::from_static("value"));
        }
        strip_connection_headers(&mut headers);
        assert_eq!(headers.len(), 1);
        assert_eq!(headers["x-end"], "value");
    }

    #[test]
    fn opaque_line_does_not_hide_later_nominations() {
        let mut headers = HeaderMap::new();
        headers.append(
            header::CONNECTION,
            HeaderValue::from_bytes(b"\xff").unwrap(),
        );
        headers.append(header::CONNECTION, HeaderValue::from_static("x-extra"));
        headers.insert("x-extra", HeaderValue::from_static("value"));
        strip_connection_headers(&mut headers);
        assert!(headers.is_empty());
    }

    #[test]
    fn fixed_fields_are_removed_without_changing_local_proxy_policy() {
        let mut headers = HeaderMap::new();
        for name in [
            "keep-alive",
            "proxy-connection",
            "transfer-encoding",
            "upgrade",
            "te",
            "trailer",
            "proxy-authenticate",
            "proxy-authorization",
            "authorization",
            "content-length",
        ] {
            headers.append(name, HeaderValue::from_static("1"));
        }
        strip_connection_headers(&mut headers);
        assert_eq!(headers.len(), 4);
        for name in [
            "proxy-authenticate",
            "proxy-authorization",
            "authorization",
            "content-length",
        ] {
            assert!(headers.contains_key(name));
        }
    }
}
