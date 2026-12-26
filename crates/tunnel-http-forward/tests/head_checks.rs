//! The encoder checks a head without parsing its own JSON back.  These tests
//! hold it to what a peer decides after parsing that JSON.

mod common;

use common::{doc_request_head, doc_response_head, request_policy, response_policy, uesc};
use tunnel_http_forward::{
    CodecError, HeaderField, HttpVersion, MAX_HEAD_PAYLOAD_LEN, MAX_HEADER_FIELDS,
    MAX_HEADER_NAME_LEN, MAX_HEADER_TOTAL_BYTES, MAX_HEADER_VALUE_LEN, Method, Profile,
    RequestHead, RequestPolicy, ResponseHead, ResponsePolicy, encode_request_head,
    encode_response_head, parse_request_head, parse_response_head, proxy, request_head_json,
    response_head_json,
};

/// A small repeatable generator; no crate is needed for this.
struct Draw(u64);

impl Draw {
    fn next(&mut self, below: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 >> 33).unwrap() % below
    }

    fn pick<T: Clone>(&mut self, from: &[T]) -> T {
        from[self.next(from.len())].clone()
    }

    /// Mostly a good value, sometimes one with something odd inside.
    fn text(&mut self, good: &[&str]) -> String {
        let mut text = self.pick(good).to_owned();
        if self.next(6) == 0 {
            let odd = self.pick(&[
                "\"",
                "\\",
                "\n",
                "\r",
                "\t",
                "\u{1}",
                "\u{7f}",
                "\u{e9}",
                "\u{100}",
                "\u{1f600}",
                " ",
                "%2e%2e",
                "#",
                "/../",
                "&",
                "=",
                "\0",
            ]);
            let at = self.next(text.len() + 1);
            text.insert_str(at, odd);
        }
        text
    }

    /// Up to four headers, or now and then enough of them, or long enough
    /// ones, to be around a limit.
    fn headers(&mut self) -> Vec<HeaderField> {
        let (count, long) = match self.next(40) {
            0 => (MAX_HEADER_FIELDS - 1 + self.next(3), 0),
            1 => (1, MAX_HEADER_VALUE_LEN),
            2 => (2 + self.next(2), MAX_HEADER_TOTAL_BYTES / 2 - 64),
            _ => (self.next(5), 0),
        };
        (0..count)
            .map(|at| {
                let mut name = self.text(&[
                    "content-type",
                    "accept",
                    "cache-control",
                    "acp-session-id",
                    "x-other",
                    "content-length",
                    "connection",
                    "keep-alive",
                    "proxy-connection",
                    "proxy-authorization",
                    "te",
                    "trailer",
                    "transfer-encoding",
                    "upgrade",
                    "expect",
                    "host",
                    "tunnel-record",
                    "sec-websocket-key",
                    "sec-websocket-version",
                    "sec-websocket-protocol",
                    "sec-websocket-accept",
                    "sec-websocket-extensions",
                    "set-cookie",
                    "",
                ]);
                if count > 4 || long > 0 {
                    // Different names, so that the limits decide.
                    name = format!("x-{at}");
                    if self.next(8) == 0 {
                        name.push_str(&"n".repeat(MAX_HEADER_NAME_LEN - 4 + self.next(4)));
                    }
                }
                let value = if long > 0 {
                    // A quote takes two bytes in the record.
                    self.pick(&["a", "\""]).repeat(long - 1 + self.next(4))
                } else {
                    self.text(&[
                        "",
                        "a",
                        "12",
                        "application/json",
                        " b",
                        "trailers",
                        "websocket",
                    ])
                };
                HeaderField::new(name, value)
            })
            .collect()
    }

    fn body_length(&mut self) -> Option<u64> {
        self.pick(&[None, Some(0), Some(7), Some(u64::MAX)])
    }
}

fn request_policies() -> Vec<RequestPolicy> {
    let mut only_h2 = RequestPolicy::new(1024).unwrap();
    only_h2.allow_route(Method::Post, "/acp").unwrap();
    only_h2.allow_http_version(HttpVersion::Http2);
    vec![
        request_policy(),
        only_h2,
        proxy_profile(false).request,
        proxy_profile(true).request,
    ]
}

fn response_policies() -> Vec<ResponsePolicy> {
    vec![
        response_policy(),
        proxy_profile(false).response,
        proxy_profile(true).response,
    ]
}

fn proxy_profile(pass_through: bool) -> Profile {
    let mut profile = proxy::policies(1024, 1024).unwrap();
    let options = proxy::Options {
        pass_through,
        websockets: pass_through,
        ..Default::default()
    };
    options.widen(&mut profile).unwrap();
    profile
}

#[test]
fn a_request_head_is_encoded_exactly_when_its_peer_accepts_it() {
    let policies = request_policies();
    let mut draw = Draw(0x9e37_79b9_7f4a_7c15);
    let (mut accepted, mut refused, mut too_large) = (0, 0, 0);
    for _ in 0..60_000 {
        let head = RequestHead {
            method: draw.pick(&Method::ALL),
            path: draw.text(&["/acp", "/", "/v1/events.stream", "", "acp", "/a//b"]),
            query: draw.text(&["", "", "cursor=1", "tag=a&tag=b", "cursor=1&cursor=2"]),
            http_version: draw.pick(&[HttpVersion::Http11, HttpVersion::Http2]),
            headers: draw.headers(),
            body_length: draw.body_length(),
        };
        let policy = &policies[draw.next(policies.len())];
        let json = request_head_json(&head);
        let peer = parse_request_head(json.as_bytes(), policy);
        let mut record = b"before".to_vec();
        match encode_request_head(&head, policy, &mut record) {
            Ok(()) => {
                accepted += 1;
                assert!(json.len() <= MAX_HEAD_PAYLOAD_LEN);
                assert_eq!(peer, Ok(head));
                assert_eq!(&record[6 + 8..], json.as_bytes());
            }
            // The peer refuses such a record by its length, before its JSON.
            Err(CodecError::HeadTooLarge) => {
                too_large += 1;
                assert!(json.len() > MAX_HEAD_PAYLOAD_LEN);
            }
            Err(error) => {
                refused += 1;
                assert_eq!(peer, Err(error), "{json}");
                assert_eq!(record, b"before");
            }
        }
    }
    assert!(
        accepted > 1_000 && refused > 1_000 && too_large > 100,
        "{accepted} {refused} {too_large}"
    );
}

#[test]
fn a_response_head_is_encoded_exactly_when_its_peer_accepts_it() {
    let policies = response_policies();
    let mut draw = Draw(0x2545_f491_4f6c_dd1d);
    let (mut accepted, mut refused, mut too_large) = (0, 0, 0);
    for _ in 0..60_000 {
        let head = ResponseHead {
            status: draw.pick(&[
                200, 200, 200, 204, 205, 304, 404, 599, 600, 199, 99, 0, 2000,
            ]),
            headers: draw.headers(),
            body_length: draw.body_length(),
        };
        let method = draw.pick(&[Method::Get, Method::Post, Method::Head]);
        let policy = &policies[draw.next(policies.len())];
        let json = response_head_json(&head);
        let peer = parse_response_head(json.as_bytes(), policy, method);
        match encode_response_head(&head, policy, method, &mut Vec::new()) {
            Ok(()) => {
                accepted += 1;
                assert!(json.len() <= MAX_HEAD_PAYLOAD_LEN);
                assert_eq!(peer, Ok(head));
            }
            // The peer refuses such a record by its length, before its JSON.
            Err(CodecError::HeadTooLarge) => {
                too_large += 1;
                assert!(json.len() > MAX_HEAD_PAYLOAD_LEN);
            }
            Err(error) => {
                refused += 1;
                assert_eq!(peer, Err(error), "{json}");
            }
        }
    }
    assert!(
        accepted > 1_000 && refused > 1_000 && too_large > 100,
        "{accepted} {refused} {too_large}"
    );
}

/// A repeated key is found wherever it stands, also past the number of keys
/// that are compared one by one, and in whatever form it is spelled.
#[test]
fn a_repeated_key_is_found_among_any_number_of_keys() {
    for count in [1usize, 2, 7, 8, 9, 10, 40] {
        let keys: Vec<String> = (0..count).map(|at| format!("\"k{at}\":1")).collect();
        let plain = format!("{{{}}}", keys.join(","));
        assert_eq!(
            parse_request_head(plain.as_bytes(), &request_policy()),
            Err(CodecError::UnknownKey),
            "{count}"
        );
        for repeated in [0, count / 2, count - 1] {
            for key in [
                format!("k{repeated}"),
                format!("{}{repeated}", uesc("006b")),
            ] {
                let json = format!("{{{},\"{key}\":1}}", keys.join(","));
                assert_eq!(
                    parse_request_head(json.as_bytes(), &request_policy()),
                    Err(CodecError::DuplicateKey),
                    "{json}"
                );
            }
        }
    }
}

#[test]
fn the_documented_heads_still_encode() {
    let mut out = Vec::new();
    encode_request_head(&doc_request_head(), &request_policy(), &mut out).unwrap();
    encode_response_head(
        &doc_response_head(),
        &response_policy(),
        Method::Get,
        &mut out,
    )
    .unwrap();
}
