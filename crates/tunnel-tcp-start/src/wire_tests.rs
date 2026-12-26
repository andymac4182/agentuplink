use super::*;

const COOKIE: u64 = 0x1122_3344_5566_7788;

fn request(local: &str, peer: &str) -> Request {
    Request::new(local.parse().unwrap(), peer.parse().unwrap(), COOKIE).unwrap()
}

fn info(ca_state: u8, rtt: u32, ssthresh: u32, cwnd: u32, min_rtt: u32) -> Vec<u8> {
    let mut info = vec![0; 240];
    info[1] = ca_state;
    let fields = [
        (68, rtt),
        (76, ssthresh),
        (80, cwnd),
        (100, 3),
        (136, 6_000),
        (148, min_rtt),
        (156, 5_000),
    ];
    for (at, value) in fields {
        info[at..at + 4].copy_from_slice(&value.to_ne_bytes());
    }
    info
}

fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
    let mut bytes = ((value.len() + 4) as u16).to_ne_bytes().to_vec();
    bytes.extend(kind.to_ne_bytes());
    bytes.extend(value);
    bytes.resize(bytes.len().next_multiple_of(4), 0);
    bytes
}

fn message(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut bytes = ((HEADER + body.len()) as u32).to_ne_bytes().to_vec();
    bytes.extend(kind.to_ne_bytes());
    bytes.extend([0; 2]);
    bytes.extend(1_u32.to_ne_bytes());
    bytes.extend([0; 4]);
    bytes.extend(body);
    bytes
}

/// What the kernel sends for the socket that `request` names.
fn reply(request: &Request, attributes: &[Vec<u8>]) -> Vec<u8> {
    let mut body = vec![request.0[HEADER], 1, 0, 0];
    body.extend(&request.0[REQUEST_ID..]);
    body.resize(MESSAGE, 0);
    body.extend(attributes.concat());
    message(SOCK_DIAG_BY_FAMILY, &body)
}

fn healthy(request: &Request) -> Vec<u8> {
    let info = info(0, 201_000, INFINITE_SSTHRESH, 10, 200_000);
    // Other attributes, one with padding, come before the one we want.
    reply(
        request,
        &[
            attribute(8, &[0]),
            attribute(5, &[1, 2]),
            attribute(INET_DIAG_INFO, &info),
        ],
    )
}

#[test]
fn the_request_names_one_socket() {
    let request = request("10.1.2.3:443", "10.9.8.7:50000");
    let bytes = request.bytes();
    assert_eq!(bytes.len(), 72);
    assert_eq!(u32_at(bytes, 0), Ok(72));
    assert_eq!(u16_at(bytes, 4), Ok(20));
    assert_eq!(u16_at(bytes, 6), Ok(1), "one socket, never a dump");
    assert_eq!(bytes[16..19], [2, 6, 2]);
    assert_eq!(bytes[24..28], [1, 187, 195, 80]);
    assert_eq!(bytes[28..32], [10, 1, 2, 3]);
    assert_eq!(bytes[32..44], [0; 12]);
    assert_eq!(bytes[44..48], [10, 9, 8, 7]);
    assert_eq!(u32_at(bytes, 64), Ok(0x5566_7788));
    assert_eq!(u32_at(bytes, 68), Ok(0x1122_3344));
}

#[test]
fn mapped_addresses_are_asked_for_as_ipv4() {
    let plain = request("10.1.2.3:443", "10.9.8.7:50000");
    assert_eq!(
        request("[::ffff:10.1.2.3]:443", "[::ffff:10.9.8.7]:50000"),
        plain
    );
    let mixed = Request::new(
        "10.1.2.3:443".parse().unwrap(),
        "[2001:db8::1]:1".parse().unwrap(),
        1,
    );
    assert_eq!(mixed, None);
}

#[test]
fn a_link_local_request_names_its_interface() {
    let request = request("[fe80::1%7]:443", "[fe80::2%7]:50000");
    assert_eq!(request.0[HEADER], 10);
    assert_eq!(u32_at(request.bytes(), 60), Ok(7));
    assert_eq!(request.0[28..30], [0xfe, 0x80]);
}

#[test]
fn ipv4_ipv6_and_mapped_replies_are_read() {
    let v4 = request("10.1.2.3:443", "10.9.8.7:50000");
    let v6 = request("[2001:db8::1]:443", "[2001:db8::2]:50000");
    let expected = Sample {
        min_rtt: Some(Duration::from_millis(200)),
        rtt: Duration::from_millis(201),
        cwnd: 10,
        ssthresh: None,
        open: true,
        packets: Raw {
            sent: 5_000,
            sent_again: 3,
        },
    };
    assert_eq!(v4.parse(&healthy(&v4)), Ok(expected));
    assert_eq!(v6.parse(&healthy(&v6)), Ok(expected));

    // The kernel reports an IPv6 socket with an IPv4 peer like this.
    let mut mapped = healthy(&v4);
    mapped[HEADER] = AF_INET6;
    for (at, ip) in [(24, "::ffff:10.1.2.3"), (40, "::ffff:10.9.8.7")] {
        let ip: std::net::Ipv6Addr = ip.parse().unwrap();
        mapped[at..at + 16].copy_from_slice(&ip.octets());
    }
    assert_eq!(v4.parse(&mapped), Ok(expected));
}

#[test]
fn a_loss_and_a_missing_round_trip_are_reported() {
    let request = request("10.1.2.3:443", "10.9.8.7:50000");
    let read = |info: Vec<u8>| {
        request
            .parse(&reply(&request, &[attribute(INET_DIAG_INFO, &info)]))
            .unwrap()
    };
    let lossy = read(info(3, 1, 162, 40, u32::MAX));
    assert_eq!(
        (lossy.ssthresh, lossy.cwnd, lossy.open),
        (Some(162), 40, false)
    );
    assert_eq!(lossy.min_rtt, None);
    assert_eq!(read(info(0, 1, u32::MAX, 1, 0)).min_rtt, None);
    assert_eq!(read(info(0, 1, u32::MAX, 1, 0)).ssthresh, None);
}

#[test]
fn every_cut_reply_is_refused() {
    let request = request("10.1.2.3:443", "10.9.8.7:50000");
    let whole = healthy(&request);
    for length in 0..whole.len() {
        // Cut on the way, with the length field still promising more.
        assert_eq!(
            request.parse(&whole[..length]),
            Err(ReplyError::Short),
            "{length}"
        );
        // A message that is really this short.
        let mut short = whole[..length].to_vec();
        if length >= 4 {
            short[..4].copy_from_slice(&(length as u32).to_ne_bytes());
        }
        assert!(request.parse(&short).is_err(), "{length}");
    }
}

#[test]
fn an_older_kernel_without_the_minimum_round_trip_is_refused() {
    let request = request("10.1.2.3:443", "10.9.8.7:50000");
    let info = info(0, 1, INFINITE_SSTHRESH, 10, 200_000);
    let with = |length: usize| reply(&request, &[attribute(INET_DIAG_INFO, &info[..length])]);
    assert_eq!(request.parse(&with(148)), Err(ReplyError::Short));
    // The next kernels have no count of the packets with data alone.
    assert_eq!(request.parse(&with(152)).unwrap().packets.sent, 6_000);
    assert_eq!(request.parse(&reply(&request, &[])), Err(ReplyError::Short));
}

#[test]
fn malformed_replies_are_refused() {
    let request = request("10.1.2.3:443", "10.9.8.7:50000");
    let change = |at: usize, value: &[u8]| {
        let mut bytes = healthy(&request);
        bytes[at..at + value.len()].copy_from_slice(value);
        request.parse(&bytes)
    };
    // A message or an attribute shorter than its own header would loop.
    assert_eq!(change(0, &15_u32.to_ne_bytes()), Err(ReplyError::Malformed));
    assert_eq!(change(88, &0_u16.to_ne_bytes()), Err(ReplyError::Malformed));
    assert_eq!(change(88, &3_u16.to_ne_bytes()), Err(ReplyError::Malformed));
    assert_eq!(change(88, &u16::MAX.to_ne_bytes()), Err(ReplyError::Short));
    // End-of-dump message, and an unknown address family.
    assert_eq!(change(4, &3_u16.to_ne_bytes()), Err(ReplyError::Malformed));
    assert_eq!(change(HEADER, &[1]), Err(ReplyError::Malformed));
}

#[test]
fn a_reply_about_another_socket_is_refused() {
    let request = request("10.1.2.3:443", "10.9.8.7:50000");
    // Sequence, both ports, both addresses and the cookie.
    for at in [8, 20, 22, 24, 40, 60, 67] {
        let mut bytes = healthy(&request);
        bytes[at] ^= 1;
        assert_eq!(request.parse(&bytes), Err(ReplyError::Other), "{at}");
    }
}

#[test]
fn kernel_errors_are_read() {
    let request = request("10.1.2.3:443", "10.9.8.7:50000");
    let error = |number: i32| request.parse(&message(NLMSG_ERROR, &number.to_ne_bytes()));
    assert_eq!(error(-2), Err(ReplyError::Kernel(2)));
    assert_eq!(error(-1), Err(ReplyError::Kernel(1)));
    assert_eq!(error(i32::MIN), Err(ReplyError::Kernel(i32::MAX)));
    // Zero is an acknowledgement, which was not asked for.
    assert_eq!(error(0), Err(ReplyError::Malformed));
    assert_eq!(
        request.parse(&message(NLMSG_ERROR, &[0; 3])),
        Err(ReplyError::Short)
    );
}
