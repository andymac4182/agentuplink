//! One `sock_diag` request for one TCP connection, and its reply.
//!
//! The layouts are Linux's stable user interface: `nlmsghdr`,
//! `inet_diag_req_v2`, `inet_diag_msg` and `tcp_info`. Numbers use the byte
//! order of the host. Ports and addresses use network order.

use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use crate::{path::Raw, state::Sample};

const HEADER: usize = 16;
const REQUEST: usize = HEADER + 56;
/// The fixed part of a reply, before its attributes.
const MESSAGE: usize = 72;
/// The socket identity starts here, in the request and in the reply body.
const REQUEST_ID: usize = HEADER + 8;
const REPLY_ID: usize = 4;
/// Ports, addresses, interface and cookie.
const ID: usize = 48;
/// `tcp_info` up to and including `tcpi_min_rtt`. Older kernels send less.
const TCP_INFO: usize = 152;

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 1;
const INET_DIAG_INFO: u16 = 2;
const IPPROTO_TCP: u8 = 6;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
/// The kernel's infinite slow-start threshold.
const INFINITE_SSTHRESH: u32 = 0x7fff_ffff;

/// A request that names exactly one socket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Request([u8; REQUEST]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReplyError {
    /// The reply ends before a field that is needed.
    Short,
    /// A length or type is wrong.
    Malformed,
    /// The reply is about another request or another socket.
    Other,
    /// The kernel refused the request with this error number.
    Kernel(i32),
}

impl Request {
    /// The cookie is the kernel's own unique number for the socket.
    pub(crate) fn new(local: SocketAddr, peer: SocketAddr, cookie: u64) -> Option<Self> {
        // The kernel finds an IPv4 connection of an IPv6 socket by its IPv4
        // addresses. The socket may still report the mapped form.
        let (source, target) = (local.ip().to_canonical(), peer.ip().to_canonical());
        let family = match (source, target) {
            (IpAddr::V4(_), IpAddr::V4(_)) => AF_INET,
            (IpAddr::V6(_), IpAddr::V6(_)) => AF_INET6,
            _ => return None,
        };
        // A link-local address means nothing without its interface.
        let interface = match (peer, local) {
            (SocketAddr::V6(peer), SocketAddr::V6(local)) => peer.scope_id().max(local.scope_id()),
            _ => 0,
        };
        let mut bytes = [0; REQUEST];
        let mut put = |at: usize, value: &[u8]| bytes[at..at + value.len()].copy_from_slice(value);
        put(0, &(REQUEST as u32).to_ne_bytes());
        put(4, &SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        put(6, &NLM_F_REQUEST.to_ne_bytes());
        put(8, &1_u32.to_ne_bytes());
        put(HEADER, &[family, IPPROTO_TCP, 1 << (INET_DIAG_INFO - 1)]);
        put(HEADER + 4, &u32::MAX.to_ne_bytes());
        put(REQUEST_ID, &local.port().to_be_bytes());
        put(REQUEST_ID + 2, &peer.port().to_be_bytes());
        put_ip(&mut put, REQUEST_ID + 4, source);
        put_ip(&mut put, REQUEST_ID + 20, target);
        put(REQUEST_ID + 36, &interface.to_ne_bytes());
        put(REQUEST_ID + 40, &(cookie as u32).to_ne_bytes());
        put(REQUEST_ID + 44, &((cookie >> 32) as u32).to_ne_bytes());
        Some(Self(bytes))
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// Read the reply to this request.
    pub(crate) fn parse(&self, reply: &[u8]) -> Result<Sample, ReplyError> {
        let length = u32_at(reply, 0)? as usize;
        if length < HEADER {
            return Err(ReplyError::Malformed);
        }
        let reply = reply.get(..length).ok_or(ReplyError::Short)?;
        if reply[8..12] != self.0[8..12] {
            return Err(ReplyError::Other);
        }
        let body = &reply[HEADER..];
        match u16_at(reply, 4)? {
            SOCK_DIAG_BY_FAMILY => self.parse_socket(body),
            NLMSG_ERROR => Err(match i32::from_ne_bytes(array(body, 0)?) {
                error if error < 0 => ReplyError::Kernel(error.saturating_neg()),
                _ => ReplyError::Malformed,
            }),
            _ => Err(ReplyError::Malformed),
        }
    }

    fn parse_socket(&self, body: &[u8]) -> Result<Sample, ReplyError> {
        let mut rest = body.get(MESSAGE..).ok_or(ReplyError::Short)?;
        let asked = &self.0[REQUEST_ID..REQUEST_ID + ID];
        let got = &body[REPLY_ID..REPLY_ID + ID];
        // The interface is not compared: the kernel reports the one the
        // socket is bound to. The cookie already names a single socket.
        if asked[..4] != got[..4]
            || asked[40..] != got[40..]
            || ip(self.0[HEADER], &asked[4..20])? != ip(body[0], &got[4..20])?
            || ip(self.0[HEADER], &asked[20..36])? != ip(body[0], &got[20..36])?
        {
            return Err(ReplyError::Other);
        }
        while !rest.is_empty() {
            let length = usize::from(u16_at(rest, 0)?);
            let kind = u16_at(rest, 2)?;
            if length < 4 {
                return Err(ReplyError::Malformed);
            }
            let value = rest.get(4..length).ok_or(ReplyError::Short)?;
            if kind == INET_DIAG_INFO {
                return tcp_info(value);
            }
            rest = rest.get(length.next_multiple_of(4)..).unwrap_or_default();
        }
        Err(ReplyError::Short)
    }
}

fn tcp_info(info: &[u8]) -> Result<Sample, ReplyError> {
    if info.len() < TCP_INFO {
        return Err(ReplyError::Short);
    }
    let micros = |at| Ok(Duration::from_micros(u32_at(info, at)?.into()));
    Ok(Sample {
        open: info[1] == 0,
        rtt: micros(68)?,
        ssthresh: Some(u32_at(info, 76)?).filter(|value| *value < INFINITE_SSTHRESH),
        cwnd: u32_at(info, 80)?,
        // The kernel starts from the largest value and never reports zero.
        min_rtt: match u32_at(info, 148)? {
            0 | u32::MAX => None,
            _ => Some(micros(148)?),
        },
        packets: Raw {
            // Kernels older than 4.6 count only all packets, with the bare
            // acknowledgements.
            sent: u32_at(info, 156).or_else(|_| u32_at(info, 136))?,
            sent_again: u32_at(info, 100)?,
        },
    })
}

fn put_ip(put: &mut impl FnMut(usize, &[u8]), at: usize, ip: IpAddr) {
    match ip {
        IpAddr::V4(ip) => put(at, &ip.octets()),
        IpAddr::V6(ip) => put(at, &ip.octets()),
    }
}

/// An IPv6 socket reports an IPv4 peer in the mapped form.
fn ip(family: u8, bytes: &[u8]) -> Result<IpAddr, ReplyError> {
    match family {
        AF_INET => Ok(IpAddr::from(array::<4>(bytes, 0)?)),
        AF_INET6 => Ok(IpAddr::from(array::<16>(bytes, 0)?).to_canonical()),
        _ => Err(ReplyError::Malformed),
    }
}

fn array<const N: usize>(bytes: &[u8], at: usize) -> Result<[u8; N], ReplyError> {
    bytes
        .get(at..at + N)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(ReplyError::Short)
}

fn u16_at(bytes: &[u8], at: usize) -> Result<u16, ReplyError> {
    array(bytes, at).map(u16::from_ne_bytes)
}

fn u32_at(bytes: &[u8], at: usize) -> Result<u32, ReplyError> {
    array(bytes, at).map(u32::from_ne_bytes)
}

#[cfg(test)]
#[path = "wire_tests.rs"]
mod tests;
