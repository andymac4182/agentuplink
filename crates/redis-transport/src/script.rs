//! Prepared Redis scripts: source paired with its SHA-1 cache identifier.
//!
//! Eligible scripts reserve the top-level `NOSCRIPT` error for Redis itself.
//! A script that produced that error after writing could otherwise run twice
//! if the client treated the reply as a cache miss.

/// A script and its SHA-1 in hexadecimal, as Redis names it.
///
/// [`Shared::script`](crate::Shared::script) sends `EVALSHA` first. Only a
/// complete top-level Redis `NOSCRIPT` rejection permits one `EVAL` fallback
/// on the same connection, with identical keys, arguments, and the original
/// absolute deadline. Nested errors, other server errors, partial replies,
/// and unknown outcomes (`Sent::Unknown`) never fall back.
///
/// Callers must pair `source` with the matching identifier. A mismatch is
/// refused before anything is sent. [`Script::prepare`] fills that pair.
#[derive(Clone, Copy, Debug)]
pub struct Script<'a> {
    pub source: &'a str,
    pub hash: &'a str,
}

impl<'a> Script<'a> {
    /// Pair `source` with the SHA-1 Redis uses as its cache identifier.
    ///
    /// `hash` is filled with forty lowercase hexadecimal digits.
    #[must_use]
    pub fn prepare(source: &'a str, hash: &'a mut [u8; 40]) -> Self {
        *hash = sha1_hex(source.as_bytes());
        Self {
            source,
            hash: std::str::from_utf8(hash).expect("SHA-1 hex is ASCII"),
        }
    }

    /// Whether `hash` is the SHA-1 of `source`.
    #[must_use]
    pub fn paired(self) -> bool {
        let expected = sha1_hex(self.source.as_bytes());
        self.hash.as_bytes() == expected
    }
}

/// An owned prepared script for callers that keep the pair together.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedScript {
    source: String,
    hash: String,
}

impl PreparedScript {
    /// Compute and retain the Redis SHA-1 of `source`.
    #[must_use]
    pub fn new(source: impl Into<String>) -> Self {
        let source = source.into();
        let hash = sha1_hex(source.as_bytes());
        Self {
            hash: std::str::from_utf8(&hash)
                .expect("SHA-1 hex is ASCII")
                .to_owned(),
            source,
        }
    }

    #[must_use]
    pub fn source(&self) -> &str {
        &self.source
    }

    #[must_use]
    pub fn hash(&self) -> &str {
        &self.hash
    }

    #[must_use]
    pub fn as_script(&self) -> Script<'_> {
        Script {
            source: &self.source,
            hash: &self.hash,
        }
    }
}

/// Redis `SCRIPT LOAD` / `EVALSHA` identifier: SHA-1 of the source, hex.
#[must_use]
pub(crate) fn sha1_hex(source: &[u8]) -> [u8; 40] {
    let digest = sha1(source);
    let mut hex = [0_u8; 40];
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (index, byte) in digest.iter().enumerate() {
        hex[index * 2] = HEX[(byte >> 4) as usize];
        hex[index * 2 + 1] = HEX[(byte & 0x0f) as usize];
    }
    hex
}

fn sha1(source: &[u8]) -> [u8; 20] {
    let mut state = [
        0x6745_2301_u32,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let bit_len = (source.len() as u64).saturating_mul(8);
    let mut block = [0_u8; 64];
    let mut filled = 0;
    for chunk in source.chunks(64) {
        if chunk.len() == 64 && filled == 0 {
            compress(&mut state, chunk);
            continue;
        }
        block[filled..filled + chunk.len()].copy_from_slice(chunk);
        filled += chunk.len();
        if filled == 64 {
            compress(&mut state, &block);
            filled = 0;
        }
    }
    block[filled] = 0x80;
    filled += 1;
    if filled > 56 {
        block[filled..].fill(0);
        compress(&mut state, &block);
        block = [0; 64];
        filled = 0;
    }
    block[filled..56].fill(0);
    block[56..].copy_from_slice(&bit_len.to_be_bytes());
    compress(&mut state, &block);
    let mut digest = [0_u8; 20];
    for (index, word) in state.iter().enumerate() {
        digest[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    digest
}

fn compress(state: &mut [u32; 5], block: &[u8]) {
    let mut words = [0_u32; 80];
    for (index, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
        words[index] = u32::from_be_bytes(*chunk);
    }
    for index in 16..80 {
        words[index] =
            (words[index - 3] ^ words[index - 8] ^ words[index - 14] ^ words[index - 16])
                .rotate_left(1);
    }
    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    for (index, word) in words.iter().enumerate() {
        let (f, k) = match index {
            0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999),
            20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
            40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
            _ => (b ^ c ^ d, 0xca62_c1d6),
        };
        let next = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(*word);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = next;
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_matches_known_redis_identifiers() {
        assert_eq!(
            std::str::from_utf8(&sha1_hex(b"")).unwrap(),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            std::str::from_utf8(&sha1_hex(b"abc")).unwrap(),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            std::str::from_utf8(&sha1_hex(b"return")).unwrap(),
            "63143b6f8007b98c53ca2149822777b3566f9241"
        );
        assert_eq!(
            std::str::from_utf8(&sha1_hex(&[b'a'; 64])).unwrap(),
            "0098ba824b5c16427bd7a1122a5a442a25ec644d"
        );
        assert_eq!(
            std::str::from_utf8(&sha1_hex(&[b'a'; 100])).unwrap(),
            "7f9000257a4918d7072655ea468540cdcbd42e0c"
        );
        let prepared = PreparedScript::new("return redis.call('INCR', KEYS[1])");
        assert_eq!(prepared.hash(), "61636018f4e6b5817b89791bbed242f93fa089e3");
        assert!(prepared.as_script().paired());
        let mut hash = [0; 40];
        let script = Script::prepare("return", &mut hash);
        assert_eq!(script.hash, "63143b6f8007b98c53ca2149822777b3566f9241");
        assert!(
            !Script {
                source: "return",
                hash: "abc",
            }
            .paired()
        );
    }
}
