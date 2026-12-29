pub use self::{
    decoder::{decode_stateless, Decoded, DecoderError},
    encoder::{encode_fields, EncoderError},
    field::HeaderField,
};

mod block;
mod dynamic;
mod field;
mod parse_error;
mod static_;
mod stream;
mod vas;

mod decoder;
mod encoder;

#[cfg(test)]
pub use self::encoder::encode_stateless;

mod prefix_int;
mod prefix_string;

#[cfg(test)]
mod tests;

#[derive(Debug)]
pub enum Error {
    Encoder(EncoderError),
    Decoder(DecoderError),
}

impl std::error::Error for Error {}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Encoder(e) => write!(f, "Encoder {}", e),
            Error::Decoder(e) => write!(f, "Decoder {}", e),
        }
    }
}

// Zero dynamic references, zero delta base and static table index 25
// (RFC 9204, Appendix A). The field section limit counts decoded bytes.
pub(crate) const OK_BLOCK: &[u8] = &[0, 0, 0xc0 | 25];
pub(crate) const OK_SIZE: u64 =
    (field::ESTIMATED_OVERHEAD_BYTES + b":status".len() + b"200".len()) as u64;

#[test]
fn status_only_ok_matches_the_general_codec_and_limit() {
    let mut block = Vec::new();
    let size = encode_fields(&mut block, [(b":status".as_slice(), b"200".as_slice())]).unwrap();
    assert_eq!(block, OK_BLOCK);
    assert_eq!(size, OK_SIZE);
    let decoded = decode_stateless(&mut &OK_BLOCK[..], OK_SIZE).unwrap();
    assert_eq!(decoded.fields, vec![HeaderField::new(b":status", b"200")]);
    assert!(matches!(
        decode_stateless(&mut &OK_BLOCK[..], OK_SIZE - 1),
        Err(DecoderError::HeaderTooLong(OK_SIZE))
    ));
}
