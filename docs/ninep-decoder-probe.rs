use std::hint::black_box;
use tunnel_fs_ninep::{Frame, FrameDecoder, MAX_MESSAGE_BYTES, Message};
fn main() {
    let mode = std::env::args().nth(1).unwrap();
    let msg = if mode == "metadata" {
        Message::Tgetattr {
            fid: 1,
            request_mask: 0x7ff,
        }
    } else {
        Message::Rread {
            data: vec![42; 4096],
        }
    };
    let frame = Frame::new(1, msg);
    let data = frame.to_bytes(MAX_MESSAGE_BYTES).unwrap();
    let cut = match mode.as_str() {
        "metadata" | "read" => 0,
        "prefix" => 4,
        "partial" => 100,
        _ => panic!(),
    };
    let n = if mode == "metadata" {
        2_000_000
    } else {
        500_000
    };
    let mut decoder = FrameDecoder::new();
    for _ in 0..n {
        if cut > 0 {
            assert!(
                decoder
                    .decode(&mut black_box(&data[..cut]))
                    .unwrap()
                    .is_none()
            );
        }
        let mut input = black_box(&data[cut..]);
        let decoded = decoder.decode(&mut input).unwrap().unwrap();
        assert_eq!(black_box(&decoded), &frame);
        assert!(input.is_empty());
    }
    assert_eq!(decoder.frames_started(), n);
    decoder.fin().unwrap();
}
