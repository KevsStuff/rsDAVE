use rsdave::{Codec, Receiver, Sender};
use std::time::{Duration, Instant};

#[test]
fn large_frames_roundtrip_without_an_application_size_cap() {
    for (codec, length) in [
        (Codec::Opus, 2 * 1024 * 1024),
        (Codec::Vp8, 2 * 1024 * 1024),
        (Codec::Vp9, 2 * 1024 * 1024),
        (Codec::H264, 2 * 1024 * 1024),
        (Codec::H265, 2 * 1024 * 1024),
        (Codec::Av1, 2 * 1024 * 1024),
        (Codec::Opus, 9 * 1024 * 1024),
    ] {
        let mut plain = vec![0x55; length];
        if codec == Codec::Av1 {
            plain[0] = 0x30;
        } else if codec == Codec::H264 {
            plain[..6].copy_from_slice(&[0, 0, 0, 1, 0x61, 0xe0]);
        } else if codec == Codec::H265 {
            plain[..6].copy_from_slice(&[0, 0, 0, 1, 2, 1]);
        }
        let sender = Sender::new();
        sender.prepare([7; 16]).unwrap();
        sender.execute().unwrap();
        let cipher = if codec == Codec::Opus {
            sender.encrypt_opus(&plain)
        } else {
            sender.encrypt_video(codec, &plain)
        }
        .unwrap();
        let now = Instant::now();
        let mut receiver = Receiver::new();
        receiver
            .install([7; 16], now, Duration::from_secs(10))
            .unwrap();
        let clear = if codec == Codec::Opus {
            receiver.decrypt_opus(&cipher, now)
        } else {
            receiver.decrypt_video(&cipher, now)
        }
        .unwrap();
        assert_eq!(clear, plain);
    }
}

#[test]
fn large_passthrough_frames_remain_a_caller_resource_policy() {
    let plain = vec![0x55; 9 * 1024 * 1024];
    let sender = Sender::new();
    sender.set_passthrough(true).unwrap();
    let cipher = sender.encrypt_opus(&plain).unwrap();
    assert_eq!(cipher, plain);
    let now = Instant::now();
    let mut receiver = Receiver::new();
    receiver
        .transition_passthrough(true, now, Duration::ZERO)
        .unwrap();
    assert_eq!(receiver.decrypt_opus(&cipher, now).unwrap(), plain);
}
