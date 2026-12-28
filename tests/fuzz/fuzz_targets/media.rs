#![no_main]
use libfuzzer_sys::fuzz_target;
use rsdave::{Codec, Error, Receiver, Sender};
use std::time::{Duration, Instant};

fuzz_target!(|data: &[u8]| {
    if data.len() > 65536 {
        return;
    }
    let now = Instant::now();
    let mut output = Vec::new();
    let mut receiver = Receiver::new();
    receiver.install([0x93; 16], now, Duration::ZERO).unwrap();
    // Arbitrary input can include valid frames; successful reception must still
    // consume replay state. Independent generated frames below check tampering.
    if receiver.decrypt_video_into(data, now, &mut output).is_ok() {
        assert!(receiver.decrypt_video_into(data, now, &mut output).is_err());
    }
    assert!(output.is_empty());
    receiver.reset();
    receiver.install([0x93; 16], now, Duration::ZERO).unwrap();
    let sender = Sender::new();
    sender.prepare([0x93; 16]).unwrap();
    sender.execute().unwrap();
    let codec = match data.first().copied().unwrap_or(0) % 5 {
        0 => Codec::Vp8,
        1 => Codec::Vp9,
        2 => Codec::H264,
        3 => Codec::H265,
        _ => Codec::Av1,
    };
    if let Ok(frame) = sender.encrypt_video(codec, data.get(1..).unwrap_or_default()) {
        let mut tampered = frame.clone();
        let tag = frame.len() - usize::from(frame[frame.len() - 3]);
        tampered[tag] ^= 1;
        assert!(
            receiver
                .decrypt_video_into(&tampered, now, &mut output)
                .is_err()
        );
        assert!(output.is_empty());
        receiver
            .decrypt_video_into(&frame, now, &mut output)
            .unwrap();
        let normalized = output.clone();
        let repeated = sender.encrypt_video(codec, &normalized);
        if let Ok(repeated) = repeated {
            let repeated_plain = receiver.decrypt_video(&repeated, now).unwrap();
            if codec == Codec::Av1 {
                let stable = sender.encrypt_video(codec, &repeated_plain).unwrap();
                assert_eq!(
                    receiver.decrypt_video(&stable, now).unwrap(),
                    repeated_plain
                );
            } else if matches!(codec, Codec::H264 | Codec::H265) {
                // Native can discard another one-byte tail NAL on a second pass.
                // Normalized Annex-B start codes cannot grow again.
                assert!(repeated_plain.len() <= normalized.len());
            } else {
                assert_eq!(repeated_plain, normalized);
            }
        } else {
            assert!(matches!(codec, Codec::H264 | Codec::H265));
            assert_eq!(repeated.unwrap_err(), Error::InvalidCodecFrame);
        }
        assert!(receiver.decrypt_video(&frame, now).is_err());
    }
    let good = sender
        .encrypt_opus(b"authenticated after rejected input")
        .unwrap();
    receiver.decrypt_opus_into(&good, now, &mut output).unwrap();
    assert_eq!(output, b"authenticated after rejected input");
    assert!(receiver.decrypt_opus(&good, now).is_err());
});
