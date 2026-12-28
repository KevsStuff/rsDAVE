use super::*;
use crate::ratchet::SHIFT;
use rsdave_boringssl::Aes128Gcm8;

#[test]
fn ratchet_storage_stays_put_when_domains_grow() {
    let now = Instant::now();
    let mut receiver = Receiver::new();
    receiver
        .install([1; 16], now, Duration::from_secs(1))
        .unwrap();
    let first = &*receiver.domains[0] as *const Domain;
    for secret in 2..=20 {
        receiver
            .install([secret; 16], now, Duration::from_secs(1))
            .unwrap();
    }
    assert_eq!(first, &*receiver.domains[0] as *const Domain);
}

#[test]
fn live_clock_decrypt_accepts_both_media_types() {
    let sender = crate::Sender::new();
    sender.prepare([7; 16]).unwrap();
    sender.execute().unwrap();
    let mut receiver = Receiver::new();
    receiver
        .install([7; 16], Instant::now(), Duration::ZERO)
        .unwrap();
    assert_eq!(
        receiver
            .decrypt_opus_now(&sender.encrypt_opus(b"audio").unwrap())
            .unwrap(),
        b"audio"
    );
    assert_eq!(
        receiver
            .decrypt_video_now(&sender.encrypt_video(crate::Codec::Vp9, b"video").unwrap())
            .unwrap(),
        b"video"
    );
}

#[test]
fn live_clock_is_sampled_after_waiting_for_receiver() {
    use std::sync::{Arc, Mutex, mpsc};

    let sender = crate::Sender::new();
    sender.prepare([9; 16]).unwrap();
    sender.execute().unwrap();
    let packet = sender.encrypt_opus(b"after lock").unwrap();
    let receiver = Arc::new(Mutex::new(Receiver::new()));
    let mut guard = receiver.lock().unwrap();
    let other = Arc::clone(&receiver);
    let (ready, received) = mpsc::channel();
    let thread = std::thread::spawn(move || {
        let before_lock = Instant::now();
        ready.send(()).unwrap();
        let mut receiver = other.lock().unwrap();
        assert_eq!(
            receiver.decrypt_opus(&packet, before_lock),
            Err(Error::InvalidTransition)
        );
        assert_eq!(receiver.decrypt_opus_now(&packet).unwrap(), b"after lock");
    });
    received.recv().unwrap();
    std::thread::sleep(Duration::from_millis(2));
    guard
        .install([9; 16], Instant::now(), Duration::ZERO)
        .unwrap();
    drop(guard);
    thread.join().unwrap();
}

#[test]
#[ignore = "requires the pinned native libdave bridge"]
fn passthrough_controls_preserve_expired_domains_like_native() {
    use serde_json::json;
    let packet = frame(0, 1);
    let mut native = super::reference::Bridge::new("reference");
    let expected = native.call(json!({"op":"receiver_cleanup_case","bytes":packet}));
    assert_eq!(expected, json!([true, true, true, true, false]));
    for reuse_output in [false, true] {
        let now = Instant::now();
        let mut receiver = Receiver::new();
        receiver.install([9; 16], now, CRYPTOR_EXPIRY).unwrap();
        receiver.decrypt_opus(&packet, now).unwrap();
        receiver.retire(now, Duration::ZERO).unwrap();
        let stats = receiver.stats(MediaType::Audio);
        let expired = now + Duration::from_nanos(1);
        let mut retained = Vec::new();
        for (enabled, grace) in [(true, 0), (false, 10), (false, 20)] {
            receiver
                .transition_passthrough(enabled, expired, Duration::from_secs(grace))
                .unwrap();
            retained.push(!receiver.domains.is_empty());
            assert_eq!(receiver.stats(MediaType::Audio), stats);
            assert_eq!(receiver.last_time, Some(expired));
        }
        let mut output = vec![0x55; 16];
        if reuse_output {
            receiver
                .decrypt_opus_into(&OPUS_SILENCE, expired, &mut output)
                .unwrap();
        } else {
            output = receiver.decrypt_opus(&OPUS_SILENCE, expired).unwrap();
        }
        assert_eq!(output, OPUS_SILENCE);
        retained.push(!receiver.domains.is_empty());
        assert_eq!(receiver.stats(MediaType::Audio), stats);
        assert_eq!(
            receiver.decrypt_opus(&packet, expired),
            Err(Error::MissingKey)
        );
        retained.push(!receiver.domains.is_empty());
        assert_eq!(json!(retained), expected, "reuse_output={reuse_output}");
    }
}

#[test]
fn opus_silence_defers_expired_domain_cleanup_until_an_ordinary_frame() {
    let now = Instant::now();
    let packet = frame(0, 1);
    for reuse_output in [false, true] {
        let mut receiver = Receiver::new();
        receiver.install([9; 16], now, CRYPTOR_EXPIRY).unwrap();
        receiver.decrypt_opus(&packet, now).unwrap();
        receiver.retire(now, Duration::ZERO).unwrap();
        let stats = receiver.stats(MediaType::Audio);
        let expired = now + Duration::from_nanos(1);
        let mut output = vec![0x55; 16];
        if reuse_output {
            receiver
                .decrypt_opus_into(&OPUS_SILENCE, expired, &mut output)
                .unwrap();
        } else {
            output = receiver.decrypt_opus(&OPUS_SILENCE, expired).unwrap();
        }
        assert_eq!(output, OPUS_SILENCE);
        assert_eq!(receiver.domains.len(), 1, "reuse_output={reuse_output}");
        assert_eq!(receiver.domains[0].highest, Some(1));
        assert_eq!(receiver.stats(MediaType::Audio), stats);
        assert_eq!(receiver.last_time, Some(expired));
        assert_eq!(
            receiver.decrypt_opus(&packet, expired),
            Err(Error::MissingKey)
        );
        assert!(receiver.domains.is_empty());
    }
}

#[cfg(feature = "log")]
#[test]
fn stats_interval_starts_at_first_encrypted_frame_and_is_strict() {
    let now = Instant::now();
    let mut receiver = Receiver::new();
    receiver.install([9; 16], now, CRYPTOR_EXPIRY).unwrap();
    receiver.decrypt_opus(&OPUS_SILENCE, now).unwrap();
    assert_eq!(receiver.stats.last_time, None);
    assert!(receiver.decrypt_opus(b"plaintext", now).is_err());
    assert_eq!(receiver.stats.last_time, None);
    receiver.decrypt_opus(&frame(0, 1), now).unwrap();
    assert_eq!(receiver.stats.last_time, Some(now));
    let deadline = now + crate::STATS_INTERVAL;
    receiver.decrypt_opus(&frame(0, 2), deadline).unwrap();
    assert_eq!(receiver.stats.last_time, Some(now));
    let later = deadline + Duration::from_nanos(1);
    assert_eq!(
        receiver.decrypt_opus(&frame(0, 2), later),
        Err(Error::Replay)
    );
    assert_eq!(receiver.stats.last_time, Some(later));
}

#[test]
fn missing_holes_match_sorted_set_through_gaps_reordering_and_eviction() {
    use std::collections::BTreeSet;
    let now = Instant::now();
    let mut receiver = Receiver::new();
    receiver.install([9; 16], now, CRYPTOR_EXPIRY).unwrap();
    let domain = &mut receiver.domains[0];
    let mut missing = BTreeSet::new();
    let mut highest = None;
    let mut state = 0x9283_19af_8361_a42du64;
    for case in 0..20_000 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let next = highest.map_or(0, |nonce| nonce + 1);
        let nonce = match case % 8 {
            0 => next + state % 2001,
            1 | 2 => next.saturating_sub(state % 3001),
            _ => next,
        };
        let allowed = highest.is_none_or(|old| nonce > old) || missing.contains(&nonce);
        let update = domain.check_nonce(nonce);
        assert_eq!(update.is_ok(), allowed);
        if !allowed {
            continue;
        }
        if nonce >= next {
            missing.extend(next.max(nonce.saturating_sub(1000))..nonce);
            while missing.len() > 1000 {
                missing.pop_first();
            }
            highest = Some(nonce);
        } else {
            missing.remove(&nonce);
        }
        domain.remember(update.unwrap());
        assert_eq!(domain.highest, highest);
        assert!(domain.missing.iter().eq(missing.iter()), "case {case}");
        assert!(domain.missing.len() <= 1000);
        assert!(domain.missing.capacity() <= 1000);
    }
}

#[test]
fn old_holes_survive_in_order_traffic_until_new_holes_evict_them() {
    let now = Instant::now();
    let mut receiver = Receiver::new();
    receiver.install([9; 16], now, CRYPTOR_EXPIRY).unwrap();
    let domain = &mut receiver.domains[0];
    domain.remember(domain.check_nonce(2).unwrap());
    for nonce in 3..20_000 {
        domain.remember(domain.check_nonce(nonce).unwrap());
    }
    assert_eq!(domain.missing, [0, 1]);
    assert!(domain.missing.capacity() < 1000);
    domain.remember(domain.check_nonce(1).unwrap());
    assert_eq!(domain.missing, [0]);
    domain.remember(domain.check_nonce(21_000).unwrap());
    assert_eq!(domain.missing.len(), 1000);
    assert_eq!(domain.missing.front(), Some(&20_000));
    assert_eq!(domain.missing.back(), Some(&20_999));
}

fn frame(generation: u32, truncated: u32) -> Vec<u8> {
    let mut ratchet = Ratchet::new(&[9; 16]);
    let cipher = Aes128Gcm8::new(ratchet.key(generation).unwrap()).unwrap();
    let mut frame = vec![0; 5];
    let tag = cipher
        .seal(&wire::nonce(truncated), &[], b"audio", &mut frame)
        .unwrap();
    frame.extend_from_slice(&tag);
    wire::finish(&mut frame, truncated, &[]).unwrap();
    frame
}

#[test]
fn failed_authentication_preserves_a_gap_in_the_current_generation() {
    let start = Instant::now();
    let mut receiver = Receiver::new();
    receiver.install([9; 16], start, CRYPTOR_EXPIRY).unwrap();
    let now = start + Duration::from_secs((1 << SHIFT) / 170 + 1);
    let first = frame(1, 1 << SHIFT);
    let later = frame(1, (1 << SHIFT) + 1);
    receiver.decrypt_opus(&later, now).unwrap();
    assert_eq!(
        receiver.decrypt_opus(&first, start),
        Err(Error::InvalidTransition)
    );
    let mut damaged = first.clone();
    damaged[0] ^= 1;
    assert_eq!(
        receiver.decrypt_opus(&damaged, now),
        Err(Error::Authentication)
    );
    assert_eq!(receiver.decrypt_opus(&first, now).unwrap(), b"audio");
    assert_eq!(receiver.decrypt_opus(&first, now), Err(Error::Replay));
}

#[test]
fn generation_lifetime_gap_and_old_key_expiry() {
    let start = Instant::now();
    let mut receiver = Receiver::new();
    receiver.install([9; 16], start, CRYPTOR_EXPIRY).unwrap();
    receiver.decrypt_opus(&frame(0, 1), start).unwrap();
    let next = frame(1, 1 << SHIFT);
    assert_eq!(receiver.decrypt_opus(&next, start), Err(Error::Generation));
    let now = start + Duration::from_secs((1 << SHIFT) / 170 + 1);
    receiver.decrypt_opus(&next, now).unwrap();
    // A generation's 10-second grace includes the exact deadline, like libdave.
    receiver
        .decrypt_opus(&frame(0, 0x00ff_ffff), now + CRYPTOR_EXPIRY)
        .unwrap();
    assert_eq!(
        receiver.decrypt_opus(
            &frame(0, 0x00ff_fffe),
            now + CRYPTOR_EXPIRY + Duration::from_nanos(1)
        ),
        Err(Error::Generation)
    );

    let mut receiver = Receiver::new();
    receiver.install([9; 16], start, CRYPTOR_EXPIRY).unwrap();
    let future = start + Duration::from_secs((251u64 << SHIFT) / 170 + 1);
    assert_eq!(
        receiver.decrypt_opus(&frame(251, 251 << SHIFT), future),
        Err(Error::Generation)
    );
    receiver
        .decrypt_opus(&frame(250, 250 << SHIFT), future)
        .unwrap();
}

#[test]
fn derived_intermediates_do_not_open_receive_windows() {
    let start = Instant::now();
    let later = start + Duration::from_secs((2u64 << SHIFT) / 170 + 1);
    let mut receiver = Receiver::new();
    receiver.install([9; 16], start, CRYPTOR_EXPIRY).unwrap();
    receiver
        .decrypt_opus(&frame(1, (1 << SHIFT) | 1), later)
        .unwrap();
    assert!(
        receiver
            .decrypt_opus(&frame(0, 0x00ff_ffff), later)
            .is_err()
    );

    let mut receiver = Receiver::new();
    receiver.install([9; 16], start, CRYPTOR_EXPIRY).unwrap();
    receiver.decrypt_opus(&frame(0, 1), start).unwrap();
    receiver.decrypt_opus(&frame(2, 2 << SHIFT), later).unwrap();
    let late = later + Duration::from_secs(9);
    receiver
        .decrypt_opus(&frame(1, (2 << SHIFT) - 1), late)
        .unwrap();
    receiver
        .decrypt_opus(&frame(1, (2 << SHIFT) - 2), late + CRYPTOR_EXPIRY)
        .unwrap();
    assert!(
        receiver
            .decrypt_opus(
                &frame(1, (2 << SHIFT) - 3),
                late + CRYPTOR_EXPIRY + Duration::from_nanos(1)
            )
            .is_err()
    );
}

#[test]
fn wrapped_generation_uses_retained_oldest_anchor() {
    let start = Instant::now();
    let mut receiver = Receiver::new();
    receiver.install([9; 16], start, CRYPTOR_EXPIRY).unwrap();
    // Simulate the authenticated state immediately before the 32-bit wrap.
    let domain = &mut receiver.domains[0];
    domain.oldest = 255;
    domain.newest = 255;
    domain.ratchet.key(255).unwrap();
    domain
        .ratchet
        .keys
        .retain(|&generation, _| generation == 255);
    let now = start + Duration::from_secs((256u64 << SHIFT) / 170 + 1);
    receiver.decrypt_opus(&frame(255, u32::MAX), now).unwrap();
    receiver.decrypt_opus(&frame(256, 0), now).unwrap();
    assert_eq!(
        receiver.decrypt_opus(&frame(256, 0), now),
        Err(Error::Replay)
    );
}

#[test]
fn reconstructed_generation_rejects_u32_overflow() {
    let now = Instant::now();
    let mut receiver = Receiver::new();
    receiver.install([9; 16], now, CRYPTOR_EXPIRY).unwrap();
    let domain = &mut receiver.domains[0];
    domain.oldest = u32::MAX;
    let mut attempts = 0;
    assert_eq!(
        domain.decrypt(0, |_, _| unreachable!(), now, now, &mut attempts),
        Err(Error::Generation)
    );
    assert_eq!(attempts, 0);
}

#[test]
fn large_aad_storage_is_released_after_sustained_small_frames() {
    let mut receiver = Receiver::new();
    receiver.aad.reserve(2 * 1024 * 1024);
    let now = Instant::now();
    for _ in 0..255 {
        receiver.decrypt_opus(&OPUS_SILENCE, now).unwrap();
    }
    assert!(receiver.aad.capacity() > 1024 * 1024);
    receiver.decrypt_opus(&OPUS_SILENCE, now).unwrap();
    assert_eq!(receiver.aad.capacity(), 0);
}
