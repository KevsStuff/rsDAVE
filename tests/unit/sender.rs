use super::*;

#[test]
fn retired_domain_limit_fails_without_replacing_the_active_key() {
    let sender = Sender::new();
    sender.prepare([1; 16]).unwrap();
    sender.execute().unwrap();
    sender.encrypt_opus(b"first").unwrap();
    {
        let mut state = sender.0.lock().unwrap();
        state.retired_domains = (0..MAX_RETIRED_DOMAINS)
            .map(|i| {
                let mut digest = [0; 32];
                digest[..4].copy_from_slice(&(i as u32).to_be_bytes());
                DomainIdentity::Mls(digest)
            })
            .collect();
    }
    assert_eq!(
        sender.set_key_ratchet(Some(MediaKeyRatchet::new([2; 16]))),
        Err(Error::NonceExhausted)
    );
    assert!(sender.encrypt_opus(b"second").is_ok());
}

#[test]
fn copied_passthrough_is_rejected_after_transition_or_mode_change() {
    let sender = Sender::new();
    sender.set_passthrough(true).unwrap();
    let (generation, mode_generation) = {
        let state = sender.0.lock().unwrap();
        (state.transition_generation, state.passthrough_generation)
    };
    let mut output = b"plaintext".to_vec();
    sender.set_passthrough(false).unwrap();
    sender.set_passthrough(true).unwrap();
    assert_eq!(
        sender.complete_passthrough(MediaType::Audio, generation, mode_generation, &mut output),
        Err(Error::TransitionBusy)
    );
    assert!(output.is_empty());
    assert_eq!(sender.stats(MediaType::Audio).unwrap().passthrough_count, 0);
    let mode_generation = sender.0.lock().unwrap().passthrough_generation;
    output.extend_from_slice(b"plaintext");
    sender.pause_transition().unwrap();
    assert_eq!(
        sender.complete_passthrough(MediaType::Audio, generation, mode_generation, &mut output),
        Err(Error::TransitionBusy)
    );
    assert!(output.is_empty());
}

#[test]
fn prepared_secret_is_zeroizing_and_reset_discards_it() {
    fn wipes_on_drop<T: zeroize::ZeroizeOnDrop>(_: &T) {}
    let sender = Sender::new();
    sender.prepare([1; 16]).unwrap();
    {
        let state = sender.0.lock().unwrap();
        wipes_on_drop(&**state.pending.as_ref().unwrap());
        assert_eq!(***state.pending.as_ref().unwrap(), [1; 16]);
    }
    sender.prepare([2; 16]).unwrap();
    sender.execute().unwrap();
    let now = std::time::Instant::now();
    let mut receiver = crate::Receiver::new();
    receiver
        .install([2; 16], now, std::time::Duration::ZERO)
        .unwrap();
    assert_eq!(
        receiver
            .decrypt_opus(&sender.encrypt_opus(b"replacement").unwrap(), now)
            .unwrap(),
        b"replacement"
    );
    sender.prepare([3; 16]).unwrap();
    sender.try_prepare(&[4; 16]).unwrap();
    {
        let state = sender.0.lock().unwrap();
        wipes_on_drop(&**state.session_pending.as_ref().unwrap());
    }
    sender.reset().unwrap();
    assert!(sender.0.lock().unwrap().pending.is_none());
    assert!(sender.0.lock().unwrap().session_pending.is_none());
    assert_eq!(sender.execute(), Err(Error::InvalidTransition));
}

#[test]
fn taking_pending_secret_keeps_its_storage_stable() {
    let sender = Sender::new();
    sender.prepare([4; 16]).unwrap();
    let mut state = sender.0.lock().unwrap();
    let before = &***state.pending.as_ref().unwrap() as *const [u8; 16];
    let secret = state.pending.take().unwrap();
    assert_eq!(before, &**secret as *const [u8; 16]);
}

#[test]
fn finalization_guard_releases_controls_after_unwind_but_keeps_sending_paused() {
    let sender = Sender::new();
    sender.try_prepare(&[5; 16]).unwrap();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        sender
            .execute_session(SessionKey::Install(&[5; 16]))
            .unwrap();
        let _guard = sender.finalization_guard();
        panic!("logger panic");
    }));
    assert!(result.is_err());
    assert_eq!(sender.encrypt_opus(b"blocked"), Err(Error::TransitionBusy));
    sender.reset().unwrap();
    assert_eq!(sender.encrypt_opus(b"reset"), Err(Error::MissingKey));
}

#[test]
fn try_prepare_reports_contention_without_changing_pending_key() {
    let sender = Sender::new();
    sender.prepare([1; 16]).unwrap();
    let guard = sender.0.lock().unwrap();
    assert_eq!(sender.try_prepare(&[2; 16]), Err(Error::TransitionBusy));
    drop(guard);
    sender.execute().unwrap();
    let encrypted = sender.encrypt_opus(b"retained").unwrap();
    let mut receiver = crate::Receiver::new();
    let now = std::time::Instant::now();
    receiver
        .install([1; 16], now, std::time::Duration::ZERO)
        .unwrap();
    assert_eq!(receiver.decrypt_opus(&encrypted, now).unwrap(), b"retained");
}

#[test]
fn transition_pause_blocks_all_clones_and_passthrough() {
    let sender = Sender::new();
    let clone = sender.clone();
    sender.set_passthrough(true).unwrap();
    sender.pause_transition().unwrap();
    let mut output = vec![1, 2, 3];
    assert_eq!(
        clone.encrypt_opus_into(b"plaintext", &mut output),
        Err(Error::TransitionBusy)
    );
    assert!(output.is_empty());
    sender.resume_transition().unwrap();
    assert_eq!(clone.encrypt_opus(b"plaintext").unwrap(), b"plaintext");
}
#[cfg(feature = "log")]
#[test]
fn stats_log_interval_starts_at_first_encryption() {
    let sender = Sender::new();
    assert!(sender.0.lock().unwrap().last_stats.is_none());
    sender.prepare([1; 16]).unwrap();
    sender.execute().unwrap();
    sender.encrypt_opus(b"x").unwrap();
    let first = sender.0.lock().unwrap().last_stats.unwrap();
    sender.encrypt_media(MediaType::Audio, 42, b"x").unwrap();
    assert_eq!(sender.0.lock().unwrap().last_stats, Some(first));
    sender.0.lock().unwrap().last_stats =
        Some(first - crate::STATS_INTERVAL - std::time::Duration::from_secs(1));
    sender.encrypt_opus(b"x").unwrap();
    assert!(sender.0.lock().unwrap().last_stats.unwrap() > first);
}

#[test]
fn wire_wrap_advances_full_generation() {
    let sender = Sender::new();
    sender.prepare([1; 16]).unwrap();
    sender.execute().unwrap();
    sender.0.lock().unwrap().counter = u64::from(u32::MAX) - 1;
    assert_eq!(
        wire::parse_into(&sender.encrypt_opus(b"x").unwrap(), &mut Vec::new())
            .unwrap()
            .nonce,
        u32::MAX
    );
    assert_eq!(
        wire::parse_into(&sender.encrypt_opus(b"x").unwrap(), &mut Vec::new())
            .unwrap()
            .nonce,
        0
    );
    let state = sender.0.lock().unwrap();
    assert!(
        state
            .active
            .as_ref()
            .unwrap()
            .ratchet
            .keys
            .contains_key(&256)
    );
    drop(state);
    sender.set_key_ratchet(None).unwrap();
    sender
        .set_key_ratchet(Some(MediaKeyRatchet::new([1; 16])))
        .unwrap();
    assert_eq!(sender.0.lock().unwrap().counter, 1u64 << 32);
    assert_eq!(
        wire::parse_into(&sender.encrypt_opus(b"x").unwrap(), &mut Vec::new())
            .unwrap()
            .nonce,
        1
    );
    assert!(
        sender
            .0
            .lock()
            .unwrap()
            .active
            .as_ref()
            .unwrap()
            .ratchet
            .keys
            .contains_key(&256)
    );
}
