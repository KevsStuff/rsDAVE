use rsdave::{Receiver, Sender, TRANSITION_GRACE};
use std::time::{Duration, Instant};

#[test]
fn default_transition_accepts_old_key_at_deadline_only() {
    assert_eq!(TRANSITION_GRACE, Duration::from_secs(10));
    let now = Instant::now();
    let sender = Sender::new();
    sender.prepare([0x31; 16]).unwrap();
    sender.execute().unwrap();
    let at_deadline = sender.encrypt_opus(b"at deadline").unwrap();
    let after_deadline = sender.encrypt_opus(b"after deadline").unwrap();
    let mut receiver = Receiver::new();
    receiver.install([0x31; 16], now, TRANSITION_GRACE).unwrap();
    receiver.install([0x32; 16], now, TRANSITION_GRACE).unwrap();
    assert_eq!(
        receiver
            .decrypt_opus(&at_deadline, now + TRANSITION_GRACE)
            .unwrap(),
        b"at deadline"
    );
    assert!(
        receiver
            .decrypt_opus(
                &after_deadline,
                now + TRANSITION_GRACE + Duration::from_nanos(1)
            )
            .is_err()
    );
}
