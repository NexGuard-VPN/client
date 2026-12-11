use base64::Engine;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use nexguard_core::wgpsk::{decode_key, Key, PskSchedule, KEY_LEN};

const ROTATES_AT: i64 = 1_800_000_000;
const BUF: usize = 2048;

fn key(fill: u8) -> Key {
    [fill; KEY_LEN]
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn schedule(current: Option<Key>, next: Option<Key>) -> PskSchedule {
    PskSchedule::parse(
        current.map(|k| b64(&k)).as_deref(),
        next.map(|k| b64(&k)).as_deref(),
        Some(ROTATES_AT),
    )
}

#[test]
fn current_is_used_before_rotation() {
    let s = schedule(Some(key(1)), Some(key(2)));
    assert_eq!(s.effective(ROTATES_AT - 1), Some(key(1)));
}

#[test]
fn next_is_used_at_and_after_rotation() {
    let s = schedule(Some(key(1)), Some(key(2)));
    assert_eq!(s.effective(ROTATES_AT), Some(key(2)));
    assert_eq!(s.effective(ROTATES_AT + 1), Some(key(2)));
}

#[test]
fn missing_next_keeps_current_after_rotation() {
    let s = schedule(Some(key(1)), None);
    assert_eq!(s.effective(ROTATES_AT + 1), Some(key(1)));
}

#[test]
fn next_without_rotation_time_keeps_current() {
    let s = PskSchedule::parse(Some(&b64(&key(1))), Some(&b64(&key(2))), None);
    assert_eq!(s.effective(i64::MAX), Some(key(1)));
}

#[test]
fn both_missing_means_no_psk() {
    let s = PskSchedule::parse(None, None, None);
    assert_eq!(s.effective(ROTATES_AT), None);
    assert_eq!(s, PskSchedule::default());
}

#[test]
fn bad_base64_counts_as_absent() {
    assert_eq!(decode_key("not base64 !!"), None);
    let s = PskSchedule::parse(Some("%%%"), Some(&b64(&key(2))), Some(ROTATES_AT));
    assert_eq!(s.effective(ROTATES_AT - 1), None);
    assert_eq!(s.effective(ROTATES_AT), Some(key(2)));
}

#[test]
fn wrong_length_counts_as_absent() {
    assert_eq!(decode_key(&b64(&[7u8; KEY_LEN - 1])), None);
    assert_eq!(decode_key(&b64(&[7u8; KEY_LEN + 1])), None);
    assert_eq!(decode_key(""), None);
    let s = PskSchedule::parse(Some(&b64(&[7u8; 16])), None, None);
    assert_eq!(s.effective(ROTATES_AT), None);
}

#[test]
fn valid_key_decodes_with_surrounding_whitespace() {
    assert_eq!(decode_key(&format!(" {} ", b64(&key(9)))), Some(key(9)));
}

#[test]
fn unchanged_psk_signals_no_rebuild() {
    let s = schedule(Some(key(1)), Some(key(2)));
    assert_eq!(s.rebuild_needed(Some(&key(1)), ROTATES_AT - 1), None);
    assert_eq!(s.rebuild_needed(Some(&key(2)), ROTATES_AT), None);
    assert_eq!(PskSchedule::default().rebuild_needed(None, ROTATES_AT), None);
}

#[test]
fn changed_psk_signals_rebuild() {
    let s = schedule(Some(key(1)), Some(key(2)));
    assert_eq!(s.rebuild_needed(Some(&key(1)), ROTATES_AT), Some(Some(key(2))));
    assert_eq!(s.rebuild_needed(None, ROTATES_AT - 1), Some(Some(key(1))));
    assert_eq!(PskSchedule::default().rebuild_needed(Some(&key(1)), ROTATES_AT), Some(None));
}

fn pair(psk_a: Option<Key>, psk_b: Option<Key>) -> (Tunn, Tunn) {
    let secret_a = StaticSecret::from([0x11; KEY_LEN]);
    let secret_b = StaticSecret::from([0x22; KEY_LEN]);
    let public_a = PublicKey::from(&secret_a);
    let public_b = PublicKey::from(&secret_b);
    (
        Tunn::new(secret_a, public_b, psk_a, None, 1, None),
        Tunn::new(secret_b, public_a, psk_b, None, 2, None),
    )
}

fn handshake(initiator: &mut Tunn, responder: &mut Tunn) -> bool {
    let mut buf_a = vec![0u8; BUF];
    let mut buf_b = vec![0u8; BUF];
    let init = match initiator.format_handshake_initiation(&mut buf_a, false) {
        TunnResult::WriteToNetwork(p) => p.to_vec(),
        _ => return false,
    };
    let response = match responder.decapsulate(None, &init, &mut buf_b) {
        TunnResult::WriteToNetwork(p) => p.to_vec(),
        _ => return false,
    };
    let confirmed = matches!(
        initiator.decapsulate(None, &response, &mut buf_a),
        TunnResult::WriteToNetwork(_) | TunnResult::Done
    );
    confirmed && initiator.time_since_last_handshake().is_some()
}

#[test]
fn matching_psk_completes_handshake() {
    let (mut a, mut b) = pair(Some(key(5)), Some(key(5)));
    assert!(handshake(&mut a, &mut b));
}

#[test]
fn no_psk_on_either_side_completes_handshake() {
    let (mut a, mut b) = pair(None, None);
    assert!(handshake(&mut a, &mut b));
}

#[test]
fn mismatched_psk_does_not_complete_handshake() {
    let (mut a, mut b) = pair(Some(key(5)), Some(key(6)));
    assert!(!handshake(&mut a, &mut b));
}

#[test]
fn psk_on_one_side_only_does_not_complete_handshake() {
    let (mut a, mut b) = pair(Some(key(5)), None);
    assert!(!handshake(&mut a, &mut b));
}

#[test]
fn rotated_schedules_agree_and_complete_handshake() {
    let s = schedule(Some(key(1)), Some(key(2)));
    let (mut a, mut b) = pair(s.effective(ROTATES_AT), s.effective(ROTATES_AT + 5));
    assert!(handshake(&mut a, &mut b));
}
