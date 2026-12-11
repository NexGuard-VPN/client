use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;

pub const KEY_LEN: usize = 32;

pub type Key = [u8; KEY_LEN];

pub fn decode_key(value: &str) -> Option<Key> {
    base64::engine::general_purpose::STANDARD
        .decode(value.trim())
        .ok()?
        .try_into()
        .ok()
}

pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PskSchedule {
    current: Option<Key>,
    next: Option<Key>,
    rotates_at: Option<i64>,
}

impl PskSchedule {
    pub fn parse(current: Option<&str>, next: Option<&str>, rotates_at: Option<i64>) -> Self {
        Self {
            current: current.and_then(decode_key),
            next: next.and_then(decode_key),
            rotates_at,
        }
    }

    pub fn effective(&self, now: i64) -> Option<Key> {
        match (self.next, self.rotates_at) {
            (Some(next), Some(at)) if now >= at => Some(next),
            _ => self.current,
        }
    }

    pub fn rebuild_needed(&self, built_with: Option<&Key>, now: i64) -> Option<Option<Key>> {
        let effective = self.effective(now);
        (effective.as_ref() != built_with).then_some(effective)
    }
}
