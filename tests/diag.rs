use nexguard_core::diag::{keep_newest, redact, report_body, report_id, timestamp, LogRing, MAX_BODY_BYTES};
use serde_json::Value;

const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYiLCJlbWFpbCI6ImFAYi5jIn0.c2lnbmF0dXJlLWJ5dGVz";
const KEY: &str = "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY=";

#[test]
fn the_ring_evicts_the_oldest_lines_once_the_byte_cap_is_reached() {
    let mut ring = LogRing::new(32);
    for n in 0..10 {
        ring.push(&format!("line-{}", n));
    }
    let text = ring.text();
    assert!(text.len() <= 32, "ring grew to {} bytes", text.len());
    assert!(text.ends_with("line-9\n"));
    assert!(!text.contains("line-0"));
    let kept: Vec<&str> = text.lines().collect();
    let mut sorted = kept.clone();
    sorted.sort();
    assert_eq!(kept, sorted, "lines stay in arrival order");
}

#[test]
fn a_line_larger_than_the_ring_is_clipped_instead_of_wiping_it() {
    let mut ring = LogRing::new(16);
    ring.push(&"x".repeat(100));
    let text = ring.text();
    assert!(text.len() <= 16);
    assert!(text.starts_with("xxx"));
}

#[test]
fn jwts_are_redacted() {
    let out = redact(&format!("token={} done", JWT));
    assert_eq!(out, "token=[redacted-jwt] done");
}

#[test]
fn join_and_api_tokens_keep_only_their_prefix() {
    assert_eq!(
        redact("join with ngj_AbCdEf0123456789_xyz now"),
        "join with ngj_[redacted] now"
    );
    assert_eq!(redact("--token=nex_9f8e7d6c5b4a3210"), "--token=nex_[redacted]");
}

#[test]
fn bearer_credentials_are_redacted_whatever_the_case() {
    assert_eq!(redact("Authorization: Bearer abc.def-ghi"), "Authorization: Bearer [redacted]");
    assert_eq!(redact("\"auth\":\"bearer xyz123\""), "\"auth\":\"Bearer [redacted]\"");
}

#[test]
fn labelled_32_byte_keys_are_redacted() {
    assert_eq!(redact(&format!("PrivateKey = {}", KEY)), "PrivateKey = [redacted-key]");
    assert_eq!(
        redact(&format!("{{\"secret\":\"{}\"}}", KEY)),
        "{\"secret\":\"[redacted-key]\"}"
    );
}

#[test]
fn public_keys_and_plain_text_are_left_alone() {
    for text in [
        format!("peer public_key={}", KEY),
        "[mesh] up: 100.64.0.2 as laptop on project (utun7)".to_string(),
        "nex_ short ngj_x Bearer".to_string(),
        "привет eyJ мир".to_string(),
    ] {
        assert_eq!(redact(&text), text);
    }
}

#[test]
fn a_private_label_on_an_earlier_line_does_not_reach_a_later_key() {
    let text = format!("private stuff\npeer {}", KEY);
    assert_eq!(redact(&text), text);
}

#[test]
fn keep_newest_drops_whole_old_lines() {
    let text = "one\ntwo\nthree\n";
    assert_eq!(keep_newest(text, 100), text);
    assert_eq!(keep_newest(text, 6), "three\n");
    assert_eq!(keep_newest(text, 10), "two\nthree\n");
    assert_eq!(keep_newest(text, 3), "");
}

#[test]
fn the_report_body_stays_under_the_cap_and_keeps_the_newest_lines() {
    let core: String = (0..40_000).map(|n| format!("core line {:06} {}\n", n, "a\"\\".repeat(5))).collect();
    let app: String = (0..40_000).map(|n| format!("app line {:06}\n", n)).collect();
    let body = report_body("linux", "1.0", "it broke", &core, &app);
    assert!(body.len() < MAX_BODY_BYTES, "body is {} bytes", body.len());
    let parsed: Value = serde_json::from_str(&body).unwrap();
    let core_log = parsed["core_log"].as_str().unwrap();
    let app_log = parsed["app_log"].as_str().unwrap();
    assert!(core_log.ends_with("core line 039999 a\"\\a\"\\a\"\\a\"\\a\"\\\n"));
    assert!(app_log.ends_with("app line 039999\n"));
    assert!(!core_log.contains("core line 000000"));
    assert!(!app_log.contains("app line 000000"));
    assert!(core_log.starts_with("core line "), "cut mid-line: {:?}", &core_log[..20]);
    assert_eq!(parsed["platform"], "linux");
    assert_eq!(parsed["app_version"], "1.0");
    assert_eq!(parsed["core_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(parsed["note"], "it broke");
}

#[test]
fn a_small_report_is_sent_whole_and_redacted() {
    let body = report_body("android", "", "", &format!("Bearer {}\n", JWT), "ngj_abcdefgh12345678\n");
    let parsed: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["core_log"], "Bearer [redacted]\n");
    assert_eq!(parsed["app_log"], "ngj_[redacted]\n");
}

#[test]
fn server_answers_map_to_an_id_or_a_clear_error() {
    assert_eq!(report_id(201, r#"{"id":"7d9c"}"#), Ok("7d9c".to_string()));
    assert!(report_id(201, "{}").is_err());
    assert!(report_id(401, "").unwrap_err().contains("sign in"));
    assert!(report_id(413, "").unwrap_err().contains("too large"));
    assert!(report_id(429, "").unwrap_err().contains("try again"));
    assert!(report_id(500, "boom").unwrap_err().contains("500"));
}

#[test]
fn timestamps_are_utc_iso_8601() {
    assert_eq!(timestamp(0), "1970-01-01T00:00:00.000Z");
    assert_eq!(timestamp(1_795_305_600_123), "2026-11-22T00:00:00.123Z");
    assert_eq!(timestamp(951_782_400_000), "2000-02-29T00:00:00.000Z");
}

#[cfg(unix)]
#[test]
fn captured_stderr_lands_in_the_ring_with_a_timestamp() {
    use std::io::Write;
    nexguard_core::diag::install_capture();
    nexguard_core::diag::install_capture();
    let marker = "diag-capture-marker-7f3a";
    writeln!(std::io::stderr(), "{}", marker).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let line = loop {
        let log = nexguard_core::diag::core_log();
        if let Some(line) = log.lines().find(|l| l.ends_with(marker)) {
            break line.to_owned();
        }
        assert!(std::time::Instant::now() < deadline, "marker never reached the ring");
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    assert!(line.starts_with("20") && line.contains("Z "), "no timestamp: {}", line);
}
