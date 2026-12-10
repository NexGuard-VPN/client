#[path = "../src/explain.rs"]
mod explain;

use explain::*;

const MISSING: &str = "This control plane does not support device networks.";
const NETWORK: &str = "acme.mesh";

fn unauthorized(code: &str) -> String {
    format!("netmap: HTTP 401 — {{\"error\":\"unauthorized\",\"code\":\"{}\"}}", code)
}

fn not_in(network: &str) -> String {
    ERR_NOT_IN_NETWORK.replacen(PLACEHOLDER, network, 1)
}

#[test]
fn the_reason_code_is_read_from_the_body() {
    assert_eq!(reason_code(&unauthorized("device_removed")), "device_removed");
    assert_eq!(error_code(&unauthorized("device_removed")), "unauthorized");
    assert_eq!(reason_code("netmap: HTTP 401 — {\"error\":\"unauthorized\"}"), "");
    assert_eq!(reason_code("netmap: HTTP 401 — not json"), "");
}

#[test]
fn a_joined_device_that_was_taken_out_is_told_to_get_a_new_token() {
    for code in ["device_removed", "device_revoked", "token_invalid", "token_missing"] {
        let shown = explain_for(&unauthorized(code), MISSING, Some(NETWORK));
        assert_eq!(shown, not_in(NETWORK), "{}", code);
        assert!(shown.contains(NETWORK));
        assert!(!shown.contains("Sign in"));
    }
}

#[test]
fn a_joined_device_whose_key_changed_is_told_to_join_again() {
    let shown = explain_for(&unauthorized("device_key_changed"), MISSING, Some(NETWORK));
    assert_eq!(shown, ERR_KEY_CHANGED.replacen(PLACEHOLDER, NETWORK, 1));
    assert!(shown.contains(NETWORK));
}

#[test]
fn an_old_server_without_a_code_never_tells_a_joined_device_to_sign_in() {
    let raw = "netmap: HTTP 401 — {\"error\":\"unauthorized\"}";
    assert_eq!(explain_for(raw, MISSING, Some(NETWORK)), not_in(NETWORK));
    assert_eq!(explain_for("netmap: HTTP 401 — ", MISSING, Some(NETWORK)), not_in(NETWORK));
}

#[test]
fn a_joined_device_refused_an_action_is_not_told_to_sign_in() {
    let raw = "update device: HTTP 403 — {\"error\":\"forbidden\"}";
    assert_eq!(explain_for(raw, MISSING, Some(NETWORK)), ERR_FORBIDDEN);
    assert!(membership_lost(raw, NETWORK).is_none());
}

#[test]
fn a_signed_in_account_still_signs_in_again() {
    for code in ["device_removed", "token_invalid", "device_key_changed"] {
        assert_eq!(explain_for(&unauthorized(code), MISSING, None), ERR_EXPIRED);
        assert_eq!(explain(&unauthorized(code), MISSING), ERR_EXPIRED);
    }
    assert_eq!(explain("list projects: HTTP 403 — {}", MISSING), ERR_EXPIRED);
}

#[test]
fn an_unnamed_network_still_reads_as_a_sentence() {
    let shown = membership_lost(&unauthorized("device_removed"), " ").unwrap();
    assert_eq!(shown, not_in(NETWORK_FALLBACK));
}

#[test]
fn other_failures_of_a_joined_device_keep_their_own_sentence() {
    assert_eq!(explain_for("netmap: HTTP 502 — bad gateway", MISSING, Some(NETWORK)), ERR_SERVICE);
    assert_eq!(explain_for("netmap: HTTP 404 — nope", MISSING, Some(NETWORK)), MISSING);
    assert_eq!(
        explain_for("connect api.nexguard.sh:443: refused", MISSING, Some(NETWORK)),
        ERR_OFFLINE
    );
    assert!(membership_lost("netmap: HTTP 500 — {\"code\":\"device_removed\"}", NETWORK).is_none());
}

#[test]
fn a_sentence_from_the_storage_layer_reaches_the_user_unchanged() {
    let written = "Could not save /home/u/.nexguard/account.token (Permission denied (os error 13)). Fix it with: sudo chown -R $(id -u):$(id -g) /home/u/.nexguard and try again.";
    assert_eq!(explain(written, MISSING), written);
    assert_eq!(explain_for(written, MISSING, Some(NETWORK)), written);
}
