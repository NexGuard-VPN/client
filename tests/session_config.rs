use nexguard_core::meshnet::MeshConfig;

fn session(exit: Option<&str>) -> MeshConfig {
    MeshConfig {
        user_token: "account-token".into(),
        network_id: Some("net_ops".into()),
        device_name: "operator-mac".into(),
        exit_node: exit.map(str::to_string),
        ..MeshConfig::default()
    }
}

#[test]
fn a_repeated_connect_keeps_the_running_session() {
    assert!(session(Some("dev_hel")).serves_same_session(&session(Some("dev_hel"))));
}

#[test]
fn a_refreshed_account_token_does_not_restart_the_tunnel() {
    let refreshed = MeshConfig { user_token: "refreshed-token".into(), ..session(Some("dev_hel")) };
    assert!(session(Some("dev_hel")).serves_same_session(&refreshed));
}

#[test]
fn asking_for_another_exit_replaces_the_session() {
    assert!(!session(Some("dev_relay")).serves_same_session(&session(Some("dev_hel"))));
    assert!(!session(Some("dev_hel")).serves_same_session(&session(None)));
    assert!(!session(None).serves_same_session(&session(Some("dev_hel"))));
}

#[test]
fn asking_for_another_network_replaces_the_session() {
    let other = MeshConfig { network_id: Some("net_other".into()), ..session(Some("dev_hel")) };
    assert!(!session(Some("dev_hel")).serves_same_session(&other));
}
