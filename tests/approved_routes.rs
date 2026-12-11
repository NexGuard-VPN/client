#[path = "../src/exitnode.rs"]
#[allow(dead_code)]
mod exitnode;
#[path = "../src/meshtypes.rs"]
#[allow(dead_code)]
mod meshtypes;
#[path = "../src/wgpsk.rs"]
#[allow(dead_code)]
mod wgpsk;

use exitnode::{approved_routes, ServeMode};

const LAN: &str = "192.168.10.0/24";
const LAB: &str = "10.20.0.0/16";
const OFFICE: &str = "172.16.4.0/22";
const LAN_WITH_HOST_BITS: &str = "192.168.10.77/24";
const LAB_WITH_HOST_BITS: &str = "10.20.30.40/16";

fn list(cidrs: &[&str]) -> Vec<String> {
    cidrs.iter().map(|cidr| cidr.to_string()).collect()
}

fn routes(cidrs: &[&str]) -> ServeMode {
    ServeMode::Routes(list(cidrs))
}

#[test]
fn forwards_only_advertised_routes_the_coordinator_approved() {
    let advertised = list(&[LAN, LAB, OFFICE]);
    let approved = list(&[OFFICE, LAN]);
    assert_eq!(approved_routes(&advertised, Some(&approved)), list(&[LAN, OFFICE]));
}

#[test]
fn approval_of_an_unadvertised_route_is_not_served() {
    let advertised = list(&[LAN]);
    let approved = list(&[LAN, LAB]);
    assert_eq!(approved_routes(&advertised, Some(&approved)), list(&[LAN]));
}

#[test]
fn host_bits_on_either_side_do_not_break_matching() {
    let advertised = list(&[LAN_WITH_HOST_BITS, LAB]);
    let approved = list(&[LAN, LAB_WITH_HOST_BITS]);
    assert_eq!(approved_routes(&advertised, Some(&approved)), list(&[LAN, LAB]));
}

#[test]
fn old_coordinator_without_approved_routes_forwards_everything_advertised() {
    let advertised = list(&[LAN, LAB]);
    assert_eq!(approved_routes(&advertised, None), list(&[LAN, LAB]));
    assert_eq!(ServeMode::resolve(false, &advertised, None, None), routes(&[LAN, LAB]));
}

#[test]
fn old_coordinator_without_exit_approval_serves_an_advertised_exit() {
    assert_eq!(ServeMode::resolve(true, &[], None, None), ServeMode::Exit);
}

#[test]
fn exit_not_approved_is_not_served() {
    assert_eq!(ServeMode::resolve(true, &[], Some(false), Some(&[])), ServeMode::Idle);
}

#[test]
fn exit_not_approved_falls_back_to_approved_routes() {
    let advertised = list(&[LAN, LAB]);
    let approved = list(&[LAB]);
    assert_eq!(
        ServeMode::resolve(true, &advertised, Some(false), Some(&approved)),
        routes(&[LAB])
    );
}

#[test]
fn approved_exit_is_served() {
    assert_eq!(ServeMode::resolve(true, &[], Some(true), Some(&[])), ServeMode::Exit);
}

#[test]
fn approval_without_advertising_serves_nothing() {
    assert_eq!(
        ServeMode::resolve(false, &[], Some(true), Some(&list(&[LAN]))),
        ServeMode::Idle
    );
}

#[test]
fn empty_approved_list_serves_nothing_even_when_routes_are_advertised() {
    let advertised = list(&[LAN, LAB]);
    assert!(approved_routes(&advertised, Some(&[])).is_empty());
    assert_eq!(ServeMode::resolve(false, &advertised, None, Some(&[])), ServeMode::Idle);
}

#[test]
fn unchanged_approval_does_not_reapply() {
    let advertised = list(&[LAN, LAB]);
    let current = ServeMode::resolve(false, &advertised, None, Some(&list(&[LAN, LAB])));
    let next = ServeMode::resolve(false, &advertised, None, Some(&list(&[LAB_WITH_HOST_BITS, LAN])));
    assert!(!current.needs_reapply(&next));
}

#[test]
fn revoked_route_reapplies() {
    let advertised = list(&[LAN, LAB]);
    let current = ServeMode::resolve(false, &advertised, None, Some(&advertised));
    let next = ServeMode::resolve(false, &advertised, None, Some(&list(&[LAN])));
    assert!(current.needs_reapply(&next));
    assert_eq!(next, routes(&[LAN]));
}

#[test]
fn exit_approval_toggle_reapplies() {
    let approved = ServeMode::resolve(true, &[], Some(true), None);
    let revoked = ServeMode::resolve(true, &[], Some(false), None);
    assert!(approved.needs_reapply(&revoked));
    assert!(revoked.needs_reapply(&approved));
}

#[test]
fn idle_stays_idle_without_reapply() {
    assert!(!ServeMode::Idle.needs_reapply(&ServeMode::resolve(false, &[], None, None)));
}

const NEW_COORDINATOR_SELF: &str = r#"{"self":{"device_id":"d-1","routes":["192.168.10.0/24"],"exit_node":true,"approved_routes":["192.168.10.0/24"],"exit_node_approved":false}}"#;
const OLD_COORDINATOR_SELF: &str = r#"{"self":{"device_id":"d-1","routes":["192.168.10.0/24"],"exit_node":true}}"#;

#[test]
fn new_coordinator_self_entry_carries_approval() {
    let map: meshtypes::NetMap = serde_json::from_str(NEW_COORDINATOR_SELF).expect("netmap parses");
    assert_eq!(map.device.approved_routes, Some(list(&[LAN])));
    assert_eq!(map.device.exit_node_approved, Some(false));
}

#[test]
fn old_coordinator_self_entry_leaves_approval_unreported() {
    let map: meshtypes::NetMap = serde_json::from_str(OLD_COORDINATOR_SELF).expect("netmap parses");
    assert_eq!(map.device.approved_routes, None);
    assert_eq!(map.device.exit_node_approved, None);
}
