#[path = "../src/exitnode.rs"]
#[allow(dead_code)]
mod exitnode;

use exitnode::{iptables_teardown, parse_route, subnet_routes, Egress, ExitPlan};

const TUN: &str = "utun7";
const UPLINK: &str = "en0";
const LAN: &str = "en1";
const MESH: &str = "100.64.0.0/10";
const MESH_V6: &str = "fd7a:115c:a1e0::/48";
const OFFICE: &str = "192.168.10.0/24";
const LAB: &str = "10.20.0.0/16";

fn routes(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs.iter().map(|(r, i)| ((*r).to_owned(), (*i).to_owned())).collect()
}

fn owned(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn lines(plan: &ExitPlan) -> Vec<String> {
    plan.iptables_plan().iter().map(|c| c.join(" ")).collect()
}

#[test]
fn routes_only_iptables_plan_is_scoped_to_the_route() {
    let plan = ExitPlan::scoped(TUN, MESH, &routes(&[(OFFICE, LAN)])).unwrap();
    let expected: Vec<Vec<String>> = [
        "iptables -t nat -N NEXGUARD-EXIT-NAT",
        "iptables -t nat -A POSTROUTING -j NEXGUARD-EXIT-NAT",
        "iptables -t nat -A NEXGUARD-EXIT-NAT -s 100.64.0.0/10 -d 192.168.10.0/24 -o en1 -j MASQUERADE",
        "iptables -N NEXGUARD-EXIT-FWD",
        "iptables -A FORWARD -j NEXGUARD-EXIT-FWD",
        "iptables -A NEXGUARD-EXIT-FWD -i utun7 -o en1 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
        "iptables -A NEXGUARD-EXIT-FWD -i en1 -o utun7 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
        "iptables -A NEXGUARD-EXIT-FWD -i utun7 -o en1 -s 100.64.0.0/10 -d 192.168.10.0/24 -j ACCEPT",
        "iptables -A NEXGUARD-EXIT-FWD -i en1 -o utun7 -s 192.168.10.0/24 -d 100.64.0.0/10 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
        "iptables -A NEXGUARD-EXIT-FWD -i utun7 -j DROP",
        "iptables -A NEXGUARD-EXIT-FWD -o utun7 -j DROP",
    ]
    .iter()
    .map(|l| l.split(' ').map(str::to_owned).collect())
    .collect();
    assert_eq!(plan.iptables_plan(), expected);
}

#[test]
fn routes_only_plan_never_accepts_unscoped_traffic() {
    let plan = ExitPlan::scoped(TUN, MESH, &routes(&[(OFFICE, LAN), (LAB, UPLINK)])).unwrap();
    for rule in lines(&plan) {
        if rule.contains("MASQUERADE") || (rule.contains("-i utun7") && rule.ends_with("ACCEPT")) {
            assert!(rule.contains(" -d 192.168.10.0/24 ") || rule.contains(" -d 10.20.0.0/16 "), "{}", rule);
        }
        if rule.contains("-o utun7") && rule.ends_with("ACCEPT") {
            assert!(rule.contains("-s 192.168.10.0/24 ") || rule.contains("-s 10.20.0.0/16 "), "{}", rule);
        }
    }
    assert_eq!(lines(&plan).last().unwrap(), "iptables -A NEXGUARD-EXIT-FWD -o utun7 -j DROP");
}

#[test]
fn routes_only_pf_ruleset_is_scoped_to_the_route() {
    let plan = ExitPlan::scoped(TUN, MESH, &routes(&[(OFFICE, LAN)])).unwrap();
    assert_eq!(
        plan.pf_ruleset(),
        "scrub on utun7 all max-mss 1360\n\
         nat on en1 inet from 100.64.0.0/10 to 192.168.10.0/24 -> (en1)\n\
         block drop in on utun7 inet from 100.64.0.0/10 to any\n\
         pass in on utun7 inet from 100.64.0.0/10 to (utun7) keep state\n\
         pass in on utun7 inet from 100.64.0.0/10 to 192.168.10.0/24 keep state\n\
         pass out on en1 inet from (en1) to 192.168.10.0/24 keep state\n"
    );
}

#[test]
fn full_scope_iptables_plan_is_unchanged() {
    let plan = ExitPlan::new(TUN, MESH, None, UPLINK).unwrap();
    assert_eq!(
        lines(&plan),
        owned(&[
            "iptables -t nat -N NEXGUARD-EXIT-NAT",
            "iptables -t nat -A POSTROUTING -j NEXGUARD-EXIT-NAT",
            "iptables -t nat -A NEXGUARD-EXIT-NAT -s 100.64.0.0/10 -o en0 -j MASQUERADE",
            "iptables -N NEXGUARD-EXIT-FWD",
            "iptables -A FORWARD -j NEXGUARD-EXIT-FWD",
            "iptables -A NEXGUARD-EXIT-FWD -i utun7 -o en0 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
            "iptables -A NEXGUARD-EXIT-FWD -i en0 -o utun7 -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
            "iptables -A NEXGUARD-EXIT-FWD -i utun7 -o en0 -s 100.64.0.0/10 -j ACCEPT",
            "iptables -A NEXGUARD-EXIT-FWD -i en0 -o utun7 -d 100.64.0.0/10 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
        ])
    );
    assert!(!plan.is_scoped());
}

#[test]
fn full_scope_pf_ruleset_is_unchanged() {
    let plan = ExitPlan::new(TUN, MESH, Some(MESH_V6), UPLINK).unwrap();
    assert_eq!(
        plan.pf_ruleset(),
        "scrub on utun7 all max-mss 1360\n\
         nat on en0 inet from 100.64.0.0/10 to any -> (en0)\n\
         nat on en0 inet6 from fd7a:115c:a1e0::/48 to any -> (en0)\n\
         pass in on utun7 inet from 100.64.0.0/10 to any keep state\n\
         pass out on en0 inet from (en0) to any keep state\n\
         pass in on utun7 inet6 from fd7a:115c:a1e0::/48 to any keep state\n\
         pass out on en0 inet6 from (en0) to any keep state\n"
    );
}

#[test]
fn multiple_routes_each_get_their_own_egress() {
    let plan = ExitPlan::scoped(TUN, MESH, &routes(&[(OFFICE, LAN), (LAB, UPLINK)])).unwrap();
    assert_eq!(
        plan.egress,
        vec![
            Egress { iface: LAN.to_owned(), destination: Some(OFFICE.to_owned()) },
            Egress { iface: UPLINK.to_owned(), destination: Some(LAB.to_owned()) },
        ]
    );
    let rules = lines(&plan);
    assert_eq!(rules.iter().filter(|r| r.contains("MASQUERADE")).count(), 2);
    assert_eq!(rules.iter().filter(|r| r.contains("TCPMSS")).count(), 4);
    assert_eq!(rules.iter().filter(|r| r.contains("conntrack")).count(), 2);
    assert_eq!(rules.iter().filter(|r| r.ends_with("DROP")).count(), 2);
    assert!(rules.contains(&"iptables -A NEXGUARD-EXIT-FWD -i utun7 -o en0 -s 100.64.0.0/10 -d 10.20.0.0/16 -j ACCEPT".to_owned()));

    let pf = plan.pf_ruleset();
    assert!(pf.contains("nat on en0 inet from 100.64.0.0/10 to 10.20.0.0/16 -> (en0)\n"));
    assert!(pf.contains("pass out on en1 inet from (en1) to 192.168.10.0/24 keep state\n"));
    assert_eq!(pf.matches("block drop in").count(), 1);
}

#[test]
fn routes_sharing_an_uplink_clamp_it_once() {
    let plan = ExitPlan::scoped(TUN, MESH, &routes(&[(OFFICE, LAN), (LAB, LAN)])).unwrap();
    assert_eq!(lines(&plan).iter().filter(|r| r.contains("TCPMSS")).count(), 2);
}

#[test]
fn route_validation_normalises_and_rejects_the_default_route() {
    assert_eq!(parse_route("192.168.10.77/24").unwrap(), OFFICE);
    assert_eq!(parse_route(" 10.20.3.4/16 ").unwrap(), LAB);
    assert_eq!(parse_route("10.0.0.0/10").unwrap(), "10.0.0.0/10");
    for bad in ["0.0.0.0/0", "10.1.2.3/0", "::/0", "fd00::/64", "192.168.1.0", "192.168.1.0/33", "nope/24", ""] {
        assert!(parse_route(bad).is_err(), "accepted {:?}", bad);
    }
}

#[test]
fn invalid_and_default_routes_are_skipped_not_fatal() {
    let advertised = owned(&["0.0.0.0/0", "garbage", OFFICE, "::/0", "192.168.10.9/24", "10.20.9.9/16", "1.2.3.4/0"]);
    assert_eq!(subnet_routes(&advertised), owned(&[OFFICE, LAB]));
    assert!(subnet_routes(&owned(&["0.0.0.0/0", "::/0", "bad"])).is_empty());
}

#[test]
fn scoped_plan_rejects_bad_input() {
    assert!(ExitPlan::scoped(TUN, MESH, &[]).is_err());
    assert!(ExitPlan::scoped(TUN, MESH, &routes(&[("0.0.0.0/0", LAN)])).is_err());
    assert!(ExitPlan::scoped(TUN, MESH, &routes(&[("garbage", LAN)])).is_err());
    assert!(ExitPlan::scoped(TUN, MESH, &routes(&[(OFFICE, TUN)])).is_err());
    assert!(ExitPlan::scoped(TUN, MESH, &routes(&[(OFFICE, "en1\npass all")])).is_err());
    assert!(ExitPlan::scoped(TUN, "not-a-cidr", &routes(&[(OFFICE, LAN)])).is_err());
}

#[test]
fn scoped_plan_is_ipv4_only_and_torn_down_by_the_shared_teardown() {
    let plan = ExitPlan::scoped(TUN, MESH, &routes(&[(OFFICE, LAN)])).unwrap();
    assert!(plan.v6.is_none());
    assert!(plan.is_scoped());
    let chains: Vec<String> = plan
        .iptables_plan()
        .iter()
        .filter(|c| c.iter().any(|a| a == "-N"))
        .map(|c| c.last().unwrap().clone())
        .collect();
    let teardown = iptables_teardown();
    for chain in chains {
        assert!(teardown.iter().any(|c| c.iter().any(|a| a == "-X") && c.last() == Some(&chain)), "{}", chain);
    }
}
