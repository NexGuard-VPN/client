#![cfg(unix)]

use std::net::UdpSocket;
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use nexguard_core::idle::IdleBackoff;
use nexguard_core::wake::{next_deadline, Rest, Waker};

const QUIET: Duration = Duration::from_millis(300);
const PROMPT: Duration = Duration::from_millis(100);

fn fallback() -> IdleBackoff {
    IdleBackoff::new(Duration::from_micros(50), Duration::from_millis(1))
}

fn bound_socket() -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("a loopback socket");
    socket.set_nonblocking(true).expect("nonblocking");
    socket
}

#[test]
fn an_idle_loop_sleeps_until_its_deadline() {
    let socket = bound_socket();
    let mut rest = Rest::new(&[Some(socket.as_raw_fd())], Waker::new(), fallback());
    assert!(rest.event_driven());
    let started = Instant::now();
    rest.until(started + QUIET);
    assert!(started.elapsed() >= QUIET - Duration::from_millis(5));
}

#[test]
fn an_arriving_datagram_ends_the_rest_at_once() {
    let socket = bound_socket();
    let target = socket.local_addr().unwrap();
    let mut rest = Rest::new(&[Some(socket.as_raw_fd())], Waker::new(), fallback());
    let sender = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(20));
        UdpSocket::bind("127.0.0.1:0").unwrap().send_to(b"wg", target).unwrap();
    });
    let started = Instant::now();
    rest.until(started + Duration::from_secs(5));
    assert!(started.elapsed() < PROMPT, "woke after {:?}", started.elapsed());
    sender.join().unwrap();
}

#[test]
fn a_waker_from_another_thread_ends_the_rest_at_once() {
    let socket = bound_socket();
    let waker = Waker::new();
    let mut rest = Rest::new(&[Some(socket.as_raw_fd())], waker.clone(), fallback());
    let relay = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(20));
        waker.wake();
    });
    let started = Instant::now();
    rest.until(started + Duration::from_secs(5));
    assert!(started.elapsed() < PROMPT, "woke after {:?}", started.elapsed());
    relay.join().unwrap();
}

#[test]
fn a_consumed_wake_does_not_cut_the_next_rest_short() {
    let socket = bound_socket();
    let waker = Waker::new();
    let mut rest = Rest::new(&[Some(socket.as_raw_fd())], waker.clone(), fallback());
    for _ in 0..10 {
        waker.wake();
    }
    rest.until(Instant::now() + Duration::from_secs(5));
    let started = Instant::now();
    rest.until(started + QUIET);
    assert!(started.elapsed() >= QUIET - Duration::from_millis(5));
}

#[test]
fn without_descriptors_the_loop_falls_back_to_a_short_capped_sleep() {
    let mut rest = Rest::new(&[None], Waker::new(), fallback());
    assert!(!rest.event_driven());
    let started = Instant::now();
    rest.until(started + Duration::from_secs(5));
    assert!(started.elapsed() < PROMPT);
}

#[test]
fn the_earliest_deadline_wins() {
    let now = Instant::now();
    let soon = now + Duration::from_millis(250);
    assert_eq!(next_deadline(&[now + Duration::from_secs(60), soon, now + Duration::from_secs(1)]), soon);
}
