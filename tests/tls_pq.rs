use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

use nexguard_core::tlscrypto;
use rustls::crypto::CryptoProvider;
use rustls::NamedGroup;

fn provider() -> Arc<CryptoProvider> {
    tlscrypto::install_provider();
    CryptoProvider::get_default().expect("provider installed").clone()
}

#[test]
fn the_client_offers_the_post_quantum_hybrid_first() {
    let first = provider().kx_groups.first().map(|group| group.name());
    assert_eq!(first, Some(NamedGroup::X25519MLKEM768));
}

#[test]
fn the_client_keeps_classical_groups_for_servers_without_post_quantum() {
    let names: Vec<NamedGroup> = provider().kx_groups.iter().map(|group| group.name()).collect();
    assert!(names.contains(&NamedGroup::X25519));
    assert!(names.contains(&NamedGroup::secp384r1));
}

fn handshake(server_groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>) -> Option<NamedGroup> {
    let client_provider = provider();
    let cert = rcgen::generate_simple_self_signed(vec!["mesh.test".into()]).expect("cert");
    let cert_der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());
    let key_der = rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).expect("key");

    let server_provider = CryptoProvider { kx_groups: server_groups, ..(*client_provider).clone() };
    let server_config = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(server_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .expect("server config"),
    );

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).expect("root");
    let client_config = Arc::new(
        rustls::ClientConfig::builder_with_provider(client_provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = std::thread::spawn(move || {
        let (sock, _) = listener.accept().expect("accept");
        let conn = rustls::ServerConnection::new(server_config).expect("server conn");
        let mut tls = rustls::StreamOwned::new(conn, sock);
        let mut byte = [0u8; 1];
        tls.read_exact(&mut byte).ok();
        tls.write_all(&byte).ok();
    });

    let name = "mesh.test".try_into().expect("name");
    let conn = rustls::ClientConnection::new(client_config, name).expect("client conn");
    let mut tls = rustls::StreamOwned::new(conn, TcpStream::connect(addr).expect("connect"));
    tls.write_all(&[7]).expect("write");
    let mut echo = [0u8; 1];
    tls.read_exact(&mut echo).expect("read");
    server.join().expect("server");
    tls.conn.negotiated_key_exchange_group().map(|group| group.name())
}

#[test]
fn a_post_quantum_server_negotiates_the_hybrid() {
    let groups = rustls::crypto::aws_lc_rs::DEFAULT_KX_GROUPS.to_vec();
    assert_eq!(handshake(groups), Some(NamedGroup::X25519MLKEM768));
}

#[test]
fn a_classical_server_still_connects() {
    let groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    assert_eq!(handshake(groups), Some(NamedGroup::X25519));
}
