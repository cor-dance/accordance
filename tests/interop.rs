// Copyright (C) 2026 Arc Riley
// SPDX-License-Identifier: AGPL-3.0-or-later

//! End-to-end wire integration tests: XML, EXI, TLS 1.3 mTLS + SAN ACL,
//! configurable stack-neutral namespaces, and live multi-node router trees.

use std::sync::Arc;
use std::time::Duration;

use accordance::{
    AclPolicy, AclRule, ExiCodecConfig, Interest, InterestMode, InterestRole, PeerClient,
    ProtocolNamespaces, RouterServer, ServerConfig, TlsMaterial, WireEncoding, WireMessage,
    decode_wire_message,
};
use exi::strings::{GlobalConfig, GlobalStrings};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::sync::oneshot;

const PING_NS: &str = "urn:xmpp:ping";

fn spawn_server(
    config: ServerConfig,
) -> (
    std::net::SocketAddr,
    oneshot::Sender<()>,
    std::thread::JoinHandle<()>,
) {
    let (addr_tx, addr_rx) = oneshot::channel();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();

    let handle = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, async move {
            let server = RouterServer::bind(config).await.unwrap();
            let _ = addr_tx.send(server.local_addr().expect("TCP test server must bind"));
            let _ = server.run(shutdown_rx).await;
        });
    });

    let addr = addr_rx.blocking_recv().unwrap();
    (addr, shutdown_tx, handle)
}

fn generate_ca() -> (rcgen::Certificate, KeyPair) {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(DnType::CommonName, "accordance-test-ca");
    let key = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    (cert, key)
}

fn generate_leaf(
    ca_cert: &rcgen::Certificate,
    ca_key: &KeyPair,
    cn: &str,
    dns_names: &[&str],
    uris: &[&str],
) -> (CertificateDer<'static>, Arc<PrivateKeyDer<'static>>) {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name.push(DnType::CommonName, cn);
    for dns in dns_names {
        params
            .subject_alt_names
            .push(SanType::DnsName((*dns).try_into().unwrap()));
    }
    for uri in uris {
        params
            .subject_alt_names
            .push(SanType::URI((*uri).try_into().unwrap()));
    }
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, ca_cert, ca_key).unwrap();
    let der = cert.der().clone();
    let priv_der = Arc::new(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        key.serialize_der(),
    )));
    (der, priv_der)
}

async fn run_wire_ping_flow(
    addr: std::net::SocketAddr,
    encoding: WireEncoding,
    namespaces: ProtocolNamespaces,
) {
    let exi_cfg = ExiCodecConfig::default();

    let mut svc = PeerClient::connect_tcp(addr, encoding, namespaces.clone(), exi_cfg.clone())
        .await
        .unwrap();
    svc.open("example.com", Some("ping.internal"))
        .await
        .unwrap();
    let open_ack = svc.recv_raw().await.unwrap().unwrap();
    {
        let strings = GlobalStrings::new(GlobalConfig::new()).unwrap();
        let g = exi_cfg.grammars.attach(&strings).unwrap();
        assert!(matches!(
            decode_wire_message(&strings, &open_ack, &g, &namespaces).unwrap(),
            WireMessage::Open { .. }
        ));
    }

    svc.send_interests(
        InterestMode::Replace,
        &[Interest::default()
            .with_kind("iq")
            .with_type("get")
            .with_to("example.com")
            .with_payload(format!("{{{PING_NS}}}ping"))
            .with_feature(PING_NS)],
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;

    let mut client = PeerClient::connect_tcp(addr, encoding, namespaces.clone(), exi_cfg.clone())
        .await
        .unwrap();
    client
        .open("example.com", Some("alice@example.com"))
        .await
        .unwrap();
    let _ = client.recv_raw().await.unwrap().unwrap();

    // Send ping IQ from client -> routed to svc.
    client
        .send_stanza_xml(
            br#"<iq type="get" id="p-1" to="example.com" from="alice@example.com"><ping xmlns="urn:xmpp:ping"/></iq>"#,
        )
        .await
        .unwrap();

    let req_frame = tokio::time::timeout(Duration::from_secs(2), svc.recv_raw())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    {
        let strings = GlobalStrings::new(GlobalConfig::new()).unwrap();
        let g = exi_cfg.grammars.attach(&strings).unwrap();
        match decode_wire_message(&strings, &req_frame, &g, &namespaces).unwrap() {
            WireMessage::Stanza(stz) => {
                assert_eq!(stz.id(), Some("p-1"));
                assert_eq!(stz.payload_name().as_deref(), Some("{urn:xmpp:ping}ping"));
            }
            _ => panic!("expected stanza frame"),
        }
    }

    // svc replies -> routed back to client.
    svc.send_stanza_xml(
        br#"<iq type="result" id="p-1" to="alice@example.com" from="example.com"/>"#,
    )
    .await
    .unwrap();

    let reply_frame = tokio::time::timeout(Duration::from_secs(2), client.recv_raw())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    {
        let strings = GlobalStrings::new(GlobalConfig::new()).unwrap();
        let g = exi_cfg.grammars.attach(&strings).unwrap();
        match decode_wire_message(&strings, &reply_frame, &g, &namespaces).unwrap() {
            WireMessage::Stanza(stz) => {
                assert_eq!(stz.id(), Some("p-1"));
                assert_eq!(stz.stanza_type(), Some("result"));
            }
            _ => panic!("expected IQ result stanza"),
        }
    }

    // Close svc -> its interest is withdrawn; next ping returns service-unavailable.
    svc.close().await.unwrap();
    drop(svc);
    tokio::time::sleep(Duration::from_millis(50)).await;

    client
        .send_stanza_xml(
            br#"<iq type="get" id="p-2" to="example.com" from="alice@example.com"><ping xmlns="urn:xmpp:ping"/></iq>"#,
        )
        .await
        .unwrap();

    let err_frame = tokio::time::timeout(Duration::from_secs(2), client.recv_raw())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    {
        let strings = GlobalStrings::new(GlobalConfig::new()).unwrap();
        let g = exi_cfg.grammars.attach(&strings).unwrap();
        match decode_wire_message(&strings, &err_frame, &g, &namespaces).unwrap() {
            WireMessage::Stanza(stz) => {
                assert_eq!(stz.id(), Some("p-2"));
                assert_eq!(stz.stanza_type(), Some("error"));
                assert_eq!(stz.error().unwrap().condition, "service-unavailable");
            }
            _ => panic!("expected service-unavailable error stanza"),
        }
    }
}

#[test]
fn tcp_xml_ping_and_withdraw() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let cfg = ServerConfig::plain_tcp("example.com", "127.0.0.1:0".parse().unwrap());
    let (addr, shutdown, handle) = spawn_server(cfg);
    rt.block_on(run_wire_ping_flow(
        addr,
        WireEncoding::Xml,
        ProtocolNamespaces::default(),
    ));
    let _ = shutdown.send(());
    handle.join().unwrap();
}

#[test]
fn tcp_exi_ping_and_withdraw() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let mut cfg = ServerConfig::plain_tcp("example.com", "127.0.0.1:0".parse().unwrap());
    cfg.encoding = WireEncoding::Exi;
    let (addr, shutdown, handle) = spawn_server(cfg);
    rt.block_on(run_wire_ping_flow(
        addr,
        WireEncoding::Exi,
        ProtocolNamespaces::default(),
    ));
    let _ = shutdown.send(());
    handle.join().unwrap();
}

#[test]
fn configurable_namespaces_are_stack_neutral() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let custom_ns =
        ProtocolNamespaces::with_uris("urn:example:framing:1", "urn:example:interest:1");
    let mut cfg = ServerConfig::plain_tcp("example.com", "127.0.0.1:0".parse().unwrap());
    cfg.namespaces = custom_ns.clone();
    let (addr, shutdown, handle) = spawn_server(cfg);
    rt.block_on(run_wire_ping_flow(addr, WireEncoding::Xml, custom_ns));
    let _ = shutdown.send(());
    handle.join().unwrap();
}

#[test]
fn mtls_tls13_and_san_acl_enforcement() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (ca_cert, ca_key) = generate_ca();
    let (other_ca_cert, other_ca_key) = generate_ca();

    let (server_cert, server_key) = generate_leaf(
        &ca_cert,
        &ca_key,
        "router.internal",
        &["router.internal", "example.com"],
        &[],
    );
    let (auth_cert, auth_key) = generate_leaf(
        &ca_cert,
        &ca_key,
        "ping.internal",
        &["ping.internal"],
        &["urn:xmpp:svc:ping"],
    );
    let (unauth_cert, unauth_key) = generate_leaf(
        &ca_cert,
        &ca_key,
        "guest.internal",
        &["guest.internal"],
        &[],
    );
    let (rogue_cert, rogue_key) = generate_leaf(
        &other_ca_cert,
        &other_ca_key,
        "rogue.internal",
        &["rogue.internal"],
        &[],
    );

    let ca_der = ca_cert.der().clone();
    let server_tls = TlsMaterial {
        ca_certs: vec![ca_der.clone()],
        cert_chain: vec![server_cert],
        private_key: server_key,
    };
    let auth_tls = TlsMaterial {
        ca_certs: vec![ca_der.clone()],
        cert_chain: vec![auth_cert],
        private_key: auth_key,
    };
    let unauth_tls = TlsMaterial {
        ca_certs: vec![ca_der.clone()],
        cert_chain: vec![unauth_cert],
        private_key: unauth_key,
    };
    let rogue_tls = TlsMaterial {
        ca_certs: vec![ca_der],
        cert_chain: vec![rogue_cert],
        private_key: rogue_key,
    };

    let acl = AclPolicy::from_rules(vec![AclRule {
        san: "URI:urn:xmpp:svc:ping".to_owned(),
        to_patterns: vec!["*.example.com".to_owned()],
        payload_patterns: vec![format!("{{{PING_NS}}}ping")],
        roles: vec![InterestRole::Handler],
    }]);

    let cfg = ServerConfig {
        domain: "example.com".to_owned(),
        listen_addr: Some("127.0.0.1:0".parse().unwrap()),
        unix_listen_path: None,
        unix_socket_mode: None,
        upstream_addr: None,
        upstream_server_name: None,
        max_frame_size: accordance::DEFAULT_MAX_FRAME_SIZE,
        outbound_queue_capacity: accordance::DEFAULT_OUTBOUND_QUEUE_CAPACITY,
        keepalive_interval: None,
        encoding: WireEncoding::Exi,
        namespaces: ProtocolNamespaces::default(),
        exi_codec: ExiCodecConfig::default(),
        tls: Some(server_tls),
        acl,
    };
    let (addr, shutdown, handle) = spawn_server(cfg);

    rt.block_on(async move {
        let ns = ProtocolNamespaces::default();
        let exi_cfg = ExiCodecConfig::default();

        // 1. Untrusted client CA fails TLS 1.3 handshake.
        let rogue_res = PeerClient::connect_tls(
            addr,
            "router.internal",
            &rogue_tls,
            WireEncoding::Exi,
            ns.clone(),
            exi_cfg.clone(),
        )
        .await;
        match rogue_res {
            Err(_) => {}
            Ok(mut c) => {
                // Server may reject after ClientFinished; read/write must fail.
                let _ = c.open("example.com", Some("rogue.internal")).await;
                assert!(c.recv_raw().await.is_err() || c.recv_raw().await.ok().flatten().is_none());
            }
        }

        // 2. Trusted cert without matching ACL rule receives <error type="auth"><forbidden/></error>.
        let mut unauth = PeerClient::connect_tls(
            addr,
            "router.internal",
            &unauth_tls,
            WireEncoding::Exi,
            ns.clone(),
            exi_cfg.clone(),
        )
        .await
        .unwrap();
        unauth
            .send_interests(
                InterestMode::Replace,
                &[Interest::default()
                    .with_kind("iq")
                    .with_to("example.com")
                    .with_payload(format!("{{{PING_NS}}}ping"))],
            )
            .await
            .unwrap();
        let err_frame = tokio::time::timeout(Duration::from_secs(2), unauth.recv_raw())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        {
            let strings = GlobalStrings::new(GlobalConfig::new()).unwrap();
            let g = exi_cfg.grammars.attach(&strings).unwrap();
            match decode_wire_message(&strings, &err_frame, &g, &ns).unwrap() {
                WireMessage::ControlError(err) => {
                    assert_eq!(err.error_type, "auth");
                    assert_eq!(err.condition, "forbidden");
                }
                _ => panic!("expected ACL forbidden control error"),
            }
        }

        // 3. Authorized peer registers ping and handles IQ from unauth client.
        let mut auth = PeerClient::connect_tls(
            addr,
            "router.internal",
            &auth_tls,
            WireEncoding::Exi,
            ns.clone(),
            exi_cfg.clone(),
        )
        .await
        .unwrap();
        auth.send_interests(
            InterestMode::Replace,
            &[Interest::default()
                .with_kind("iq")
                .with_type("get")
                .with_to("example.com")
                .with_payload(format!("{{{PING_NS}}}ping"))],
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;

        unauth
            .send_stanza_xml(
                br#"<iq type="get" id="m-1" to="example.com" from="guest.internal"><ping xmlns="urn:xmpp:ping"/></iq>"#,
            )
            .await
            .unwrap();
        let req_frame = tokio::time::timeout(Duration::from_secs(2), auth.recv_raw())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        {
            let strings = GlobalStrings::new(GlobalConfig::new()).unwrap();
            let g = exi_cfg.grammars.attach(&strings).unwrap();
            match decode_wire_message(&strings, &req_frame, &g, &ns).unwrap() {
                WireMessage::Stanza(stz) => assert_eq!(stz.id(), Some("m-1")),
                _ => panic!("expected ping stanza"),
            }
        }
        auth.send_stanza_xml(
            br#"<iq type="result" id="m-1" to="guest.internal" from="example.com"/>"#,
        )
        .await
        .unwrap();
        let reply_frame = tokio::time::timeout(Duration::from_secs(2), unauth.recv_raw())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        {
            let strings = GlobalStrings::new(GlobalConfig::new()).unwrap();
            let g = exi_cfg.grammars.attach(&strings).unwrap();
            match decode_wire_message(&strings, &reply_frame, &g, &ns).unwrap() {
                WireMessage::Stanza(stz) => {
                    assert_eq!(stz.stanza_type(), Some("result"));
                    assert_eq!(stz.id(), Some("m-1"));
                }
                _ => panic!("expected IQ result"),
            }
        }
    });

    let _ = shutdown.send(());
    handle.join().unwrap();
}

#[test]
fn two_node_wire_router_tree() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let root_cfg = ServerConfig::plain_tcp("example.com", "127.0.0.1:0".parse().unwrap());
    let (root_addr, root_shutdown, root_handle) = spawn_server(root_cfg);

    let mut leaf_cfg = ServerConfig::plain_tcp("example.com", "127.0.0.1:0".parse().unwrap());
    leaf_cfg.upstream_addr = Some(root_addr);
    let (leaf_addr, leaf_shutdown, leaf_handle) = spawn_server(leaf_cfg);

    rt.block_on(async move {
        let ns = ProtocolNamespaces::default();
        let exi_cfg = ExiCodecConfig::default();

        // Service attaches to leaf router; summary propagates to root over TCP.
        let mut svc = PeerClient::connect_tcp(leaf_addr, WireEncoding::Xml, ns.clone(), exi_cfg.clone())
            .await
            .unwrap();
        svc.send_interests(
            InterestMode::Replace,
            &[Interest::default()
                .with_kind("iq")
                .with_type("get")
                .with_to("example.com")
                .with_payload(format!("{{{PING_NS}}}ping"))],
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;

        // Client connects to root router; IQ routes root -> leaf -> svc and reply returns svc -> leaf -> root -> client.
        let mut client =
            PeerClient::connect_tcp(root_addr, WireEncoding::Xml, ns.clone(), exi_cfg.clone())
                .await
                .unwrap();
        client
            .send_stanza_xml(
                br#"<iq type="get" id="tree-1" to="example.com" from="alice@example.com"><ping xmlns="urn:xmpp:ping"/></iq>"#,
            )
            .await
            .unwrap();

        let req_frame = tokio::time::timeout(Duration::from_secs(2), svc.recv_raw())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        {
            let strings = GlobalStrings::new(GlobalConfig::new()).unwrap();
            let g = exi_cfg.grammars.attach(&strings).unwrap();
            match decode_wire_message(&strings, &req_frame, &g, &ns).unwrap() {
                WireMessage::Stanza(stz) => assert_eq!(stz.id(), Some("tree-1")),
                _ => panic!("expected routed ping stanza on leaf service"),
            }
        }

        svc.send_stanza_xml(
            br#"<iq type="result" id="tree-1" to="alice@example.com" from="example.com"/>"#,
        )
        .await
        .unwrap();

        let reply_frame = tokio::time::timeout(Duration::from_secs(2), client.recv_raw())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        {
            let strings = GlobalStrings::new(GlobalConfig::new()).unwrap();
            let g = exi_cfg.grammars.attach(&strings).unwrap();
            match decode_wire_message(&strings, &reply_frame, &g, &ns).unwrap() {
                WireMessage::Stanza(stz) => {
                    assert_eq!(stz.id(), Some("tree-1"));
                    assert_eq!(stz.stanza_type(), Some("result"));
                }
                _ => panic!("expected correlated IQ result on root client"),
            }
        }
    });

    let _ = leaf_shutdown.send(());
    let _ = root_shutdown.send(());
    leaf_handle.join().unwrap();
    root_handle.join().unwrap();
}
