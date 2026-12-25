// Copyright (C) 2026 Arc Riley
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Integration tests for C2S edge readiness (Apache `mod_xmpp` scenarios):
//! - Unix domain socket transport + `SO_PEERCRED` `unix:uid=` ACLs
//! - Mixed-encoding routing (XML C2S edge <-> EXI microservice)
//! - Same-connection hairpinning (`mode="peer"`)
//! - Multi-worker bare-JID broadcast fan-out
//! - Resource-wildcard fallback (`alice@example.com/*`) + `jabber:client` error preservation
//! - Collision-safe concurrent IQ correlation with identical `id`
//! - Incremental `<interests mode="add|remove" id="..."/>` & `<interests-ack id="..."/>`

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use accordance::{
    AclPolicy, AclRule, ExiCodecConfig, Interest, InterestAffinity, InterestMode, InterestRole,
    JABBER_CLIENT_NS, PeerClient, PeerMode, ProtocolNamespaces, RouterServer, ServerConfig,
    WireEncoding, WireMessage, decode_wire_message,
};
use exi::strings::{GlobalConfig, GlobalStrings};
use tokio::sync::oneshot;

const PING_NS: &str = "urn:xmpp:ping";

fn temp_socket_path(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "accordance-{label}-{}-{nanos}.sock",
        std::process::id()
    ))
}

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

async fn recv_frame_bytes(client: &mut PeerClient) -> Vec<u8> {
    tokio::time::timeout(Duration::from_secs(2), client.recv_raw())
        .await
        .expect("timed out waiting for frame")
        .expect("I/O error reading frame")
        .expect("unexpected EOF")
}

fn decode_as_summary(
    frame: &[u8],
    ns: &ProtocolNamespaces,
    exi_cfg: &ExiCodecConfig,
) -> (
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    let strings = GlobalStrings::new(GlobalConfig::new()).unwrap();
    let g = exi_cfg.grammars.attach(&strings).unwrap();
    match decode_wire_message(&strings, frame, &g, ns).unwrap() {
        WireMessage::Open { mode, encoding, .. } => (
            "open".to_owned(),
            mode.map(|m| m.to_string()),
            encoding.map(|e| e.to_string()),
            None,
            None,
        ),
        WireMessage::InterestsAck { id } => {
            ("interests-ack".to_owned(), Some(id), None, None, None)
        }
        WireMessage::ControlError(err) => (
            "control-error".to_owned(),
            Some(err.error_type),
            Some(err.condition),
            None,
            None,
        ),
        WireMessage::Stanza(stz) => (
            stz.kind().as_str().to_owned(),
            stz.id().map(str::to_owned),
            stz.stanza_type().map(str::to_owned),
            stz.to_raw().map(str::to_owned),
            Some(stz.namespace().to_owned()),
        ),
        WireMessage::Close => ("close".to_owned(), None, None, None, None),
        WireMessage::Interests { id, mode, .. } => (
            "interests".to_owned(),
            id,
            Some(mode.to_string()),
            None,
            None,
        ),
    }
}

#[cfg(unix)]
#[test]
fn unix_socket_peercred_acl_and_interests_ack() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let sock_path = temp_socket_path("peercred");
    let uid = {
        let tmp = std::env::temp_dir().join(format!("accordance-uid-probe-{}", std::process::id()));
        std::fs::write(&tmp, b"").unwrap();
        let meta = std::fs::metadata(&tmp).unwrap();
        let _ = std::fs::remove_file(&tmp);
        use std::os::unix::fs::MetadataExt;
        meta.uid()
    };

    let mut cfg = ServerConfig::plain_tcp("example.com", "127.0.0.1:0".parse().unwrap());
    cfg.unix_listen_path = Some(sock_path.clone());
    cfg.unix_socket_mode = Some(0o600);
    cfg.acl = AclPolicy::from_rules(vec![AclRule {
        san: format!("unix:uid={uid}"),
        to_patterns: vec!["*.example.com".to_owned()],
        payload_patterns: vec!["*".to_owned()],
        roles: vec![InterestRole::Handler],
    }]);
    let (_addr, shutdown, handle) = spawn_server(cfg);

    rt.block_on(async {
        let ns = ProtocolNamespaces::default();
        let exi_cfg = ExiCodecConfig::default();

        let mut edge =
            PeerClient::connect_unix(&sock_path, WireEncoding::Xml, ns.clone(), exi_cfg.clone())
                .await
                .unwrap();
        edge.open_with_options(
            "example.com",
            Some("mod-xmpp.internal"),
            Some(PeerMode::Peer),
            Some(WireEncoding::Xml),
        )
        .await
        .unwrap();
        let ack = recv_frame_bytes(&mut edge).await;
        let (kind, mode, enc, _, _) = decode_as_summary(&ack, &ns, &exi_cfg);
        assert_eq!(kind, "open");
        assert_eq!(mode.as_deref(), Some("peer"));
        assert_eq!(enc.as_deref(), Some("xml"));

        // Authorized add with id -> <interests-ack id="bind-1"/>.
        edge.send_interests_with_id(
            Some("bind-1"),
            InterestMode::Add,
            &[Interest::default().with_to("alice@example.com/web")],
        )
        .await
        .unwrap();
        let bind_ack = recv_frame_bytes(&mut edge).await;
        let (kind, id, _, _, _) = decode_as_summary(&bind_ack, &ns, &exi_cfg);
        assert_eq!(kind, "interests-ack");
        assert_eq!(id.as_deref(), Some("bind-1"));

        // Unauthorized domain with id -> <error xmlns="urn:xmpp:interest:0" id="bind-2" type="auth"><forbidden/></error>.
        edge.send_interests_with_id(
            Some("bind-2"),
            InterestMode::Add,
            &[Interest::default().with_to("other.org")],
        )
        .await
        .unwrap();
        let err_frame = recv_frame_bytes(&mut edge).await;
        let err_xml = String::from_utf8(err_frame.clone()).unwrap();
        assert!(
            err_xml.contains("xmlns=\"urn:xmpp:interest:0\""),
            "control error must be namespaced in interest NS; got: {err_xml}"
        );
        let (kind, etype, cond, _, _) = decode_as_summary(&err_frame, &ns, &exi_cfg);
        assert_eq!(kind, "control-error");
        assert_eq!(etype.as_deref(), Some("auth"));
        assert_eq!(cond.as_deref(), Some("forbidden"));

        edge.close().await.unwrap();
    });

    let _ = shutdown.send(());
    handle.join().unwrap();
    assert!(
        !sock_path.exists(),
        "socket file should be removed on shutdown"
    );
}

#[test]
fn mixed_xml_and_exi_peers_hairpin_and_wildcard_fallback() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let cfg = ServerConfig::plain_tcp("example.com", "127.0.0.1:0".parse().unwrap());
    let (addr, shutdown, handle) = spawn_server(cfg);

    rt.block_on(async {
        let ns = ProtocolNamespaces::default();
        let exi_cfg = ExiCodecConfig::default();

        // 1. EXI ping microservice.
        let mut ping_svc =
            PeerClient::connect_tcp(addr, WireEncoding::Exi, ns.clone(), exi_cfg.clone())
                .await
                .unwrap();
        ping_svc
            .open_with_options("example.com", Some("ping.internal"), Some(PeerMode::Peer), Some(WireEncoding::Exi))
            .await
            .unwrap();
        let open_exi = recv_frame_bytes(&mut ping_svc).await;
        assert_eq!(open_exi[0] & 0xC0, 0x80, "EXI peer must receive EXI open reply");

        ping_svc
            .send_interests_with_id(
                Some("ping-reg"),
                InterestMode::Replace,
                &[Interest::default()
                    .with_kind("iq")
                    .with_type("get")
                    .with_to("example.com")
                    .with_payload(format!("{{{PING_NS}}}ping"))],
            )
            .await
            .unwrap();
        let ping_ack = recv_frame_bytes(&mut ping_svc).await;
        assert_eq!(ping_ack[0] & 0xC0, 0x80);
        assert_eq!(decode_as_summary(&ping_ack, &ns, &exi_cfg).0, "interests-ack");

        // 2. XML mod_xmpp worker hosting Alice and Bob on a single multiplexed edge.
        let mut edge =
            PeerClient::connect_tcp(addr, WireEncoding::Xml, ns.clone(), exi_cfg.clone())
                .await
                .unwrap();
        edge.open_with_options("example.com", Some("mod-xmpp.internal"), Some(PeerMode::Peer), Some(WireEncoding::Xml))
            .await
            .unwrap();
        let open_xml = recv_frame_bytes(&mut edge).await;
        assert!(open_xml.starts_with(b"<open"), "XML peer must receive XML open reply");

        edge.send_interests_with_id(
            Some("edge-bind"),
            InterestMode::Add,
            &[
                Interest::default().with_to("alice@example.com/web"),
                Interest::default()
                    .with_kind("message")
                    .with_to("alice@example.com/*"),
                Interest::default().with_to("bob@example.com/desk"),
            ],
        )
        .await
        .unwrap();
        assert_eq!(
            decode_as_summary(&recv_frame_bytes(&mut edge).await, &ns, &exi_cfg).0,
            "interests-ack"
        );

        // XML edge -> EXI ping service -> XML edge reply (preserving jabber:client).
        edge.send_stanza_xml(
            br#"<iq xmlns="jabber:client" type="get" id="m-1" to="example.com" from="alice@example.com/web"><ping xmlns="urn:xmpp:ping"/></iq>"#,
        )
        .await
        .unwrap();
        let exi_req = recv_frame_bytes(&mut ping_svc).await;
        assert_eq!(exi_req[0] & 0xC0, 0x80, "EXI service must receive EXI frame");
        let (kind, id, _, _, stz_ns) = decode_as_summary(&exi_req, &ns, &exi_cfg);
        assert_eq!((kind.as_str(), id.as_deref()), ("iq", Some("m-1")));
        assert_eq!(stz_ns.as_deref(), Some(JABBER_CLIENT_NS));

        ping_svc
            .send_stanza_xml(
                br#"<iq xmlns="jabber:client" type="result" id="m-1" to="alice@example.com/web" from="example.com"/>"#,
            )
            .await
            .unwrap();
        let xml_reply = recv_frame_bytes(&mut edge).await;
        assert!(xml_reply.starts_with(b"<iq"), "XML edge must receive XML reply");
        let (kind, id, stype, to, stz_ns) = decode_as_summary(&xml_reply, &ns, &exi_cfg);
        assert_eq!(kind, "iq");
        assert_eq!(id.as_deref(), Some("m-1"));
        assert_eq!(stype.as_deref(), Some("result"));
        assert_eq!(to.as_deref(), Some("alice@example.com/web"));
        assert_eq!(stz_ns.as_deref(), Some(JABBER_CLIENT_NS));

        // Same-connection hairpinning: Alice -> Bob on the same multiplexed edge.
        edge.send_stanza_xml(
            br#"<message xmlns="jabber:client" type="chat" id="hp-1" to="bob@example.com/desk" from="alice@example.com/web"><body>hi bob</body></message>"#,
        )
        .await
        .unwrap();
        let hp = recv_frame_bytes(&mut edge).await;
        let (kind, id, _, to, _) = decode_as_summary(&hp, &ns, &exi_cfg);
        assert_eq!(kind, "message");
        assert_eq!(id.as_deref(), Some("hp-1"));
        assert_eq!(to.as_deref(), Some("bob@example.com/desk"));

        // Client-to-client <ping/> to Bob must NOT be hijacked by server ping service (to="example.com").
        edge.send_stanza_xml(
            br#"<iq xmlns="jabber:client" type="get" id="c2c-ping" to="bob@example.com/desk" from="alice@example.com/web"><ping xmlns="urn:xmpp:ping"/></iq>"#,
        )
        .await
        .unwrap();
        let c2c_req = recv_frame_bytes(&mut edge).await;
        let (kind, id, stype, to, stz_ns) = decode_as_summary(&c2c_req, &ns, &exi_cfg);
        assert_eq!(kind, "iq");
        assert_eq!(id.as_deref(), Some("c2c-ping"));
        assert_eq!(stype.as_deref(), Some("get"));
        assert_eq!(to.as_deref(), Some("bob@example.com/desk"));
        assert_eq!(stz_ns.as_deref(), Some(JABBER_CLIENT_NS));

        // Resource-wildcard fallback: message to disconnected full JID hits alice@example.com/*.
        edge.send_stanza_xml(
            br#"<message xmlns="jabber:client" type="chat" id="fb-1" to="alice@example.com/gone" from="bob@example.com/desk"><body>fallback</body></message>"#,
        )
        .await
        .unwrap();
        let fb = recv_frame_bytes(&mut edge).await;
        let (kind, id, _, to, _) = decode_as_summary(&fb, &ns, &exi_cfg);
        assert_eq!(kind, "message");
        assert_eq!(id.as_deref(), Some("fb-1"));
        assert_eq!(to.as_deref(), Some("alice@example.com/gone"));

        // <ping/> IQ to disconnected full JID must NOT match server ping (to="example.com")
        // or message-only wildcard; returns jabber:client service-unavailable.
        edge.send_stanza_xml(
            br#"<iq xmlns="jabber:client" type="get" id="fb-iq" to="alice@example.com/gone" from="bob@example.com/desk"><ping xmlns="urn:xmpp:ping"/></iq>"#,
        )
        .await
        .unwrap();
        let fb_err = recv_frame_bytes(&mut edge).await;
        let (kind, id, stype, to, stz_ns) = decode_as_summary(&fb_err, &ns, &exi_cfg);
        assert_eq!(kind, "iq");
        assert_eq!(id.as_deref(), Some("fb-iq"));
        assert_eq!(stype.as_deref(), Some("error"));
        assert_eq!(to.as_deref(), Some("bob@example.com/desk"));
        assert_eq!(stz_ns.as_deref(), Some(JABBER_CLIENT_NS));
        let err_xml = String::from_utf8(fb_err).unwrap();
        assert!(err_xml.contains("service-unavailable"));
    });

    let _ = shutdown.send(());
    handle.join().unwrap();
}

#[test]
fn multi_worker_broadcast_iq_collision_and_incremental_remove() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let cfg = ServerConfig::plain_tcp("example.com", "127.0.0.1:0".parse().unwrap());
    let (addr, shutdown, handle) = spawn_server(cfg);

    rt.block_on(async {
        let ns = ProtocolNamespaces::default();
        let exi_cfg = ExiCodecConfig::default();

        // Ping service responds with whichever reply we send.
        let mut svc =
            PeerClient::connect_tcp(addr, WireEncoding::Xml, ns.clone(), exi_cfg.clone())
                .await
                .unwrap();
        svc.open("example.com", Some("svc.internal")).await.unwrap();
        let _ = recv_frame_bytes(&mut svc).await;
        svc.send_interests_with_id(
            Some("s1"),
            InterestMode::Replace,
            &[Interest::default()
                .with_kind("iq")
                .with_type("get")
                .with_to("example.com")
                .with_payload(format!("{{{PING_NS}}}ping"))],
        )
        .await
        .unwrap();
        let _ = recv_frame_bytes(&mut svc).await;

        // Two simulated Apache httpd workers.
        let mut w1 =
            PeerClient::connect_tcp(addr, WireEncoding::Xml, ns.clone(), exi_cfg.clone())
                .await
                .unwrap();
        w1.open_with_options("example.com", Some("w1.internal"), Some(PeerMode::Peer), Some(WireEncoding::Xml))
            .await
            .unwrap();
        let _ = recv_frame_bytes(&mut w1).await;

        let mut w2 =
            PeerClient::connect_tcp(addr, WireEncoding::Xml, ns.clone(), exi_cfg.clone())
                .await
                .unwrap();
        w2.open_with_options("example.com", Some("w2.internal"), Some(PeerMode::Peer), Some(WireEncoding::Xml))
            .await
            .unwrap();
        let _ = recv_frame_bytes(&mut w2).await;

        let bare_bcast = Interest::default()
            .with_kind("message")
            .with_to("alice@example.com")
            .with_affinity(InterestAffinity::Broadcast);

        w1.send_interests_with_id(
            Some("w1-bind"),
            InterestMode::Add,
            &[
                Interest::default().with_to("alice@example.com/web"),
                bare_bcast.clone(),
            ],
        )
        .await
        .unwrap();
        let _ = recv_frame_bytes(&mut w1).await;

        w2.send_interests_with_id(
            Some("w2-bind"),
            InterestMode::Add,
            &[
                Interest::default().with_to("bob@example.com/phone"),
                bare_bcast.clone(),
            ],
        )
        .await
        .unwrap();
        let _ = recv_frame_bytes(&mut w2).await;

        // Bare-JID message to alice@example.com fans out to BOTH w1 and w2.
        w2.send_stanza_xml(
            br#"<message xmlns="jabber:client" type="chat" id="bc-1" to="alice@example.com" from="bob@example.com/phone"><body>hello all</body></message>"#,
        )
        .await
        .unwrap();
        assert_eq!(decode_as_summary(&recv_frame_bytes(&mut w1).await, &ns, &exi_cfg).1.as_deref(), Some("bc-1"));
        assert_eq!(decode_as_summary(&recv_frame_bytes(&mut w2).await, &ns, &exi_cfg).1.as_deref(), Some("bc-1"));

        // Concurrent identical IQ id="1" from Alice (w1) and Bob (w2) must NOT collide!
        w1.send_stanza_xml(
            br#"<iq xmlns="jabber:client" type="get" id="1" to="example.com" from="alice@example.com/web"><ping xmlns="urn:xmpp:ping"/></iq>"#,
        )
        .await
        .unwrap();
        w2.send_stanza_xml(
            br#"<iq xmlns="jabber:client" type="get" id="1" to="example.com" from="bob@example.com/phone"><ping xmlns="urn:xmpp:ping"/></iq>"#,
        )
        .await
        .unwrap();
        let _ = recv_frame_bytes(&mut svc).await;
        let _ = recv_frame_bytes(&mut svc).await;

        // Reply to Bob FIRST, then Alice — each must land on the right worker.
        svc.send_stanza_xml(
            br#"<iq xmlns="jabber:client" type="result" id="1" to="bob@example.com/phone" from="example.com"/>"#,
        )
        .await
        .unwrap();
        svc.send_stanza_xml(
            br#"<iq xmlns="jabber:client" type="result" id="1" to="alice@example.com/web" from="example.com"/>"#,
        )
        .await
        .unwrap();

        let r_w2 = decode_as_summary(&recv_frame_bytes(&mut w2).await, &ns, &exi_cfg);
        assert_eq!(r_w2.1.as_deref(), Some("1"));
        assert_eq!(r_w2.3.as_deref(), Some("bob@example.com/phone"));

        let r_w1 = decode_as_summary(&recv_frame_bytes(&mut w1).await, &ns, &exi_cfg);
        assert_eq!(r_w1.1.as_deref(), Some("1"));
        assert_eq!(r_w1.3.as_deref(), Some("alice@example.com/web"));

        // Incremental remove on w1 removes only Alice's web resource, leaving bare broadcast on w2.
        w1.send_interests_with_id(
            Some("w1-unbind"),
            InterestMode::Remove,
            &[Interest::default().with_to("alice@example.com/web")],
        )
        .await
        .unwrap();
        assert_eq!(
            decode_as_summary(&recv_frame_bytes(&mut w1).await, &ns, &exi_cfg).0,
            "interests-ack"
        );

        w2.send_stanza_xml(
            br#"<iq xmlns="jabber:client" type="get" id="gone-1" to="alice@example.com/web" from="bob@example.com/phone"><query xmlns="urn:xmpp:other"/></iq>"#,
        )
        .await
        .unwrap();
        let err = decode_as_summary(&recv_frame_bytes(&mut w2).await, &ns, &exi_cfg);
        assert_eq!(err.1.as_deref(), Some("gone-1"));
        assert_eq!(err.2.as_deref(), Some("error"));
    });

    let _ = shutdown.send(());
    handle.join().unwrap();
}

#[test]
fn omitted_to_presence_and_duplicate_add_dedup() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let cfg = ServerConfig::plain_tcp("example.com", "127.0.0.1:0".parse().unwrap());
    let (addr, shutdown, handle) = spawn_server(cfg);

    rt.block_on(async {
        let ns = ProtocolNamespaces::default();
        let exi_cfg = ExiCodecConfig::default();

        let mut presence_svc =
            PeerClient::connect_tcp(addr, WireEncoding::Xml, ns.clone(), exi_cfg.clone())
                .await
                .unwrap();
        presence_svc
            .open_with_options(
                "example.com",
                Some("presence.internal"),
                Some(PeerMode::Peer),
                Some(WireEncoding::Xml),
            )
            .await
            .unwrap();
        let _ = recv_frame_bytes(&mut presence_svc).await;
        presence_svc
            .send_interests_with_id(
                Some("p-reg"),
                InterestMode::Replace,
                &[Interest::default().with_kind("presence").with_to("")],
            )
            .await
            .unwrap();
        assert_eq!(
            decode_as_summary(&recv_frame_bytes(&mut presence_svc).await, &ns, &exi_cfg).0,
            "interests-ack"
        );

        let mut edge =
            PeerClient::connect_tcp(addr, WireEncoding::Xml, ns.clone(), exi_cfg.clone())
                .await
                .unwrap();
        edge.open_with_options(
            "example.com",
            Some("edge.internal"),
            Some(PeerMode::Peer),
            Some(WireEncoding::Xml),
        )
        .await
        .unwrap();
        let _ = recv_frame_bytes(&mut edge).await;

        let bare_bcast = Interest::default()
            .with_kind("message")
            .with_to("alice@example.com")
            .with_affinity(InterestAffinity::Broadcast);
        // Send identical broadcast add twice — router must deduplicate.
        edge.send_interests_with_id(
            Some("b1"),
            InterestMode::Add,
            &[
                Interest::default().with_to("bob@example.com/desk"),
                bare_bcast.clone(),
            ],
        )
        .await
        .unwrap();
        let _ = recv_frame_bytes(&mut edge).await;
        edge.send_interests_with_id(Some("b2"), InterestMode::Add, &[bare_bcast])
            .await
            .unwrap();
        let _ = recv_frame_bytes(&mut edge).await;

        // Omitted-to broadcast <presence/> routes to presence_svc (to="").
        edge.send_stanza_xml(
            br#"<presence xmlns="jabber:client" id="pr-1" from="alice@example.com/web"><show>chat</show></presence>"#,
        )
        .await
        .unwrap();
        let pr = decode_as_summary(&recv_frame_bytes(&mut presence_svc).await, &ns, &exi_cfg);
        assert_eq!(pr.0, "presence");
        assert_eq!(pr.1.as_deref(), Some("pr-1"));
        assert_eq!(pr.3, None);

        // Directed <presence/> routes to Bob, NOT presence_svc.
        edge.send_stanza_xml(
            br#"<presence xmlns="jabber:client" id="pr-2" to="bob@example.com/desk" from="alice@example.com/web"/>"#,
        )
        .await
        .unwrap();
        let dir = decode_as_summary(&recv_frame_bytes(&mut edge).await, &ns, &exi_cfg);
        assert_eq!(dir.0, "presence");
        assert_eq!(dir.1.as_deref(), Some("pr-2"));
        assert_eq!(dir.3.as_deref(), Some("bob@example.com/desk"));

        // Bare-JID broadcast message arrives EXACTLY ONCE on edge (no duplicate delivery).
        edge.send_stanza_xml(
            br#"<message xmlns="jabber:client" type="chat" id="dd-1" to="alice@example.com" from="bob@example.com/desk"><body>once</body></message>"#,
        )
        .await
        .unwrap();
        let m1 = decode_as_summary(&recv_frame_bytes(&mut edge).await, &ns, &exi_cfg);
        assert_eq!(m1.1.as_deref(), Some("dd-1"));
        let dup = tokio::time::timeout(Duration::from_millis(80), edge.recv_raw()).await;
        assert!(dup.is_err(), "duplicate add must not cause duplicate broadcast delivery");
    });

    let _ = shutdown.send(());
    handle.join().unwrap();
}

#[cfg(unix)]
#[test]
fn unix_only_mode_does_not_bind_tcp() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let sock_path = temp_socket_path("unix-only");
    let (local_tx, local_rx) = oneshot::channel();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let cfg = ServerConfig::unix_only("example.com", &sock_path, Some(0o600));

    let handle = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        local.block_on(&runtime, async move {
            let server = RouterServer::bind(cfg).await.unwrap();
            let _ = local_tx.send(server.local_addr());
            let _ = server.run(shutdown_rx).await;
        });
    });

    assert_eq!(local_rx.blocking_recv().unwrap(), None);

    rt.block_on(async {
        let ns = ProtocolNamespaces::default();
        let exi_cfg = ExiCodecConfig::default();
        let mut client =
            PeerClient::connect_unix(&sock_path, WireEncoding::Xml, ns.clone(), exi_cfg.clone())
                .await
                .unwrap();
        client
            .open_with_options(
                "example.com",
                Some("mod-xmpp.internal"),
                Some(PeerMode::Peer),
                Some(WireEncoding::Xml),
            )
            .await
            .unwrap();
        let ack = recv_frame_bytes(&mut client).await;
        assert_eq!(decode_as_summary(&ack, &ns, &exi_cfg).0, "open");
        client.close().await.unwrap();
    });

    let _ = shutdown_tx.send(());
    handle.join().unwrap();
    assert!(!sock_path.exists());
}

#[test]
fn zero_length_keepalive_ignored_and_periodic_emitted() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let mut cfg = ServerConfig::plain_tcp("example.com", "127.0.0.1:0".parse().unwrap());
    cfg.keepalive_interval = Some(Duration::from_millis(60));
    let (addr, shutdown, handle) = spawn_server(cfg);

    rt.block_on(async {
        let ns = ProtocolNamespaces::default();
        let exi_cfg = ExiCodecConfig::default();

        let mut client =
            PeerClient::connect_tcp(addr, WireEncoding::Xml, ns.clone(), exi_cfg.clone())
                .await
                .unwrap();
        client
            .open_with_options(
                "example.com",
                Some("keepalive.internal"),
                Some(PeerMode::Peer),
                Some(WireEncoding::Xml),
            )
            .await
            .unwrap();
        let open_ack = recv_frame_bytes(&mut client).await;
        assert_eq!(decode_as_summary(&open_ack, &ns, &exi_cfg).0, "open");

        // Inbound zero-length keepalive must be silently ignored (no <bad-request/>).
        client.send_keepalive().await.unwrap();
        client
            .send_interests_with_id(
                Some("ka-1"),
                InterestMode::Add,
                &[Interest::default().with_to("alice@example.com/ka")],
            )
            .await
            .unwrap();

        let mut saw_ack = false;
        while !saw_ack {
            let frame = recv_frame_bytes(&mut client).await;
            if frame.is_empty() {
                continue;
            }
            let (kind, id, _, _, _) = decode_as_summary(&frame, &ns, &exi_cfg);
            assert_eq!(kind, "interests-ack");
            assert_eq!(id.as_deref(), Some("ka-1"));
            saw_ack = true;
        }

        // Wait idle longer than keepalive_interval; server must emit a zero-length frame.
        let hb = tokio::time::timeout(Duration::from_millis(500), client.recv_raw())
            .await
            .expect("timed out waiting for server keepalive")
            .expect("I/O error reading keepalive")
            .expect("unexpected EOF");
        assert!(hb.is_empty(), "expected zero-length keepalive frame");

        client.close().await.unwrap();
    });

    let _ = shutdown.send(());
    handle.join().unwrap();
}

#[test]
fn slow_consumer_disconnected_when_outbound_queue_full() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let mut cfg = ServerConfig::plain_tcp("example.com", "127.0.0.1:0".parse().unwrap());
    cfg.outbound_queue_capacity = 2;
    let (addr, shutdown, handle) = spawn_server(cfg);

    rt.block_on(async {
        let ns = ProtocolNamespaces::default();
        let exi_cfg = ExiCodecConfig::default();

        // Connect slow peer and register handler for slow@example.com/res, then STOP reading.
        let mut slow =
            PeerClient::connect_tcp(addr, WireEncoding::Xml, ns.clone(), exi_cfg.clone())
                .await
                .unwrap();
        slow.open_with_options(
            "example.com",
            Some("slow.internal"),
            Some(PeerMode::Peer),
            Some(WireEncoding::Xml),
        )
        .await
        .unwrap();
        let _ = recv_frame_bytes(&mut slow).await;
        slow.send_interests_with_id(
            Some("slow-1"),
            InterestMode::Add,
            &[Interest::default().with_to("slow@example.com/res")],
        )
        .await
        .unwrap();
        assert_eq!(
            decode_as_summary(&recv_frame_bytes(&mut slow).await, &ns, &exi_cfg).0,
            "interests-ack"
        );

        let mut sender =
            PeerClient::connect_tcp(addr, WireEncoding::Xml, ns.clone(), exi_cfg.clone())
                .await
                .unwrap();
        sender
            .open_with_options(
                "example.com",
                Some("sender.internal"),
                Some(PeerMode::Peer),
                Some(WireEncoding::Xml),
            )
            .await
            .unwrap();
        let _ = recv_frame_bytes(&mut sender).await;

        // Send large messages (256 KiB each) to deterministically fill loopback TCP
        // send/recv buffers and overflow the 2-frame bounded outbound queue.
        let pad = "x".repeat(256 * 1024);
        let msg_xml = format!(
            r#"<message xmlns="jabber:client" type="chat" to="slow@example.com/res" from="sender@example.com/a"><body>{pad}</body></message>"#
        );
        for _ in 0..80 {
            sender.send_stanza_xml(msg_xml.as_bytes()).await.unwrap();
        }

        // Poll with an IQ until slow peer is evicted and its interest is withdrawn.
        let mut evicted = false;
        for i in 0..20 {
            let iq_id = format!("after-evict-{i}");
            let iq_xml = format!(
                r#"<iq xmlns="jabber:client" type="get" id="{iq_id}" to="slow@example.com/res" from="sender@example.com/a"><ping xmlns="urn:xmpp:ping"/></iq>"#
            );
            sender.send_stanza_xml(iq_xml.as_bytes()).await.unwrap();
            if let Ok(Ok(Some(frame))) =
                tokio::time::timeout(Duration::from_millis(100), sender.recv_raw()).await
            {
                let (kind, id, stype, _, _) = decode_as_summary(&frame, &ns, &exi_cfg);
                assert_eq!(kind, "iq");
                assert_eq!(id.as_deref(), Some(iq_id.as_str()));
                assert_eq!(stype.as_deref(), Some("error"));
                let err_xml = String::from_utf8(frame).unwrap();
                assert!(err_xml.contains("service-unavailable"));
                evicted = true;
                break;
            }
        }
        assert!(
            evicted,
            "slow consumer should have been evicted when outbound queue filled"
        );
    });

    let _ = shutdown.send(());
    handle.join().unwrap();
}
