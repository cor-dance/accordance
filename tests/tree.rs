// Copyright (C) 2026 Arc Riley
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Behavioral integration tests for the self-developing interest tree,
//! ported from `../cordance/tests/test_router_and_services.py`.

use std::cell::RefCell;
use std::collections::HashSet;
use std::rc::Rc;
use std::time::Duration;

use accordance::{
    DISCO_INFO_NS, DiscoIdentity, HandlerError, Interest, InterestAffinity, InterestRole, JID,
    Router, STANZA_ERROR_NS, Stanza, async_handler, noop_handler, summarize_interests,
    sync_handler,
};
use exi::strings::{GlobalConfig, GlobalStrings};

const PING_NS: &str = "urn:xmpp:ping";
const VERSION_NS: &str = "jabber:iq:version";
const COMMANDS_NS: &str = "http://jabber.org/protocol/commands";

fn attach_ping(router: &Router<'_>, jid: &str) -> accordance::OwnerId {
    let owner = router.next_owner_id();
    let strings = router.strings();
    let interest = Interest::default()
        .with_kind("iq")
        .with_type("get")
        .with_to(jid)
        .with_payload(format!("{{{PING_NS}}}ping"))
        .with_feature(PING_NS);
    router
        .register_interest(
            owner,
            interest,
            sync_handler(move |stanza| {
                Ok(Some(
                    stanza
                        .make_iq_result(strings)
                        .map_err(|e| HandlerError::Internal(e.to_string()))?,
                ))
            }),
        )
        .unwrap();
    owner
}

fn attach_version(router: &Router<'_>, jid: &str, name: &'static str, version: &'static str) {
    let owner = router.next_owner_id();
    let strings = router.strings();
    let interest = Interest::default()
        .with_kind("iq")
        .with_type("get")
        .with_to(jid)
        .with_payload(format!("{{{VERSION_NS}}}query"))
        .with_feature(VERSION_NS);
    router
        .register_interest(
            owner,
            interest,
            sync_handler(move |stanza| {
                let mut reply = stanza
                    .make_iq_result(strings)
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                let root = reply.root();
                let doc = reply.document_mut();
                let query = doc
                    .new_element((VERSION_NS, "query"))
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                doc.append_child(root, query)
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                doc.new_child(query, (VERSION_NS, "name"), Some(name))
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                doc.new_child(query, (VERSION_NS, "version"), Some(version))
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                Ok(Some(reply))
            }),
        )
        .unwrap();
}

fn attach_disco(router: &Router<'_>, jid: &str, name: &str) {
    let owner = router.next_owner_id();
    let strings = router.strings();
    let r = router.clone();
    let interest = Interest::default()
        .with_kind("iq")
        .with_type("get")
        .with_to("*")
        .with_payload(format!("{{{DISCO_INFO_NS}}}query"))
        .with_feature(DISCO_INFO_NS)
        .with_identity(DiscoIdentity::new("server", "im", Some(name)));
    let _ = jid;
    router
        .register_interest(
            owner,
            interest,
            sync_handler(move |stanza| {
                let target = stanza
                    .to()
                    .unwrap_or_else(|| JID::parse("example.com").unwrap());
                let (identities, features) = r.disco_info(&target);
                let mut reply = stanza
                    .make_iq_result(strings)
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                let root = reply.root();
                let doc = reply.document_mut();
                let query = doc
                    .new_element((DISCO_INFO_NS, "query"))
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                doc.append_child(root, query)
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                for ident in identities {
                    let el = doc
                        .new_element((DISCO_INFO_NS, "identity"))
                        .map_err(|e| HandlerError::Internal(e.to_string()))?;
                    doc.set_attribute(el, "category", &ident.category)
                        .map_err(|e| HandlerError::Internal(e.to_string()))?;
                    doc.set_attribute(el, "type", &ident.identity_type)
                        .map_err(|e| HandlerError::Internal(e.to_string()))?;
                    if let Some(n) = ident.name {
                        doc.set_attribute(el, "name", &n)
                            .map_err(|e| HandlerError::Internal(e.to_string()))?;
                    }
                    doc.append_child(query, el)
                        .map_err(|e| HandlerError::Internal(e.to_string()))?;
                }
                for feat in features {
                    let el = doc
                        .new_element((DISCO_INFO_NS, "feature"))
                        .map_err(|e| HandlerError::Internal(e.to_string()))?;
                    doc.set_attribute(el, "var", &feat)
                        .map_err(|e| HandlerError::Internal(e.to_string()))?;
                    doc.append_child(query, el)
                        .map_err(|e| HandlerError::Internal(e.to_string()))?;
                }
                Ok(Some(reply))
            }),
        )
        .unwrap();
}

#[tokio::test]
async fn ping_version_disco_and_service_unavailable() {
    let strings = GlobalStrings::new(GlobalConfig::new()).unwrap();
    let router = Router::new(&strings, "example.com");
    attach_disco(&router, "example.com", "accordance-test");
    attach_ping(&router, "example.com");
    attach_version(&router, "example.com", "accordance", "0.1.0");

    let ping_reply = router
        .request(
            Stanza::iq_get(
                &strings,
                Some("example.com"),
                Some("alice@example.com"),
                Some("p1"),
                Some((PING_NS, "ping")),
            )
            .unwrap(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(ping_reply.stanza_type(), Some("result"));
    assert_eq!(ping_reply.to().unwrap().full(), "alice@example.com");
    assert_eq!(ping_reply.from().unwrap().full(), "example.com");

    let ver_reply = router
        .request(
            Stanza::iq_get(
                &strings,
                Some("example.com"),
                Some("alice@example.com"),
                Some("v1"),
                Some((VERSION_NS, "query")),
            )
            .unwrap(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(ver_reply.stanza_type(), Some("result"));
    let ver_name = ver_reply
        .xpath("string(//v:name)", &[("v", VERSION_NS)])
        .unwrap();
    assert_eq!(
        ver_name
            .first()
            .unwrap()
            .as_atomic()
            .unwrap()
            .to_xpath_string(),
        "accordance"
    );

    let disco_reply = router
        .request(
            Stanza::iq_get(
                &strings,
                Some("example.com"),
                Some("alice@example.com"),
                Some("d1"),
                Some((DISCO_INFO_NS, "query")),
            )
            .unwrap(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    let feats: HashSet<String> = disco_reply
        .xpath("//d:feature/@var ! string(.)", &[("d", DISCO_INFO_NS)])
        .unwrap()
        .iter()
        .filter_map(|i| i.as_atomic().map(|a| a.to_xpath_string()))
        .collect();
    assert!(feats.contains(PING_NS));
    assert!(feats.contains(VERSION_NS));
    assert!(feats.contains(DISCO_INFO_NS));

    let missing = router
        .request(
            Stanza::iq_get(
                &strings,
                Some("example.com"),
                Some("alice@example.com"),
                Some("u1"),
                Some(("urn:xmpp:unknown", "q")),
            )
            .unwrap(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(missing.stanza_type(), Some("error"));
    assert!(
        !missing
            .xpath("//e:service-unavailable", &[("e", STANZA_ERROR_NS)])
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn filter_tap_error_isolation_and_affinity_modes() {
    let strings = GlobalStrings::new(GlobalConfig::new()).unwrap();
    let router = Router::new(&strings, "example.com");

    let tapped = Rc::new(RefCell::new(Vec::<String>::new()));
    let handled_by = Rc::new(RefCell::new(Vec::<String>::new()));
    let rr_hits = Rc::new(RefCell::new(Vec::<String>::new()));
    let bcast_hits = Rc::new(RefCell::new(Vec::<String>::new()));

    // Filter tags every message.
    router
        .register_interest(
            router.next_owner_id(),
            Interest::default()
                .with_kind("message")
                .with_to("*")
                .with_role(InterestRole::Filter)
                .with_priority(10),
            sync_handler(|mut stanza| {
                stanza
                    .set_attr("filtered", Some("1"))
                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                Ok(Some(stanza))
            }),
        )
        .unwrap();

    // Failing tap must NOT block delivery or other taps.
    router
        .register_interest(
            router.next_owner_id(),
            Interest::default()
                .with_kind("message")
                .with_to("*")
                .with_role(InterestRole::Tap),
            sync_handler(|_| Err(HandlerError::Internal("tap boom".to_owned()))),
        )
        .unwrap();

    // Recording tap verifies filter mutation is visible.
    let tapped_c = Rc::clone(&tapped);
    router
        .register_interest(
            router.next_owner_id(),
            Interest::default()
                .with_kind("message")
                .with_to("*")
                .with_role(InterestRole::Tap),
            sync_handler(move |stanza| {
                assert_eq!(stanza.attr("filtered"), Some("1"));
                tapped_c
                    .borrow_mut()
                    .push(stanza.to_raw().unwrap_or_default().to_owned());
                Ok(None)
            }),
        )
        .unwrap();

    // Two bare_jid affinity workers on example.com.
    for worker in ["w1", "w2"] {
        let hb = Rc::clone(&handled_by);
        router
            .register_interest(
                router.next_owner_id(),
                Interest::default()
                    .with_kind("message")
                    .with_to("example.com")
                    .with_affinity(InterestAffinity::BareJid),
                sync_handler(move |_| {
                    hb.borrow_mut().push(worker.to_owned());
                    Ok(None)
                }),
            )
            .unwrap();
    }

    for i in 0..4 {
        let msg = Stanza::message(
            &strings,
            Some("example.com"),
            Some("bob@example.com"),
            "chat",
            Some(&format!("m{i}")),
            Some("hi"),
        )
        .unwrap();
        router.dispatch(msg).await.unwrap();
    }
    assert_eq!(tapped.borrow().len(), 4);
    let unique: HashSet<_> = handled_by.borrow().iter().cloned().collect();
    assert_eq!(unique.len(), 1, "bare_jid affinity must pin to one worker");

    // Round-robin (`any`) workers on rr.example.com.
    for worker in ["r1", "r2"] {
        let rh = Rc::clone(&rr_hits);
        router
            .register_interest(
                router.next_owner_id(),
                Interest::default()
                    .with_kind("message")
                    .with_to("rr.example.com")
                    .with_affinity(InterestAffinity::Any),
                sync_handler(move |_| {
                    rh.borrow_mut().push(worker.to_owned());
                    Ok(None)
                }),
            )
            .unwrap();
    }
    for i in 0..4 {
        let msg = Stanza::message(
            &strings,
            Some("rr.example.com"),
            Some("bob@example.com"),
            "chat",
            Some(&format!("rr{i}")),
            Some("hi"),
        )
        .unwrap();
        router.dispatch(msg).await.unwrap();
    }
    assert_eq!(*rr_hits.borrow(), vec!["r1", "r2", "r1", "r2"]);

    // Broadcast workers on bcast.example.com.
    for worker in ["b1", "b2"] {
        let bh = Rc::clone(&bcast_hits);
        router
            .register_interest(
                router.next_owner_id(),
                Interest::default()
                    .with_kind("message")
                    .with_to("bcast.example.com")
                    .with_affinity(InterestAffinity::Broadcast),
                sync_handler(move |_| {
                    bh.borrow_mut().push(worker.to_owned());
                    Ok(None)
                }),
            )
            .unwrap();
    }
    let msg = Stanza::message(
        &strings,
        Some("bcast.example.com"),
        Some("bob@example.com"),
        "chat",
        Some("bc1"),
        Some("hi"),
    )
    .unwrap();
    router.dispatch(msg).await.unwrap();
    assert_eq!(*bcast_hits.borrow(), vec!["b1", "b2"]);

    // Filter returning None drops the stanza before handler/taps run.
    let before = tapped.borrow().len();
    router
        .register_interest(
            router.next_owner_id(),
            Interest::default()
                .with_kind("message")
                .with_to("drop.example.com")
                .with_role(InterestRole::Filter)
                .with_priority(100),
            noop_handler(),
        )
        .unwrap();
    let dropped = Stanza::message(
        &strings,
        Some("drop.example.com"),
        Some("bob@example.com"),
        "chat",
        Some("drop1"),
        Some("blocked"),
    )
    .unwrap();
    assert!(router.dispatch(dropped).await.unwrap().is_none());
    assert_eq!(tapped.borrow().len(), before);
}

#[tokio::test]
async fn xpath_guarded_routing() {
    let strings = GlobalStrings::new(GlobalConfig::new()).unwrap();
    let router = Router::new(&strings, "example.com");

    let strings_ref = &strings;
    router
        .register_interest(
            router.next_owner_id(),
            Interest::default()
                .with_kind("iq")
                .with_type("set")
                .with_to("example.com")
                .with_payload(format!("{{{COMMANDS_NS}}}command"))
                .with_xpath("/iq/c:command[@node='restart']")
                .with_namespace("c", COMMANDS_NS),
            async_handler(move |stanza| async move {
                Ok(Some(
                    stanza
                        .make_iq_result(strings_ref)
                        .map_err(|e| HandlerError::Internal(e.to_string()))?,
                ))
            }),
        )
        .unwrap();

    let restart = Stanza::from_xml(
        &strings,
        br#"<iq type="set" to="example.com" from="admin@example.com" id="c1"><command xmlns="http://jabber.org/protocol/commands" node="restart"/></iq>"#,
    )
    .unwrap();
    let status = Stanza::from_xml(
        &strings,
        br#"<iq type="set" to="example.com" from="admin@example.com" id="c2"><command xmlns="http://jabber.org/protocol/commands" node="status"/></iq>"#,
    )
    .unwrap();

    let r1 = router
        .request(restart, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(r1.stanza_type(), Some("result"));

    let r2 = router
        .request(status, Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(r2.stanza_type(), Some("error"));
    assert_eq!(r2.error().unwrap().condition, "service-unavailable");
}

#[tokio::test]
async fn upstream_summarization_and_zero_churn_on_shard_scaling() {
    let strings = GlobalStrings::new(GlobalConfig::new()).unwrap();
    let parent = Router::new(&strings, "example.com");
    let leaf = Router::new(&strings, "example.com");
    leaf.connect_upstream(&parent).unwrap();

    let shard_interest = Interest::default()
        .with_kind("message")
        .with_to("example.com")
        .with_affinity(InterestAffinity::BareJid)
        .with_feature("urn:xmpp:mam:2");

    let w1 = leaf.next_owner_id();
    let w2 = leaf.next_owner_id();
    let w3 = leaf.next_owner_id();

    leaf.register_interest(w1, shard_interest.clone(), noop_handler())
        .unwrap();
    assert_eq!(leaf.interest_count(), 1);
    assert_eq!(parent.interest_count(), 1);
    assert_eq!(leaf.upstream_sync_count(), 1);
    assert_eq!(parent.summary()[0].affinity, InterestAffinity::Any);

    // Scaling up from 1 -> 3 workers causes ZERO upstream sync churn.
    leaf.register_interest(w2, shard_interest.clone(), noop_handler())
        .unwrap();
    leaf.register_interest(w3, shard_interest, noop_handler())
        .unwrap();
    assert_eq!(leaf.interest_count(), 3);
    assert_eq!(parent.interest_count(), 1);
    assert_eq!(leaf.upstream_sync_count(), 1);

    // Scaling down 3 -> 1 causes ZERO upstream sync churn.
    leaf.unregister_owner(w1);
    leaf.unregister_owner(w2);
    assert_eq!(leaf.interest_count(), 1);
    assert_eq!(parent.interest_count(), 1);
    assert_eq!(leaf.upstream_sync_count(), 1);

    // Removing the last shard withdraws upstream (sync count increments to 2).
    leaf.unregister_owner(w3);
    assert_eq!(leaf.interest_count(), 0);
    assert_eq!(parent.interest_count(), 0);
    assert_eq!(leaf.upstream_sync_count(), 2);

    // Direct helper check: deterministic order + union of features.
    let s = summarize_interests([
        &Interest::default()
            .with_kind("iq")
            .with_to("example.com")
            .with_payload("{urn:a}q")
            .with_priority(1)
            .with_feature("urn:a"),
        &Interest::default()
            .with_kind("iq")
            .with_to("example.com")
            .with_payload("{urn:a}q")
            .with_priority(4)
            .with_feature("urn:a")
            .with_feature("urn:b"),
    ]);
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].priority, 4);
    assert_eq!(s[0].features, vec!["urn:a", "urn:b"]);
}

#[tokio::test]
async fn sibling_routing_and_default_up_without_loops() {
    let strings = GlobalStrings::new(GlobalConfig::new()).unwrap();
    let root = Router::new(&strings, "example.com");
    attach_disco(&root, "example.com", "root-disco");

    let leaf_a = Router::new(&strings, "example.com");
    attach_ping(&leaf_a, "example.com");
    leaf_a.connect_upstream(&root).unwrap();

    let leaf_b = Router::new(&strings, "example.com");
    attach_version(&leaf_b, "example.com", "accordance", "0.1.0");
    leaf_b.connect_upstream(&root).unwrap();

    // Request entering leaf_a climbs to root and routes down to leaf_b.
    let ver_reply = leaf_a
        .request(
            Stanza::iq_get(
                &strings,
                Some("example.com"),
                Some("alice@example.com"),
                Some("sv1"),
                Some((VERSION_NS, "query")),
            )
            .unwrap(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(ver_reply.stanza_type(), Some("result"));
    assert_eq!(
        ver_reply
            .xpath("string(//v:name)", &[("v", VERSION_NS)])
            .unwrap()
            .first()
            .unwrap()
            .as_atomic()
            .unwrap()
            .to_xpath_string(),
        "accordance"
    );

    // Disco query from leaf_a hits root's disco and aggregates all three nodes.
    let disco_reply = leaf_a
        .request(
            Stanza::iq_get(
                &strings,
                Some("example.com"),
                Some("alice@example.com"),
                Some("sd1"),
                Some((DISCO_INFO_NS, "query")),
            )
            .unwrap(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    let feats: HashSet<String> = disco_reply
        .xpath("//d:feature/@var ! string(.)", &[("d", DISCO_INFO_NS)])
        .unwrap()
        .iter()
        .filter_map(|i| i.as_atomic().map(|a| a.to_xpath_string()))
        .collect();
    assert!(feats.contains(PING_NS));
    assert!(feats.contains(VERSION_NS));
    assert!(feats.contains(DISCO_INFO_NS));

    // Unknown IQ climbs to root and returns service-unavailable without looping.
    let missing = leaf_a
        .request(
            Stanza::iq_get(
                &strings,
                Some("example.com"),
                Some("alice@example.com"),
                Some("sm1"),
                Some(("urn:xmpp:unknown", "q")),
            )
            .unwrap(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(missing.stanza_type(), Some("error"));
    assert_eq!(missing.error().unwrap().condition, "service-unavailable");
}

#[tokio::test]
async fn three_level_tree_propagation_and_disconnect() {
    let strings = GlobalStrings::new(GlobalConfig::new()).unwrap();
    let root = Router::new(&strings, "example.com");
    let child = Router::new(&strings, "example.com");
    let grandchild = Router::new(&strings, "example.com");

    child.connect_upstream(&root).unwrap();
    grandchild.connect_upstream(&child).unwrap();

    let ping_owner = attach_ping(&grandchild, "example.com");
    assert_eq!(child.interest_count(), 1);
    assert_eq!(root.interest_count(), 1);

    let reply = root
        .request(
            Stanza::iq_get(
                &strings,
                Some("example.com"),
                Some("alice@example.com"),
                Some("t1"),
                Some((PING_NS, "ping")),
            )
            .unwrap(),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(reply.stanza_type(), Some("result"));

    // Detaching on grandchild withdraws all the way to root.
    grandchild.unregister_owner(ping_owner);
    assert_eq!(child.interest_count(), 0);
    assert_eq!(root.interest_count(), 0);

    // Re-attaching propagates back up; disconnecting grandchild withdraws cleanly.
    attach_ping(&grandchild, "example.com");
    assert_eq!(root.interest_count(), 1);

    grandchild.disconnect_upstream();
    assert!(grandchild.is_root());
    assert_eq!(child.child_count(), 0);
    assert_eq!(child.interest_count(), 0);
    assert_eq!(root.interest_count(), 0);
}

#[tokio::test]
async fn multi_router_broadcast_preserves_affinity_across_leaves() {
    let strings = GlobalStrings::new(GlobalConfig::new()).unwrap();
    let root = Router::new(&strings, "example.com");
    let leaf_a = Router::new(&strings, "example.com");
    let leaf_b = Router::new(&strings, "example.com");
    leaf_a.connect_upstream(&root).unwrap();
    leaf_b.connect_upstream(&root).unwrap();

    let hits = Rc::new(RefCell::new(Vec::<&'static str>::new()));

    // Register a non-broadcast `any` interest FIRST on leaf_a so mixed ordering
    // cannot downgrade broadcast propagation or selection.
    let hits_a_any = Rc::clone(&hits);
    leaf_a
        .register_interest(
            leaf_a.next_owner_id(),
            Interest::default()
                .with_kind("message")
                .with_to("alice@example.com")
                .with_affinity(InterestAffinity::Any),
            sync_handler(move |_| {
                hits_a_any.borrow_mut().push("leaf_a_any");
                Ok(None)
            }),
        )
        .unwrap();

    let hits_a_bc = Rc::clone(&hits);
    leaf_a
        .register_interest(
            leaf_a.next_owner_id(),
            Interest::default()
                .with_kind("message")
                .with_to("alice@example.com")
                .with_affinity(InterestAffinity::Broadcast),
            sync_handler(move |_| {
                hits_a_bc.borrow_mut().push("leaf_a_bc");
                Ok(None)
            }),
        )
        .unwrap();

    let hits_b_bc = Rc::clone(&hits);
    leaf_b
        .register_interest(
            leaf_b.next_owner_id(),
            Interest::default()
                .with_kind("message")
                .with_to("alice@example.com")
                .with_affinity(InterestAffinity::Broadcast),
            sync_handler(move |_| {
                hits_b_bc.borrow_mut().push("leaf_b_bc");
                Ok(None)
            }),
        )
        .unwrap();

    // Both leaf summaries advertised upstream must preserve Broadcast.
    let root_summary = root.summary();
    assert_eq!(root_summary.len(), 1);
    assert_eq!(root_summary[0].affinity, InterestAffinity::Broadcast);

    let msg = Stanza::message(
        &strings,
        Some("alice@example.com"),
        Some("bob@example.com/phone"),
        "chat",
        Some("mbc-1"),
        Some("hello everywhere"),
    )
    .unwrap();
    root.dispatch(msg).await.unwrap();

    assert_eq!(*hits.borrow(), vec!["leaf_a_any", "leaf_a_bc", "leaf_b_bc"]);
}
