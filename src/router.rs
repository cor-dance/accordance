// Copyright (C) 2026 Arc Riley
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Immediate-neighbor stanza router implementing the self-developing interest tree.
//!
//! Each [`Router`] tracks only its immediate neighbors:
//! 1. Directly attached handlers / microservices.
//! 2. Directly connected child routers.
//! 3. At most one optional `upstream` parent router (local or remote).
//!
//! Overlapping child interests collapse via [`summarize_interests`] and
//! propagate upstream only when the node's summary actually changes.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::time::Duration;

use blake2::digest::consts::U4;
use blake2::{Blake2b, Digest};
use exi::strings::GlobalStrings;
use tokio::sync::oneshot;

use crate::index::{EntryId, IndexError, InterestIndex, OwnerId};
use crate::interest::{
    DiscoIdentity, Interest, InterestAffinity, InterestRole, summarize_interests,
};
use crate::jid::JID;
use crate::stanza::{Stanza, StanzaCodecError, StanzaError};

/// Error returned by a stanza handler.
#[derive(Clone, Debug)]
pub enum HandlerError {
    /// Explicit XMPP stanza error to return to the sender.
    Stanza(StanzaError),
    /// Unexpected internal handler failure.
    Internal(String),
}

impl From<StanzaError> for HandlerError {
    fn from(err: StanzaError) -> Self {
        Self::Stanza(err)
    }
}

impl fmt::Display for HandlerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stanza(err) => write!(f, "{err}"),
            Self::Internal(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for HandlerError {}

/// Error returned by router operations.
#[derive(Debug)]
pub enum RouterError {
    Index(IndexError),
    Codec(StanzaCodecError),
    MissingIqId,
    Timeout,
    ReplyDropped,
}

impl fmt::Display for RouterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Index(err) => write!(f, "{err}"),
            Self::Codec(err) => write!(f, "{err}"),
            Self::MissingIqId => f.write_str("IQ request must have an id attribute"),
            Self::Timeout => f.write_str("IQ request timed out"),
            Self::ReplyDropped => f.write_str("IQ reply channel was dropped"),
        }
    }
}

impl std::error::Error for RouterError {}

impl From<IndexError> for RouterError {
    fn from(err: IndexError) -> Self {
        Self::Index(err)
    }
}

impl From<StanzaCodecError> for RouterError {
    fn from(err: StanzaCodecError) -> Self {
        Self::Codec(err)
    }
}

/// Boxed future returned by an async stanza handler.
pub type HandlerFuture<'g> =
    Pin<Box<dyn Future<Output = Result<Option<Stanza<'g>>, HandlerError>> + 'g>>;

/// Callable target bound to an [`Interest`] on a single-threaded [`Router`].
pub type StanzaHandler<'g> = Rc<dyn Fn(Stanza<'g>) -> HandlerFuture<'g> + 'g>;

/// Wrap a synchronous closure into a [`StanzaHandler`].
pub fn sync_handler<'g, F>(f: F) -> StanzaHandler<'g>
where
    F: Fn(Stanza<'g>) -> Result<Option<Stanza<'g>>, HandlerError> + 'g,
{
    Rc::new(move |stanza| {
        let res = f(stanza);
        Box::pin(async move { res })
    })
}

/// Wrap an async closure into a [`StanzaHandler`].
pub fn async_handler<'g, F, Fut>(f: F) -> StanzaHandler<'g>
where
    F: Fn(Stanza<'g>) -> Fut + 'g,
    Fut: Future<Output = Result<Option<Stanza<'g>>, HandlerError>> + 'g,
{
    Rc::new(move |stanza| Box::pin(f(stanza)))
}

/// A no-op handler useful for metadata-only `tap` discovery interests.
pub fn noop_handler<'g>() -> StanzaHandler<'g> {
    Rc::new(|_| Box::pin(async { Ok(None) }))
}

/// Callback invoked when a router's summarized interest set changes.
pub type SummarySync<'g> = Rc<dyn Fn(&[Interest]) + 'g>;

enum UpstreamLink<'g> {
    Local {
        parent: Router<'g>,
        owner_in_parent: OwnerId,
    },
    Remote {
        sync_summary: SummarySync<'g>,
        forward: StanzaHandler<'g>,
    },
}

#[derive(Clone)]
enum Selected<'g> {
    Single { handler: StanzaHandler<'g> },
    Broadcast(Vec<StanzaHandler<'g>>),
}

struct RouterState<'g> {
    strings: &'g GlobalStrings,
    domain: String,
    index: InterestIndex<StanzaHandler<'g>>,
    upstream: Option<UpstreamLink<'g>>,
    children: Vec<Router<'g>>,
    announced_summary: Vec<Interest>,
    upstream_sync_count: u64,
    pending_iqs: HashMap<String, oneshot::Sender<Stanza<'g>>>,
    rr_counters: HashMap<(String, String, String, String), usize>,
    next_owner_id: u64,
}

/// Lightweight handle to a stanza router node running on the local thread.
///
/// Cloning a `Router` returns another handle to the same underlying node.
///
/// ```
/// use accordance::Router;
/// use exi::strings::{GlobalConfig, GlobalStrings};
///
/// let strings = GlobalStrings::new(GlobalConfig::new()).unwrap();
/// let router = Router::new(&strings, "Example.COM.");
/// assert_eq!(router.domain(), "example.com");
/// assert!(router.is_root());
/// ```
pub struct Router<'g> {
    inner: Rc<RefCell<RouterState<'g>>>,
}

impl<'g> Clone for Router<'g> {
    fn clone(&self) -> Self {
        Self {
            inner: Rc::clone(&self.inner),
        }
    }
}

impl<'g> Router<'g> {
    /// Create a new root router node for `domain`.
    pub fn new(strings: &'g GlobalStrings, domain: impl Into<String>) -> Self {
        let domain = domain.into().trim_end_matches('.').to_lowercase();
        Self {
            inner: Rc::new(RefCell::new(RouterState {
                strings,
                domain,
                index: InterestIndex::new(),
                upstream: None,
                children: Vec::new(),
                announced_summary: Vec::new(),
                upstream_sync_count: 0,
                pending_iqs: HashMap::new(),
                rr_counters: HashMap::new(),
                next_owner_id: 1,
            })),
        }
    }

    /// The `GlobalStrings` pool backing this router's stanza documents.
    pub fn strings(&self) -> &'g GlobalStrings {
        self.inner.borrow().strings
    }

    /// Normalized domain served by this router.
    pub fn domain(&self) -> String {
        self.inner.borrow().domain.clone()
    }

    /// Whether this router has no upstream parent.
    pub fn is_root(&self) -> bool {
        self.inner.borrow().upstream.is_none()
    }

    /// Number of directly connected local child routers.
    pub fn child_count(&self) -> usize {
        self.inner.borrow().children.len()
    }

    /// Number of registered interest entries on this node.
    pub fn interest_count(&self) -> usize {
        self.inner.borrow().index.len()
    }

    /// Number of in-flight IQ requests awaiting a correlated reply.
    pub fn pending_count(&self) -> usize {
        self.inner.borrow().pending_iqs.len()
    }

    /// Number of times this node actually propagated a changed summary upstream.
    pub fn upstream_sync_count(&self) -> u64 {
        self.inner.borrow().upstream_sync_count
    }

    /// Allocate a fresh [`OwnerId`] unique to this router.
    pub fn next_owner_id(&self) -> OwnerId {
        let mut st = self.inner.borrow_mut();
        let id = OwnerId(st.next_owner_id);
        st.next_owner_id += 1;
        id
    }

    /// Compute the deduplicated interest summary advertised upstream.
    pub fn summary(&self) -> Vec<Interest> {
        let st = self.inner.borrow();
        summarize_interests(st.index.iter().map(|e| &e.interest))
    }

    /// Register a single interest owned by `owner` and sync upstream if changed.
    pub fn register_interest(
        &self,
        owner: OwnerId,
        interest: Interest,
        handler: StanzaHandler<'g>,
    ) -> Result<EntryId, IndexError> {
        let id = self
            .inner
            .borrow_mut()
            .index
            .insert(owner, interest, handler)?;
        self.sync_upstream();
        Ok(id)
    }

    /// Atomically replace all interests owned by `owner` and trigger at most one upstream sync.
    pub fn replace_owner_interests(
        &self,
        owner: OwnerId,
        entries: Vec<(Interest, StanzaHandler<'g>)>,
    ) -> Result<Vec<EntryId>, IndexError> {
        let ids = self
            .inner
            .borrow_mut()
            .index
            .replace_owner(owner, entries)?;
        self.sync_upstream();
        Ok(ids)
    }

    /// Incrementally add interests owned by `owner` and trigger at most one upstream sync.
    ///
    /// Existing interests owned by `owner` are not recompiled. Identical
    /// `(owner, interest)` entries are deduplicated in place.
    pub fn add_owner_interests(
        &self,
        owner: OwnerId,
        entries: Vec<(Interest, StanzaHandler<'g>)>,
    ) -> Result<Vec<EntryId>, IndexError> {
        let mut ids = Vec::with_capacity(entries.len());
        {
            let mut st = self.inner.borrow_mut();
            for (interest, handler) in entries {
                ids.push(st.index.insert_or_update(owner, interest, handler)?);
            }
        }
        if !ids.is_empty() {
            self.sync_upstream();
        }
        Ok(ids)
    }

    /// Incrementally remove interests owned by `owner` matching `to_remove`.
    ///
    /// Triggers at most one upstream sync without recompiling remaining entries.
    pub fn remove_owner_interests(&self, owner: OwnerId, to_remove: &[Interest]) -> usize {
        let removed = self
            .inner
            .borrow_mut()
            .index
            .remove_matching(owner, to_remove);
        if removed > 0 {
            self.sync_upstream();
        }
        removed
    }

    /// Remove all interests owned by `owner` and sync upstream if changed.
    pub fn unregister_owner(&self, owner: OwnerId) -> usize {
        let removed = self.inner.borrow_mut().index.remove_owner(owner);
        if removed > 0 {
            self.sync_upstream();
        }
        removed
    }

    /// Connect this router beneath a local in-process `parent` router.
    pub fn connect_upstream(&self, parent: &Router<'g>) -> Result<(), IndexError> {
        self.disconnect_upstream();
        let owner_in_parent = parent.next_owner_id();
        {
            let mut st = self.inner.borrow_mut();
            st.upstream = Some(UpstreamLink::Local {
                parent: parent.clone(),
                owner_in_parent,
            });
            st.announced_summary.clear();
        }
        parent.inner.borrow_mut().children.push(self.clone());
        self.sync_upstream();
        Ok(())
    }

    /// Connect this router to a remote upstream peer over the wire.
    pub fn connect_remote_upstream(
        &self,
        sync_summary: SummarySync<'g>,
        forward: StanzaHandler<'g>,
    ) {
        self.disconnect_upstream();
        {
            let mut st = self.inner.borrow_mut();
            st.upstream = Some(UpstreamLink::Remote {
                sync_summary,
                forward,
            });
            st.announced_summary.clear();
        }
        self.sync_upstream();
    }

    /// Detach from the current upstream parent and withdraw announced interests.
    pub fn disconnect_upstream(&self) {
        let link = {
            let mut st = self.inner.borrow_mut();
            st.announced_summary.clear();
            st.upstream.take()
        };
        if let Some(UpstreamLink::Local {
            parent,
            owner_in_parent,
        }) = link
        {
            {
                let mut pst = parent.inner.borrow_mut();
                pst.children.retain(|c| !Rc::ptr_eq(&c.inner, &self.inner));
            }
            parent.unregister_owner(owner_in_parent);
        }
    }

    /// Aggregate XEP-0030 identities and features matching `target`.
    pub fn disco_info(&self, target: &JID) -> (Vec<DiscoIdentity>, Vec<String>) {
        let st = self.inner.borrow();
        let mut identities = Vec::new();
        let mut features = Vec::new();
        let mut seen_id = HashSet::new();
        let mut seen_feat = HashSet::new();

        for entry in st.index.iter() {
            let i = &entry.interest;
            if i.to != "*" && !target.matches(&i.to) {
                continue;
            }
            for ident in &i.identities {
                if seen_id.insert(ident.clone()) {
                    identities.push(ident.clone());
                }
            }
            for feat in &i.features {
                if seen_feat.insert(feat.clone()) {
                    features.push(feat.clone());
                }
            }
        }
        (identities, features)
    }

    /// Propagate a new summary upstream only if it differs from the last announced summary.
    pub fn sync_upstream(&self) {
        enum PendingSync<'g> {
            Local {
                parent: Router<'g>,
                owner_in_parent: OwnerId,
                entries: Vec<(Interest, StanzaHandler<'g>)>,
            },
            Remote {
                sync_summary: SummarySync<'g>,
                summary: Vec<Interest>,
            },
        }

        let action = {
            let mut st = self.inner.borrow_mut();
            if st.upstream.is_none() {
                return;
            }
            let new_summary = summarize_interests(st.index.iter().map(|e| &e.interest));
            if new_summary == st.announced_summary {
                return;
            }
            st.announced_summary = new_summary.clone();
            st.upstream_sync_count += 1;

            match st.upstream.as_ref().expect("checked above") {
                UpstreamLink::Local {
                    parent,
                    owner_in_parent,
                } => {
                    let child = self.clone();
                    let forward = async_handler(move |stanza| {
                        let child = child.clone();
                        async move {
                            child
                                .dispatch_with_options(stanza, true, None)
                                .await
                                .map_err(|err| HandlerError::Internal(err.to_string()))
                        }
                    });
                    let entries = new_summary
                        .into_iter()
                        .map(|i| (i, Rc::clone(&forward)))
                        .collect();
                    PendingSync::Local {
                        parent: parent.clone(),
                        owner_in_parent: *owner_in_parent,
                        entries,
                    }
                }
                UpstreamLink::Remote { sync_summary, .. } => PendingSync::Remote {
                    sync_summary: Rc::clone(sync_summary),
                    summary: new_summary,
                },
            }
        };

        match action {
            PendingSync::Local {
                parent,
                owner_in_parent,
                entries,
            } => {
                if let Err(err) = parent.replace_owner_interests(owner_in_parent, entries) {
                    tracing::error!(error = %err, "failed to sync summarized interests upstream");
                }
            }
            PendingSync::Remote {
                sync_summary,
                summary,
            } => {
                sync_summary(&summary);
            }
        }
    }

    /// Send an IQ request and await its correlated `result` or `error` reply.
    pub async fn request(
        &self,
        iq: Stanza<'g>,
        timeout: Duration,
    ) -> Result<Stanza<'g>, RouterError> {
        let id = iq.id().ok_or(RouterError::MissingIqId)?.to_owned();
        let (tx, rx) = oneshot::channel();
        self.inner.borrow_mut().pending_iqs.insert(id.clone(), tx);

        let direct = self.dispatch(iq).await;
        match direct {
            Ok(Some(reply)) => {
                self.inner.borrow_mut().pending_iqs.remove(&id);
                Ok(reply)
            }
            Ok(None) => {
                let res = tokio::time::timeout(timeout, rx).await;
                self.inner.borrow_mut().pending_iqs.remove(&id);
                match res {
                    Ok(Ok(reply)) => Ok(reply),
                    Ok(Err(_)) => Err(RouterError::ReplyDropped),
                    Err(_) => Err(RouterError::Timeout),
                }
            }
            Err(err) => {
                self.inner.borrow_mut().pending_iqs.remove(&id);
                Err(err)
            }
        }
    }

    /// Route a stanza through filters, taps, and handlers, defaulting upstream.
    pub async fn dispatch(&self, stanza: Stanza<'g>) -> Result<Option<Stanza<'g>>, RouterError> {
        self.dispatch_with_options(stanza, false, None).await
    }

    /// Route a stanza with explicit loop-prevention options.
    pub fn dispatch_with_options(
        &self,
        stanza: Stanza<'g>,
        from_upstream: bool,
        exclude_owner: Option<OwnerId>,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Stanza<'g>>, RouterError>> + 'g>> {
        let router = self.clone();
        Box::pin(async move {
            // 1. Correlate in-flight IQ replies first.
            if stanza.is_iq_reply()
                && let Some(id) = stanza.id()
            {
                let waiter = router.inner.borrow_mut().pending_iqs.remove(id);
                if let Some(tx) = waiter {
                    let _ = tx.send(stanza);
                    return Ok(None);
                }
            }

            let strings = router.strings();

            // 2. Collect matching filters, taps, and handlers without holding RefCell across await.
            let (filters, taps, handlers) = {
                let st = router.inner.borrow();
                let matched = st.index.matches(&stanza, exclude_owner);
                let mut filters = Vec::new();
                let mut taps = Vec::new();
                let mut handlers = Vec::new();
                for entry in matched {
                    match entry.interest.role {
                        InterestRole::Filter => {
                            filters.push((entry.interest.specificity(), Rc::clone(&entry.target)));
                        }
                        InterestRole::Tap => {
                            taps.push(Rc::clone(&entry.target));
                        }
                        InterestRole::Handler => {
                            handlers.push((
                                entry.interest.specificity(),
                                entry.interest.clone(),
                                Rc::clone(&entry.target),
                            ));
                        }
                    }
                }
                filters.sort_by_key(|a| std::cmp::Reverse(a.0));
                handlers.sort_by_key(|a| std::cmp::Reverse(a.0));
                (filters, taps, handlers)
            };

            // 3. Execute filters in descending specificity order (may mutate or drop).
            let mut current = stanza;
            for (_, filter) in filters {
                match filter(current).await {
                    Ok(Some(next)) => current = next,
                    Ok(None) => return Ok(None),
                    Err(err) => {
                        tracing::warn!(error = %err, "filter failed; dropping stanza");
                        return Ok(None);
                    }
                }
            }

            // 4. Execute taps on cloned copies with full error isolation.
            for tap in taps {
                match current.try_clone() {
                    Ok(cloned) => {
                        if let Err(err) = tap(cloned).await {
                            tracing::warn!(error = %err, "tap handler failed");
                        }
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "failed to clone stanza for tap");
                    }
                }
            }

            // 5. No local handler -> default upward or synthesize <service-unavailable/> at root.
            if handlers.is_empty() {
                let upstream_target = if !from_upstream {
                    let st = router.inner.borrow();
                    match &st.upstream {
                        Some(UpstreamLink::Local {
                            parent,
                            owner_in_parent,
                        }) => Some((Some(parent.clone()), Some(*owner_in_parent), None)),
                        Some(UpstreamLink::Remote { forward, .. }) => {
                            Some((None, None, Some(Rc::clone(forward))))
                        }
                        None => None,
                    }
                } else {
                    None
                };

                if let Some((local_parent, owner_in_parent, remote_forward)) = upstream_target {
                    if let Some(parent) = local_parent {
                        return parent
                            .dispatch_with_options(current, false, owner_in_parent)
                            .await;
                    }
                    if let Some(forward) = remote_forward {
                        return match forward(current).await {
                            Ok(reply) => Ok(reply),
                            Err(HandlerError::Stanza(err)) => {
                                tracing::warn!(error = %err, "upstream forward returned stanza error");
                                Ok(None)
                            }
                            Err(HandlerError::Internal(msg)) => {
                                tracing::warn!(error = %msg, "upstream forward failed");
                                Ok(None)
                            }
                        };
                    }
                }

                if current.is_iq_request() {
                    let err_reply =
                        current.make_error(strings, &StanzaError::service_unavailable())?;
                    return Ok(Some(err_reply));
                }
                return Ok(None);
            }

            // 6. Tie-break top-specificity handlers by affinity.
            let top_spec = handlers[0].0;
            let tied: Vec<_> = handlers
                .into_iter()
                .take_while(|(spec, _, _)| *spec == top_spec)
                .map(|(_, interest, handler)| (interest, handler))
                .collect();
            let chosen = router.select_by_affinity(&tied, &current);

            // Keep a minimal error template only when this is an IQ request.
            let error_template = if current.is_iq_request() {
                Some(ErrorTemplate {
                    id: current.id().map(str::to_owned),
                    from: current.from_raw().map(str::to_owned),
                    to: current.to_raw().map(str::to_owned),
                    kind: current.kind(),
                    namespace: current.namespace().to_owned(),
                })
            } else {
                None
            };

            match chosen {
                Selected::Broadcast(list) => {
                    let mut last_reply = None;
                    for handler in &list {
                        let stz = match current.try_clone() {
                            Ok(c) => c,
                            Err(err) => {
                                tracing::warn!(error = %err, "broadcast clone failed");
                                continue;
                            }
                        };
                        match handler(stz).await {
                            Ok(reply) => last_reply = reply,
                            Err(HandlerError::Stanza(err)) => {
                                if let Some(ref tmpl) = error_template {
                                    return Ok(Some(build_error_from_template(
                                        strings, tmpl, &err,
                                    )?));
                                }
                            }
                            Err(HandlerError::Internal(msg)) => {
                                tracing::warn!(error = %msg, "broadcast handler failed");
                            }
                        }
                    }
                    Ok(last_reply)
                }
                Selected::Single { handler } => match handler(current).await {
                    Ok(reply) => Ok(reply),
                    Err(HandlerError::Stanza(err)) => {
                        if let Some(ref tmpl) = error_template {
                            Ok(Some(build_error_from_template(strings, tmpl, &err)?))
                        } else {
                            Ok(None)
                        }
                    }
                    Err(HandlerError::Internal(msg)) => {
                        tracing::error!(error = %msg, "handler failed");
                        if let Some(ref tmpl) = error_template {
                            let err = StanzaError::internal_server_error(msg);
                            Ok(Some(build_error_from_template(strings, tmpl, &err)?))
                        } else {
                            Ok(None)
                        }
                    }
                },
            }
        })
    }

    fn select_by_affinity(
        &self,
        tied: &[(Interest, StanzaHandler<'g>)],
        stanza: &Stanza<'g>,
    ) -> Selected<'g> {
        if tied.len() == 1 {
            return Selected::Single {
                handler: Rc::clone(&tied[0].1),
            };
        }
        if tied
            .iter()
            .any(|(i, _)| i.affinity == InterestAffinity::Broadcast)
        {
            return Selected::Broadcast(tied.iter().map(|(_, h)| Rc::clone(h)).collect());
        }
        let first = &tied[0].0;
        match first.affinity {
            InterestAffinity::Broadcast => {
                Selected::Broadcast(tied.iter().map(|(_, h)| Rc::clone(h)).collect())
            }
            InterestAffinity::BareJid => {
                if let Some(to) = stanza.to() {
                    let idx = blake2b_32(to.bare().to_string().as_bytes()) as usize % tied.len();
                    Selected::Single {
                        handler: Rc::clone(&tied[idx].1),
                    }
                } else {
                    self.round_robin(first, tied)
                }
            }
            InterestAffinity::Domain => {
                if let Some(to) = stanza.to() {
                    let idx = blake2b_32(to.domain().as_bytes()) as usize % tied.len();
                    Selected::Single {
                        handler: Rc::clone(&tied[idx].1),
                    }
                } else {
                    self.round_robin(first, tied)
                }
            }
            InterestAffinity::Any => self.round_robin(first, tied),
        }
    }

    fn round_robin(
        &self,
        first: &Interest,
        tied: &[(Interest, StanzaHandler<'g>)],
    ) -> Selected<'g> {
        let key = (
            first.kind.clone(),
            first.stanza_type.clone(),
            first.to.clone(),
            first.payload.clone(),
        );
        let mut st = self.inner.borrow_mut();
        let counter = st.rr_counters.entry(key).or_insert(0);
        let idx = *counter % tied.len();
        *counter += 1;
        Selected::Single {
            handler: Rc::clone(&tied[idx].1),
        }
    }
}

/// 4-byte BLAKE2b digest interpreted as big-endian `u32`, matching Python's
/// `int.from_bytes(hashlib.blake2b(data, digest_size=4).digest(), "big")`.
pub fn blake2b_32(data: &[u8]) -> u32 {
    let mut hasher = Blake2b::<U4>::new();
    hasher.update(data);
    let digest = hasher.finalize();
    u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]])
}

struct ErrorTemplate {
    id: Option<String>,
    from: Option<String>,
    to: Option<String>,
    kind: crate::stanza::StanzaKind,
    namespace: String,
}

fn build_error_from_template<'g>(
    strings: &'g GlobalStrings,
    tmpl: &ErrorTemplate,
    err: &StanzaError,
) -> Result<Stanza<'g>, StanzaCodecError> {
    let mut doc = exi::dom::Document::new(strings);
    let root = if tmpl.namespace.is_empty() {
        doc.new_element(tmpl.kind.as_str())?
    } else {
        doc.new_element((tmpl.namespace.as_str(), tmpl.kind.as_str()))?
    };
    doc.set_root(root)?;
    doc.set_attribute(root, "type", "error")?;
    if let Some(id) = &tmpl.id {
        doc.set_attribute(root, "id", id)?;
    }
    if let Some(frm) = &tmpl.from {
        doc.set_attribute(root, "to", frm)?;
    }
    if let Some(to) = &tmpl.to {
        doc.set_attribute(root, "from", to)?;
    }
    let err_el = err.to_element_in_ns(&mut doc, &tmpl.namespace)?;
    doc.append_child(root, err_el)?;
    Stanza::from_document(doc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake2b_32_matches_python_reference() {
        // Verified against Python:
        // hashlib.blake2b(b"alice@example.com", digest_size=4).digest()
        let got = blake2b_32(b"alice@example.com");
        assert_eq!(got, 0x1e5ced43);
        // Ensure it differs from truncating 64-byte BLAKE2b-512.
        let full = blake2::Blake2b512::digest(b"alice@example.com");
        let truncated = u32::from_be_bytes([full[0], full[1], full[2], full[3]]);
        assert_ne!(got, truncated);
    }
}
