// Copyright (C) 2026 Arc Riley
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Declarative, serializable stanza interest descriptors and upstream summarization.
//!
//! Peers declare interests to their immediate upstream router instead of
//! distributing global routing tables. Overlapping interests collapse via
//! [`summarize_interests`] before propagating upstream.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::str::FromStr;

use exege::xpath::StaticContext;
use exi::dom::{Document, NodeId, NodeKind};
use exi::strings::GlobalStrings;
use serde::{Deserialize, Serialize};

use crate::protocol::ProtocolNamespaces;
use crate::stanza::Stanza;

/// Role played by a peer matching an [`Interest`].
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InterestRole {
    /// Exclusive owner; unmatched IQ requests at a root router return `<service-unavailable/>`.
    #[default]
    Handler,
    /// Read-only observer; errors are isolated from primary delivery.
    Tap,
    /// Pipeline interceptor; runs in specificity order and may mutate or drop stanzas.
    Filter,
}

impl InterestRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Handler => "handler",
            Self::Tap => "tap",
            Self::Filter => "filter",
        }
    }
}

impl fmt::Display for InterestRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for InterestRole {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "handler" => Ok(Self::Handler),
            "tap" => Ok(Self::Tap),
            "filter" => Ok(Self::Filter),
            other => Err(format!("unknown interest role: {other:?}")),
        }
    }
}

/// Load-balancing / delivery affinity among tied handlers.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InterestAffinity {
    /// Round-robin across tied handlers.
    #[default]
    Any,
    /// Consistent hash (4-byte BLAKE2b) on `to.bare()`.
    BareJid,
    /// Consistent hash (4-byte BLAKE2b) on `to.domain()`.
    Domain,
    /// Deliver to all tied handlers.
    Broadcast,
}

impl InterestAffinity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::BareJid => "bare_jid",
            Self::Domain => "domain",
            Self::Broadcast => "broadcast",
        }
    }
}

impl fmt::Display for InterestAffinity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for InterestAffinity {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "any" => Ok(Self::Any),
            "bare_jid" => Ok(Self::BareJid),
            "domain" => Ok(Self::Domain),
            "broadcast" => Ok(Self::Broadcast),
            other => Err(format!("unknown interest affinity: {other:?}")),
        }
    }
}

/// Update mode for an `<interests/>` wire control message.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InterestMode {
    /// Atomically replace all interests owned by the sender.
    #[default]
    Replace,
    /// Add interests to the sender's existing set.
    Add,
    /// Withdraw matching interests owned by the sender.
    Remove,
}

impl InterestMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Replace => "replace",
            Self::Add => "add",
            Self::Remove => "remove",
        }
    }
}

impl fmt::Display for InterestMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for InterestMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "replace" => Ok(Self::Replace),
            "add" => Ok(Self::Add),
            "remove" => Ok(Self::Remove),
            other => Err(format!("unknown interest mode: {other:?}")),
        }
    }
}

/// An XEP-0030 service discovery identity.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DiscoIdentity {
    pub category: String,
    #[serde(rename = "type")]
    pub identity_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl DiscoIdentity {
    pub fn new(
        category: impl Into<String>,
        identity_type: impl Into<String>,
        name: Option<impl Into<String>>,
    ) -> Self {
        Self {
            category: category.into(),
            identity_type: identity_type.into(),
            name: name.map(Into::into),
        }
    }
}

/// Key used to deduplicate overlapping interests when summarizing upstream.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SummaryKey {
    pub kind: String,
    pub stanza_type: String,
    pub to: String,
    pub payload: String,
    pub xpath: Option<String>,
    pub namespaces: Vec<(String, String)>,
    pub role: InterestRole,
}

/// Tie-breaking specificity tuple (higher tuple wins).
pub type Specificity = (i32, u8, u8, u8, u8, u8);

/// A serializable stanza interest rule combining fast-path envelope fields
/// with an optional `exege` XPath 4.0 guard.
///
/// ```
/// use accordance::{Interest, Stanza};
/// use exi::strings::{GlobalConfig, GlobalStrings};
///
/// let strings = GlobalStrings::new(GlobalConfig::new()).unwrap();
/// let iq = Stanza::iq_get(
///     &strings,
///     Some("example.com"),
///     None,
///     Some("1"),
///     Some(("urn:xmpp:ping", "ping")),
/// ).unwrap();
/// let interest = Interest::default()
///     .with_kind("iq")
///     .with_to("example.com")
///     .with_payload("{urn:xmpp:ping}ping");
/// assert!(interest.matches(&iq).unwrap());
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(default)]
pub struct Interest {
    pub kind: String,
    pub stanza_type: String,
    pub to: String,
    pub payload: String,
    pub xpath: Option<String>,
    pub namespaces: Vec<(String, String)>,
    pub role: InterestRole,
    pub affinity: InterestAffinity,
    pub priority: i32,
    pub features: Vec<String>,
    pub identities: Vec<DiscoIdentity>,
}

impl Default for Interest {
    fn default() -> Self {
        Self {
            kind: "*".to_owned(),
            stanza_type: "*".to_owned(),
            to: "*".to_owned(),
            payload: "*".to_owned(),
            xpath: None,
            namespaces: Vec::new(),
            role: InterestRole::Handler,
            affinity: InterestAffinity::Any,
            priority: 0,
            features: Vec::new(),
            identities: Vec::new(),
        }
    }
}

impl Interest {
    /// Builder: set `kind` (`"iq"`, `"message"`, `"presence"`, or `"*"`).
    pub fn with_kind(mut self, kind: impl Into<String>) -> Self {
        self.kind = kind.into();
        self
    }

    /// Builder: set `stanza_type`.
    pub fn with_type(mut self, stanza_type: impl Into<String>) -> Self {
        self.stanza_type = stanza_type.into();
        self
    }

    /// Builder: set `to` pattern (exact JID, `*.domain`, or `*`).
    pub fn with_to(mut self, to: impl Into<String>) -> Self {
        self.to = to.into();
        self
    }

    /// Builder: set `payload` pattern (`{ns}local`, `{ns}*`, or `*`).
    pub fn with_payload(mut self, payload: impl Into<String>) -> Self {
        self.payload = payload.into();
        self
    }

    /// Builder: set an optional XPath 4.0 guard expression.
    pub fn with_xpath(mut self, xpath: impl Into<String>) -> Self {
        self.xpath = Some(xpath.into());
        self
    }

    /// Builder: bind a namespace prefix for the XPath guard.
    pub fn with_namespace(mut self, prefix: impl Into<String>, uri: impl Into<String>) -> Self {
        self.namespaces.push((prefix.into(), uri.into()));
        self
    }

    /// Builder: set the dispatch role.
    pub fn with_role(mut self, role: InterestRole) -> Self {
        self.role = role;
        self
    }

    /// Builder: set the affinity strategy.
    pub fn with_affinity(mut self, affinity: InterestAffinity) -> Self {
        self.affinity = affinity;
        self
    }

    /// Builder: set the integer priority tie-breaker.
    pub fn with_priority(mut self, priority: i32) -> Self {
        self.priority = priority;
        self
    }

    /// Builder: advertise an XEP-0030 feature URI.
    pub fn with_feature(mut self, var: impl Into<String>) -> Self {
        self.features.push(var.into());
        self
    }

    /// Builder: advertise an XEP-0030 identity.
    pub fn with_identity(mut self, ident: DiscoIdentity) -> Self {
        self.identities.push(ident);
        self
    }

    /// Whether this interest acts as an authoritative handler.
    pub fn is_exclusive(&self) -> bool {
        self.role == InterestRole::Handler
    }

    /// Whether this interest carries an XPath guard.
    pub fn has_xpath(&self) -> bool {
        self.xpath.is_some()
    }

    /// Whether any fast-path envelope field uses a wildcard.
    pub fn is_wildcard(&self) -> bool {
        self.kind == "*"
            || self.stanza_type == "*"
            || self.to == "*"
            || self.to.starts_with("*.")
            || self.to.starts_with("*@")
            || self.to.ends_with("/*")
            || self.payload == "*"
            || self.payload.ends_with("}*")
    }

    /// Deduplication key used by [`summarize_interests`].
    pub fn summary_key(&self) -> SummaryKey {
        SummaryKey {
            kind: self.kind.clone(),
            stanza_type: self.stanza_type.clone(),
            to: self.to.clone(),
            payload: self.payload.clone(),
            xpath: self.xpath.clone(),
            namespaces: self.namespaces.clone(),
            role: self.role,
        }
    }

    /// Specificity tuple ordering (higher tuple wins):
    /// `(priority, to_rank, kind_rank, payload_rank, type_rank, xpath_rank)`.
    ///
    /// Addressing (`to_rank`) outranks `kind_rank` so a client resource route
    /// using `kind="*"` is never hijacked by a server-level `iq` service.
    ///
    /// `to_rank`:
    /// - `0`: `"*"` (any JID, including omitted `to`)
    /// - `1`: `"*.domain"` (domain and subdomains)
    /// - `2`: `"*@domain/*"` (any full user JID in exact domain)
    /// - `3`: `"*@domain"` (any bare user JID in exact domain)
    /// - `4`: `"local@domain/*"` (any full JID for user)
    /// - `5`: `""` (omitted `to` only) or exact domain (`"example.com"`)
    /// - `6`: exact bare JID (`"alice@example.com"`)
    /// - `7`: exact full JID (`"alice@example.com/web"`)
    pub fn specificity(&self) -> Specificity {
        let to_rank = if self.to == "*" {
            0
        } else if self.to.starts_with("*.") {
            1
        } else if self.to.starts_with("*@") {
            if self.to.ends_with("/*") { 2 } else { 3 }
        } else if self.to.ends_with("/*") {
            4
        } else if self.to.is_empty() {
            5
        } else if self.to.contains('/') {
            7
        } else if self.to.contains('@') {
            6
        } else {
            5
        };
        let kind_rank = if self.kind == "*" { 0 } else { 1 };
        let payload_rank = if self.payload == "*" {
            0
        } else if self.payload.ends_with("}*") || self.payload.ends_with("*}") {
            1
        } else {
            2
        };
        let type_rank = if self.stanza_type == "*" { 0 } else { 1 };
        let xpath_rank = if self.xpath.is_some() { 1 } else { 0 };
        (
            self.priority,
            to_rank,
            kind_rank,
            payload_rank,
            type_rank,
            xpath_rank,
        )
    }

    /// Fast-path envelope check (ignoring the optional XPath guard).
    pub fn matches_envelope(&self, stanza: &Stanza<'_>) -> bool {
        if self.kind != "*" && stanza.kind().as_str() != self.kind {
            return false;
        }
        if self.stanza_type != "*" && stanza.stanza_type() != Some(self.stanza_type.as_str()) {
            return false;
        }
        if self.to.is_empty() {
            if stanza.to_raw().is_some() {
                return false;
            }
        } else if self.to != "*" {
            match stanza.to() {
                Some(to) if to.matches(&self.to) => {}
                _ => return false,
            }
        }
        if self.payload != "*" {
            match stanza.payload_name() {
                Some(pname) if match_payload(&pname, &self.payload) => {}
                _ => return false,
            }
        }
        true
    }

    /// Full check: fast-path envelope fields first, then optional `exege` XPath 4.0 guard.
    pub fn matches(&self, stanza: &Stanza<'_>) -> Result<bool, exege::Error> {
        if !self.matches_envelope(stanza) {
            return Ok(false);
        }
        if let Some(xpath) = &self.xpath {
            let mut sc = StaticContext::new();
            for (prefix, uri) in &self.namespaces {
                sc.bind_namespace(prefix, uri);
            }
            let compiled = sc.compile(xpath)?;
            return compiled.matches_doc(stanza.document());
        }
        Ok(true)
    }
}

/// Match a Clark-notation payload element name against an exact or `{ns}*` pattern.
pub fn match_payload(actual: &str, pattern: &str) -> bool {
    if pattern == actual {
        return true;
    }
    if pattern.ends_with("}*")
        && let Some((ns, _)) = actual.split_once('}')
    {
        return pattern.len() == ns.len() + 2
            && pattern.starts_with(ns)
            && pattern.as_bytes()[ns.len()] == b'}';
    }
    false
}

/// Merge overlapping interests sharing a [`SummaryKey`] for upstream propagation.
///
/// Preserves first-seen key order, preserves [`InterestAffinity::Broadcast`] if any
/// interest in the group requests it (collapsing other affinities to
/// [`InterestAffinity::Any`]), selects the maximum `priority`, and computes the
/// deduplicated union of `features` and `identities`.
pub fn summarize_interests<'a>(interests: impl IntoIterator<Item = &'a Interest>) -> Vec<Interest> {
    struct Accum {
        affinity: InterestAffinity,
        priority: i32,
        features: Vec<String>,
        seen_features: HashSet<String>,
        identities: Vec<DiscoIdentity>,
        seen_identities: HashSet<DiscoIdentity>,
        template: Interest,
    }

    let mut order: Vec<SummaryKey> = Vec::new();
    let mut grouped: HashMap<SummaryKey, Accum> = HashMap::new();

    for item in interests {
        let key = item.summary_key();
        if let Some(acc) = grouped.get_mut(&key) {
            if item.affinity == InterestAffinity::Broadcast {
                acc.affinity = InterestAffinity::Broadcast;
            }
            if item.priority > acc.priority {
                acc.priority = item.priority;
            }
            for feat in &item.features {
                if acc.seen_features.insert(feat.clone()) {
                    acc.features.push(feat.clone());
                }
            }
            for ident in &item.identities {
                if acc.seen_identities.insert(ident.clone()) {
                    acc.identities.push(ident.clone());
                }
            }
        } else {
            let mut features = Vec::new();
            let mut seen_features = HashSet::new();
            for feat in &item.features {
                if seen_features.insert(feat.clone()) {
                    features.push(feat.clone());
                }
            }
            let mut identities = Vec::new();
            let mut seen_identities = HashSet::new();
            for ident in &item.identities {
                if seen_identities.insert(ident.clone()) {
                    identities.push(ident.clone());
                }
            }
            let affinity = if item.affinity == InterestAffinity::Broadcast {
                InterestAffinity::Broadcast
            } else {
                InterestAffinity::Any
            };
            order.push(key.clone());
            grouped.insert(
                key,
                Accum {
                    affinity,
                    priority: item.priority,
                    features,
                    seen_features,
                    identities,
                    seen_identities,
                    template: item.clone(),
                },
            );
        }
    }

    order
        .into_iter()
        .map(|key| {
            let acc = grouped.remove(&key).expect("key inserted above");
            Interest {
                kind: acc.template.kind,
                stanza_type: acc.template.stanza_type,
                to: acc.template.to,
                payload: acc.template.payload,
                xpath: acc.template.xpath,
                namespaces: acc.template.namespaces,
                role: acc.template.role,
                affinity: acc.affinity,
                priority: acc.priority,
                features: acc.features,
                identities: acc.identities,
            }
        })
        .collect()
}

/// Errors produced when decoding an `<interests/>` wire control document.
#[derive(Debug)]
pub enum InterestCodecError {
    Exi(exi::Error),
    InvalidElement(String),
    InvalidAttribute { attr: &'static str, value: String },
}

impl fmt::Display for InterestCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exi(err) => write!(f, "EXI/XML error: {err}"),
            Self::InvalidElement(msg) => f.write_str(msg),
            Self::InvalidAttribute { attr, value } => {
                write!(f, "invalid attribute {attr:?} value {value:?}")
            }
        }
    }
}

impl std::error::Error for InterestCodecError {}

impl From<exi::Error> for InterestCodecError {
    fn from(err: exi::Error) -> Self {
        Self::Exi(err)
    }
}

/// Decoded `<interests/>` wire control envelope with optional correlation `id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterestsEnvelope {
    pub id: Option<String>,
    pub mode: InterestMode,
    pub interests: Vec<Interest>,
}

/// Encode an `<interests/>` control message into an [`exi::dom::Document`].
pub fn encode_interests_doc<'g>(
    strings: &'g GlobalStrings,
    interest_ns: &str,
    mode: InterestMode,
    interests: &[Interest],
) -> Result<Document<'g>, InterestCodecError> {
    encode_interests_doc_with_id(strings, interest_ns, None, mode, interests)
}

/// Encode an `<interests/>` control message with an optional correlation `id`.
pub fn encode_interests_doc_with_id<'g>(
    strings: &'g GlobalStrings,
    interest_ns: &str,
    id: Option<&str>,
    mode: InterestMode,
    interests: &[Interest],
) -> Result<Document<'g>, InterestCodecError> {
    let mut doc = Document::new(strings);
    let root = doc.new_element((interest_ns, "interests"))?;
    doc.set_root(root)?;
    doc.set_attribute(root, "mode", mode.as_str())?;
    if let Some(id) = id {
        doc.set_attribute(root, "id", id)?;
    }

    for item in interests {
        let el = doc.new_element((interest_ns, "interest"))?;
        let priority_str = item.priority.to_string();
        doc.set_attributes(
            el,
            &[
                ("kind", &item.kind),
                ("stanza-type", &item.stanza_type),
                ("to", &item.to),
                ("payload", &item.payload),
                ("role", item.role.as_str()),
                ("affinity", item.affinity.as_str()),
                ("priority", &priority_str),
            ],
        )?;

        if let Some(xpath) = &item.xpath {
            let xp_el = doc.new_element((interest_ns, "xpath"))?;
            let text = doc.new_text(xpath);
            doc.append_child(xp_el, text)?;
            doc.append_child(el, xp_el)?;
        }
        for (prefix, uri) in &item.namespaces {
            let ns_el = doc.new_element((interest_ns, "ns"))?;
            doc.set_attribute(ns_el, "prefix", prefix)?;
            doc.set_attribute(ns_el, "uri", uri)?;
            doc.append_child(el, ns_el)?;
        }
        for feat in &item.features {
            let feat_el = doc.new_element((interest_ns, "feature"))?;
            doc.set_attribute(feat_el, "var", feat)?;
            doc.append_child(el, feat_el)?;
        }
        for ident in &item.identities {
            let id_el = doc.new_element((interest_ns, "identity"))?;
            doc.set_attribute(id_el, "category", &ident.category)?;
            doc.set_attribute(id_el, "type", &ident.identity_type)?;
            if let Some(name) = &ident.name {
                doc.set_attribute(id_el, "name", name)?;
            }
            doc.append_child(el, id_el)?;
        }
        doc.append_child(root, el)?;
    }

    Ok(doc)
}

/// Encode an `<interests-ack id="..."/>` acknowledgement document.
pub fn encode_interests_ack_doc<'g>(
    strings: &'g GlobalStrings,
    interest_ns: &str,
    id: &str,
) -> Result<Document<'g>, InterestCodecError> {
    let mut doc = Document::new(strings);
    let root = doc.new_element((interest_ns, "interests-ack"))?;
    doc.set_root(root)?;
    doc.set_attribute(root, "id", id)?;
    Ok(doc)
}

/// Decode an `<interests/>` control message from an [`exi::dom::Document`].
pub fn decode_interests_doc(
    doc: &Document<'_>,
    namespaces: &ProtocolNamespaces,
) -> Result<(InterestMode, Vec<Interest>), InterestCodecError> {
    let env = decode_interests_envelope(doc, namespaces)?;
    Ok((env.mode, env.interests))
}

/// Decode an `<interests/>` control message preserving its optional correlation `id`.
pub fn decode_interests_envelope(
    doc: &Document<'_>,
    namespaces: &ProtocolNamespaces,
) -> Result<InterestsEnvelope, InterestCodecError> {
    let root = doc
        .root()
        .ok_or_else(|| InterestCodecError::InvalidElement("empty interests document".to_owned()))?;
    let root_name = doc.name(root).ok_or_else(|| {
        InterestCodecError::InvalidElement("interests root has no name".to_owned())
    })?;
    if root_name.local_name() != "interests" || !namespaces.is_interest_ns(root_name.uri()) {
        return Err(InterestCodecError::InvalidElement(format!(
            "unexpected root element {{{}}}{}",
            root_name.uri(),
            root_name.local_name()
        )));
    }

    let id = doc.attribute_str(root, "id").map(str::to_owned);
    let mode = match doc.attribute(root, "mode") {
        Some(raw) => {
            InterestMode::from_str(&raw).map_err(|_| InterestCodecError::InvalidAttribute {
                attr: "mode",
                value: raw,
            })?
        }
        None => InterestMode::Replace,
    };

    let mut interests = Vec::new();
    for child in doc.children(root) {
        if doc.kind(child) != NodeKind::Element {
            continue;
        }
        let Some(cname) = doc.name(child) else {
            continue;
        };
        if cname.local_name() != "interest" || !namespaces.is_interest_ns(cname.uri()) {
            continue;
        }
        interests.push(decode_single_interest(doc, child, namespaces)?);
    }

    Ok(InterestsEnvelope {
        id,
        mode,
        interests,
    })
}

fn decode_single_interest(
    doc: &Document<'_>,
    el: NodeId,
    namespaces: &ProtocolNamespaces,
) -> Result<Interest, InterestCodecError> {
    let mut item = Interest::default();
    if let Some(v) = doc.attribute(el, "kind") {
        item.kind = v;
    }
    if let Some(v) = doc
        .attribute(el, "stanza-type")
        .or_else(|| doc.attribute(el, "stanza_type"))
    {
        item.stanza_type = v;
    }
    if let Some(v) = doc.attribute(el, "to") {
        item.to = v;
    }
    if let Some(v) = doc.attribute(el, "payload") {
        item.payload = v;
    }
    if let Some(v) = doc.attribute(el, "role") {
        item.role =
            InterestRole::from_str(&v).map_err(|_| InterestCodecError::InvalidAttribute {
                attr: "role",
                value: v,
            })?;
    }
    if let Some(v) = doc.attribute(el, "affinity") {
        item.affinity =
            InterestAffinity::from_str(&v).map_err(|_| InterestCodecError::InvalidAttribute {
                attr: "affinity",
                value: v,
            })?;
    }
    if let Some(v) = doc.attribute(el, "priority") {
        item.priority = v
            .parse::<i32>()
            .map_err(|_| InterestCodecError::InvalidAttribute {
                attr: "priority",
                value: v,
            })?;
    }

    for sub in doc.children(el) {
        if doc.kind(sub) != NodeKind::Element {
            continue;
        }
        let Some(sname) = doc.name(sub) else {
            continue;
        };
        if !namespaces.is_interest_ns(sname.uri()) {
            continue;
        }
        match sname.local_name() {
            "xpath" => {
                let text = doc.content(sub);
                if !text.is_empty() {
                    item.xpath = Some(text);
                }
            }
            "ns" => {
                if let (Some(prefix), Some(uri)) =
                    (doc.attribute(sub, "prefix"), doc.attribute(sub, "uri"))
                {
                    item.namespaces.push((prefix, uri));
                }
            }
            "feature" => {
                if let Some(var) = doc.attribute(sub, "var") {
                    item.features.push(var);
                }
            }
            "identity" => {
                if let (Some(category), Some(identity_type)) =
                    (doc.attribute(sub, "category"), doc.attribute(sub, "type"))
                {
                    item.identities.push(DiscoIdentity {
                        category,
                        identity_type,
                        name: doc.attribute(sub, "name"),
                    });
                }
            }
            _ => {}
        }
    }

    Ok(item)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::INTEREST_NS;
    use exi::grammar::GrammarSet;
    use exi::strings::GlobalConfig;
    use exi::{Options, Reader, ReaderConfig, Writer, WriterConfig};

    #[test]
    fn summarize_collapses_overlapping_workers() {
        let w1 = Interest::default()
            .with_kind("iq")
            .with_to("example.com")
            .with_payload("{urn:xmpp:mam:2}query")
            .with_affinity(InterestAffinity::BareJid)
            .with_priority(1)
            .with_feature("urn:xmpp:mam:2")
            .with_identity(DiscoIdentity::new("store", "file", Some("MAM")));
        let w2 = Interest::default()
            .with_kind("iq")
            .with_to("example.com")
            .with_payload("{urn:xmpp:mam:2}query")
            .with_affinity(InterestAffinity::BareJid)
            .with_priority(5)
            .with_feature("urn:xmpp:mam:2")
            .with_feature("urn:xmpp:mam:tmp")
            .with_identity(DiscoIdentity::new("store", "file", Some("MAM")));

        let summary = summarize_interests([&w1, &w2]);
        assert_eq!(summary.len(), 1);
        assert_eq!(summary[0].affinity, InterestAffinity::Any);
        assert_eq!(summary[0].priority, 5);
        assert_eq!(
            summary[0].features,
            vec!["urn:xmpp:mam:2", "urn:xmpp:mam:tmp"]
        );
        assert_eq!(summary[0].identities.len(), 1);
    }

    #[test]
    fn xpath_guard_and_specificity() {
        let strings = GlobalStrings::new(GlobalConfig::new()).unwrap();
        let cmd_restart = Interest::default()
            .with_kind("iq")
            .with_type("set")
            .with_to("example.com")
            .with_payload("{http://jabber.org/protocol/commands}command")
            .with_xpath("/iq/c:command[@node='restart']")
            .with_namespace("c", "http://jabber.org/protocol/commands");

        assert!(cmd_restart.specificity() > Interest::default().with_to("*").specificity());
        assert!(
            Interest::default().with_to("example.com").specificity()
                > Interest::default().with_to("*.example.com").specificity()
        );

        let restart = Stanza::from_xml(
            &strings,
            br#"<iq type="set" to="example.com" id="1"><command xmlns="http://jabber.org/protocol/commands" node="restart"/></iq>"#,
        )
        .unwrap();
        let status = Stanza::from_xml(
            &strings,
            br#"<iq type="set" to="example.com" id="2"><command xmlns="http://jabber.org/protocol/commands" node="status"/></iq>"#,
        )
        .unwrap();

        assert!(cmd_restart.matches(&restart).unwrap());
        assert!(!cmd_restart.matches(&status).unwrap());
    }

    #[test]
    fn xml_and_exi_wire_codec_round_trip() {
        let strings = GlobalStrings::new(GlobalConfig::new()).unwrap();
        let set = GrammarSet::schemaless();
        let grammars = set.attach(&strings).unwrap();

        let items = vec![
            Interest::default()
                .with_kind("iq")
                .with_type("set")
                .with_to("example.com")
                .with_payload("{http://jabber.org/protocol/commands}command")
                .with_xpath("/iq/c:command[@node='restart']")
                .with_namespace("c", "http://jabber.org/protocol/commands")
                .with_role(InterestRole::Handler)
                .with_affinity(InterestAffinity::BareJid)
                .with_priority(7)
                .with_feature("http://jabber.org/protocol/commands")
                .with_identity(DiscoIdentity::new(
                    "automation",
                    "command-list",
                    Some("Admin"),
                )),
        ];

        let doc =
            encode_interests_doc(&strings, INTEREST_NS, InterestMode::Replace, &items).unwrap();
        let ns = ProtocolNamespaces::default();

        // XML round-trip
        let xml = doc.to_xml().unwrap();
        let parsed_xml = Document::parse_xml(&strings, xml.as_bytes()).unwrap();
        let (mode, decoded) = decode_interests_doc(&parsed_xml, &ns).unwrap();
        assert_eq!(mode, InterestMode::Replace);
        assert_eq!(decoded, items);

        // EXI round-trip
        let mut writer =
            Writer::new(Vec::new(), WriterConfig::new(Options::default(), &grammars)).unwrap();
        doc.write(&mut writer).unwrap();
        let exi_bytes = writer.into_sink();
        let mut reader: Reader<'_> = Reader::new(ReaderConfig::new(&grammars)).unwrap();
        reader.feed(&exi_bytes);
        reader.end_input();
        let parsed_exi = Document::read(&strings, &mut reader).unwrap();
        let (mode, decoded_exi) = decode_interests_doc(&parsed_exi, &ns).unwrap();
        assert_eq!(mode, InterestMode::Replace);
        assert_eq!(decoded_exi, items);
    }

    #[test]
    fn payload_wildcard_matching() {
        assert!(match_payload("{urn:xmpp:ping}ping", "{urn:xmpp:ping}ping"));
        assert!(match_payload("{urn:xmpp:ping}ping", "{urn:xmpp:ping}*"));
        assert!(!match_payload("{urn:xmpp:other}ping", "{urn:xmpp:ping}*"));
        assert!(!match_payload("body", "{urn:xmpp:ping}*"));
    }

    #[test]
    fn to_rank_outranks_kind_rank() {
        let client_wildcard_kind = Interest::default()
            .with_kind("*")
            .with_to("bob@example.com/web");
        let server_ping = Interest::default()
            .with_kind("iq")
            .with_type("get")
            .with_to("example.com")
            .with_payload("{urn:xmpp:ping}ping");
        assert!(client_wildcard_kind.specificity() > server_ping.specificity());

        // Ordering across the full to_rank ladder.
        let ordered = [
            "*",
            "*.example.com",
            "*@example.com/*",
            "*@example.com",
            "alice@example.com/*",
            "example.com",
            "alice@example.com",
            "alice@example.com/web",
        ];
        for pair in ordered.windows(2) {
            let lo = Interest::default().with_to(pair[0]);
            let hi = Interest::default().with_to(pair[1]);
            assert!(
                hi.specificity() > lo.specificity(),
                "expected {:?} > {:?}",
                pair[1],
                pair[0]
            );
        }
        assert!(
            Interest::default().with_to("").specificity()
                > Interest::default().with_to("*").specificity()
        );
        assert!(Interest::default().with_to("*@example.com").is_wildcard());
        assert!(Interest::default().with_to("*@example.com/*").is_wildcard());
        assert!(
            !Interest::default()
                .with_kind("presence")
                .with_type("available")
                .with_to("")
                .with_payload("x")
                .is_wildcard()
        );
    }

    #[test]
    fn omitted_to_matching() {
        let strings = GlobalStrings::new(GlobalConfig::new()).unwrap();
        let broadcast_presence = Stanza::presence(
            &strings,
            None,
            Some("alice@example.com/web"),
            None,
            None,
            None,
            None,
        )
        .unwrap();
        let directed_presence = Stanza::presence(
            &strings,
            Some("bob@example.com"),
            Some("alice@example.com/web"),
            None,
            None,
            None,
            None,
        )
        .unwrap();

        let omitted_rule = Interest::default().with_kind("presence").with_to("");
        assert!(omitted_rule.matches_envelope(&broadcast_presence));
        assert!(!omitted_rule.matches_envelope(&directed_presence));

        // Wildcard `*` still matches both omitted and explicit `to`.
        let any_presence = Interest::default().with_kind("presence").with_to("*");
        assert!(any_presence.matches_envelope(&broadcast_presence));
        assert!(any_presence.matches_envelope(&directed_presence));
    }

    #[test]
    fn summarize_preserves_broadcast_affinity() {
        let bcast = Interest::default()
            .with_kind("message")
            .with_to("alice@example.com")
            .with_affinity(InterestAffinity::Broadcast);
        let any = Interest::default()
            .with_kind("message")
            .with_to("alice@example.com")
            .with_affinity(InterestAffinity::Any);

        // Broadcast first or second must always yield Broadcast in the summary.
        let s1 = summarize_interests([&any, &bcast]);
        assert_eq!(s1.len(), 1);
        assert_eq!(s1[0].affinity, InterestAffinity::Broadcast);

        let s2 = summarize_interests([&bcast, &any]);
        assert_eq!(s2.len(), 1);
        assert_eq!(s2[0].affinity, InterestAffinity::Broadcast);
    }
}
