// Copyright (C) 2026 Arc Riley
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Thin stanza wrapper over [`exi::dom::Document`] (document-per-stanza model).
//!
//! Every `<iq/>`, `<message/>`, or `<presence/>` stanza is its own independent
//! `exi::dom::Document<'g>` with no parallel DOM representation.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use exege::xdm::Sequence;
use exege::xpath::{DynamicContext, StaticContext};
use exi::dom::{Document, NodeId};
use exi::grammar::Grammars;
use exi::strings::GlobalStrings;
use exi::{Event, Name, Options, Reader, ReaderConfig, Step};

use crate::jid::JID;
use crate::protocol::STANZA_ERROR_NS;

static NEXT_STANZA_ID: AtomicU64 = AtomicU64::new(1);

/// Generate a lightweight unique stanza ID.
pub fn next_stanza_id() -> String {
    format!("stz-{}", NEXT_STANZA_ID.fetch_add(1, Ordering::Relaxed))
}

/// Top-level XMPP stanza element kind.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum StanzaKind {
    Iq,
    Message,
    Presence,
}

impl StanzaKind {
    /// Parse a local element name into a [`StanzaKind`].
    pub fn parse(local: &str) -> Option<Self> {
        match local {
            "iq" => Some(Self::Iq),
            "message" => Some(Self::Message),
            "presence" => Some(Self::Presence),
            _ => None,
        }
    }

    /// Lowercase XML element name (`"iq"`, `"message"`, or `"presence"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Iq => "iq",
            Self::Message => "message",
            Self::Presence => "presence",
        }
    }
}

impl fmt::Display for StanzaKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An XMPP stanza error (RFC 6120 §8.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StanzaError {
    pub condition: String,
    pub error_type: String,
    pub text: Option<String>,
}

impl StanzaError {
    /// Construct a new stanza error.
    pub fn new(
        condition: impl Into<String>,
        error_type: impl Into<String>,
        text: Option<impl Into<String>>,
    ) -> Self {
        Self {
            condition: condition.into(),
            error_type: error_type.into(),
            text: text.map(Into::into),
        }
    }

    /// Convenience constructor for `<service-unavailable/>` (`type="cancel"`).
    pub fn service_unavailable() -> Self {
        Self::new("service-unavailable", "cancel", None::<String>)
    }

    /// Convenience constructor for `<internal-server-error/>` (`type="cancel"`).
    pub fn internal_server_error(text: impl Into<String>) -> Self {
        Self::new("internal-server-error", "cancel", Some(text))
    }

    /// Convenience constructor for `<forbidden/>` (`type="auth"`).
    pub fn forbidden(text: impl Into<String>) -> Self {
        Self::new("forbidden", "auth", Some(text))
    }

    /// Convenience constructor for `<bad-request/>` (`type="modify"`).
    pub fn bad_request(text: impl Into<String>) -> Self {
        Self::new("bad-request", "modify", Some(text))
    }

    /// Build an `<error type="...">` element inside `doc`.
    pub fn to_element(&self, doc: &mut Document<'_>) -> Result<NodeId, exi::Error> {
        self.to_element_in_ns(doc, "")
    }

    /// Build an `<error type="...">` element inheriting `parent_ns` when non-empty.
    pub fn to_element_in_ns(
        &self,
        doc: &mut Document<'_>,
        parent_ns: &str,
    ) -> Result<NodeId, exi::Error> {
        let err = if parent_ns.is_empty() {
            doc.new_element("error")?
        } else {
            doc.new_element((parent_ns, "error"))?
        };
        doc.set_attribute(err, "type", &self.error_type)?;
        let cond = doc.new_element((STANZA_ERROR_NS, self.condition.as_str()))?;
        doc.append_child(err, cond)?;
        if let Some(text) = &self.text {
            let text_el = doc.new_element((STANZA_ERROR_NS, "text"))?;
            let text_node = doc.new_text(text);
            doc.append_child(text_el, text_node)?;
            doc.append_child(err, text_el)?;
        }
        Ok(err)
    }

    /// Parse a [`StanzaError`] from an `<error/>` element in `doc`.
    pub fn from_element(doc: &Document<'_>, err_el: NodeId) -> Self {
        let error_type = doc
            .attribute_str(err_el, "type")
            .map(str::to_owned)
            .or_else(|| doc.attribute(err_el, "type"))
            .unwrap_or_else(|| "cancel".to_owned());
        let mut condition = "undefined-condition".to_owned();
        let mut text = None;
        for child in doc.children(err_el) {
            if doc.kind(child) != exi::dom::NodeKind::Element {
                continue;
            }
            if let Some(name) = doc.name(child) {
                if name.local_name() == "text" {
                    let content = doc.content(child);
                    if !content.is_empty() {
                        text = Some(content);
                    }
                } else {
                    condition = name.local_name().to_owned();
                }
            }
        }
        Self {
            condition,
            error_type,
            text,
        }
    }
}

impl fmt::Display for StanzaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.text {
            Some(t) => write!(f, "{} ({}): {}", self.condition, self.error_type, t),
            None => write!(f, "{} ({})", self.condition, self.error_type),
        }
    }
}

impl std::error::Error for StanzaError {}

/// Errors produced when parsing, validating, or encoding a [`Stanza`].
#[derive(Debug)]
pub enum StanzaCodecError {
    /// Underlying `exi` parse, DOM, or encoding error.
    Exi(exi::Error),
    /// Document had no root element.
    EmptyDocument,
    /// Document root element was not `<iq/>`, `<message/>`, or `<presence/>`.
    NotAStanza(String),
}

impl fmt::Display for StanzaCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exi(err) => write!(f, "EXI/XML error: {err}"),
            Self::EmptyDocument => f.write_str("document has no root element"),
            Self::NotAStanza(name) => {
                write!(
                    f,
                    "document root must be iq, message, or presence; got {name:?}"
                )
            }
        }
    }
}

impl std::error::Error for StanzaCodecError {}

impl From<exi::Error> for StanzaCodecError {
    fn from(err: exi::Error) -> Self {
        Self::Exi(err)
    }
}

/// Envelope metadata extracted from an EXI stanza without materializing a DOM.
///
/// ```
/// use accordance::{Stanza, peek_exi_envelope};
/// use exi::Options;
/// use exi::grammar::GrammarSet;
/// use exi::strings::{GlobalConfig, GlobalStrings};
///
/// let strings = GlobalStrings::new(GlobalConfig::new()).unwrap();
/// let set = GrammarSet::schemaless();
/// let grammars = set.attach(&strings).unwrap();
/// let iq = Stanza::iq_get(
///     &strings,
///     Some("example.com"),
///     Some("alice@example.com"),
///     Some("1"),
///     Some(("urn:xmpp:ping", "ping")),
/// ).unwrap();
/// let bytes = iq.to_exi(&grammars, Options::default()).unwrap();
/// let env = peek_exi_envelope(&bytes, &grammars).unwrap();
/// assert_eq!(env.payload_name.as_deref(), Some("{urn:xmpp:ping}ping"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvelopePeek {
    pub kind: StanzaKind,
    pub stanza_type: Option<String>,
    pub to: Option<String>,
    pub from: Option<String>,
    pub id: Option<String>,
    pub payload_name: Option<String>,
}

/// Stream-read an EXI stanza's root envelope and first payload element QName
/// via [`exi::Reader`] without constructing an [`exi::dom::Document`].
///
/// Enables raw-EXI byte passthrough for routes that have no XPath guard.
pub fn peek_exi_envelope(
    data: &[u8],
    grammars: &Grammars<'_>,
) -> Result<EnvelopePeek, StanzaCodecError> {
    let mut reader: Reader<'_> = Reader::new(ReaderConfig::new(grammars))?;
    reader.feed(data);
    reader.end_input();

    let mut kind: Option<StanzaKind> = None;
    let mut stanza_type = None;
    let mut to = None;
    let mut from = None;
    let mut id = None;
    let mut payload_name = None;

    loop {
        match reader.next()? {
            Step::Event(Event::StartElement(name), _) => {
                if kind.is_none() {
                    let local = name.local_name();
                    kind = Some(
                        StanzaKind::parse(local)
                            .ok_or_else(|| StanzaCodecError::NotAStanza(local.to_owned()))?,
                    );
                } else {
                    payload_name = Some(format_clark_name(&name));
                    break;
                }
            }
            Step::Event(Event::Attribute(name, val), _) if kind.is_some() => {
                if name.uri().is_empty() {
                    let mut lexical_buf = [0u8; 128];
                    let mut as_text = || {
                        val.as_str()
                            .map(str::to_owned)
                            .or_else(|| val.write_lexical(&mut lexical_buf).ok().map(str::to_owned))
                    };
                    match name.local_name() {
                        "type" => stanza_type = as_text(),
                        "to" => to = as_text(),
                        "from" => from = as_text(),
                        "id" => id = as_text(),
                        _ => {}
                    }
                }
            }
            Step::Event(Event::EndElement(_), _) | Step::Event(Event::EndDocument, _) => {
                if kind.is_some() {
                    break;
                }
            }
            Step::NeedInput | Step::End => break,
            Step::Event(_, _) => {}
        }
    }

    let kind = kind.ok_or(StanzaCodecError::EmptyDocument)?;
    Ok(EnvelopePeek {
        kind,
        stanza_type,
        to,
        from,
        id,
        payload_name,
    })
}

/// A single XMPP stanza backed directly by an [`exi::dom::Document`].
///
/// ```
/// use accordance::{Stanza, StanzaKind};
/// use exi::strings::{GlobalConfig, GlobalStrings};
///
/// let strings = GlobalStrings::new(GlobalConfig::new()).unwrap();
/// let iq = Stanza::iq_get(
///     &strings,
///     Some("example.com"),
///     Some("alice@example.com"),
///     Some("42"),
///     Some(("urn:xmpp:ping", "ping")),
/// ).unwrap();
/// assert_eq!(iq.kind(), StanzaKind::Iq);
/// assert_eq!(iq.id(), Some("42"));
/// assert_eq!(iq.payload_name().as_deref(), Some("{urn:xmpp:ping}ping"));
/// ```
pub struct Stanza<'g> {
    doc: Document<'g>,
    root: NodeId,
    kind: StanzaKind,
}

impl<'g> fmt::Debug for Stanza<'g> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.to_xml() {
            Ok(xml) => write!(f, "Stanza({xml})"),
            Err(err) => write!(f, "Stanza(<encode error: {err}>)"),
        }
    }
}

impl<'g> Stanza<'g> {
    /// Wrap an existing `exi::dom::Document<'g>`, validating its root element.
    pub fn from_document(doc: Document<'g>) -> Result<Self, StanzaCodecError> {
        let root = doc.root().ok_or(StanzaCodecError::EmptyDocument)?;
        let local = doc
            .name(root)
            .map(|n| n.local_name())
            .ok_or(StanzaCodecError::EmptyDocument)?;
        let kind = StanzaKind::parse(local)
            .ok_or_else(|| StanzaCodecError::NotAStanza(local.to_owned()))?;
        Ok(Self { doc, root, kind })
    }

    /// Parse a UTF-8 XML stanza document.
    pub fn from_xml(strings: &'g GlobalStrings, xml: &[u8]) -> Result<Self, StanzaCodecError> {
        let doc = Document::parse_xml(strings, xml)?;
        Self::from_document(doc)
    }

    /// Decode an EXI stanza document using `grammars`.
    pub fn from_exi(
        strings: &'g GlobalStrings,
        data: &[u8],
        grammars: &Grammars<'g>,
    ) -> Result<Self, StanzaCodecError> {
        let doc = Document::parse_exi(strings, data, grammars)?;
        Self::from_document(doc)
    }

    /// Decode either EXI or UTF-8 XML bytes automatically using [`Document::parse_wire`].
    pub fn from_wire(
        strings: &'g GlobalStrings,
        data: &[u8],
        grammars: &Grammars<'g>,
    ) -> Result<Self, StanzaCodecError> {
        let doc = Document::parse_wire(strings, data, grammars)?;
        Self::from_document(doc)
    }

    /// Serialize this stanza as XML text (without an XML declaration).
    pub fn to_xml(&self) -> Result<String, StanzaCodecError> {
        Ok(self.doc.to_xml()?)
    }

    /// Encode this stanza as EXI bytes using `grammars` and `opts`.
    pub fn to_exi(
        &self,
        grammars: &Grammars<'g>,
        opts: Options,
    ) -> Result<Vec<u8>, StanzaCodecError> {
        Ok(self.doc.to_exi(grammars, opts)?)
    }

    /// Deep-clone this stanza into a new independent `Document<'g>`.
    pub fn try_clone(&self) -> Result<Stanza<'g>, StanzaCodecError> {
        let new_doc = self.doc.try_clone()?;
        Self::from_document(new_doc)
    }

    /// Borrow the underlying [`Document`].
    pub fn document(&self) -> &Document<'g> {
        &self.doc
    }

    /// Mutably borrow the underlying [`Document`].
    pub fn document_mut(&mut self) -> &mut Document<'g> {
        &mut self.doc
    }

    /// Consume this wrapper and return the underlying [`Document`].
    pub fn into_document(self) -> Document<'g> {
        self.doc
    }

    /// The root element [`NodeId`].
    pub fn root(&self) -> NodeId {
        self.root
    }

    /// Stanza element kind (`Iq`, `Message`, or `Presence`).
    pub fn kind(&self) -> StanzaKind {
        self.kind
    }

    /// Namespace URI of the stanza root element (`""` if un-namespaced).
    pub fn namespace(&self) -> &str {
        self.doc.name(self.root).map(|n| n.uri()).unwrap_or("")
    }

    /// Borrow a string root element attribute without allocating.
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.doc.attribute_str(self.root, name)
    }

    /// Read a root element attribute as an owned `String` (handles typed values too).
    pub fn attr_string(&self, name: &str) -> Option<String> {
        self.doc.attribute(self.root, name)
    }

    /// Set or remove a root element attribute.
    pub fn set_attr(&mut self, name: &str, value: Option<&str>) -> Result<(), exi::Error> {
        match value {
            Some(v) => {
                self.doc.set_attribute(self.root, name, v)?;
            }
            None => {
                let _ = self.doc.remove_attribute(self.root, name);
            }
        }
        Ok(())
    }

    /// The `id` attribute (zero-allocation borrow).
    pub fn id(&self) -> Option<&str> {
        self.attr("id")
    }

    /// Set or remove the `id` attribute.
    pub fn set_id(&mut self, value: Option<&str>) -> Result<(), exi::Error> {
        self.set_attr("id", value)
    }

    /// The `type` attribute (zero-allocation borrow).
    pub fn stanza_type(&self) -> Option<&str> {
        self.attr("type")
    }

    /// Set or remove the `type` attribute.
    pub fn set_stanza_type(&mut self, value: Option<&str>) -> Result<(), exi::Error> {
        self.set_attr("type", value)
    }

    /// Raw `to` attribute string (zero-allocation borrow).
    pub fn to_raw(&self) -> Option<&str> {
        self.attr("to")
    }

    /// Parsed `to` [`JID`], if present and valid.
    pub fn to(&self) -> Option<JID> {
        self.to_raw().and_then(|s| JID::parse(s).ok())
    }

    /// Set or remove the `to` attribute.
    pub fn set_to(&mut self, value: Option<&JID>) -> Result<(), exi::Error> {
        let s = value.map(JID::to_string);
        self.set_attr("to", s.as_deref())
    }

    /// Raw `from` attribute string (zero-allocation borrow).
    pub fn from_raw(&self) -> Option<&str> {
        self.attr("from")
    }

    /// Parsed `from` [`JID`], if present and valid.
    pub fn from(&self) -> Option<JID> {
        self.from_raw().and_then(|s| JID::parse(s).ok())
    }

    /// Set or remove the `from` attribute.
    pub fn set_from(&mut self, value: Option<&JID>) -> Result<(), exi::Error> {
        let s = value.map(JID::to_string);
        self.set_attr("from", s.as_deref())
    }

    /// First child element of the stanza root, if any.
    pub fn payload(&self) -> Option<NodeId> {
        self.doc.first_element_child(self.root)
    }

    /// Clark-notation name (`{ns}local` or `local`) of the first child element.
    pub fn payload_name(&self) -> Option<String> {
        let child = self.payload()?;
        let name = self.doc.name(child)?;
        Some(format_clark_name(&name))
    }

    /// Namespace URI of the first child element, if non-empty.
    pub fn payload_ns(&self) -> Option<String> {
        let child = self.payload()?;
        let name = self.doc.name(child)?;
        let uri = name.uri();
        if uri.is_empty() {
            None
        } else {
            Some(uri.to_owned())
        }
    }

    /// Whether this stanza is an IQ `get` or `set` request.
    pub fn is_iq_request(&self) -> bool {
        self.kind == StanzaKind::Iq && matches!(self.stanza_type(), Some("get" | "set"))
    }

    /// Whether this stanza is an IQ `result` or `error` reply.
    pub fn is_iq_reply(&self) -> bool {
        self.kind == StanzaKind::Iq && matches!(self.stanza_type(), Some("result" | "error"))
    }

    /// Whether `type == "error"`.
    pub fn is_error(&self) -> bool {
        self.stanza_type() == Some("error")
    }

    /// Parse the `<error/>` child into a [`StanzaError`] if `type == "error"`.
    pub fn error(&self) -> Option<StanzaError> {
        if !self.is_error() {
            return None;
        }
        for child in self.doc.children(self.root) {
            if self.doc.kind(child) == exi::dom::NodeKind::Element
                && self
                    .doc
                    .name(child)
                    .is_some_and(|n| n.local_name() == "error")
            {
                return Some(StanzaError::from_element(&self.doc, child));
            }
        }
        None
    }

    /// Evaluate an XPath 4.0 expression against this stanza using `exege`.
    pub fn xpath(&self, expr: &str, namespaces: &[(&str, &str)]) -> Result<Sequence, exege::Error> {
        let mut sc = StaticContext::new();
        for (prefix, uri) in namespaces {
            sc.bind_namespace(prefix, uri);
        }
        let compiled = sc.compile(expr)?;
        let ctx = DynamicContext::from_doc(&self.doc);
        compiled.evaluate(&ctx)
    }

    /// Construct an error reply stanza swapping `from` and `to`, preserving root namespace.
    pub fn make_error(
        &self,
        strings: &'g GlobalStrings,
        error: &StanzaError,
    ) -> Result<Stanza<'g>, StanzaCodecError> {
        let ns = self.namespace();
        let mut doc = Document::new(strings);
        let root = if ns.is_empty() {
            doc.new_element(self.kind.as_str())?
        } else {
            doc.new_element((ns, self.kind.as_str()))?
        };
        doc.set_root(root)?;
        doc.set_attribute(root, "type", "error")?;
        if let Some(id) = self.id() {
            doc.set_attribute(root, "id", id)?;
        }
        if let Some(frm) = self.from_raw() {
            doc.set_attribute(root, "to", frm)?;
        }
        if let Some(to) = self.to_raw() {
            doc.set_attribute(root, "from", to)?;
        }
        let err_el = error.to_element_in_ns(&mut doc, ns)?;
        doc.append_child(root, err_el)?;
        Ok(Stanza {
            doc,
            root,
            kind: self.kind,
        })
    }

    /// Construct an IQ `type="result"` reply swapping `from` and `to`, preserving root namespace.
    pub fn make_iq_result(
        &self,
        strings: &'g GlobalStrings,
    ) -> Result<Stanza<'g>, StanzaCodecError> {
        let ns = self.namespace();
        let mut doc = Document::new(strings);
        let root = if ns.is_empty() {
            doc.new_element("iq")?
        } else {
            doc.new_element((ns, "iq"))?
        };
        doc.set_root(root)?;
        doc.set_attribute(root, "type", "result")?;
        if let Some(id) = self.id() {
            doc.set_attribute(root, "id", id)?;
        }
        if let Some(frm) = self.from_raw() {
            doc.set_attribute(root, "to", frm)?;
        }
        if let Some(to) = self.to_raw() {
            doc.set_attribute(root, "from", to)?;
        }
        Ok(Stanza {
            doc,
            root,
            kind: StanzaKind::Iq,
        })
    }

    /// Build an IQ stanza with optional empty payload element.
    pub fn iq(
        strings: &'g GlobalStrings,
        iq_type: &str,
        to: Option<&str>,
        from: Option<&str>,
        id: Option<&str>,
        payload: Option<(&str, &str)>,
    ) -> Result<Stanza<'g>, StanzaCodecError> {
        let mut doc = Document::new(strings);
        let root = doc.new_element("iq")?;
        doc.set_root(root)?;
        let generated_id;
        let id_val = match id {
            Some(explicit) => explicit,
            None => {
                generated_id = next_stanza_id();
                &generated_id
            }
        };
        doc.set_attributes(root, &[("type", iq_type), ("id", id_val)])?;
        if let Some(to) = to {
            doc.set_attribute(root, "to", to)?;
        }
        if let Some(from) = from {
            doc.set_attribute(root, "from", from)?;
        }
        if let Some((ns, local)) = payload {
            let child = if ns.is_empty() {
                doc.new_element(local)?
            } else {
                doc.new_element((ns, local))?
            };
            doc.append_child(root, child)?;
        }
        Ok(Stanza {
            doc,
            root,
            kind: StanzaKind::Iq,
        })
    }

    /// Shorthand for `Stanza::iq(strings, "get", ...)`.
    pub fn iq_get(
        strings: &'g GlobalStrings,
        to: Option<&str>,
        from: Option<&str>,
        id: Option<&str>,
        payload: Option<(&str, &str)>,
    ) -> Result<Stanza<'g>, StanzaCodecError> {
        Self::iq(strings, "get", to, from, id, payload)
    }

    /// Shorthand for `Stanza::iq(strings, "set", ...)`.
    pub fn iq_set(
        strings: &'g GlobalStrings,
        to: Option<&str>,
        from: Option<&str>,
        id: Option<&str>,
        payload: Option<(&str, &str)>,
    ) -> Result<Stanza<'g>, StanzaCodecError> {
        Self::iq(strings, "set", to, from, id, payload)
    }

    /// Build a `<message/>` stanza with optional `<body/>`.
    pub fn message(
        strings: &'g GlobalStrings,
        to: Option<&str>,
        from: Option<&str>,
        mtype: &str,
        id: Option<&str>,
        body: Option<&str>,
    ) -> Result<Stanza<'g>, StanzaCodecError> {
        let mut doc = Document::new(strings);
        let root = doc.new_element("message")?;
        doc.set_root(root)?;
        doc.set_attribute(root, "type", mtype)?;
        if let Some(id) = id {
            doc.set_attribute(root, "id", id)?;
        }
        if let Some(to) = to {
            doc.set_attribute(root, "to", to)?;
        }
        if let Some(from) = from {
            doc.set_attribute(root, "from", from)?;
        }
        if let Some(body) = body {
            doc.new_child(root, "body", Some(body))?;
        }
        Ok(Stanza {
            doc,
            root,
            kind: StanzaKind::Message,
        })
    }

    /// Build a `<presence/>` stanza.
    pub fn presence(
        strings: &'g GlobalStrings,
        to: Option<&str>,
        from: Option<&str>,
        ptype: Option<&str>,
        id: Option<&str>,
        show: Option<&str>,
        status: Option<&str>,
    ) -> Result<Stanza<'g>, StanzaCodecError> {
        let mut doc = Document::new(strings);
        let root = doc.new_element("presence")?;
        doc.set_root(root)?;
        if let Some(ptype) = ptype {
            doc.set_attribute(root, "type", ptype)?;
        }
        if let Some(id) = id {
            doc.set_attribute(root, "id", id)?;
        }
        if let Some(to) = to {
            doc.set_attribute(root, "to", to)?;
        }
        if let Some(from) = from {
            doc.set_attribute(root, "from", from)?;
        }
        if let Some(show) = show {
            doc.new_child(root, "show", Some(show))?;
        }
        if let Some(status) = status {
            doc.new_child(root, "status", Some(status))?;
        }
        Ok(Stanza {
            doc,
            root,
            kind: StanzaKind::Presence,
        })
    }
}

/// Format an [`exi::Name`] in Clark notation (`{uri}local` or `local`).
pub(crate) fn format_clark_name(name: &Name<'_>) -> String {
    if name.uri().is_empty() {
        name.local_name().to_owned()
    } else {
        format!("{{{}}}{}", name.uri(), name.local_name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use exi::grammar::GrammarSet;
    use exi::strings::GlobalConfig;

    #[test]
    fn xml_and_exi_round_trip_and_envelope_peek() {
        let strings = GlobalStrings::new(GlobalConfig::new()).unwrap();
        let set = GrammarSet::schemaless();
        let grammars = set.attach(&strings).unwrap();

        let iq = Stanza::iq_get(
            &strings,
            Some("example.com"),
            Some("alice@example.com"),
            Some("42"),
            Some(("urn:xmpp:ping", "ping")),
        )
        .unwrap();
        assert_eq!(iq.kind(), StanzaKind::Iq);
        assert_eq!(iq.stanza_type(), Some("get"));
        assert_eq!(iq.id(), Some("42"));
        assert_eq!(iq.payload_name().as_deref(), Some("{urn:xmpp:ping}ping"));
        assert_eq!(iq.payload_ns().as_deref(), Some("urn:xmpp:ping"));
        assert!(iq.is_iq_request());
        assert!(!iq.is_iq_reply());

        let xml = iq.to_xml().unwrap();
        let from_xml = Stanza::from_wire(&strings, xml.as_bytes(), &grammars).unwrap();
        assert_eq!(
            from_xml.payload_name().as_deref(),
            Some("{urn:xmpp:ping}ping")
        );

        let exi_bytes = iq.to_exi(&grammars, Options::default()).unwrap();
        let peek = peek_exi_envelope(&exi_bytes, &grammars).unwrap();
        assert_eq!(peek.kind, StanzaKind::Iq);
        assert_eq!(peek.stanza_type.as_deref(), Some("get"));
        assert_eq!(peek.to.as_deref(), Some("example.com"));
        assert_eq!(peek.from.as_deref(), Some("alice@example.com"));
        assert_eq!(peek.id.as_deref(), Some("42"));
        assert_eq!(peek.payload_name.as_deref(), Some("{urn:xmpp:ping}ping"));

        let from_exi = Stanza::from_wire(&strings, &exi_bytes, &grammars).unwrap();
        assert_eq!(from_exi.id(), Some("42"));
        assert_eq!(from_exi.to(), Some(JID::parse("example.com").unwrap()));
        assert_eq!(
            from_exi.payload_name().as_deref(),
            Some("{urn:xmpp:ping}ping")
        );
    }

    #[test]
    fn error_result_and_clone() {
        let strings = GlobalStrings::new(GlobalConfig::new()).unwrap();
        let req = Stanza::iq_get(
            &strings,
            Some("example.com"),
            Some("alice@example.com"),
            Some("99"),
            Some(("urn:xmpp:unknown", "q")),
        )
        .unwrap();

        let err = req
            .make_error(&strings, &StanzaError::service_unavailable())
            .unwrap();
        assert!(err.is_error());
        assert!(err.is_iq_reply());
        assert_eq!(err.to().unwrap().full(), "alice@example.com");
        assert_eq!(err.from().unwrap().full(), "example.com");
        assert_eq!(err.error().unwrap().condition, "service-unavailable");

        let seq = err
            .xpath("//e:service-unavailable", &[("e", STANZA_ERROR_NS)])
            .unwrap();
        assert!(!seq.is_empty());

        let res = req.make_iq_result(&strings).unwrap();
        assert_eq!(res.stanza_type(), Some("result"));
        assert_eq!(res.id(), Some("99"));

        let mut cloned = req.try_clone().unwrap();
        cloned.set_attr("id", Some("100")).unwrap();
        assert_eq!(req.id(), Some("99"));
        assert_eq!(cloned.id(), Some("100"));
    }

    #[test]
    fn preserves_jabber_client_namespace_on_replies() {
        let strings = GlobalStrings::new(GlobalConfig::new()).unwrap();
        let req = Stanza::from_xml(
            &strings,
            br#"<iq xmlns="jabber:client" type="get" id="jc-1" to="example.com" from="alice@example.com/web"><ping xmlns="urn:xmpp:ping"/></iq>"#,
        )
        .unwrap();
        assert_eq!(req.namespace(), crate::protocol::JABBER_CLIENT_NS);

        let err = req
            .make_error(&strings, &StanzaError::service_unavailable())
            .unwrap();
        assert_eq!(err.namespace(), crate::protocol::JABBER_CLIENT_NS);
        let err_xml = err.to_xml().unwrap();
        assert!(err_xml.contains(r#"xmlns="jabber:client""#));
        assert!(err_xml.contains(r#"<error type="cancel">"#));
        assert!(!err_xml.contains(r#"xmlns="""#));

        let res = req.make_iq_result(&strings).unwrap();
        assert_eq!(res.namespace(), crate::protocol::JABBER_CLIENT_NS);
        assert!(res.to_xml().unwrap().contains(r#"xmlns="jabber:client""#));
    }

    #[test]
    fn rejects_non_stanza_document() {
        let strings = GlobalStrings::new(GlobalConfig::new()).unwrap();
        let err = Stanza::from_xml(&strings, b"<other/>").unwrap_err();
        assert!(matches!(err, StanzaCodecError::NotAStanza(_)));
    }
}
