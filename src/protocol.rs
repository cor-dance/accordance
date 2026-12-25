// Copyright (C) 2026 Arc Riley
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Protocol-neutral XML namespaces, wire encoding, and EXI codec configuration.
//!
//! All default namespaces follow RFC/XEP conventions rather than naming any
//! specific software stack:
//! - Framing (`<open/>`, `<close/>`): [`FRAMING_NS`] (RFC 7395).
//! - Interest control (`<interests/>`): [`INTEREST_NS`] (proto-XEP versioned URI).
//! - Stanza errors: [`STANZA_ERROR_NS`] (RFC 6120).
//! - Discovery: [`DISCO_INFO_NS`], [`DISCO_ITEMS_NS`] (XEP-0030).

use std::fmt;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;

use exi::grammar::{GrammarRegistry, GrammarSet, Grammars};
use exi::strings::GlobalStrings;
use exi::{Coding, Header, Options};
use serde::{Deserialize, Serialize};

/// RFC 7395 XMPP framing namespace (`<open/>` and `<close/>`).
pub const FRAMING_NS: &str = "urn:ietf:params:xml:ns:xmpp-framing";

/// Proto-XEP versioned namespace for declarative stanza interest announcements.
pub const INTEREST_NS: &str = "urn:xmpp:interest:0";

/// RFC 6120 stanza error condition namespace.
pub const STANZA_ERROR_NS: &str = "urn:ietf:params:xml:ns:xmpp-stanzas";

/// XEP-0030 Service Discovery info namespace.
pub const DISCO_INFO_NS: &str = "http://jabber.org/protocol/disco#info";

/// XEP-0030 Service Discovery items namespace.
pub const DISCO_ITEMS_NS: &str = "http://jabber.org/protocol/disco#items";

/// RFC 6120 client-to-server stanza content namespace.
pub const JABBER_CLIENT_NS: &str = "jabber:client";

/// RFC 6120 server-to-server stanza content namespace.
pub const JABBER_SERVER_NS: &str = "jabber:server";

/// RFC 6120 / RFC 7590 `id-on-xmppAddr` SubjectAltName OID.
pub const XMPP_ADDR_OID: &str = "1.3.6.1.5.5.7.8.5";

/// Default maximum length-prefixed wire frame size (1 MiB).
pub const DEFAULT_MAX_FRAME_SIZE: usize = 1024 * 1024;

/// Default bounded outbound frame queue capacity per connected peer or upstream link.
pub const DEFAULT_OUTBOUND_QUEUE_CAPACITY: usize = 1024;

/// Configurable framing and interest control namespaces.
///
/// Keeping these configurable allows deployments to adopt future XEP
/// namespace revisions or interoperate with alternate namespaces without
/// rebuilding the router.
///
/// ```
/// use accordance::{FRAMING_NS, INTEREST_NS, ProtocolNamespaces};
/// let ns = ProtocolNamespaces::default();
/// assert!(ns.is_framing_ns(FRAMING_NS));
/// assert!(ns.is_interest_ns(INTEREST_NS));
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProtocolNamespaces {
    /// Outbound namespace URI for `<open/>` and `<close/>`.
    pub framing: String,
    /// Outbound namespace URI for `<interests/>`.
    pub interest: String,
    /// Additional inbound namespace URIs accepted for `<open/>` / `<close/>`.
    pub accepted_framing: Vec<String>,
    /// Additional inbound namespace URIs accepted for `<interests/>`.
    pub accepted_interest: Vec<String>,
}

impl Default for ProtocolNamespaces {
    fn default() -> Self {
        Self {
            framing: FRAMING_NS.to_owned(),
            interest: INTEREST_NS.to_owned(),
            accepted_framing: Vec::new(),
            accepted_interest: Vec::new(),
        }
    }
}

impl ProtocolNamespaces {
    /// Create a namespace config with custom outbound framing and interest URIs.
    pub fn with_uris(framing: impl Into<String>, interest: impl Into<String>) -> Self {
        Self {
            framing: framing.into(),
            interest: interest.into(),
            accepted_framing: Vec::new(),
            accepted_interest: Vec::new(),
        }
    }

    /// Accept an additional inbound framing namespace URI.
    pub fn accept_framing(mut self, uri: impl Into<String>) -> Self {
        self.accepted_framing.push(uri.into());
        self
    }

    /// Accept an additional inbound interest namespace URI.
    pub fn accept_interest(mut self, uri: impl Into<String>) -> Self {
        self.accepted_interest.push(uri.into());
        self
    }

    /// Returns `true` if `uri` matches the configured or accepted framing namespaces.
    pub fn is_framing_ns(&self, uri: &str) -> bool {
        uri == self.framing || self.accepted_framing.iter().any(|u| u == uri)
    }

    /// Returns `true` if `uri` matches the configured or accepted interest namespaces.
    pub fn is_interest_ns(&self, uri: &str) -> bool {
        uri == self.interest || self.accepted_interest.iter().any(|u| u == uri)
    }
}

/// Wire encoding mode for outbound frames.
///
/// Inbound frames are auto-detected via [`exi::header::sniff`] so routers can
/// seamlessly accept both UTF-8 XML and EXI frames on a link.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WireEncoding {
    /// UTF-8 encoded XML 1.0 document per frame.
    #[default]
    Xml,
    /// W3C EXI 1.0 encoded document per frame.
    Exi,
}

impl fmt::Display for WireEncoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireEncoding::Xml => f.write_str("xml"),
            WireEncoding::Exi => f.write_str("exi"),
        }
    }
}

impl FromStr for WireEncoding {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "xml" => Ok(WireEncoding::Xml),
            "exi" => Ok(WireEncoding::Exi),
            other => Err(format!(
                "unknown wire encoding: {other:?} (expected 'xml' or 'exi')"
            )),
        }
    }
}

/// Shared, thread-safe (`Send + Sync`) EXI grammar and encoding options.
///
/// Supports a default grammar set plus optional named `(schema_id, GrammarSet)`
/// entries resolved at decode time via [`exi::grammar::GrammarRegistry`].
#[derive(Clone)]
pub struct ExiCodecConfig {
    /// Default grammar set (schema-less by default, or loaded from `.exig`).
    pub grammars: Arc<GrammarSet>,
    /// Optional additional schema-informed grammars keyed by EXI `schemaId`.
    pub named_grammars: Vec<(String, Arc<GrammarSet>)>,
    /// EXI coding options for outbound frames.
    pub options: Options,
    /// Header format written on outbound EXI frames.
    pub header: Header,
}

impl fmt::Debug for ExiCodecConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExiCodecConfig")
            .field("schema_informed", &self.grammars.is_schema_informed())
            .field("named_grammar_count", &self.named_grammars.len())
            .field("options", &self.options)
            .field("header", &self.header)
            .finish()
    }
}

impl Default for ExiCodecConfig {
    fn default() -> Self {
        let options = Options::builder()
            .coding(Coding::BitPacked)
            .build()
            .expect("default EXI options must be valid");
        Self {
            grammars: Arc::new(GrammarSet::schemaless()),
            named_grammars: Vec::new(),
            options,
            header: Header::WithOptions { cookie: false },
        }
    }
}

impl ExiCodecConfig {
    /// Construct a schema-less configuration with byte-aligned EXI output.
    pub fn byte_aligned() -> Self {
        let options = Options::builder()
            .coding(Coding::ByteAligned)
            .build()
            .expect("byte-aligned EXI options must be valid");
        Self {
            grammars: Arc::new(GrammarSet::schemaless()),
            named_grammars: Vec::new(),
            options,
            header: Header::WithOptions { cookie: false },
        }
    }

    /// Construct a configuration from raw `.exig` grammar bytes.
    pub fn from_exig_bytes(exig: &[u8]) -> Result<Self, exi::Error> {
        let set = GrammarSet::from_exig(exig)?;
        Ok(Self {
            grammars: Arc::new(set),
            ..Self::default()
        })
    }

    /// Load a `.exig` grammar file from disk.
    pub fn from_exig_file(path: impl AsRef<Path>) -> Result<Self, std::io::Error> {
        let bytes = std::fs::read(path)?;
        Self::from_exig_bytes(&bytes)
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err.to_string()))
    }

    /// Register an additional grammar set under an explicit EXI `schemaId`.
    pub fn register_grammar(
        mut self,
        schema_id: impl Into<String>,
        grammars: Arc<GrammarSet>,
    ) -> Self {
        self.named_grammars.push((schema_id.into(), grammars));
        self
    }

    /// Attach the default and all named grammars to a worker's `GlobalStrings`.
    pub fn attach_all<'g>(
        &'g self,
        strings: &'g GlobalStrings,
    ) -> Result<AttachedGrammars<'g>, exi::Error> {
        let default = self.grammars.attach(strings)?;
        let mut named = Vec::with_capacity(self.named_grammars.len());
        for (id, set) in &self.named_grammars {
            named.push((id.clone(), set.attach(strings)?));
        }
        Ok(AttachedGrammars { default, named })
    }
}

/// Worker-local attached grammars ready to build an [`exi::grammar::GrammarRegistry`].
pub struct AttachedGrammars<'g> {
    pub default: Grammars<'g>,
    pub named: Vec<(String, Grammars<'g>)>,
}

impl<'g> AttachedGrammars<'g> {
    /// Build a [`GrammarRegistry`] borrowing these attached grammars.
    pub fn registry(&'g self) -> GrammarRegistry<'g> {
        let mut reg = GrammarRegistry::new(&self.default);
        for (id, g) in &self.named {
            reg.register(id.as_str(), g);
        }
        reg
    }
}
