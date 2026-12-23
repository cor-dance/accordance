// Copyright (C) 2026 Arc Riley
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Length-prefixed `<open/>` / `<close/>` framing, XML/EXI wire codec,
//! TLS 1.3 mutual TLS (`rustls`), SAN-based ACL enforcement, and async
//! router server/client transport.

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;

use exi::dom::Document;
use exi::grammar::{GrammarRegistry, Grammars};
use exi::header::{Sniff, sniff};
use exi::strings::{GlobalConfig, GlobalStrings};
use exi::{Limits, Writer, WriterConfig};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig as RustlsServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::index::OwnerId;
use crate::interest::{
    Interest, InterestMode, InterestRole, decode_interests_doc, encode_interests_doc,
};
use crate::jid::JID;
use crate::protocol::{
    DEFAULT_MAX_FRAME_SIZE, ExiCodecConfig, ProtocolNamespaces, WireEncoding, XMPP_ADDR_OID,
};
use crate::router::{HandlerError, Router, async_handler};
use crate::stanza::{Stanza, StanzaError, StanzaKind};

/// Errors produced by framing, TLS, ACL, or transport I/O.
#[derive(Debug)]
pub enum TransportError {
    Io(std::io::Error),
    Exi(exi::Error),
    Tls(String),
    FrameTooLarge { len: usize, max: usize },
    Protocol(String),
    AclDenied(String),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::Exi(err) => write!(f, "EXI/XML error: {err}"),
            Self::Tls(msg) => write!(f, "TLS error: {msg}"),
            Self::FrameTooLarge { len, max } => {
                write!(f, "frame size {len} exceeds maximum {max} bytes")
            }
            Self::Protocol(msg) => write!(f, "protocol error: {msg}"),
            Self::AclDenied(msg) => write!(f, "ACL denied: {msg}"),
        }
    }
}

impl std::error::Error for TransportError {}

impl From<std::io::Error> for TransportError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<exi::Error> for TransportError {
    fn from(err: exi::Error) -> Self {
        Self::Exi(err)
    }
}

/// Abstract frame boundary codec so framing can evolve independently of routing.
pub trait FrameCodec: Send + Sync {
    /// Read the next payload frame, or `Ok(None)` on clean EOF.
    fn read_frame<'a, R: AsyncRead + Unpin + Send>(
        &'a self,
        reader: &'a mut R,
    ) -> impl std::future::Future<Output = Result<Option<Vec<u8>>, TransportError>> + Send + 'a;

    /// Write a single payload frame.
    fn write_frame<'a, W: AsyncWrite + Unpin + Send>(
        &'a self,
        writer: &'a mut W,
        payload: &'a [u8],
    ) -> impl std::future::Future<Output = Result<(), TransportError>> + Send + 'a;
}

/// 4-byte big-endian unsigned length-prefixed framing matching the reference transport.
#[derive(Copy, Clone, Debug)]
pub struct LengthPrefixedFraming {
    pub max_frame_size: usize,
}

impl Default for LengthPrefixedFraming {
    fn default() -> Self {
        Self {
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
        }
    }
}

impl FrameCodec for LengthPrefixedFraming {
    async fn read_frame<R: AsyncRead + Unpin + Send>(
        &self,
        reader: &mut R,
    ) -> Result<Option<Vec<u8>>, TransportError> {
        let mut header = [0u8; 4];
        match reader.read_exact(&mut header).await {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(err) => return Err(TransportError::Io(err)),
        }
        let len = u32::from_be_bytes(header) as usize;
        if len > self.max_frame_size {
            return Err(TransportError::FrameTooLarge {
                len,
                max: self.max_frame_size,
            });
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).await?;
        Ok(Some(buf))
    }

    async fn write_frame<W: AsyncWrite + Unpin + Send>(
        &self,
        writer: &mut W,
        payload: &[u8],
    ) -> Result<(), TransportError> {
        if payload.len() > self.max_frame_size {
            return Err(TransportError::FrameTooLarge {
                len: payload.len(),
                max: self.max_frame_size,
            });
        }
        let header = (payload.len() as u32).to_be_bytes();
        writer.write_all(&header).await?;
        writer.write_all(payload).await?;
        writer.flush().await?;
        Ok(())
    }
}

/// Decoded wire-level message.
pub enum WireMessage<'g> {
    /// `<open/>` stream header.
    Open {
        to: Option<String>,
        from: Option<String>,
        version: Option<String>,
    },
    /// `<close/>` stream terminator.
    Close,
    /// `<interests/>` control announcement.
    Interests {
        mode: InterestMode,
        interests: Vec<Interest>,
    },
    /// Top-level `<error/>` control reply (e.g., ACL rejection).
    ControlError(StanzaError),
    /// Normal XMPP stanza (`<iq/>`, `<message/>`, `<presence/>`).
    Stanza(Stanza<'g>),
}

/// Decode a raw XML or EXI frame into a [`WireMessage`] using `grammars`.
pub fn decode_wire_message<'g>(
    strings: &'g GlobalStrings,
    frame: &[u8],
    grammars: &Grammars<'g>,
    namespaces: &ProtocolNamespaces,
) -> Result<WireMessage<'g>, TransportError> {
    let doc = Document::parse_wire(strings, frame, grammars)?;
    decode_wire_doc(doc, namespaces)
}

/// Decode a raw XML or EXI frame, resolving EXI `schemaId` through `registry`.
pub fn decode_wire_message_with_registry<'g>(
    strings: &'g GlobalStrings,
    frame: &[u8],
    registry: &GrammarRegistry<'g>,
    namespaces: &ProtocolNamespaces,
) -> Result<WireMessage<'g>, TransportError> {
    let doc = match sniff(frame) {
        Sniff::Exi { .. } => {
            let grammars = registry.grammars_for_stream(frame, &Limits::default())?;
            Document::parse_exi(strings, frame, grammars)?
        }
        Sniff::NotExi | Sniff::NeedMoreData => Document::parse_xml(strings, frame)?,
    };
    decode_wire_doc(doc, namespaces)
}

fn decode_wire_doc<'g>(
    doc: Document<'g>,
    namespaces: &ProtocolNamespaces,
) -> Result<WireMessage<'g>, TransportError> {
    let root = doc
        .root()
        .ok_or_else(|| TransportError::Protocol("empty document frame".to_owned()))?;
    let name = doc
        .name(root)
        .ok_or_else(|| TransportError::Protocol("document root has no name".to_owned()))?;
    let uri = name.uri();
    let local = name.local_name();

    if local == "open" && namespaces.is_framing_ns(uri) {
        return Ok(WireMessage::Open {
            to: doc.attribute_str(root, "to").map(str::to_owned),
            from: doc.attribute_str(root, "from").map(str::to_owned),
            version: doc.attribute_str(root, "version").map(str::to_owned),
        });
    }
    if local == "close" && namespaces.is_framing_ns(uri) {
        return Ok(WireMessage::Close);
    }
    if local == "interests" && namespaces.is_interest_ns(uri) {
        let (mode, interests) = decode_interests_doc(&doc, namespaces)
            .map_err(|err| TransportError::Protocol(err.to_string()))?;
        return Ok(WireMessage::Interests { mode, interests });
    }
    if local == "error" {
        return Ok(WireMessage::ControlError(StanzaError::from_element(
            &doc, root,
        )));
    }
    if StanzaKind::parse(local).is_some() {
        let stanza =
            Stanza::from_document(doc).map_err(|err| TransportError::Protocol(err.to_string()))?;
        return Ok(WireMessage::Stanza(stanza));
    }

    Err(TransportError::Protocol(format!(
        "unrecognized root element {{{uri}}}{local}"
    )))
}

/// Encode an `exi::dom::Document` using the selected [`WireEncoding`].
pub fn encode_doc<'g>(
    doc: &Document<'g>,
    encoding: WireEncoding,
    grammars: &Grammars<'g>,
    exi_cfg: &ExiCodecConfig,
) -> Result<Vec<u8>, TransportError> {
    match encoding {
        WireEncoding::Xml => Ok(doc.to_xml()?.into_bytes()),
        WireEncoding::Exi => {
            let cfg = WriterConfig::new(exi_cfg.options.clone(), grammars).header(exi_cfg.header);
            let mut writer = Writer::new(Vec::new(), cfg)?;
            doc.write(&mut writer)?;
            Ok(writer.into_sink())
        }
    }
}

/// Build and encode an `<open/>` framing frame.
pub fn encode_open(
    strings: &GlobalStrings,
    namespaces: &ProtocolNamespaces,
    to: &str,
    from: Option<&str>,
    encoding: WireEncoding,
    grammars: &Grammars<'_>,
    exi_cfg: &ExiCodecConfig,
) -> Result<Vec<u8>, TransportError> {
    let mut doc = Document::new(strings);
    let root = doc.new_element((namespaces.framing.as_str(), "open"))?;
    doc.set_root(root)?;
    doc.set_attribute(root, "to", to)?;
    if let Some(frm) = from {
        doc.set_attribute(root, "from", frm)?;
    }
    doc.set_attribute(root, "version", "1.0")?;
    encode_doc(&doc, encoding, grammars, exi_cfg)
}

/// Build and encode a `<close/>` framing frame.
pub fn encode_close(
    strings: &GlobalStrings,
    namespaces: &ProtocolNamespaces,
    encoding: WireEncoding,
    grammars: &Grammars<'_>,
    exi_cfg: &ExiCodecConfig,
) -> Result<Vec<u8>, TransportError> {
    let mut doc = Document::new(strings);
    let root = doc.new_element((namespaces.framing.as_str(), "close"))?;
    doc.set_root(root)?;
    encode_doc(&doc, encoding, grammars, exi_cfg)
}

/// Build and encode an `<interests/>` control frame.
pub fn encode_interests(
    strings: &GlobalStrings,
    namespaces: &ProtocolNamespaces,
    mode: InterestMode,
    interests: &[Interest],
    encoding: WireEncoding,
    grammars: &Grammars<'_>,
    exi_cfg: &ExiCodecConfig,
) -> Result<Vec<u8>, TransportError> {
    let doc = encode_interests_doc(strings, &namespaces.interest, mode, interests)
        .map_err(|err| TransportError::Protocol(err.to_string()))?;
    encode_doc(&doc, encoding, grammars, exi_cfg)
}

/// Build and encode a top-level `<error/>` control frame.
pub fn encode_control_error(
    strings: &GlobalStrings,
    error: &StanzaError,
    encoding: WireEncoding,
    grammars: &Grammars<'_>,
    exi_cfg: &ExiCodecConfig,
) -> Result<Vec<u8>, TransportError> {
    let mut doc = Document::new(strings);
    let root = error.to_element(&mut doc)?;
    doc.set_root(root)?;
    encode_doc(&doc, encoding, grammars, exi_cfg)
}

// ---------------------------------------------------------------------------
// TLS 1.3 mTLS & SAN Extraction
// ---------------------------------------------------------------------------

/// Filesystem paths for internal CA and per-instance TLS leaf credentials.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TlsPaths {
    pub ca_cert: PathBuf,
    pub cert: PathBuf,
    pub key: PathBuf,
}

/// In-memory DER credentials for TLS 1.3 mTLS.
#[derive(Clone, Debug)]
pub struct TlsMaterial {
    pub ca_certs: Vec<CertificateDer<'static>>,
    pub cert_chain: Vec<CertificateDer<'static>>,
    pub private_key: Arc<PrivateKeyDer<'static>>,
}

impl TlsMaterial {
    /// Load PEM-encoded CA bundle, leaf cert chain, and private key from disk.
    pub fn from_paths(paths: &TlsPaths) -> Result<Self, TransportError> {
        let ca_certs = load_pem_certs(&paths.ca_cert)?;
        let cert_chain = load_pem_certs(&paths.cert)?;
        let private_key = load_pem_key(&paths.key)?;
        Ok(Self {
            ca_certs,
            cert_chain,
            private_key: Arc::new(private_key),
        })
    }
}

fn load_pem_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, TransportError> {
    let file = File::open(path)
        .map_err(|e| TransportError::Tls(format!("failed to open cert {}: {e}", path.display())))?;
    let mut reader = BufReader::new(file);
    rustls_pki_types::pem::PemObject::pem_reader_iter(&mut reader)
        .collect::<Result<Vec<CertificateDer<'static>>, _>>()
        .map_err(|e| {
            TransportError::Tls(format!("failed to parse PEM certs {}: {e}", path.display()))
        })
}

fn load_pem_key(path: &Path) -> Result<PrivateKeyDer<'static>, TransportError> {
    let file = File::open(path)
        .map_err(|e| TransportError::Tls(format!("failed to open key {}: {e}", path.display())))?;
    let mut reader = BufReader::new(file);
    <PrivateKeyDer<'static> as rustls_pki_types::pem::PemObject>::from_pem_reader(&mut reader)
        .map_err(|e| {
            TransportError::Tls(format!("failed to parse PEM key {}: {e}", path.display()))
        })
}

fn build_root_store(ca_certs: &[CertificateDer<'static>]) -> Result<RootCertStore, TransportError> {
    let mut roots = RootCertStore::empty();
    for cert in ca_certs {
        roots
            .add(cert.clone())
            .map_err(|e| TransportError::Tls(format!("invalid CA cert: {e}")))?;
    }
    Ok(roots)
}

/// Build a TLS 1.3 mutual-TLS server config requiring client certificates signed by `ca_certs`.
#[allow(deprecated)]
pub fn build_server_config(
    material: &TlsMaterial,
) -> Result<Arc<RustlsServerConfig>, TransportError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let roots = Arc::new(build_root_store(&material.ca_certs)?);
    let verifier = WebPkiClientVerifier::builder_with_provider(roots, Arc::clone(&provider))
        .build()
        .map_err(|e| TransportError::Tls(format!("failed to build client verifier: {e}")))?;
    let cfg = RustlsServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TransportError::Tls(format!("TLS 1.3 config error: {e}")))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            material.cert_chain.clone(),
            material.private_key.clone_key(),
        )
        .map_err(|e| TransportError::Tls(format!("invalid server cert/key: {e}")))?;
    Ok(Arc::new(cfg))
}

/// Build a TLS 1.3 mutual-TLS client config presenting the instance leaf cert.
#[allow(deprecated)]
pub fn build_client_config(material: &TlsMaterial) -> Result<Arc<ClientConfig>, TransportError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let roots = build_root_store(&material.ca_certs)?;
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| TransportError::Tls(format!("TLS 1.3 config error: {e}")))?
        .with_root_certificates(roots)
        .with_client_auth_cert(
            material.cert_chain.clone(),
            material.private_key.clone_key(),
        )
        .map_err(|e| TransportError::Tls(format!("invalid client cert/key: {e}")))?;
    Ok(Arc::new(cfg))
}

/// Extract normalized SubjectAltName identities from a DER-encoded X.509 certificate.
///
/// Formats:
/// - `DNS:<name>`
/// - `URI:<uri>`
/// - `IP:<addr>`
/// - `email:<addr>`
/// - `xmppAddr:<jid>` (RFC 6120 / RFC 7590 OID `1.3.6.1.5.5.7.8.5`)
pub fn extract_san_identities(cert_der: &[u8]) -> Result<Vec<String>, TransportError> {
    let (_, cert) = X509Certificate::from_der(cert_der)
        .map_err(|e| TransportError::Tls(format!("failed to parse peer X.509 cert: {e}")))?;
    let mut out = Vec::new();
    let Ok(Some(ext)) = cert.subject_alternative_name() else {
        return Ok(out);
    };
    for name in &ext.value.general_names {
        match name {
            GeneralName::DNSName(dns) => out.push(format!("DNS:{dns}")),
            GeneralName::URI(uri) => out.push(format!("URI:{uri}")),
            GeneralName::RFC822Name(mail) => out.push(format!("email:{mail}")),
            GeneralName::IPAddress(bytes) => {
                if bytes.len() == 4 {
                    let ip = std::net::Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]);
                    out.push(format!("IP:{ip}"));
                } else if bytes.len() == 16 {
                    let arr: [u8; 16] = (*bytes).try_into().expect("16 bytes");
                    let ip = std::net::Ipv6Addr::from(arr);
                    out.push(format!("IP:{ip}"));
                }
            }
            GeneralName::OtherName(oid, value) => {
                if oid.to_id_string() == XMPP_ADDR_OID
                    && let Some(jid_str) = decode_der_utf8_string(value)
                {
                    out.push(format!("xmppAddr:{jid_str}"));
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

/// Unwrap an ASN.1 UTF8String (tag 0x0C) inside an `OtherName` `[0]` EXPLICIT wrapper.
fn decode_der_utf8_string(mut raw: &[u8]) -> Option<String> {
    // Strip optional [0] EXPLICIT wrapper (tag 0xA0) if x509-parser kept it.
    if raw.first() == Some(&0xA0) && raw.len() >= 2 {
        let (len, hdr) = parse_der_len(&raw[1..])?;
        let start = 1 + hdr;
        raw = raw.get(start..start + len)?;
    }
    if raw.first() == Some(&0x0C) && raw.len() >= 2 {
        let (len, hdr) = parse_der_len(&raw[1..])?;
        let start = 1 + hdr;
        let bytes = raw.get(start..start + len)?;
        return std::str::from_utf8(bytes).ok().map(str::to_owned);
    }
    std::str::from_utf8(raw).ok().map(str::to_owned)
}

fn parse_der_len(buf: &[u8]) -> Option<(usize, usize)> {
    let first = *buf.first()?;
    if first & 0x80 == 0 {
        return Some((first as usize, 1));
    }
    let num_bytes = (first & 0x7F) as usize;
    if num_bytes == 0 || num_bytes > std::mem::size_of::<usize>() || buf.len() < 1 + num_bytes {
        return None;
    }
    let mut len = 0usize;
    for &b in &buf[1..1 + num_bytes] {
        len = (len << 8) | (b as usize);
    }
    Some((len, 1 + num_bytes))
}

// ---------------------------------------------------------------------------
// SAN-based ACL
// ---------------------------------------------------------------------------

/// Router-side authorization rule binding a peer certificate SAN to permitted interests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclRule {
    /// Exact SAN identity string (e.g. `"DNS:ping.internal"`, `"URI:urn:xmpp:svc:ping"`, `"xmppAddr:ping.example.com"`).
    pub san: String,
    /// Allowed `to` patterns (`"*"`, `"*.domain"`, or exact JID).
    #[serde(default = "default_wild")]
    pub to_patterns: Vec<String>,
    /// Allowed payload patterns (`"*"`, `"{ns}*"`, or `"{ns}local"`).
    #[serde(default = "default_wild")]
    pub payload_patterns: Vec<String>,
    /// Allowed roles (`handler`, `tap`, `filter`).
    #[serde(default = "default_roles")]
    pub roles: Vec<InterestRole>,
}

fn default_wild() -> Vec<String> {
    vec!["*".to_owned()]
}

fn default_roles() -> Vec<InterestRole> {
    vec![
        InterestRole::Handler,
        InterestRole::Tap,
        InterestRole::Filter,
    ]
}

impl AclRule {
    fn allows(&self, interest: &Interest) -> bool {
        if !self.roles.contains(&interest.role) {
            return false;
        }
        if !self
            .to_patterns
            .iter()
            .any(|allowed| to_pattern_allows(allowed, &interest.to))
        {
            return false;
        }
        if !self
            .payload_patterns
            .iter()
            .any(|allowed| payload_pattern_allows(allowed, &interest.payload))
        {
            return false;
        }
        true
    }
}

/// Checks whether `allowed` subsumes `requested` for a `to` JID pattern.
fn to_pattern_allows(allowed: &str, requested: &str) -> bool {
    if allowed == "*" {
        return true;
    }
    if requested == "*" {
        return false;
    }
    if let Some(allowed_suffix) = allowed.strip_prefix("*.") {
        let a_norm = allowed_suffix.trim_end_matches('.').to_lowercase();
        if let Some(req_suffix) = requested.strip_prefix("*.") {
            let r_norm = req_suffix.trim_end_matches('.').to_lowercase();
            return r_norm == a_norm || r_norm.ends_with(&format!(".{a_norm}"));
        }
        return JID::parse(requested).is_ok_and(|j| j.matches(allowed));
    }
    if requested.starts_with("*.") {
        return false;
    }
    match (JID::parse(allowed), JID::parse(requested)) {
        (Ok(a), Ok(r)) => a == r,
        _ => allowed.eq_ignore_ascii_case(requested),
    }
}

/// Checks whether `allowed` subsumes `requested` for a payload Clark-name pattern.
fn payload_pattern_allows(allowed: &str, requested: &str) -> bool {
    if allowed == "*" {
        return true;
    }
    if requested == "*" {
        return false;
    }
    if allowed == requested {
        return true;
    }
    if allowed.ends_with("}*")
        && let Some((ns, _)) = requested.split_once('}')
    {
        return allowed.len() == ns.len() + 2
            && allowed.starts_with(ns)
            && allowed.as_bytes()[ns.len()] == b'}';
    }
    false
}

/// Authorization policy enforcing which SANs may declare which interests.
///
/// ```
/// use accordance::{AclPolicy, AclRule, Interest, InterestRole};
/// let policy = AclPolicy::from_rules(vec![AclRule {
///     san: "DNS:ping.internal".to_owned(),
///     to_patterns: vec!["*.example.com".to_owned()],
///     payload_patterns: vec!["{urn:xmpp:ping}*".to_owned()],
///     roles: vec![InterestRole::Handler],
/// }]);
/// let interest = Interest::default()
///     .with_to("example.com")
///     .with_payload("{urn:xmpp:ping}ping");
/// assert!(policy.authorize(&["DNS:ping.internal".to_owned()], &interest).is_ok());
/// ```
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AclPolicy {
    /// If `true`, allow all peers and all interests (development/unauthenticated tests only).
    pub allow_all: bool,
    /// Explicit allow rules (default-deny when `allow_all` is `false`).
    pub rules: Vec<AclRule>,
}

impl AclPolicy {
    /// Permissive policy allowing all interests (for local/dev use without mTLS).
    pub fn allow_all() -> Self {
        Self {
            allow_all: true,
            rules: Vec::new(),
        }
    }

    /// Strict default-deny policy using the provided rules.
    pub fn from_rules(rules: Vec<AclRule>) -> Self {
        Self {
            allow_all: false,
            rules,
        }
    }

    /// Verify that a peer presenting `peer_sans` is authorized to declare `interest`.
    pub fn authorize(
        &self,
        peer_sans: &[String],
        interest: &Interest,
    ) -> Result<(), TransportError> {
        if self.allow_all {
            return Ok(());
        }
        let allowed = self
            .rules
            .iter()
            .any(|rule| peer_sans.iter().any(|s| s == &rule.san) && rule.allows(interest));
        if allowed {
            Ok(())
        } else {
            Err(TransportError::AclDenied(format!(
                "SANs {peer_sans:?} not authorized for role={} to={} payload={}",
                interest.role, interest.to, interest.payload
            )))
        }
    }
}

// ---------------------------------------------------------------------------
// Server Configuration & Async RouterServer
// ---------------------------------------------------------------------------

/// Configuration for a listening [`RouterServer`].
#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub domain: String,
    pub listen_addr: SocketAddr,
    pub upstream_addr: Option<SocketAddr>,
    pub upstream_server_name: Option<String>,
    pub max_frame_size: usize,
    pub encoding: WireEncoding,
    pub namespaces: ProtocolNamespaces,
    pub exi_codec: ExiCodecConfig,
    pub tls: Option<TlsMaterial>,
    pub acl: AclPolicy,
}

impl ServerConfig {
    /// Minimal plaintext TCP configuration for tests and local development.
    pub fn plain_tcp(domain: impl Into<String>, listen_addr: SocketAddr) -> Self {
        Self {
            domain: domain.into(),
            listen_addr,
            upstream_addr: None,
            upstream_server_name: None,
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            encoding: WireEncoding::Xml,
            namespaces: ProtocolNamespaces::default(),
            exi_codec: ExiCodecConfig::default(),
            tls: None,
            acl: AclPolicy::allow_all(),
        }
    }
}

enum ServerEvent {
    PeerConnected {
        peer_id: u64,
        sans: Vec<String>,
        tx: mpsc::UnboundedSender<Vec<u8>>,
    },
    PeerFrame {
        peer_id: u64,
        frame: Vec<u8>,
    },
    PeerDisconnected {
        peer_id: u64,
    },
    UpstreamConnected {
        tx: mpsc::UnboundedSender<Vec<u8>>,
    },
    UpstreamFrame {
        frame: Vec<u8>,
    },
    UpstreamDisconnected,
}

type IqOriginMap = Rc<RefCell<HashMap<String, VecDeque<Option<u64>>>>>;

struct PeerState {
    owner: OwnerId,
    sans: Vec<String>,
    tx: mpsc::UnboundedSender<Vec<u8>>,
    interests: Vec<Interest>,
}

/// Bound stanza router server ready to run inside a [`tokio::task::LocalSet`].
pub struct RouterServer {
    config: ServerConfig,
    listener: TcpListener,
    local_addr: SocketAddr,
}

impl RouterServer {
    /// Bind the listening TCP socket and prepare the server.
    pub async fn bind(config: ServerConfig) -> Result<Self, TransportError> {
        let listener = TcpListener::bind(config.listen_addr).await?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            config,
            listener,
            local_addr,
        })
    }

    /// Return the actual bound socket address (useful when binding port `0`).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Run the router event loop until `shutdown` fires.
    pub async fn run(self, mut shutdown: oneshot::Receiver<()>) -> Result<(), TransportError> {
        let tls_acceptor = match &self.config.tls {
            Some(mat) => Some(TlsAcceptor::from(build_server_config(mat)?)),
            None => None,
        };
        let tls_connector = match &self.config.tls {
            Some(mat) => Some(TlsConnector::from(build_client_config(mat)?)),
            None => None,
        };

        let framing = LengthPrefixedFraming {
            max_frame_size: self.config.max_frame_size,
        };
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<ServerEvent>();

        // Optionally connect to the upstream router.
        if let Some(upstream_addr) = self.config.upstream_addr {
            let ev_tx_up = ev_tx.clone();
            let sni = self
                .config
                .upstream_server_name
                .clone()
                .unwrap_or_else(|| self.config.domain.clone());
            let stream = TcpStream::connect(upstream_addr).await?;
            let (out_tx, out_rx) = mpsc::unbounded_channel::<Vec<u8>>();
            if let Some(connector) = tls_connector {
                let server_name = ServerName::try_from(sni)
                    .map_err(|e| TransportError::Tls(format!("invalid upstream SNI: {e}")))?;
                let tls_stream = connector.connect(server_name, stream).await.map_err(|e| {
                    TransportError::Tls(format!("upstream TLS handshake failed: {e}"))
                })?;
                let _ = ev_tx_up.send(ServerEvent::UpstreamConnected { tx: out_tx });
                tokio::spawn(pump_upstream(tls_stream, framing, out_rx, ev_tx_up));
            } else {
                let _ = ev_tx_up.send(ServerEvent::UpstreamConnected { tx: out_tx });
                tokio::spawn(pump_upstream(stream, framing, out_rx, ev_tx_up));
            }
        }

        // Spawn accept loop on tokio tasks (I/O + TLS only).
        let listener = self.listener;
        let ev_tx_accept = ev_tx.clone();
        let accept_task = tokio::spawn(async move {
            let mut next_peer_id = 1u64;
            loop {
                let Ok((stream, addr)) = listener.accept().await else {
                    break;
                };
                let peer_id = next_peer_id;
                next_peer_id += 1;
                let ev_tx = ev_tx_accept.clone();
                let acceptor = tls_acceptor.clone();
                tokio::spawn(async move {
                    if let Some(acceptor) = acceptor {
                        let tls_stream = match acceptor.accept(stream).await {
                            Ok(s) => s,
                            Err(err) => {
                                tracing::warn!(peer = %addr, error = %err, "mTLS handshake failed");
                                return;
                            }
                        };
                        let sans = extract_peer_sans_from_tls(&tls_stream);
                        let (out_tx, out_rx) = mpsc::unbounded_channel();
                        let _ = ev_tx.send(ServerEvent::PeerConnected {
                            peer_id,
                            sans,
                            tx: out_tx,
                        });
                        pump_peer(peer_id, tls_stream, framing, out_rx, ev_tx).await;
                    } else {
                        let (out_tx, out_rx) = mpsc::unbounded_channel();
                        let _ = ev_tx.send(ServerEvent::PeerConnected {
                            peer_id,
                            sans: Vec::new(),
                            tx: out_tx,
                        });
                        pump_peer(peer_id, stream, framing, out_rx, ev_tx).await;
                    }
                });
            }
        });

        // Core single-threaded router loop owning `GlobalStrings`.
        let strings = GlobalStrings::new(GlobalConfig::new())?;
        let attached = self.config.exi_codec.attach_all(&strings)?;
        let registry = attached.registry();
        let grammars = &attached.default;
        let router = Router::new(&strings, &self.config.domain);
        let peers: Rc<RefCell<HashMap<u64, PeerState>>> = Rc::new(RefCell::new(HashMap::new()));
        // Tracks origin peer for in-flight IQ requests: (iq_id) -> queue of peer_ids (None = upstream).
        let iq_origins: IqOriginMap = Rc::new(RefCell::new(HashMap::new()));
        let upstream_tx: Rc<RefCell<Option<mpsc::UnboundedSender<Vec<u8>>>>> =
            Rc::new(RefCell::new(None));

        let encoding = self.config.encoding;
        let namespaces = &self.config.namespaces;
        let exi_cfg = &self.config.exi_codec;
        let acl = &self.config.acl;

        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    break;
                }
                ev = ev_rx.recv() => {
                    let Some(ev) = ev else {
                        break;
                    };
                    match ev {
                        ServerEvent::PeerConnected { peer_id, sans, tx } => {
                            let owner = router.next_owner_id();
                            peers.borrow_mut().insert(peer_id, PeerState {
                                owner,
                                sans,
                                tx,
                                interests: Vec::new(),
                            });
                        }
                        ServerEvent::PeerDisconnected { peer_id } => {
                            if let Some(peer) = peers.borrow_mut().remove(&peer_id) {
                                router.unregister_owner(peer.owner);
                            }
                        }
                        ServerEvent::PeerFrame { peer_id, frame } => {
                            handle_peer_frame(
                                &strings,
                                &registry,
                                grammars,
                                namespaces,
                                exi_cfg,
                                encoding,
                                acl,
                                &router,
                                &peers,
                                &iq_origins,
                                &upstream_tx,
                                peer_id,
                                &frame,
                            ).await;
                        }
                        ServerEvent::UpstreamConnected { tx } => {
                            // Send <open/> upstream.
                            if let Ok(open_bytes) = encode_open(
                                &strings,
                                namespaces,
                                &self.config.domain,
                                Some(&self.config.domain),
                                encoding,
                                grammars,
                                exi_cfg,
                            ) {
                                let _ = tx.send(open_bytes);
                            }
                            *upstream_tx.borrow_mut() = Some(tx.clone());

                            let ns_cloned = namespaces.clone();
                            let exi_cloned = exi_cfg.clone();
                            let tx_sync = tx.clone();
                            let strings_sync = router.strings();
                            let sync_fn = Rc::new(move |summary: &[Interest]| {
                                let Ok(g) = exi_cloned.grammars.attach(strings_sync) else {
                                    return;
                                };
                                if let Ok(bytes) = encode_interests(
                                    strings_sync,
                                    &ns_cloned,
                                    InterestMode::Replace,
                                    summary,
                                    encoding,
                                    &g,
                                    &exi_cloned,
                                ) {
                                    let _ = tx_sync.send(bytes);
                                }
                            });

                            let exi_fwd = exi_cfg.clone();
                            let tx_fwd = tx;
                            let strings_fwd = router.strings();
                            let forward = async_handler(move |stanza: Stanza<'_>| {
                                let tx_fwd = tx_fwd.clone();
                                let exi_fwd = exi_fwd.clone();
                                async move {
                                    let g = exi_fwd
                                        .grammars
                                        .attach(strings_fwd)
                                        .map_err(|e| HandlerError::Internal(e.to_string()))?;
                                    let bytes = encode_doc(
                                        stanza.document(),
                                        encoding,
                                        &g,
                                        &exi_fwd,
                                    )
                                    .map_err(|e| HandlerError::Internal(e.to_string()))?;
                                    tx_fwd
                                        .send(bytes)
                                        .map_err(|_| HandlerError::Internal("upstream closed".to_owned()))?;
                                    Ok(None)
                                }
                            });
                            router.connect_remote_upstream(sync_fn, forward);
                        }
                        ServerEvent::UpstreamDisconnected => {
                            *upstream_tx.borrow_mut() = None;
                            router.disconnect_upstream();
                        }
                        ServerEvent::UpstreamFrame { frame } => {
                            handle_upstream_frame(
                                &strings,
                                &registry,
                                grammars,
                                namespaces,
                                exi_cfg,
                                encoding,
                                &router,
                                &peers,
                                &iq_origins,
                                &upstream_tx,
                                &frame,
                            ).await;
                        }
                    }
                }
            }
        }

        accept_task.abort();
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_peer_frame<'g>(
    strings: &'g GlobalStrings,
    registry: &GrammarRegistry<'g>,
    grammars: &Grammars<'g>,
    namespaces: &ProtocolNamespaces,
    exi_cfg: &ExiCodecConfig,
    encoding: WireEncoding,
    acl: &AclPolicy,
    router: &Router<'g>,
    peers: &Rc<RefCell<HashMap<u64, PeerState>>>,
    iq_origins: &IqOriginMap,
    upstream_tx: &Rc<RefCell<Option<mpsc::UnboundedSender<Vec<u8>>>>>,
    peer_id: u64,
    frame: &[u8],
) {
    let msg = match decode_wire_message_with_registry(strings, frame, registry, namespaces) {
        Ok(m) => m,
        Err(err) => {
            tracing::warn!(peer_id, error = %err, "malformed wire frame");
            let stz_err = StanzaError::bad_request(err.to_string());
            if let Ok(bytes) = encode_control_error(strings, &stz_err, encoding, grammars, exi_cfg)
                && let Some(peer) = peers.borrow().get(&peer_id)
            {
                let _ = peer.tx.send(bytes);
            }
            return;
        }
    };

    match msg {
        WireMessage::Open { .. } => {
            let domain = router.domain();
            if let Ok(reply) = encode_open(
                strings,
                namespaces,
                &domain,
                Some(&domain),
                encoding,
                grammars,
                exi_cfg,
            ) && let Some(peer) = peers.borrow().get(&peer_id)
            {
                let _ = peer.tx.send(reply);
            }
        }
        WireMessage::Close => {
            if let Some(peer) = peers.borrow_mut().remove(&peer_id) {
                router.unregister_owner(peer.owner);
            }
        }
        WireMessage::ControlError(err) => {
            tracing::warn!(peer_id, error = %err, "received control error from peer");
        }
        WireMessage::Interests { mode, interests } => {
            let (owner, sans, peer_tx, mut current_interests) = {
                let st = peers.borrow();
                let Some(peer) = st.get(&peer_id) else {
                    return;
                };
                (
                    peer.owner,
                    peer.sans.clone(),
                    peer.tx.clone(),
                    peer.interests.clone(),
                )
            };

            // Enforce SAN ACL before accepting any interest mutation.
            if mode != InterestMode::Remove {
                for item in &interests {
                    if let Err(err) = acl.authorize(&sans, item) {
                        tracing::warn!(peer_id, error = %err, "rejected unauthorized interest");
                        let stz_err = StanzaError::forbidden(err.to_string());
                        if let Ok(bytes) =
                            encode_control_error(strings, &stz_err, encoding, grammars, exi_cfg)
                        {
                            let _ = peer_tx.send(bytes);
                        }
                        return;
                    }
                }
            }

            match mode {
                InterestMode::Replace => {
                    current_interests = interests;
                }
                InterestMode::Add => {
                    for item in interests {
                        if !current_interests.contains(&item) {
                            current_interests.push(item);
                        }
                    }
                }
                InterestMode::Remove => {
                    current_interests.retain(|existing| !interests.contains(existing));
                }
            }

            let exi_for_handler = exi_cfg.clone();
            let tx_for_handler = peer_tx.clone();
            let handler = async_handler(move |stanza: Stanza<'g>| {
                let tx = tx_for_handler.clone();
                let exi_c = exi_for_handler.clone();
                async move {
                    let g = exi_c
                        .grammars
                        .attach(stanza_strings_hint(strings))
                        .map_err(|e| HandlerError::Internal(e.to_string()))?;
                    let bytes = encode_doc(stanza.document(), encoding, &g, &exi_c)
                        .map_err(|e| HandlerError::Internal(e.to_string()))?;
                    tx.send(bytes)
                        .map_err(|_| HandlerError::Internal("peer disconnected".to_owned()))?;
                    Ok(None)
                }
            });

            let entries = current_interests
                .iter()
                .cloned()
                .map(|i| (i, Rc::clone(&handler)))
                .collect();

            match router.replace_owner_interests(owner, entries) {
                Ok(_) => {
                    if let Some(peer) = peers.borrow_mut().get_mut(&peer_id) {
                        peer.interests = current_interests;
                    }
                }
                Err(err) => {
                    let stz_err = StanzaError::bad_request(err.to_string());
                    if let Ok(bytes) =
                        encode_control_error(strings, &stz_err, encoding, grammars, exi_cfg)
                    {
                        let _ = peer_tx.send(bytes);
                    }
                }
            }
        }
        WireMessage::Stanza(stanza) => {
            // Route IQ replies back to the originating peer if tracked.
            if stanza.is_iq_reply()
                && let Some(id) = stanza.id()
            {
                let origin = iq_origins
                    .borrow_mut()
                    .get_mut(id)
                    .and_then(|q| q.pop_front());
                if let Some(Some(origin_peer)) = origin {
                    if let Ok(bytes) = encode_doc(stanza.document(), encoding, grammars, exi_cfg)
                        && let Some(peer) = peers.borrow().get(&origin_peer)
                    {
                        let _ = peer.tx.send(bytes);
                    }
                    cleanup_origin_entry(iq_origins, id);
                    return;
                }
                if origin == Some(None) {
                    if let Ok(bytes) = encode_doc(stanza.document(), encoding, grammars, exi_cfg)
                        && let Some(tx) = upstream_tx.borrow().as_ref()
                    {
                        let _ = tx.send(bytes);
                    }
                    cleanup_origin_entry(iq_origins, id);
                    return;
                }
            }

            let tracked_iq_id = if stanza.is_iq_request() {
                if let Some(id) = stanza.id() {
                    let id = id.to_owned();
                    iq_origins
                        .borrow_mut()
                        .entry(id.clone())
                        .or_default()
                        .push_back(Some(peer_id));
                    Some(id)
                } else {
                    None
                }
            } else {
                None
            };

            let owner = peers.borrow().get(&peer_id).map(|p| p.owner);
            match router.dispatch_with_options(stanza, false, owner).await {
                Ok(Some(reply)) => {
                    // Synchronous reply (e.g., <service-unavailable/> at root).
                    if let Some(id) = tracked_iq_id {
                        remove_specific_origin(iq_origins, &id, Some(peer_id));
                    }
                    if let Ok(bytes) = encode_doc(reply.document(), encoding, grammars, exi_cfg)
                        && let Some(peer) = peers.borrow().get(&peer_id)
                    {
                        let _ = peer.tx.send(bytes);
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(peer_id, error = %err, "dispatch error for peer stanza");
                    if let Some(id) = tracked_iq_id {
                        remove_specific_origin(iq_origins, &id, Some(peer_id));
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_upstream_frame<'g>(
    strings: &'g GlobalStrings,
    registry: &GrammarRegistry<'g>,
    grammars: &Grammars<'g>,
    namespaces: &ProtocolNamespaces,
    exi_cfg: &ExiCodecConfig,
    encoding: WireEncoding,
    router: &Router<'g>,
    peers: &Rc<RefCell<HashMap<u64, PeerState>>>,
    iq_origins: &IqOriginMap,
    upstream_tx: &Rc<RefCell<Option<mpsc::UnboundedSender<Vec<u8>>>>>,
    frame: &[u8],
) {
    let msg = match decode_wire_message_with_registry(strings, frame, registry, namespaces) {
        Ok(m) => m,
        Err(err) => {
            tracing::warn!(error = %err, "malformed frame from upstream");
            return;
        }
    };

    match msg {
        WireMessage::Open { .. } | WireMessage::Interests { .. } => {}
        WireMessage::Close => {
            *upstream_tx.borrow_mut() = None;
            router.disconnect_upstream();
        }
        WireMessage::ControlError(err) => {
            tracing::warn!(error = %err, "upstream returned control error");
        }
        WireMessage::Stanza(stanza) => {
            if stanza.is_iq_reply()
                && let Some(id) = stanza.id()
            {
                let origin = iq_origins
                    .borrow_mut()
                    .get_mut(id)
                    .and_then(|q| q.pop_front());
                if let Some(Some(origin_peer)) = origin {
                    if let Ok(bytes) = encode_doc(stanza.document(), encoding, grammars, exi_cfg)
                        && let Some(peer) = peers.borrow().get(&origin_peer)
                    {
                        let _ = peer.tx.send(bytes);
                    }
                    cleanup_origin_entry(iq_origins, id);
                    return;
                }
            }

            let tracked_iq_id = if stanza.is_iq_request() {
                if let Some(id) = stanza.id() {
                    let id = id.to_owned();
                    iq_origins
                        .borrow_mut()
                        .entry(id.clone())
                        .or_default()
                        .push_back(None);
                    Some(id)
                } else {
                    None
                }
            } else {
                None
            };

            match router.dispatch_with_options(stanza, true, None).await {
                Ok(Some(reply)) => {
                    if let Some(id) = tracked_iq_id {
                        remove_specific_origin(iq_origins, &id, None);
                    }
                    if let Ok(bytes) = encode_doc(reply.document(), encoding, grammars, exi_cfg)
                        && let Some(tx) = upstream_tx.borrow().as_ref()
                    {
                        let _ = tx.send(bytes);
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(error = %err, "dispatch error for upstream stanza");
                }
            }
        }
    }
}

#[inline]
fn stanza_strings_hint(s: &GlobalStrings) -> &GlobalStrings {
    s
}

fn cleanup_origin_entry(map: &IqOriginMap, id: &str) {
    let mut m = map.borrow_mut();
    if m.get(id).is_some_and(VecDeque::is_empty) {
        m.remove(id);
    }
}

fn remove_specific_origin(map: &IqOriginMap, id: &str, target: Option<u64>) {
    let mut m = map.borrow_mut();
    if let Some(q) = m.get_mut(id) {
        if let Some(pos) = q.iter().position(|x| *x == target) {
            q.remove(pos);
        }
        if q.is_empty() {
            m.remove(id);
        }
    }
}

fn extract_peer_sans_from_tls(stream: &tokio_rustls::server::TlsStream<TcpStream>) -> Vec<String> {
    let (_, conn) = stream.get_ref();
    let Some(certs) = conn.peer_certificates() else {
        return Vec::new();
    };
    let Some(leaf) = certs.first() else {
        return Vec::new();
    };
    match extract_san_identities(leaf.as_ref()) {
        Ok(sans) => sans,
        Err(err) => {
            tracing::warn!(error = %err, "failed to extract SANs from peer certificate");
            Vec::new()
        }
    }
}

async fn pump_peer<S>(
    peer_id: u64,
    stream: S,
    framing: LengthPrefixedFraming,
    mut out_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    ev_tx: mpsc::UnboundedSender<ServerEvent>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let write_task = tokio::spawn(async move {
        while let Some(frame) = out_rx.recv().await {
            if framing.write_frame(&mut writer, &frame).await.is_err() {
                break;
            }
        }
    });

    loop {
        match framing.read_frame(&mut reader).await {
            Ok(Some(frame)) => {
                if ev_tx
                    .send(ServerEvent::PeerFrame { peer_id, frame })
                    .is_err()
                {
                    break;
                }
            }
            Ok(None) => break,
            Err(err) => {
                tracing::warn!(peer_id, error = %err, "peer frame read error");
                break;
            }
        }
    }

    write_task.abort();
    let _ = ev_tx.send(ServerEvent::PeerDisconnected { peer_id });
}

async fn pump_upstream<S>(
    stream: S,
    framing: LengthPrefixedFraming,
    mut out_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    ev_tx: mpsc::UnboundedSender<ServerEvent>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let write_task = tokio::spawn(async move {
        while let Some(frame) = out_rx.recv().await {
            if framing.write_frame(&mut writer, &frame).await.is_err() {
                break;
            }
        }
    });

    loop {
        match framing.read_frame(&mut reader).await {
            Ok(Some(frame)) => {
                if ev_tx.send(ServerEvent::UpstreamFrame { frame }).is_err() {
                    break;
                }
            }
            Ok(None) => break,
            Err(err) => {
                tracing::warn!(error = %err, "upstream frame read error");
                break;
            }
        }
    }

    write_task.abort();
    let _ = ev_tx.send(ServerEvent::UpstreamDisconnected);
}

// ---------------------------------------------------------------------------
// PeerClient (for tests, tools, and Rust microservices)
// ---------------------------------------------------------------------------

/// Async framed client connection to an `accordance` router.
pub struct PeerClient {
    reader: Box<dyn AsyncRead + Unpin + Send>,
    writer: Box<dyn AsyncWrite + Unpin + Send>,
    framing: LengthPrefixedFraming,
    pub encoding: WireEncoding,
    pub namespaces: ProtocolNamespaces,
    pub exi_codec: ExiCodecConfig,
}

impl PeerClient {
    /// Connect over plaintext TCP.
    pub async fn connect_tcp(
        addr: SocketAddr,
        encoding: WireEncoding,
        namespaces: ProtocolNamespaces,
        exi_codec: ExiCodecConfig,
    ) -> Result<Self, TransportError> {
        let stream = TcpStream::connect(addr).await?;
        let (r, w) = tokio::io::split(stream);
        Ok(Self {
            reader: Box::new(r),
            writer: Box::new(w),
            framing: LengthPrefixedFraming::default(),
            encoding,
            namespaces,
            exi_codec,
        })
    }

    /// Connect over TLS 1.3 mutual TLS.
    pub async fn connect_tls(
        addr: SocketAddr,
        server_name: impl Into<String>,
        tls: &TlsMaterial,
        encoding: WireEncoding,
        namespaces: ProtocolNamespaces,
        exi_codec: ExiCodecConfig,
    ) -> Result<Self, TransportError> {
        let connector = TlsConnector::from(build_client_config(tls)?);
        let tcp = TcpStream::connect(addr).await?;
        let sni = ServerName::try_from(server_name.into())
            .map_err(|e| TransportError::Tls(format!("invalid server name: {e}")))?;
        let tls_stream = connector
            .connect(sni, tcp)
            .await
            .map_err(|e| TransportError::Tls(format!("TLS connect failed: {e}")))?;
        let (r, w) = tokio::io::split(tls_stream);
        Ok(Self {
            reader: Box::new(r),
            writer: Box::new(w),
            framing: LengthPrefixedFraming::default(),
            encoding,
            namespaces,
            exi_codec,
        })
    }

    /// Send a raw pre-encoded frame.
    pub async fn send_raw(&mut self, payload: &[u8]) -> Result<(), TransportError> {
        self.framing.write_frame(&mut self.writer, payload).await
    }

    /// Receive the next raw frame, or `Ok(None)` on EOF.
    pub async fn recv_raw(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
        self.framing.read_frame(&mut self.reader).await
    }

    /// Send an `<open/>` header.
    pub async fn open(&mut self, to: &str, from: Option<&str>) -> Result<(), TransportError> {
        let bytes = {
            let strings = GlobalStrings::new(GlobalConfig::new())?;
            let grammars = self.exi_codec.grammars.attach(&strings)?;
            encode_open(
                &strings,
                &self.namespaces,
                to,
                from,
                self.encoding,
                &grammars,
                &self.exi_codec,
            )?
        };
        self.send_raw(&bytes).await
    }

    /// Send an `<interests/>` announcement.
    pub async fn send_interests(
        &mut self,
        mode: InterestMode,
        interests: &[Interest],
    ) -> Result<(), TransportError> {
        let bytes = {
            let strings = GlobalStrings::new(GlobalConfig::new())?;
            let grammars = self.exi_codec.grammars.attach(&strings)?;
            encode_interests(
                &strings,
                &self.namespaces,
                mode,
                interests,
                self.encoding,
                &grammars,
                &self.exi_codec,
            )?
        };
        self.send_raw(&bytes).await
    }

    /// Send an XML stanza string encoded in `self.encoding`.
    pub async fn send_stanza_xml(&mut self, xml: &[u8]) -> Result<(), TransportError> {
        let bytes = {
            let strings = GlobalStrings::new(GlobalConfig::new())?;
            let grammars = self.exi_codec.grammars.attach(&strings)?;
            let doc = Document::parse_xml(&strings, xml)?;
            encode_doc(&doc, self.encoding, &grammars, &self.exi_codec)?
        };
        self.send_raw(&bytes).await
    }

    /// Send a `<close/>` frame.
    pub async fn close(&mut self) -> Result<(), TransportError> {
        let bytes = {
            let strings = GlobalStrings::new(GlobalConfig::new())?;
            let grammars = self.exi_codec.grammars.attach(&strings)?;
            encode_close(
                &strings,
                &self.namespaces,
                self.encoding,
                &grammars,
                &self.exi_codec,
            )?
        };
        self.send_raw(&bytes).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acl_subsumption_rules() {
        let policy = AclPolicy::from_rules(vec![AclRule {
            san: "DNS:ping.internal".to_owned(),
            to_patterns: vec!["*.example.com".to_owned()],
            payload_patterns: vec!["{urn:xmpp:ping}*".to_owned()],
            roles: vec![InterestRole::Handler],
        }]);

        let sans = vec!["DNS:ping.internal".to_owned()];
        let ok = Interest::default()
            .with_to("example.com")
            .with_payload("{urn:xmpp:ping}ping")
            .with_role(InterestRole::Handler);
        assert!(policy.authorize(&sans, &ok).is_ok());

        let ok_sub = Interest::default()
            .with_to("svc.example.com")
            .with_payload("{urn:xmpp:ping}*")
            .with_role(InterestRole::Handler);
        assert!(policy.authorize(&sans, &ok_sub).is_ok());

        // Disallowed role
        let bad_role = ok.clone().with_role(InterestRole::Filter);
        assert!(policy.authorize(&sans, &bad_role).is_err());

        // Disallowed domain
        let bad_domain = ok.clone().with_to("other.org");
        assert!(policy.authorize(&sans, &bad_domain).is_err());

        // Disallowed wildcard broadening
        let bad_wild = ok.clone().with_to("*");
        assert!(policy.authorize(&sans, &bad_wild).is_err());

        // Disallowed namespace
        let bad_ns = ok.clone().with_payload("{urn:xmpp:other}q");
        assert!(policy.authorize(&sans, &bad_ns).is_err());

        // Wrong SAN
        let wrong_san = vec!["DNS:evil.internal".to_owned()];
        assert!(policy.authorize(&wrong_san, &ok).is_err());
    }
}
