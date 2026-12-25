// Copyright (C) 2026 Arc Riley
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Length-prefixed `<open/>` / `<close/>` framing, XML/EXI wire codec,
//! TLS 1.3 mutual TLS (`rustls`), SAN-based ACL enforcement, and async
//! router server/client transport.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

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
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::index::OwnerId;
use crate::interest::{
    Interest, InterestMode, InterestRole, decode_interests_envelope, encode_interests_ack_doc,
    encode_interests_doc_with_id,
};
use crate::jid::{JID, domain_within};
use crate::protocol::{
    DEFAULT_MAX_FRAME_SIZE, DEFAULT_OUTBOUND_QUEUE_CAPACITY, ExiCodecConfig, ProtocolNamespaces,
    WireEncoding, XMPP_ADDR_OID,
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

/// Connection role declared in `<open mode="..."/>`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PeerMode {
    /// Direct microservice or C2S edge (e.g. Apache `mod_xmpp`).
    ///
    /// Stanzas originating on this link may hairpin back to other interests
    /// owned by the same connection (e.g. Alice -> Bob on one multiplexed edge).
    #[default]
    Peer,
    /// Downstream peer router in a router-to-router tree.
    ///
    /// Excludes the originating router from candidate matching to prevent loops.
    Router,
}

impl PeerMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Peer => "peer",
            Self::Router => "router",
        }
    }
}

impl fmt::Display for PeerMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PeerMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "peer" => Ok(Self::Peer),
            "router" => Ok(Self::Router),
            other => Err(format!(
                "unknown peer mode: {other:?} (expected 'peer' or 'router')"
            )),
        }
    }
}

/// Decoded wire-level message.
pub enum WireMessage<'g> {
    /// `<open/>` stream header.
    Open {
        to: Option<String>,
        from: Option<String>,
        version: Option<String>,
        mode: Option<PeerMode>,
        encoding: Option<WireEncoding>,
    },
    /// `<close/>` stream terminator.
    Close,
    /// `<interests/>` control announcement.
    Interests {
        id: Option<String>,
        mode: InterestMode,
        interests: Vec<Interest>,
    },
    /// `<interests-ack id="..."/>` control acknowledgement.
    InterestsAck { id: String },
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
        let mode = doc
            .attribute_str(root, "mode")
            .map(|raw| {
                PeerMode::from_str(raw)
                    .map_err(|_| TransportError::Protocol(format!("invalid open mode: {raw:?}")))
            })
            .transpose()?;
        let encoding = doc
            .attribute_str(root, "encoding")
            .map(|raw| {
                WireEncoding::from_str(raw).map_err(|_| {
                    TransportError::Protocol(format!("invalid open encoding: {raw:?}"))
                })
            })
            .transpose()?;
        return Ok(WireMessage::Open {
            to: doc.attribute_str(root, "to").map(str::to_owned),
            from: doc.attribute_str(root, "from").map(str::to_owned),
            version: doc.attribute_str(root, "version").map(str::to_owned),
            mode,
            encoding,
        });
    }
    if local == "close" && namespaces.is_framing_ns(uri) {
        return Ok(WireMessage::Close);
    }
    if local == "interests" && namespaces.is_interest_ns(uri) {
        let env = decode_interests_envelope(&doc, namespaces)
            .map_err(|err| TransportError::Protocol(err.to_string()))?;
        return Ok(WireMessage::Interests {
            id: env.id,
            mode: env.mode,
            interests: env.interests,
        });
    }
    if local == "interests-ack" && namespaces.is_interest_ns(uri) {
        let id = doc
            .attribute_str(root, "id")
            .map(str::to_owned)
            .unwrap_or_default();
        return Ok(WireMessage::InterestsAck { id });
    }
    if local == "error" && (namespaces.is_interest_ns(uri) || uri.is_empty()) {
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
    encode_open_with_options(
        strings, namespaces, to, from, None, None, encoding, grammars, exi_cfg,
    )
}

/// Build and encode an `<open/>` framing frame with optional `mode` and `encoding` negotiation.
#[allow(clippy::too_many_arguments)]
pub fn encode_open_with_options(
    strings: &GlobalStrings,
    namespaces: &ProtocolNamespaces,
    to: &str,
    from: Option<&str>,
    mode: Option<PeerMode>,
    negotiated_encoding: Option<WireEncoding>,
    wire_encoding: WireEncoding,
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
    if let Some(m) = mode {
        doc.set_attribute(root, "mode", m.as_str())?;
    }
    if let Some(enc) = negotiated_encoding {
        doc.set_attribute(root, "encoding", &enc.to_string())?;
    }
    encode_doc(&doc, wire_encoding, grammars, exi_cfg)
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
    let doc = encode_interests_doc_with_id(strings, &namespaces.interest, None, mode, interests)
        .map_err(|err| TransportError::Protocol(err.to_string()))?;
    encode_doc(&doc, encoding, grammars, exi_cfg)
}

/// Build and encode an `<interests-ack id="..."/>` acknowledgement frame.
pub fn encode_interests_ack(
    strings: &GlobalStrings,
    namespaces: &ProtocolNamespaces,
    id: &str,
    encoding: WireEncoding,
    grammars: &Grammars<'_>,
    exi_cfg: &ExiCodecConfig,
) -> Result<Vec<u8>, TransportError> {
    let doc = encode_interests_ack_doc(strings, &namespaces.interest, id)
        .map_err(|err| TransportError::Protocol(err.to_string()))?;
    encode_doc(&doc, encoding, grammars, exi_cfg)
}

/// Build and encode a top-level `<error/>` control frame in `namespaces.interest`.
pub fn encode_control_error(
    strings: &GlobalStrings,
    namespaces: &ProtocolNamespaces,
    error: &StanzaError,
    encoding: WireEncoding,
    grammars: &Grammars<'_>,
    exi_cfg: &ExiCodecConfig,
) -> Result<Vec<u8>, TransportError> {
    encode_control_error_with_id(
        strings, namespaces, None, error, encoding, grammars, exi_cfg,
    )
}

/// Build and encode a top-level `<error/>` control frame in `namespaces.interest`
/// with an optional correlation `id`.
pub fn encode_control_error_with_id(
    strings: &GlobalStrings,
    namespaces: &ProtocolNamespaces,
    id: Option<&str>,
    error: &StanzaError,
    encoding: WireEncoding,
    grammars: &Grammars<'_>,
    exi_cfg: &ExiCodecConfig,
) -> Result<Vec<u8>, TransportError> {
    let mut doc = Document::new(strings);
    let root = error.to_element_in_ns(&mut doc, &namespaces.interest)?;
    if let Some(id) = id {
        doc.set_attribute(root, "id", id)?;
    }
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
///
/// Matches the exact grammar of [`JID::matches`] and `Interest::matches_envelope`:
/// `*`, `""` (omitted `to`), `*.domain`, `*@domain/*`, `*@domain`,
/// `local@domain/*`, exact `domain`, exact `local@domain`, and exact
/// `local@domain/resource`.
fn to_pattern_allows(allowed: &str, requested: &str) -> bool {
    if allowed == "*" {
        return true;
    }
    if requested == "*" {
        return false;
    }
    if allowed.is_empty() {
        return requested.is_empty();
    }
    if requested.is_empty() {
        return false;
    }
    if let Some(allowed_suffix) = allowed.strip_prefix("*.") {
        let a_norm = allowed_suffix.trim_end_matches('.').to_lowercase();
        if a_norm.is_empty() {
            return false;
        }
        if let Some(req_suffix) = requested.strip_prefix("*.") {
            let r_norm = req_suffix.trim_end_matches('.').to_lowercase();
            return !r_norm.is_empty() && domain_within(&r_norm, &a_norm);
        }
        if let Some(req_rest) = requested.strip_prefix("*@") {
            let dom_raw = req_rest.strip_suffix("/*").unwrap_or(req_rest);
            let r_norm = dom_raw.trim_end_matches('.').to_lowercase();
            return !r_norm.is_empty()
                && !r_norm.contains('@')
                && !r_norm.contains('/')
                && domain_within(&r_norm, &a_norm);
        }
        if let Some(req_bare) = requested.strip_suffix("/*") {
            return JID::parse(req_bare)
                .is_ok_and(|j| j.is_bare() && domain_within(j.domain(), &a_norm));
        }
        return JID::parse(requested).is_ok_and(|j| domain_within(j.domain(), &a_norm));
    }
    if requested.starts_with("*.") {
        return false;
    }
    if let Some(allowed_rest) = allowed.strip_prefix("*@") {
        let (a_dom_raw, a_require_resource) = match allowed_rest.strip_suffix("/*") {
            Some(d) => (d, true),
            None => (allowed_rest, false),
        };
        let a_dom = a_dom_raw.trim_end_matches('.').to_lowercase();
        if a_dom.is_empty() || a_dom.contains('@') || a_dom.contains('/') {
            return false;
        }
        if let Some(req_rest) = requested.strip_prefix("*@") {
            let (r_dom_raw, r_require_resource) = match req_rest.strip_suffix("/*") {
                Some(d) => (d, true),
                None => (req_rest, false),
            };
            let r_dom = r_dom_raw.trim_end_matches('.').to_lowercase();
            return a_require_resource == r_require_resource && r_dom == a_dom;
        }
        if let Some(req_bare) = requested.strip_suffix("/*") {
            return a_require_resource
                && JID::parse(req_bare)
                    .is_ok_and(|j| j.local().is_some() && j.domain() == a_dom && j.is_bare());
        }
        return JID::parse(requested).is_ok_and(|j| {
            j.local().is_some()
                && j.domain() == a_dom
                && j.resource().is_some() == a_require_resource
        });
    }
    if requested.starts_with("*@") {
        return false;
    }
    if let Some(allowed_bare) = allowed.strip_suffix("/*") {
        let Ok(a) = JID::parse(allowed_bare) else {
            return false;
        };
        if !a.is_bare() {
            return false;
        }
        if let Some(req_bare) = requested.strip_suffix("/*") {
            return JID::parse(req_bare).is_ok_and(|r| r == a);
        }
        return JID::parse(requested).is_ok_and(|r| {
            r.local() == a.local() && r.domain() == a.domain() && r.resource().is_some()
        });
    }
    if requested.ends_with("/*") {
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
    /// Optional TCP listen address (`None` for Unix-socket-only mode).
    pub listen_addr: Option<SocketAddr>,
    /// Optional Unix domain socket path (`AF_UNIX`) for local edges such as Apache `mod_xmpp`.
    pub unix_listen_path: Option<PathBuf>,
    /// Optional octal permissions applied to `unix_listen_path` (e.g. `0o660`).
    pub unix_socket_mode: Option<u32>,
    pub upstream_addr: Option<SocketAddr>,
    pub upstream_server_name: Option<String>,
    pub max_frame_size: usize,
    /// Bounded outbound frame queue capacity per peer or upstream connection.
    pub outbound_queue_capacity: usize,
    /// Optional interval for emitting zero-length (`0x00000000`) keepalive frames when idle.
    pub keepalive_interval: Option<Duration>,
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
            listen_addr: Some(listen_addr),
            unix_listen_path: None,
            unix_socket_mode: None,
            upstream_addr: None,
            upstream_server_name: None,
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            outbound_queue_capacity: DEFAULT_OUTBOUND_QUEUE_CAPACITY,
            keepalive_interval: None,
            encoding: WireEncoding::Xml,
            namespaces: ProtocolNamespaces::default(),
            exi_codec: ExiCodecConfig::default(),
            tls: None,
            acl: AclPolicy::allow_all(),
        }
    }

    /// Unix-domain-socket-only configuration (no TCP listener opened).
    pub fn unix_only(
        domain: impl Into<String>,
        path: impl Into<PathBuf>,
        mode: Option<u32>,
    ) -> Self {
        Self {
            domain: domain.into(),
            listen_addr: None,
            unix_listen_path: Some(path.into()),
            unix_socket_mode: mode,
            upstream_addr: None,
            upstream_server_name: None,
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            outbound_queue_capacity: DEFAULT_OUTBOUND_QUEUE_CAPACITY,
            keepalive_interval: None,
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
        tx: mpsc::Sender<Vec<u8>>,
        disconnect: oneshot::Sender<()>,
    },
    PeerFrame {
        peer_id: u64,
        frame: Vec<u8>,
    },
    PeerDisconnected {
        peer_id: u64,
    },
    UpstreamConnected {
        tx: mpsc::Sender<Vec<u8>>,
        disconnect: oneshot::Sender<()>,
    },
    UpstreamFrame {
        frame: Vec<u8>,
    },
    UpstreamDisconnected,
}

const IQ_ORIGIN_TTL: Duration = Duration::from_secs(60);
const IQ_ORIGIN_PRUNE_THRESHOLD: usize = 512;

type IqOriginKey = (String, Option<String>);

struct IqOriginEntry {
    origin: Option<u64>,
    created: Instant,
}

/// Collision-safe, bounded IQ reply correlation table keyed by `(id, requester_full_jid)`.
#[derive(Default)]
struct IqOriginTracker {
    map: HashMap<IqOriginKey, VecDeque<IqOriginEntry>>,
    total: usize,
}

impl IqOriginTracker {
    fn record(&mut self, id: String, requester: Option<String>, origin: Option<u64>) {
        if self.total >= IQ_ORIGIN_PRUNE_THRESHOLD {
            self.prune_expired();
        }
        self.map
            .entry((id, requester))
            .or_default()
            .push_back(IqOriginEntry {
                origin,
                created: Instant::now(),
            });
        self.total += 1;
    }

    fn take_reply(&mut self, id: &str, to_full: Option<String>) -> Option<Option<u64>> {
        if let Some(res) = self.pop_key(id, to_full.clone()) {
            return Some(res);
        }
        if to_full.is_some() {
            return self.pop_key(id, None);
        }
        None
    }

    fn pop_key(&mut self, id: &str, requester: Option<String>) -> Option<Option<u64>> {
        let key = (id.to_owned(), requester);
        let q = self.map.get_mut(&key)?;
        let entry = q.pop_front()?;
        self.total = self.total.saturating_sub(1);
        if q.is_empty() {
            self.map.remove(&key);
        }
        Some(entry.origin)
    }

    fn remove_specific(&mut self, id: &str, requester: Option<String>, target: Option<u64>) {
        let key = (id.to_owned(), requester);
        if let Some(q) = self.map.get_mut(&key) {
            if let Some(pos) = q.iter().position(|e| e.origin == target) {
                q.remove(pos);
                self.total = self.total.saturating_sub(1);
            }
            if q.is_empty() {
                self.map.remove(&key);
            }
        }
    }

    fn prune_expired(&mut self) {
        let now = Instant::now();
        let mut kept = 0usize;
        self.map.retain(|_, q| {
            q.retain(|e| now.duration_since(e.created) <= IQ_ORIGIN_TTL);
            kept += q.len();
            !q.is_empty()
        });
        self.total = kept;
    }
}

type IqOriginMap = Rc<RefCell<IqOriginTracker>>;

struct PeerState {
    owner: OwnerId,
    sans: Vec<String>,
    mode: PeerMode,
    encoding: Rc<Cell<WireEncoding>>,
    tx: mpsc::Sender<Vec<u8>>,
    disconnect: Option<oneshot::Sender<()>>,
    interests: Vec<Interest>,
}

struct UpstreamConn {
    tx: mpsc::Sender<Vec<u8>>,
    disconnect: Option<oneshot::Sender<()>>,
}

type UpstreamState = Rc<RefCell<Option<UpstreamConn>>>;

fn evict_peer(peer_id: u64, peers: &Rc<RefCell<HashMap<u64, PeerState>>>, router: &Router<'_>) {
    let removed = peers.borrow_mut().remove(&peer_id);
    if let Some(peer) = removed {
        if let Some(tx) = peer.disconnect {
            let _ = tx.send(());
        }
        router.unregister_owner(peer.owner);
    }
}

fn send_to_peer(
    peer_id: u64,
    bytes: Vec<u8>,
    peers: &Rc<RefCell<HashMap<u64, PeerState>>>,
    router: &Router<'_>,
) -> bool {
    let res = {
        let st = peers.borrow();
        let Some(peer) = st.get(&peer_id) else {
            return false;
        };
        peer.tx.try_send(bytes)
    };
    match res {
        Ok(()) => true,
        Err(TrySendError::Full(_)) => {
            tracing::warn!(peer_id, "outbound queue full; disconnecting slow peer");
            evict_peer(peer_id, peers, router);
            false
        }
        Err(TrySendError::Closed(_)) => {
            evict_peer(peer_id, peers, router);
            false
        }
    }
}

fn evict_upstream(upstream: &UpstreamState, router: &Router<'_>) {
    let conn = upstream.borrow_mut().take();
    if let Some(c) = conn {
        if let Some(tx) = c.disconnect {
            let _ = tx.send(());
        }
        router.disconnect_upstream();
    }
}

fn send_to_upstream(bytes: Vec<u8>, upstream: &UpstreamState, router: &Router<'_>) -> bool {
    let res = {
        let st = upstream.borrow();
        let Some(conn) = st.as_ref() else {
            return false;
        };
        conn.tx.try_send(bytes)
    };
    match res {
        Ok(()) => true,
        Err(TrySendError::Full(_)) => {
            tracing::warn!("upstream outbound queue full; disconnecting slow upstream");
            evict_upstream(upstream, router);
            false
        }
        Err(TrySendError::Closed(_)) => {
            evict_upstream(upstream, router);
            false
        }
    }
}

/// Bound stanza router server ready to run inside a [`tokio::task::LocalSet`].
pub struct RouterServer {
    config: ServerConfig,
    listener: Option<TcpListener>,
    #[cfg(unix)]
    unix_listener: Option<UnixListener>,
    local_addr: Option<SocketAddr>,
}

impl RouterServer {
    /// Bind the configured TCP socket and/or Unix domain socket and prepare the server.
    pub async fn bind(config: ServerConfig) -> Result<Self, TransportError> {
        if config.listen_addr.is_none() && config.unix_listen_path.is_none() {
            return Err(TransportError::Protocol(
                "at least one of listen_addr or unix_listen_path must be configured".to_owned(),
            ));
        }

        if let Some(addr) = config.listen_addr
            && config.tls.is_none()
            && config.acl.allow_all
        {
            tracing::warn!(
                addr = %addr,
                "TCP listener bound without TLS and with allow_all ACL; consider Unix-only mode or enabling mTLS"
            );
        }

        let (listener, local_addr) = match config.listen_addr {
            Some(addr) => {
                let tcp = TcpListener::bind(addr).await?;
                let bound = tcp.local_addr()?;
                (Some(tcp), Some(bound))
            }
            None => (None, None),
        };

        #[cfg(unix)]
        let unix_listener = if let Some(ref path) = config.unix_listen_path {
            if path.exists() {
                let _ = std::fs::remove_file(path);
            }
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            let ul = UnixListener::bind(path)?;
            if let Some(mode) = config.unix_socket_mode {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
            }
            Some(ul)
        } else {
            None
        };

        Ok(Self {
            config,
            listener,
            #[cfg(unix)]
            unix_listener,
            local_addr,
        })
    }

    /// Return the bound TCP socket address, or `None` in Unix-socket-only mode.
    pub fn local_addr(&self) -> Option<SocketAddr> {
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
        let outbound_capacity = self.config.outbound_queue_capacity.max(1);
        let keepalive = self.config.keepalive_interval;
        let (ev_tx, mut ev_rx) = mpsc::channel::<ServerEvent>(4096);

        // Optionally connect to the upstream router.
        if let Some(upstream_addr) = self.config.upstream_addr {
            let ev_tx_up = ev_tx.clone();
            let sni = self
                .config
                .upstream_server_name
                .clone()
                .unwrap_or_else(|| self.config.domain.clone());
            let stream = TcpStream::connect(upstream_addr).await?;
            let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>(outbound_capacity);
            let (disc_tx, disc_rx) = oneshot::channel::<()>();
            if let Some(connector) = tls_connector {
                let server_name = ServerName::try_from(sni)
                    .map_err(|e| TransportError::Tls(format!("invalid upstream SNI: {e}")))?;
                let tls_stream = connector.connect(server_name, stream).await.map_err(|e| {
                    TransportError::Tls(format!("upstream TLS handshake failed: {e}"))
                })?;
                let _ = ev_tx_up
                    .send(ServerEvent::UpstreamConnected {
                        tx: out_tx,
                        disconnect: disc_tx,
                    })
                    .await;
                tokio::spawn(pump_upstream(
                    tls_stream, framing, out_rx, disc_rx, keepalive, ev_tx_up,
                ));
            } else {
                let _ = ev_tx_up
                    .send(ServerEvent::UpstreamConnected {
                        tx: out_tx,
                        disconnect: disc_tx,
                    })
                    .await;
                tokio::spawn(pump_upstream(
                    stream, framing, out_rx, disc_rx, keepalive, ev_tx_up,
                ));
            }
        }

        // Spawn accept loop on tokio tasks (I/O + TLS only).
        let next_peer_id = Arc::new(std::sync::atomic::AtomicU64::new(1));
        let accept_task = self.listener.map(|listener| {
            let ev_tx_accept = ev_tx.clone();
            let next_pid_tcp = Arc::clone(&next_peer_id);
            tokio::spawn(async move {
                loop {
                    let Ok((stream, addr)) = listener.accept().await else {
                        break;
                    };
                    let peer_id = next_pid_tcp.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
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
                            let (out_tx, out_rx) = mpsc::channel(outbound_capacity);
                            let (disc_tx, disc_rx) = oneshot::channel();
                            let _ = ev_tx
                                .send(ServerEvent::PeerConnected {
                                    peer_id,
                                    sans,
                                    tx: out_tx,
                                    disconnect: disc_tx,
                                })
                                .await;
                            pump_peer(
                                peer_id, tls_stream, framing, out_rx, disc_rx, keepalive, ev_tx,
                            )
                            .await;
                        } else {
                            let (out_tx, out_rx) = mpsc::channel(outbound_capacity);
                            let (disc_tx, disc_rx) = oneshot::channel();
                            let _ = ev_tx
                                .send(ServerEvent::PeerConnected {
                                    peer_id,
                                    sans: Vec::new(),
                                    tx: out_tx,
                                    disconnect: disc_tx,
                                })
                                .await;
                            pump_peer(peer_id, stream, framing, out_rx, disc_rx, keepalive, ev_tx)
                                .await;
                        }
                    });
                }
            })
        });

        #[cfg(unix)]
        let unix_accept_task = self.unix_listener.map(|unix_listener| {
            let ev_tx_unix = ev_tx.clone();
            let next_pid_unix = Arc::clone(&next_peer_id);
            tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = unix_listener.accept().await else {
                        break;
                    };
                    let peer_id = next_pid_unix.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let sans = extract_peer_sans_from_unix(&stream);
                    let ev_tx = ev_tx_unix.clone();
                    let (out_tx, out_rx) = mpsc::channel(outbound_capacity);
                    let (disc_tx, disc_rx) = oneshot::channel();
                    let _ = ev_tx
                        .send(ServerEvent::PeerConnected {
                            peer_id,
                            sans,
                            tx: out_tx,
                            disconnect: disc_tx,
                        })
                        .await;
                    tokio::spawn(pump_peer(
                        peer_id, stream, framing, out_rx, disc_rx, keepalive, ev_tx,
                    ));
                }
            })
        });

        // Core single-threaded router loop owning `GlobalStrings`.
        let strings = GlobalStrings::new(GlobalConfig::new())?;
        let attached = self.config.exi_codec.attach_all(&strings)?;
        let registry = attached.registry();
        let grammars = &attached.default;
        let router = Router::new(&strings, &self.config.domain);
        let peers: Rc<RefCell<HashMap<u64, PeerState>>> = Rc::new(RefCell::new(HashMap::new()));
        // Tracks origin peer for in-flight IQ requests: (iq_id, requester_full_jid) -> origin.
        let iq_origins: IqOriginMap = Rc::new(RefCell::new(IqOriginTracker::default()));
        let upstream: UpstreamState = Rc::new(RefCell::new(None));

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
                        ServerEvent::PeerConnected { peer_id, sans, tx, disconnect } => {
                            let owner = router.next_owner_id();
                            peers.borrow_mut().insert(peer_id, PeerState {
                                owner,
                                sans,
                                mode: PeerMode::Peer,
                                encoding: Rc::new(Cell::new(encoding)),
                                tx,
                                disconnect: Some(disconnect),
                                interests: Vec::new(),
                            });
                        }
                        ServerEvent::PeerDisconnected { peer_id } => {
                            evict_peer(peer_id, &peers, &router);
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
                                &upstream,
                                peer_id,
                                &frame,
                            ).await;
                        }
                        ServerEvent::UpstreamConnected { tx, disconnect } => {
                            *upstream.borrow_mut() = Some(UpstreamConn {
                                tx,
                                disconnect: Some(disconnect),
                            });
                            // Send <open mode="router"/> upstream.
                            if let Ok(open_bytes) = encode_open_with_options(
                                &strings,
                                namespaces,
                                &self.config.domain,
                                Some(&self.config.domain),
                                Some(PeerMode::Router),
                                Some(encoding),
                                encoding,
                                grammars,
                                exi_cfg,
                            ) {
                                send_to_upstream(open_bytes, &upstream, &router);
                            }

                            let ns_cloned = namespaces.clone();
                            let exi_cloned = exi_cfg.clone();
                            let up_sync = Rc::clone(&upstream);
                            let router_sync = router.clone();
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
                                    send_to_upstream(bytes, &up_sync, &router_sync);
                                }
                            });

                            let exi_fwd = exi_cfg.clone();
                            let up_fwd = Rc::clone(&upstream);
                            let router_fwd = router.clone();
                            let strings_fwd = router.strings();
                            let forward = async_handler(move |stanza: Stanza<'_>| {
                                let up_fwd = Rc::clone(&up_fwd);
                                let router_fwd = router_fwd.clone();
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
                                    if !send_to_upstream(bytes, &up_fwd, &router_fwd) {
                                        return Err(HandlerError::Internal("upstream closed".to_owned()));
                                    }
                                    Ok(None)
                                }
                            });
                            router.connect_remote_upstream(sync_fn, forward);
                        }
                        ServerEvent::UpstreamDisconnected => {
                            evict_upstream(&upstream, &router);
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
                                &upstream,
                                &frame,
                            ).await;
                        }
                    }
                }
            }
        }

        if let Some(task) = accept_task {
            task.abort();
        }
        #[cfg(unix)]
        if let Some(task) = unix_accept_task {
            task.abort();
        }
        #[cfg(unix)]
        if let Some(ref path) = self.config.unix_listen_path {
            let _ = std::fs::remove_file(path);
        }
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
    upstream_encoding: WireEncoding,
    acl: &AclPolicy,
    router: &Router<'g>,
    peers: &Rc<RefCell<HashMap<u64, PeerState>>>,
    iq_origins: &IqOriginMap,
    upstream: &UpstreamState,
    peer_id: u64,
    frame: &[u8],
) {
    let sniffed_encoding = match sniff(frame) {
        Sniff::Exi { .. } => WireEncoding::Exi,
        Sniff::NotExi | Sniff::NeedMoreData => WireEncoding::Xml,
    };
    let peer_encoding_cell = peers.borrow().get(&peer_id).map(|p| Rc::clone(&p.encoding));
    let peer_encoding = peer_encoding_cell
        .as_ref()
        .map(|c| c.get())
        .unwrap_or(sniffed_encoding);

    let msg = match decode_wire_message_with_registry(strings, frame, registry, namespaces) {
        Ok(m) => m,
        Err(err) => {
            tracing::warn!(peer_id, error = %err, "malformed wire frame");
            let stz_err = StanzaError::bad_request(err.to_string());
            if let Ok(bytes) = encode_control_error(
                strings,
                namespaces,
                &stz_err,
                peer_encoding,
                grammars,
                exi_cfg,
            ) {
                send_to_peer(peer_id, bytes, peers, router);
            }
            return;
        }
    };

    match msg {
        WireMessage::Open { mode, encoding, .. } => {
            let negotiated = encoding.unwrap_or(sniffed_encoding);
            let active_mode = {
                let mut st = peers.borrow_mut();
                if let Some(peer) = st.get_mut(&peer_id) {
                    if let Some(m) = mode {
                        peer.mode = m;
                    }
                    peer.encoding.set(negotiated);
                    Some(peer.mode)
                } else {
                    None
                }
            };
            if let Some(active_mode) = active_mode {
                let domain = router.domain();
                if let Ok(reply) = encode_open_with_options(
                    strings,
                    namespaces,
                    &domain,
                    Some(&domain),
                    Some(active_mode),
                    Some(negotiated),
                    negotiated,
                    grammars,
                    exi_cfg,
                ) {
                    send_to_peer(peer_id, reply, peers, router);
                }
            }
        }
        WireMessage::Close => {
            evict_peer(peer_id, peers, router);
        }
        WireMessage::InterestsAck { .. } => {}
        WireMessage::ControlError(err) => {
            tracing::warn!(peer_id, error = %err, "received control error from peer");
        }
        WireMessage::Interests {
            id,
            mode,
            interests,
        } => {
            let (owner, sans, enc_cell) = {
                let st = peers.borrow();
                let Some(peer) = st.get(&peer_id) else {
                    return;
                };
                (peer.owner, peer.sans.clone(), Rc::clone(&peer.encoding))
            };
            let current_enc = enc_cell.get();

            // Enforce SAN ACL before accepting any interest mutation.
            if mode != InterestMode::Remove {
                for item in &interests {
                    if let Err(err) = acl.authorize(&sans, item) {
                        tracing::warn!(peer_id, error = %err, "rejected unauthorized interest");
                        let stz_err = StanzaError::forbidden(err.to_string());
                        if let Ok(bytes) = encode_control_error_with_id(
                            strings,
                            namespaces,
                            id.as_deref(),
                            &stz_err,
                            current_enc,
                            grammars,
                            exi_cfg,
                        ) {
                            send_to_peer(peer_id, bytes, peers, router);
                        }
                        return;
                    }
                }
            }

            let exi_for_handler = exi_cfg.clone();
            let peers_for_handler = Rc::clone(peers);
            let router_for_handler = router.clone();
            let enc_for_handler = Rc::clone(&enc_cell);
            let handler = async_handler(move |stanza: Stanza<'g>| {
                let peers_c = Rc::clone(&peers_for_handler);
                let router_c = router_for_handler.clone();
                let exi_c = exi_for_handler.clone();
                let out_enc = enc_for_handler.get();
                async move {
                    let g = exi_c
                        .grammars
                        .attach(stanza_strings_hint(strings))
                        .map_err(|e| HandlerError::Internal(e.to_string()))?;
                    let bytes = encode_doc(stanza.document(), out_enc, &g, &exi_c)
                        .map_err(|e| HandlerError::Internal(e.to_string()))?;
                    if !send_to_peer(peer_id, bytes, &peers_c, &router_c) {
                        return Err(HandlerError::Internal(
                            "peer disconnected or outbound queue full".to_owned(),
                        ));
                    }
                    Ok(None)
                }
            });

            let op_res = match mode {
                InterestMode::Replace => {
                    let entries = interests
                        .iter()
                        .cloned()
                        .map(|i| (i, Rc::clone(&handler)))
                        .collect();
                    router.replace_owner_interests(owner, entries).map(|_| ())
                }
                InterestMode::Add => {
                    let entries = interests
                        .iter()
                        .cloned()
                        .map(|i| (i, Rc::clone(&handler)))
                        .collect();
                    router.add_owner_interests(owner, entries).map(|_| ())
                }
                InterestMode::Remove => {
                    router.remove_owner_interests(owner, &interests);
                    Ok(())
                }
            };

            match op_res {
                Ok(()) => {
                    if let Some(peer) = peers.borrow_mut().get_mut(&peer_id) {
                        match mode {
                            InterestMode::Replace => peer.interests = interests,
                            InterestMode::Add => {
                                for item in interests {
                                    if !peer.interests.contains(&item) {
                                        peer.interests.push(item);
                                    }
                                }
                            }
                            InterestMode::Remove => {
                                peer.interests
                                    .retain(|existing| !interests.contains(existing));
                            }
                        }
                    }
                    if let Some(ref ack_id) = id
                        && let Ok(bytes) = encode_interests_ack(
                            strings,
                            namespaces,
                            ack_id,
                            current_enc,
                            grammars,
                            exi_cfg,
                        )
                    {
                        send_to_peer(peer_id, bytes, peers, router);
                    }
                }
                Err(err) => {
                    let stz_err = StanzaError::bad_request(err.to_string());
                    if let Ok(bytes) = encode_control_error_with_id(
                        strings,
                        namespaces,
                        id.as_deref(),
                        &stz_err,
                        current_enc,
                        grammars,
                        exi_cfg,
                    ) {
                        send_to_peer(peer_id, bytes, peers, router);
                    }
                }
            }
        }
        WireMessage::Stanza(stanza) => {
            // Route IQ replies back to the originating peer if tracked; otherwise fall through to `to`-based routing.
            if stanza.is_iq_reply()
                && let Some(id) = stanza.id()
            {
                let to_full = stanza.to().map(|j| j.full());
                let origin = iq_origins.borrow_mut().take_reply(id, to_full);
                if let Some(Some(origin_peer)) = origin {
                    let out_enc = peers.borrow().get(&origin_peer).map(|p| p.encoding.get());
                    if let Some(out_enc) = out_enc
                        && let Ok(bytes) = encode_doc(stanza.document(), out_enc, grammars, exi_cfg)
                    {
                        send_to_peer(origin_peer, bytes, peers, router);
                    }
                    return;
                }
                if origin == Some(None) {
                    if let Ok(bytes) =
                        encode_doc(stanza.document(), upstream_encoding, grammars, exi_cfg)
                    {
                        send_to_upstream(bytes, upstream, router);
                    }
                    return;
                }
            }

            let tracked_iq = if stanza.is_iq_request() {
                if let Some(id) = stanza.id() {
                    let id = id.to_owned();
                    let requester = stanza.from().map(|j| j.full());
                    iq_origins
                        .borrow_mut()
                        .record(id.clone(), requester.clone(), Some(peer_id));
                    Some((id, requester))
                } else {
                    None
                }
            } else {
                None
            };

            let (owner, mode) = match peers.borrow().get(&peer_id) {
                Some(p) => (Some(p.owner), p.mode),
                None => (None, PeerMode::Peer),
            };
            // Only router-to-router links exclude their own owner (for loop prevention).
            // Direct peers and multiplexed C2S edges (mod_xmpp) allow same-edge hairpinning.
            let exclude_owner = if mode == PeerMode::Router {
                owner
            } else {
                None
            };

            match router
                .dispatch_with_options(stanza, false, exclude_owner)
                .await
            {
                Ok(Some(reply)) => {
                    // Synchronous reply (e.g., <service-unavailable/> at root).
                    if let Some((id, requester)) = tracked_iq {
                        iq_origins
                            .borrow_mut()
                            .remove_specific(&id, requester, Some(peer_id));
                    }
                    if let Ok(bytes) =
                        encode_doc(reply.document(), peer_encoding, grammars, exi_cfg)
                    {
                        send_to_peer(peer_id, bytes, peers, router);
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    tracing::warn!(peer_id, error = %err, "dispatch error for peer stanza");
                    if let Some((id, requester)) = tracked_iq {
                        iq_origins
                            .borrow_mut()
                            .remove_specific(&id, requester, Some(peer_id));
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
    upstream: &UpstreamState,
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
        WireMessage::Open { .. }
        | WireMessage::Interests { .. }
        | WireMessage::InterestsAck { .. } => {}
        WireMessage::Close => {
            evict_upstream(upstream, router);
        }
        WireMessage::ControlError(err) => {
            tracing::warn!(error = %err, "upstream returned control error");
        }
        WireMessage::Stanza(stanza) => {
            if stanza.is_iq_reply()
                && let Some(id) = stanza.id()
            {
                let to_full = stanza.to().map(|j| j.full());
                let origin = iq_origins.borrow_mut().take_reply(id, to_full);
                if let Some(Some(origin_peer)) = origin {
                    let out_enc = peers.borrow().get(&origin_peer).map(|p| p.encoding.get());
                    if let Some(out_enc) = out_enc
                        && let Ok(bytes) = encode_doc(stanza.document(), out_enc, grammars, exi_cfg)
                    {
                        send_to_peer(origin_peer, bytes, peers, router);
                    }
                    return;
                }
            }

            let tracked_iq = if stanza.is_iq_request() {
                if let Some(id) = stanza.id() {
                    let id = id.to_owned();
                    let requester = stanza.from().map(|j| j.full());
                    iq_origins
                        .borrow_mut()
                        .record(id.clone(), requester.clone(), None);
                    Some((id, requester))
                } else {
                    None
                }
            } else {
                None
            };

            match router.dispatch_with_options(stanza, true, None).await {
                Ok(Some(reply)) => {
                    if let Some((id, requester)) = tracked_iq {
                        iq_origins
                            .borrow_mut()
                            .remove_specific(&id, requester, None);
                    }
                    if let Ok(bytes) = encode_doc(reply.document(), encoding, grammars, exi_cfg) {
                        send_to_upstream(bytes, upstream, router);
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

#[cfg(unix)]
fn extract_peer_sans_from_unix(stream: &UnixStream) -> Vec<String> {
    match stream.peer_cred() {
        Ok(cred) => {
            vec![
                format!("unix:uid={}", cred.uid()),
                format!("unix:gid={}", cred.gid()),
            ]
        }
        Err(err) => {
            tracing::warn!(error = %err, "failed to read Unix peer credentials");
            Vec::new()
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
    mut out_rx: mpsc::Receiver<Vec<u8>>,
    mut disconnect_rx: oneshot::Receiver<()>,
    keepalive: Option<Duration>,
    ev_tx: mpsc::Sender<ServerEvent>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let read_loop = async {
        loop {
            match framing.read_frame(&mut reader).await {
                Ok(Some(frame)) => {
                    if frame.is_empty() {
                        continue;
                    }
                    if ev_tx
                        .send(ServerEvent::PeerFrame { peer_id, frame })
                        .await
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
    };
    let write_loop = async {
        loop {
            if let Some(interval) = keepalive {
                tokio::select! {
                    maybe_frame = out_rx.recv() => {
                        let Some(frame) = maybe_frame else { break; };
                        if framing.write_frame(&mut writer, &frame).await.is_err() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(interval) => {
                        if framing.write_frame(&mut writer, &[]).await.is_err() {
                            break;
                        }
                    }
                }
            } else {
                let Some(frame) = out_rx.recv().await else {
                    break;
                };
                if framing.write_frame(&mut writer, &frame).await.is_err() {
                    break;
                }
            }
        }
    };

    tokio::select! {
        _ = read_loop => {}
        _ = write_loop => {}
        _ = &mut disconnect_rx => {}
    }
    let _ = ev_tx.send(ServerEvent::PeerDisconnected { peer_id }).await;
}

async fn pump_upstream<S>(
    stream: S,
    framing: LengthPrefixedFraming,
    mut out_rx: mpsc::Receiver<Vec<u8>>,
    mut disconnect_rx: oneshot::Receiver<()>,
    keepalive: Option<Duration>,
    ev_tx: mpsc::Sender<ServerEvent>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);
    let read_loop = async {
        loop {
            match framing.read_frame(&mut reader).await {
                Ok(Some(frame)) => {
                    if frame.is_empty() {
                        continue;
                    }
                    if ev_tx
                        .send(ServerEvent::UpstreamFrame { frame })
                        .await
                        .is_err()
                    {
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
    };
    let write_loop = async {
        loop {
            if let Some(interval) = keepalive {
                tokio::select! {
                    maybe_frame = out_rx.recv() => {
                        let Some(frame) = maybe_frame else { break; };
                        if framing.write_frame(&mut writer, &frame).await.is_err() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(interval) => {
                        if framing.write_frame(&mut writer, &[]).await.is_err() {
                            break;
                        }
                    }
                }
            } else {
                let Some(frame) = out_rx.recv().await else {
                    break;
                };
                if framing.write_frame(&mut writer, &frame).await.is_err() {
                    break;
                }
            }
        }
    };

    tokio::select! {
        _ = read_loop => {}
        _ = write_loop => {}
        _ = &mut disconnect_rx => {}
    }
    let _ = ev_tx.send(ServerEvent::UpstreamDisconnected).await;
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
    /// Connect over a Unix domain socket (`AF_UNIX`).
    #[cfg(unix)]
    pub async fn connect_unix(
        path: impl AsRef<Path>,
        encoding: WireEncoding,
        namespaces: ProtocolNamespaces,
        exi_codec: ExiCodecConfig,
    ) -> Result<Self, TransportError> {
        let stream = UnixStream::connect(path).await?;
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

    /// Send a zero-length (`0x00000000`) framing keepalive heartbeat.
    pub async fn send_keepalive(&mut self) -> Result<(), TransportError> {
        self.send_raw(&[]).await
    }

    /// Receive the next raw frame, or `Ok(None)` on EOF.
    pub async fn recv_raw(&mut self) -> Result<Option<Vec<u8>>, TransportError> {
        self.framing.read_frame(&mut self.reader).await
    }

    /// Send an `<open/>` header.
    pub async fn open(&mut self, to: &str, from: Option<&str>) -> Result<(), TransportError> {
        self.open_with_options(to, from, None, Some(self.encoding))
            .await
    }

    /// Send an `<open/>` header with explicit `mode` and negotiated `encoding`.
    pub async fn open_with_options(
        &mut self,
        to: &str,
        from: Option<&str>,
        mode: Option<PeerMode>,
        negotiated_encoding: Option<WireEncoding>,
    ) -> Result<(), TransportError> {
        let bytes = {
            let strings = GlobalStrings::new(GlobalConfig::new())?;
            let grammars = self.exi_codec.grammars.attach(&strings)?;
            encode_open_with_options(
                &strings,
                &self.namespaces,
                to,
                from,
                mode,
                negotiated_encoding,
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
        self.send_interests_with_id(None, mode, interests).await
    }

    /// Send an `<interests/>` announcement with an optional correlation `id`.
    pub async fn send_interests_with_id(
        &mut self,
        id: Option<&str>,
        mode: InterestMode,
        interests: &[Interest],
    ) -> Result<(), TransportError> {
        let bytes = {
            let strings = GlobalStrings::new(GlobalConfig::new())?;
            let grammars = self.exi_codec.grammars.attach(&strings)?;
            let doc = encode_interests_doc_with_id(
                &strings,
                &self.namespaces.interest,
                id,
                mode,
                interests,
            )
            .map_err(|err| TransportError::Protocol(err.to_string()))?;
            encode_doc(&doc, self.encoding, &grammars, &self.exi_codec)?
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

        // Resource-wildcard subsumption
        assert!(to_pattern_allows("*.example.com", "alice@example.com/*"));
        assert!(to_pattern_allows(
            "alice@example.com/*",
            "alice@example.com/web"
        ));
        assert!(to_pattern_allows(
            "alice@example.com/*",
            "alice@example.com/*"
        ));
        assert!(!to_pattern_allows(
            "alice@example.com/web",
            "alice@example.com/*"
        ));
        assert!(!to_pattern_allows(
            "alice@example.com/*",
            "alice@example.com"
        ));

        // Exact domain does NOT subsume user JIDs.
        assert!(to_pattern_allows("example.com", "example.com"));
        assert!(!to_pattern_allows("example.com", "alice@example.com"));
        assert!(!to_pattern_allows("example.com", "alice@example.com/web"));
        assert!(!to_pattern_allows("example.com", "*@example.com"));
        assert!(!to_pattern_allows("example.com", "*@example.com/*"));

        // User-in-domain wildcards (`*@domain` and `*@domain/*`).
        assert!(to_pattern_allows("*.example.com", "*@example.com"));
        assert!(to_pattern_allows("*.example.com", "*@example.com/*"));
        assert!(to_pattern_allows("*.example.com", "*@sub.example.com"));
        assert!(to_pattern_allows("*@example.com", "*@example.com"));
        assert!(to_pattern_allows("*@example.com", "alice@example.com"));
        assert!(!to_pattern_allows("*@example.com", "alice@example.com/web"));
        assert!(!to_pattern_allows("*@example.com", "example.com"));
        assert!(!to_pattern_allows("*@example.com", "*@example.com/*"));
        assert!(to_pattern_allows("*@example.com/*", "*@example.com/*"));
        assert!(to_pattern_allows("*@example.com/*", "alice@example.com/*"));
        assert!(to_pattern_allows(
            "*@example.com/*",
            "alice@example.com/web"
        ));
        assert!(!to_pattern_allows("*@example.com/*", "alice@example.com"));
        assert!(!to_pattern_allows("*@example.com/*", "example.com"));
        assert!(!to_pattern_allows("*@example.com/*", "*@sub.example.com/*"));
        assert!(!to_pattern_allows("alice@example.com/*", "*@example.com/*"));

        // Omitted-`to` (`""`) subsumption.
        assert!(to_pattern_allows("*", ""));
        assert!(to_pattern_allows("", ""));
        assert!(!to_pattern_allows("example.com", ""));
        assert!(!to_pattern_allows("*.example.com", ""));
        assert!(!to_pattern_allows("", "example.com"));
    }
}
