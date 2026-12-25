// Copyright (C) 2026 Arc Riley
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `accordance` — standalone XMPP stanza router implementing a self-developing
//! interest tree over [`exi`] and [`exege`].

pub mod index;
pub mod interest;
pub mod jid;
pub mod protocol;
pub mod router;
pub mod stanza;
pub mod transport;

pub use index::{EntryId, IndexError, IndexedInterest, InterestIndex, OwnerId, XPathGuardPolicy};
pub use interest::{
    DiscoIdentity, Interest, InterestAffinity, InterestCodecError, InterestMode, InterestRole,
    InterestsEnvelope, Specificity, SummaryKey, decode_interests_doc, decode_interests_envelope,
    encode_interests_ack_doc, encode_interests_doc, encode_interests_doc_with_id, match_payload,
    summarize_interests,
};
pub use jid::{JID, JidError};
pub use protocol::{
    AttachedGrammars, DEFAULT_MAX_FRAME_SIZE, DEFAULT_OUTBOUND_QUEUE_CAPACITY, DISCO_INFO_NS,
    DISCO_ITEMS_NS, ExiCodecConfig, FRAMING_NS, INTEREST_NS, JABBER_CLIENT_NS, JABBER_SERVER_NS,
    ProtocolNamespaces, STANZA_ERROR_NS, WireEncoding, XMPP_ADDR_OID,
};
pub use router::{
    HandlerError, HandlerFuture, Router, RouterError, StanzaHandler, SummarySync, async_handler,
    blake2b_32, noop_handler, sync_handler,
};
pub use stanza::{
    EnvelopePeek, Stanza, StanzaCodecError, StanzaError, StanzaKind, next_stanza_id,
    peek_exi_envelope,
};
pub use transport::{
    AclPolicy, AclRule, FrameCodec, LengthPrefixedFraming, PeerClient, PeerMode, RouterServer,
    ServerConfig, TlsMaterial, TlsPaths, TransportError, WireMessage, build_client_config,
    build_server_config, decode_wire_message, decode_wire_message_with_registry, encode_close,
    encode_control_error, encode_control_error_with_id, encode_doc, encode_interests,
    encode_interests_ack, encode_open, encode_open_with_options, extract_san_identities,
};
