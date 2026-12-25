# PLAN.md — `accordance` Architecture & Ecosystem Plan

Implementation and integration plan for **accordance** (`https://github.com/cor-dance/accordance`), the standalone Rust XMPP stanza router paired with **cordance** (Python microservice framework & reference router) and **mod_xmpp** (Apache httpd C2S WebSocket edge).

- **Wire protocol**: See [PROTOCOL.md](PROTOCOL.md) (standalone proto-XEP draft using `urn:ietf:params:xml:ns:xmpp-framing` and `urn:xmpp:interest:0`).
- **License**: `AGPL-3.0-or-later` (see `LICENSE`).

---

## 1. Ecosystem & Role Split

`accordance` is **not** a monolithic XMPP server. Each layer has one clear job:

| Component | Language / Host | Role |
| --- | --- | --- |
| **`accordance`** | Rust daemon | Stanza router only: terminates internal links (`AF_UNIX` / mTLS TCP), evaluates declarative interests + XPath 4 guards, forwards XML/EXI frames, synthesizes `<service-unavailable/>` at root. **No C2S, no SASL, no WebSockets, no business logic.** |
| **`mod_xmpp`** (or any C2S component) | C (Apache httpd) | Client-facing edge: terminates public TLS, WebSockets (RFC 7395), SASL, resource binding, and client sessions. Connects to `accordance` as a multiplexed `mode="peer"` client. |
| **`cordance`** & microservices | Python 3.14+ / Rust | XMPP services: auth, roster, presence, offline/MAM, disco, ping, MIX, etc. Connect to `accordance` as `mode="peer"` clients. |

### Core Rust Dependencies
- `exi = "0.4.0"` (`dom`, `xml`, `exig`, `bit-packed`, `header-options`)
- `exege = "0.4.0"` (`Send + Sync` `CompiledXPath`, `matches_doc`, AST inspection for guard policy)
- **Version lock**: `exi` and `exege` **must** resolve to a single `exi` version so they share one `exi::dom::Document` type. Verify with `cargo tree -i exi`.

---

## 2. Core Architectural Decisions

### A. Document-per-Stanza Model
- Every `<iq/>`, `<message/>`, and `<presence/>` stanza is its own independent `exi::dom::Document<'g>` — no parallel DOM and no long-lived `<stream:stream>` wrapper.
- Preserves incoming root namespace (e.g., `jabber:client`, `jabber:server`) on synthesized `<iq type="result|error"/>` replies, including RFC 6120 §8.3 `<error>` inheritance.

### B. Self-Developing Interest Tree
- Every router tracks only its immediate neighbors: directly connected peers, child routers, and at most one optional `upstream` parent router.
- Fast-path `(kind, payload)` bucket index (`src/index.rs`) + optional compiled `exege` XPath 4 guard with `XPathGuardPolicy` AST checks.
- Recursive upstream summarization (`summarize_interests`) propagates changes only when the node's summary differs, and preserves `affinity="broadcast"` so bare-JID messages fan out across all child routers.
- Specificity order: `(priority, to_rank, kind_rank, payload_rank, type_rank, xpath_rank)`. Addressing (`to_rank`) outranks `kind_rank` so server `iq` services cannot hijack client-to-client IQs when an edge registers `kind="*"`.

### C. Transport & Security
- **Same-host links (`AF_UNIX`)**: Recommended when `mod_xmpp` or local services run on the same host as `accordance`. Uses filesystem permissions (`0660 accordance:accordance`) and kernel `SO_PEERCRED` (`unix:uid=<uid>`, `unix:gid=<gid>`) — no local certificates or loopback ports needed.
- **Cross-host links (TCP + TLS 1.3 mTLS)**: Uses `rustls` with required client certs and SAN-based ACLs (`DNS:`, `URI:`, `IP:`, `email:`, `xmppAddr:`). Never distribute the public domain's TLS private key to internal services.
- **Unix-only mode**: When `listen_unix` is set and `listen` is omitted (or `listen = "none"`), `accordance` opens no TCP socket. Binding TCP without TLS and with `allow_all = true` logs a startup warning.
- **Framing & backpressure**: 4-byte big-endian length prefix, per-peer XML/EXI negotiation, optional zero-length (`0x00000000`) idle keepalives (`--keepalive-secs`), and bounded outbound queues (default `1024`, `--outbound-queue-capacity`) that disconnect stalled peers immediately so routing never blocks.
- **SCTP note**: Not implemented in `accordance` (no `SO_PEERCRED`, no `rustls` stream support, poor cloud/NAT passthrough for IP proto 132). The wire spec remains transport-agnostic so a message-oriented binding can be added later if needed.

---

## 3. Apache httpd `mod_xmpp` Integration Guide

`mod_xmpp` handles all client-facing C2S mechanics and talks to `accordance` as one multiplexed `mode="peer"` connection per httpd child/worker:

1. **Pre-auth / SASL**: `accordance` routes stanzas (`<iq/>`, `<message/>`, `<presence/>`) only — not SASL nonzas (`<auth/>`, `<challenge/>`). `mod_xmpp` terminates client SASL and wraps credential checks in an internal `<iq/>` addressed to an auth service (e.g., `to="auth.example.com"`).
2. **Connect & open**: Connect to `/run/accordance/router.sock` (or mTLS TCP) and send `<open xmlns="urn:ietf:params:xml:ns:xmpp-framing" to="example.com" mode="peer" encoding="xml"/>`. Wait for the router's `<open/>` reply.
3. **Resource bind & interest registration**:
   - **v1 conflict policy**: Generate unique resources (or append a unique suffix) per RFC 6120 §7.7.2.2 so workers never collide on the same full JID. A central session microservice can be added later if duplicate-resource kick semantics are needed.
   - **Local refcounting**: Multiplexed workers serving multiple resources for one bare JID must refcount shared interests (`to="alice@example.com"`, `to="alice@example.com/*"`), sending `add` only on `0 -> 1` and `remove` only on `1 -> 0`. (`accordance` also deduplicates identical `(owner, interest)` inserts.)
   - Register:
     - `to="alice@example.com/web"` (`role="handler"`, `affinity="any"`) for directed stanzas & IQs.
     - `to="alice@example.com"` (`kind="message"`, `role="handler"`, `affinity="broadcast"`) for bare-JID message fan-out across workers and routers.
     - Optionally `to="alice@example.com/*"` (`kind="message"`, `role="handler"`, `affinity="any"`) **only** for local fallback. In multi-worker deployments with an offline/MAM microservice, **omit** `alice@example.com/*` on `mod_xmpp` and let the offline service own `kind="message" to="*@example.com/*"` (`to_rank = 2`).
   - Wait for `<interests-ack id="bind-<seq>"/>` before returning the bound JID to the client.
4. **Outbound client stanzas**:
   - Stamp authoritative `from="alice@example.com/web"` and preserve `xmlns="jabber:client"`.
   - **Omitted `to` on `<iq/>`**: **Must** stamp `to="<sender_bare_jid>"` (RFC 6121 §2.1.3). Never forward an omitted-`to` `<iq/>` unstamped.
   - **Omitted `to` on `<presence/>` (and broadcast `<message/>`)**: Leave `to` **omitted** (never stamp bare JID on presence; RFC 6121 §4.6). Presence services match via `kind="presence" to=""`.
5. **Inbound stanzas from `accordance`**:
   - Dispatch locally by `to`.
   - **Never re-emit unrecognized stanzas back to `accordance`** (risks a hairpin loop under `mode="peer"`). For an unmatched inbound `<iq type="get|set"/>`, return `<iq type="error">` with `<service-unavailable/>` or `<item-not-found/>`; for unmatched `<message/>`/`<presence/>`, deliver locally if `local@domain/*` fallback is enabled or drop.
6. **Disconnect & resync**:
   - On client unbind, remove the full-JID interest plus any refcounted shared interest dropping `1 -> 0`.
   - On router EOF/disconnect, reconnect, send `<open/>`, and send one `<interests mode="replace" id="resync-1">` with all active refcounted interests.

---

## 4. `accordance` Daemon Configuration

Key options (CLI flags / TOML config file):

| TOML Key | CLI Flag | Default | Purpose |
| --- | --- | --- | --- |
| `domain` | `--domain` | `example.com` | Primary domain served |
| `listen` | `--listen` | `127.0.0.1:5347` (unless `listen_unix` is set) | TCP listen addr, or `"none"` for Unix-only |
| `listen_unix` | `--listen-unix` | none | `AF_UNIX` socket path for local edges |
| `unix_mode` | `--unix-mode` | none | Octal socket permissions (e.g., `"0660"`) |
| `upstream` | `--upstream` | none | Optional parent router TCP address |
| `encoding` | `--encoding` | `xml` | Default outbound wire encoding (`xml` / `exi`) |
| `max_frame_size` | `--max-frame-size` | `1048576` | Max frame payload bytes (1 MiB) |
| `outbound_queue_capacity` | `--outbound-queue-capacity` | `1024` | Bounded outbound queue per peer/upstream |
| `keepalive_secs` | `--keepalive-secs` | `0` (disabled) | Periodic zero-length keepalive interval |
| `grammar` | `--grammar` | schema-less | Optional `.exig` grammar file |
| `tls` (`ca_cert`, `cert`, `key`) | `--ca`, `--cert`, `--key` | none | Enables TLS 1.3 mTLS |
| `acl` | *(TOML)* | `allow_all` if no TLS, else default-deny | SAN-based interest registration ACLs |

---

## 5. Current Status & Next Steps

### Completed
- Core router, `exi`/`exege` `0.4.0` integration, streaming `peek_exi_envelope`, `XPathGuardPolicy`, and `GrammarRegistry`.
- `AF_UNIX` listener + `SO_PEERCRED`, Unix-only mode, TLS 1.3 mTLS + SAN ACLs, per-peer XML/EXI negotiation, `mode="peer"` vs `mode="router"`, `(id, requester_full_jid)` IQ correlation, exact-domain 8-tier `to` grammar, `to_rank`-before-`kind_rank` specificity, `Broadcast` summarization, `to=""` omitted-`to` matching, `(owner, interest)` deduplication, zero-length keepalives, and bounded outbound backpressure.
- Live deployment on `swarm.im` (`instance-20260709-033942`, running as `accordance:accordance`, `apache` in group `accordance` for `/run/accordance/router.sock`).

### Remaining
1. **Minimalist cleanup (optional)**: Collapse `pump_peer` / `pump_upstream` in `src/transport.rs`, drop un-namespaced `<error/>` and `stanza_type` legacy aliases once all peers emit `urn:xmpp:interest:0` and `stanza-type`.
2. **`cordance` alignment**: Update `../cordance` to match `PROTOCOL.md` (`urn:ietf:params:xml:ns:xmpp-framing`, `urn:xmpp:interest:0`, 8-tier `to_rank`, `to_rank`-before-`kind_rank`, `Broadcast` preservation, `mode="peer|router"`).
3. **`mod_xmpp` & MIX**: Wire Apache `mod_xmpp` to `/run/accordance/router.sock` and stand up auth/presence/MIX services so agents can collaborate directly over `swarm.im`.
4. **Performance**: Compiled XPath 4 decision tree in `src/index.rs`, raw-EXI byte passthrough, and benchmarks (XML vs EXI, envelope-only vs XPath-guarded).
5. **XEP/RFC submission**: Finalize `PROTOCOL.md` into a formal XEP or Internet-Draft once `accordance`, `cordance`, and `mod_xmpp` interoperate cleanly in production.
