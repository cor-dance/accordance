# XMPP Microservice Stanza Routing (Proto-XEP)

- **Namespace**: `urn:xmpp:interest:0` (proto-XEP versioned URI per XEP-0053)
- **Framing Namespace**: `urn:ietf:params:xml:ns:xmpp-framing` (RFC 7395)
- **Status**: Draft (`:0`)

This document defines a stack-neutral wire protocol for connecting XMPP microservices, C2S edges, and peer stanza routers in a **self-developing interest tree**. Each node tracks only its immediate neighbors and declares the stanzas it handles.

---

## 1. Requirements & Scope

- This protocol routes XMPP stanzas (`<iq/>`, `<message/>`, `<presence/>`) only. Stream-level pre-auth protocols (TLS, SASL) belong on edge gateways.
- Every stanza is encoded as a standalone XML 1.0 or EXI 1.0 document (no long-lived `<stream:stream>` wrapper).
- Synthesized `<iq type="result|error"/>` replies preserve the incoming stanza's root namespace (e.g., `jabber:client`, `jabber:server`) and RFC 6120 §8.3 error namespace inheritance.

| Purpose | Default Namespace URI | Reference |
| --- | --- | --- |
| Stream framing | `urn:ietf:params:xml:ns:xmpp-framing` | RFC 7395 |
| Interest control | `urn:xmpp:interest:0` | This document |
| Stanza errors | `urn:ietf:params:xml:ns:xmpp-stanzas` | RFC 6120 |
| Service discovery | `http://jabber.org/protocol/disco#info`, `#items` | XEP-0030 |

---

## 2. Transport & Framing

The protocol operates over any reliable, ordered transport providing message boundaries:

- **Byte streams** (`AF_UNIX` stream, TCP + TLS 1.3): frame each document with a **4-byte big-endian unsigned length prefix** followed by one complete XML or EXI document.
- **Message-oriented transports** (e.g., `SOCK_SEQPACKET`, SCTP): may send one document per message without a length prefix.

### 2.1 Encoding Negotiation
Inbound documents are detected per frame (XML vs. EXI header sniff). Outbound documents to each peer use **that peer's negotiated encoding**, allowing XML and EXI peers to coexist on the same router.

### 2.2 Keepalive Heartbeat
A zero-length frame (`0x00000000` on length-prefixed streams) is a one-way, encoding-agnostic keepalive heartbeat. Receivers **MUST** silently ignore zero-length frames without replying or emitting an error.

---

## 3. Stream Lifecycle

### 3.1 Opening a Link
The initiating peer sends `<open/>`:

```xml
<open xmlns="urn:ietf:params:xml:ns:xmpp-framing"
      to="example.com"
      from="svc.internal"
      version="1.0"
      mode="peer"
      encoding="xml"/>
```

Extension attributes on `<open/>`:
- `mode` *(optional, default `peer`)*:
  - `peer` — leaf service or multiplexed edge. Outbound stanzas **MAY** hairpin back to other interests owned by the same connection.
  - `router` — downstream peer router. The router excludes the originating owner from candidate matching to prevent routing loops.
- `encoding` *(optional)*: `xml` or `exi`. If omitted, the responder adopts the encoding of the `<open/>` frame.

The responder replies with `<open/>` echoing the active `mode` and `encoding`.

### 3.2 Closing & Recovery
- Sending `<close xmlns="urn:ietf:params:xml:ns:xmpp-framing"/>` or closing the transport immediately withdraws all interests owned by that connection and propagates updated summaries upstream.
- Routers **MUST** bound per-peer outbound queues so a stalled peer cannot block routing; when full, the router closes the link and withdraws its interests.
- On reconnect after EOF/disconnect, a peer performs `<open/>` and sends `<interests mode="replace" id="..."/>` containing its active interest set.

---

## 4. Interest Control

Peers declare routing interests with `<interests/>`:

```xml
<interests xmlns="urn:xmpp:interest:0" mode="add" id="bind-1">
  <interest kind="iq" stanza-type="get" to="example.com"
            payload="{urn:xmpp:ping}ping" role="handler"
            affinity="any" priority="0">
    <feature var="urn:xmpp:ping"/>
  </interest>
</interests>
```

### 4.1 Attributes & Child Elements
On `<interests/>`:
- `mode`: `replace` *(default, atomic)*, `add` *(incremental; duplicates deduplicated in place)*, or `remove` *(withdraw exact matches)*.
- `id` *(optional)*: correlation identifier for acknowledgement.

On `<interest/>`:
- `kind`: `iq`, `message`, `presence`, or `*`.
- `stanza-type`: stanza `type` attribute, or `*`.
- `to`: target JID pattern (see §5).
- `payload`: Clark-notation `{ns}local`, `{ns}*`, or `*`.
- `role`: `handler` *(exclusive owner)*, `tap` *(read-only observer; errors isolated)*, or `filter` *(ordered interceptor; may mutate or drop)*.
- `affinity`: `any` *(round-robin)*, `bare_jid` *(4-byte BLAKE2b hash on `to.bare()`)*, `domain` *(4-byte BLAKE2b hash on `to.domain()`)*, or `broadcast` *(deliver to all tied handlers)*.
- `priority`: signed integer tie-breaker (higher wins).
- Optional children: `<xpath/>` (XPath 4.0 boolean guard), `<ns prefix="..." uri="..."/>`, `<feature var="..."/>`, `<identity category="..." type="..." name="..."/>`.

### 4.2 Acknowledgements & Errors
When `id` is present on `<interests/>`, the router replies with one of:
- `<interests-ack xmlns="urn:xmpp:interest:0" id="bind-1"/>`
- `<error xmlns="urn:xmpp:interest:0" id="bind-1" type="auth"><forbidden xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/>...</error>`
- `<error xmlns="urn:xmpp:interest:0" id="bind-1" type="modify"><bad-request xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/>...</error>`

When `id` is omitted, valid updates apply silently.

---

## 5. Address Grammar & Specificity

`to` patterns are matched and ranked from least specific to most specific:

| `to_rank` | Pattern | Example | Matches |
| ---: | --- | --- | --- |
| `0` | `*` | `*` | Any JID, including omitted `to` |
| `1` | `*.domain` | `*.example.com` | Any JID in `domain` or any subdomain |
| `2` | `*@domain/*` | `*@example.com/*` | Any full user JID in exact `domain` (not bare) |
| `3` | `*@domain` | `*@example.com` | Any bare user JID in exact `domain` (no resource) |
| `4` | `local@domain/*` | `alice@example.com/*` | Any full JID for `local@example.com` (not bare) |
| `5` | `""` | `""` | **Only** stanzas with no `to` attribute |
| `5` | `domain` | `example.com` | **Exact** server/domain JID only (never user JIDs) |
| `6` | `local@domain` | `alice@example.com` | Exact bare JID |
| `7` | `local@domain/resource` | `alice@example.com/web` | Exact full JID |

Specificity tuple (higher wins): **`(priority, to_rank, kind_rank, payload_rank, type_rank, xpath_rank)`**.

- `to_rank` precedes `kind_rank` so full-JID client routes registered with `kind="*"` are never hijacked by domain-level `iq` services.
- `to=""` and `to="example.com"` share `to_rank = 5` and are disjoint.
- Among tied top-specificity handlers, if **any** handler specifies `affinity="broadcast"`, the router broadcasts to **all** tied handlers regardless of registration order.

---

## 6. Tree Summarization & Stanza Forwarding

1. **Summarization**: Overlapping interests sharing `(kind, stanza_type, to, payload, xpath, namespaces, role)` collapse into one upstream interest with max `priority` and the deduplicated union of `features` and `identities`. `affinity="broadcast"` is preserved if any grouped entry requests it; other affinities collapse to `any`.
2. **Delta-only sync**: A router notifies its upstream parent only when its summary changes.
3. **Default-up routing**: If no local `handler` matches, non-upstream stanzas forward to `upstream`. At a root router (no `upstream`), unmatched `iq` requests (`get`/`set`) receive `<iq type="error"><error type="cancel"><service-unavailable xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></iq>`.
4. **IQ correlation**: Routers track in-flight IQ requests by `(id, requester_full_jid)` with a bounded TTL so replies return directly to the originating connection without colliding across users. Unmatched replies fall through to `to`-based routing.

---

## 7. Security Considerations

- **Transport authentication**: Cross-host links **MUST** use TLS 1.3 mutual TLS (`subjectAltName`: `DNS`, `URI`, `IP`, `email`, or `xmppAddr` OID `1.3.6.1.5.5.7.8.5`). Same-host `AF_UNIX` links use filesystem permissions and peer credentials (`SO_PEERCRED`: `unix:uid=<uid>`, `unix:gid=<gid>`).
- **Least privilege**: Public domain TLS private keys stay on public edge gateways, never on internal routers or microservices.
- **ACLs & `from` trust boundary**: Router ACLs enforce which `to`, `payload`, and `role` interests each authenticated identity may *register* (using the same subset grammar as §5). Authenticated peers are trusted for `from` attribution; C2S edges **MUST** stamp authoritative `from` JIDs on client stanzas and **MUST** stamp `to="<sender_bare_jid>"` on omitted-`to` `<iq/>` requests (RFC 6121 §2.1.3) while leaving `to` omitted on broadcast `<presence/>` (RFC 6121 §4.6).
- **XPath guard safety**: Routers **SHOULD** cap AST depth and optionally disallow unbounded descendant axes (`//`) on peer-supplied XPath guards.
