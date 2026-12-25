# PROTOCOL.md — `accordance` Wire Protocol & C2S Edge Contract

Stack-neutral wire specification for connecting C2S edges (such as Apache httpd `mod_xmpp`), XMPP microservices, and peer stanza routers to **`accordance`**.

## 1. Namespaces (Configurable via `ProtocolNamespaces`)

| Purpose | Default Namespace URI | Reference |
| --- | --- | --- |
| Stream framing (`<open/>`, `<close/>`) | `urn:ietf:params:xml:ns:xmpp-framing` | RFC 7395 |
| Interest control (`<interests/>`, `<interests-ack/>`) | `urn:xmpp:interest:0` | Proto-XEP namespace per XEP-0053 |
| Stanza errors | `urn:ietf:params:xml:ns:xmpp-stanzas` | RFC 6120 |
| C2S stanza content | `jabber:client` | RFC 6120 |
| S2S stanza content | `jabber:server` | RFC 6120 |
| Service discovery | `http://jabber.org/protocol/disco#info`, `#items` | XEP-0030 |

`accordance` preserves the incoming stanza's root namespace (e.g. `xmlns="jabber:client"`) when synthesizing `<iq type="error"/>` or `<iq type="result"/>` replies.

## 2. Transports & Peer Identities (ACL SANs)

1. **Unix domain socket (`AF_UNIX`)** — recommended for same-host C2S edges like Apache `mod_xmpp`:
   - Configure `listen_unix = "/run/accordance/router.sock"` and `unix_mode = "0660"`.
   - When `listen_unix` is set and `listen` is omitted (or explicitly `listen = "none"`), `accordance` runs in **Unix-only mode** and does not open a TCP socket.
   - Peer identities are extracted from `SO_PEERCRED` as:
     - `unix:uid=<uid>`
     - `unix:gid=<gid>`
2. **TCP (loopback / trusted private network)** — defaults to `127.0.0.1:5347` only when neither `listen` nor `listen_unix` is set. Binding TCP without TLS and with `allow_all = true` logs a warning.
3. **TLS 1.3 mutual TLS (`rustls`, client cert required)** — for cross-host services and peer routers:
   - Identities extracted from peer certificate `subjectAltName`:
     - `DNS:<name>`
     - `URI:<uri>`
     - `IP:<addr>`
     - `email:<addr>`
     - `xmppAddr:<jid>` (OID `1.3.6.1.5.5.7.8.5`, RFC 6120 / RFC 7590)

**Trust boundary**: ACL rules restrict which `to` / `payload` / `role` interests a peer may *register*, not which `from` JIDs a peer may *emit*. Peers authenticated via mTLS or `SO_PEERCRED` are trusted for `from` attribution; C2S edges (`mod_xmpp`) **must** stamp the authoritative `from` JID on every outbound client stanza.

## 3. Framing & Per-Peer Encoding Negotiation

Every message is framed as a **4-byte big-endian unsigned length prefix** followed by one complete XML 1.0 or EXI 1.0 document (maximum size configurable, default 1 MiB).

Inbound frames are auto-detected per frame via `exi::header::sniff`. Outbound frames to each peer are encoded in **that peer's negotiated encoding** (XML or EXI), so an XML C2S edge (`mod_xmpp`) and EXI microservices can run on the same router simultaneously.

**Keepalive heartbeat (zero-length frame)**:
- A frame with length prefix `0` (`0x00000000`, zero payload bytes) is a one-way, encoding-agnostic framing keepalive heartbeat.
- Receivers **must** silently ignore zero-length frames without sending a reply or emitting `<bad-request/>`.
- On `accordance`, set `keepalive_secs` (or `--keepalive-secs`) to emit periodic zero-length frames when an outbound link is idle (disabled by default for same-host `AF_UNIX` links; recommended for cross-host mTLS links).

## 4. Stream Lifecycle (`<open/>` / `<close/>`)

Client sends:

```xml
<open xmlns="urn:ietf:params:xml:ns:xmpp-framing"
      to="example.com"
      from="mod-xmpp.internal"
      version="1.0"
      mode="peer"
      encoding="xml"/>
```

Optional attributes on `<open/>`:
- `mode`:
  - `peer` *(default)* — direct microservice or C2S edge. Stanzas sent on this connection **may hairpin back** to another interest owned by the same connection (e.g., Alice -> Bob or Alice -> Alice on one multiplexed `mod_xmpp` worker).
  - `router` — downstream peer router in a router-to-router tree. The originating owner is excluded from candidate matching to prevent routing loops.
- `encoding`: `xml` or `exi`. When omitted, the router adopts the sniffed format of the `<open/>` frame itself.

Router replies with `<open xmlns="urn:ietf:params:xml:ns:xmpp-framing" to="..." from="..." version="1.0" mode="..." encoding="..."/>`.

Sending `<close xmlns="urn:ietf:params:xml:ns:xmpp-framing"/>` (or closing the socket / EOF) immediately withdraws all interests owned by that connection and propagates updated summaries upstream.

**Backpressure & slow consumers**:
- Each peer and upstream connection has a **bounded outbound frame queue** (default `1024` frames, configurable via `outbound_queue_capacity` / `--outbound-queue-capacity`).
- Routing never blocks on a stalled peer. When a peer's outbound queue is full, `accordance` immediately disconnects that peer and withdraws all of its interests. The peer detects EOF and recovers using the reconnect & resync sequence below.

**Reconnect & state resynchronization**: When a peer detects EOF or a dropped link (e.g., during an `accordance` restart or after a slow-consumer disconnect), it reconnects, performs a fresh `<open/>` handshake, and sends a single `<interests xmlns="urn:xmpp:interest:0" mode="replace" id="resync-1">` containing all currently active (refcounted) interests, waiting for `<interests-ack id="resync-1"/>` before resuming normal bound traffic.

## 5. Interest Control (`<interests/>` / `<interests-ack/>`)

```xml
<interests xmlns="urn:xmpp:interest:0" mode="add" id="bind-1">
  <interest kind="*" stanza-type="*" to="alice@example.com/web"
            payload="*" role="handler" affinity="any" priority="0"/>
  <interest kind="message" stanza-type="*" to="alice@example.com"
            payload="*" role="handler" affinity="broadcast" priority="0"/>
  <interest kind="message" stanza-type="*" to="alice@example.com/*"
            payload="*" role="handler" affinity="any" priority="0"/>
</interests>
```

Modes:
- `replace` *(default)* — atomically replaces all interests owned by this connection.
- `add` — incrementally appends interests without recompiling existing entries.
- `remove` — incrementally removes exact matching interests owned by this connection.

Acknowledgements:
- When `id` is supplied, the router responds with:
  - Success: `<interests-ack xmlns="urn:xmpp:interest:0" id="bind-1"/>`
  - Authorization failure: `<error xmlns="urn:xmpp:interest:0" id="bind-1" type="auth"><forbidden xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/><text xmlns="urn:ietf:params:xml:ns:xmpp-stanzas">...</text></error>`
  - Invalid interest / XPath: `<error xmlns="urn:xmpp:interest:0" id="bind-1" type="modify"><bad-request xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/><text xmlns="urn:ietf:params:xml:ns:xmpp-stanzas">...</text></error>`
- Control `<error/>` elements are emitted in `namespaces.interest` (default `urn:xmpp:interest:0`). For backwards compatibility, decoders accept both `namespaces.interest` and un-namespaced `<error/>`.
- When `id` is omitted, updates apply without sending an acknowledgement (preserves fire-and-forget compatibility).

Duplicate `(owner, interest)` entries sent via `add` are deduplicated in place inside `accordance` so accidental re-adds do not cause duplicate broadcast deliveries to the same connection.

`affinity="broadcast"` is preserved across `summarize_interests()` when propagating summaries up a router tree, so bare-JID messages fan out across all child routers hosting active resources. When selecting among tied top-specificity handlers, if **any** tied handler specifies `affinity="broadcast"`, the router broadcasts to **all** tied handlers regardless of registration order.

## 6. JID Pattern Matching & Specificity Order

`to` patterns are matched and ranked from least specific to most specific:

| `to_rank` | Pattern | Example | Matches |
| ---: | --- | --- | --- |
| `0` | `*` | `*` | Any JID, including omitted `to` |
| `1` | `*.domain` | `*.example.com` | Any JID in `example.com` or any `*.example.com` subdomain |
| `2` | `*@domain/*` | `*@example.com/*` | Any full user JID `local@example.com/<resource>` (exact domain, not bare) |
| `3` | `*@domain` | `*@example.com` | Any bare user JID `local@example.com` (exact domain, no resource) |
| `4` | `local@domain/*` | `alice@example.com/*` | Any full JID `alice@example.com/<resource>` (not bare) |
| `5` | `""` | `""` | **Only** stanzas with no `to` attribute (e.g., broadcast `<presence/>`) |
| `5` | `domain` | `example.com` | **Exact** server/domain JID `example.com` only (never user JIDs) |
| `6` | `local@domain` | `alice@example.com` | Exact bare JID |
| `7` | `local@domain/resource` | `alice@example.com/web` | Exact full JID |

`to=""` and `to="example.com"` share `to_rank = 5` and are disjoint (a stanza either has no `to` attribute or has `to="example.com"`).

Full specificity tuple (higher wins): **`(priority, to_rank, kind_rank, payload_rank, type_rank, xpath_rank)`**.

Addressing (`to_rank`) outranks `kind_rank` so a client resource route registered with `kind="*"` is never hijacked by a server-level `iq` service (`to="example.com"`). ACL subsumption (`to_pattern_allows`) enforces the exact same subset grammar.

> Note: `accordance` enforces exact-domain matching for bare `example.com` (it does **not** treat `to="example.com"` as matching user JIDs). Microservices that handle user-addressed stanzas under a domain should register `to="*@example.com"` (bare user JIDs), `to="*@example.com/*"` (full user JIDs), or `to="*.example.com"` (entire domain tree).

## 7. IQ Reply Correlation

IQ requests (`type="get"` or `"set"`) are tracked by `(id, requester_full_jid)` with a bounded TTL so two users (`alice@example.com/web` and `bob@example.com/mobile`) may concurrently send `id="1"` without colliding.

When an IQ reply (`type="result"` or `"error"`) arrives:
1. If `(id, to_full_jid)` (or legacy `(id, None)`) matches an in-flight origin tracker entry, the reply is delivered straight back to that originating connection (encoded in that peer's negotiated format).
2. Otherwise, the reply falls through to normal `to`-based routing so pooled workers can route replies to whichever worker owns the recipient's bound resource.

## 8. Apache httpd `mod_xmpp` C2S Integration Recipe

**SASL / pre-auth boundary**: `accordance` routes XMPP stanzas (`<iq/>`, `<message/>`, `<presence/>`) only — not stream-level SASL nonzas (`<auth/>`, `<challenge/>`, `<response/>`, `<success/>`). `mod_xmpp` owns client-facing SASL framing and delegates credential verification by wrapping checks in an internal `<iq/>` addressed to an auth microservice (e.g., `to="auth.example.com"`).

1. **Connect once per httpd child/worker** to `/run/accordance/router.sock` (or mTLS TCP) and send:
   ```xml
   <open xmlns="urn:ietf:params:xml:ns:xmpp-framing"
         to="example.com"
         from="mod-xmpp.internal"
         version="1.0"
         mode="peer"
         encoding="xml"/>
   ```
   Wait for the router's `<open/>` reply.
2. **On client SASL auth + resource bind** (e.g. `alice@example.com/web`):
   - **Resource conflict policy (v1)**: `mod_xmpp` generates unique resources (or appends a unique suffix to client-requested resources) per RFC 6120 §7.7.2.2 so two workers cannot collide on the same full JID. A central session/bind microservice can be introduced later if duplicate-resource kick semantics are needed.
   - **Refcount shared interests locally**: A multiplexed worker serving both `alice@example.com/web` and `alice@example.com/mobile` must refcount shared bare-JID (`to="alice@example.com"`) and wildcard (`to="alice@example.com/*"`) interests, sending `add` only on `0 -> 1` and `remove` only on `1 -> 0`.
   - Send `<interests xmlns="urn:xmpp:interest:0" mode="add" id="bind-<seq>">` registering:
     - `to="alice@example.com/web"` (`role="handler"`, `affinity="any"`) for directed stanzas & IQs.
     - `to="alice@example.com"` (`kind="message"`, `role="handler"`, `affinity="broadcast"`) for bare-JID message fan-out across all active resources/workers/routers.
     - Optionally `to="alice@example.com/*"` (`kind="message"`, `role="handler"`, `affinity="any"`) **only** when the edge intends to deliver unmatched full-JID messages locally to active sessions for that bare JID. In multi-worker deployments with an offline/MAM microservice, **omit** `to="alice@example.com/*"` on `mod_xmpp` and let the offline/routing microservice register `kind="message" to="*@example.com/*"` (`to_rank = 2`) to rewrite or archive messages addressed to disconnected resources per RFC 6121 §8.5.2.1.1.
   - Wait for `<interests-ack id="bind-<seq>"/>` before returning the bound JID to the client.
3. **On outbound client stanza**:
   - Forward the standalone `<iq/>`, `<message/>`, or `<presence/>` document with `xmlns="jabber:client"` and **authoritative `from="alice@example.com/web"`** stamped by `mod_xmpp`.
   - **Omitted `to` normalization**:
     - On `<iq/>` with no `to` attribute: `mod_xmpp` **must** stamp `to="<sender_bare_jid>"` (per RFC 6121 §2.1.3, omitted `to` and bare-JID `to` are equivalent for account IQs such as roster and carbons). **Never** forward an omitted-`to` `<iq/>` unstamped — doing so risks matching a `to=""` handler or failing unmatched.
     - On `<presence/>` (and broadcast `<message/>`) with no `to` attribute: leave `to` **omitted**. Do **not** stamp `to="<sender_bare_jid>"` (RFC 6121 §4.6 defines `<presence to="alice@example.com"/>` as directed presence). Presence microservices match broadcast presence with `kind="presence" to=""`.
4. **On inbound stanza from `accordance`**: dispatch to the matching local WebSocket/TCP client session using the stanza's `to` attribute.
   - **Never re-emit an unrecognized inbound stanza back to `accordance`** (under `mode="peer"`, re-emitting can cause a hairpin loop).
   - If the exact full JID is not locally connected:
     - For an `<iq type="get|set"/>`: return `<iq type="error">` with `<service-unavailable/>` (or `<item-not-found/>`).
     - For a `<message/>` or `<presence/>`: deliver locally to active sessions for that bare JID if `local@domain/*` fallback is intentionally enabled on the edge; otherwise drop locally.
5. **On client disconnect / unbind**: decrement local refcounts for shared interests, and send `<interests xmlns="urn:xmpp:interest:0" mode="remove" id="unbind-<seq>">` for the full-JID interest plus any shared interest whose refcount dropped from `1 -> 0`.
6. **On router disconnect / worker exit**:
   - When `mod_xmpp` loses its connection to `accordance`, reconnect, send `<open/>`, and send `<interests mode="replace" id="resync-1">` containing all active refcounted interests.
   - When an httpd worker exits cleanly, closing the socket automatically withdraws every interest owned by that worker.
