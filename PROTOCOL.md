# PROTOCOL.md — `accordance` Wire Protocol & C2S Edge Contract

Stack-neutral wire specification for connecting C2S edges (such as Apache httpd `mod_xmpp`), XMPP microservices, and peer stanza routers to **`accordance`**.

## 1. Namespaces (Configurable via `ProtocolNamespaces`)

| Purpose | Default Namespace URI | Reference |
| --- | --- | --- |
| Stream framing (`<open/>`, `<close/>`) | `urn:ietf:params:xml:ns:xmpp-framing` | RFC 7395 |
| Interest control (`<interests/>`, `<interests-ack/>`) | `urn:xmpp:interest:0` | Proto-XEP (XEP-0053) |
| Stanza errors | `urn:ietf:params:xml:ns:xmpp-stanzas` | RFC 6120 |
| C2S stanza content | `jabber:client` | RFC 6120 |
| S2S stanza content | `jabber:server` | RFC 6120 |
| Service discovery | `http://jabber.org/protocol/disco#info`, `#items` | XEP-0030 |

`accordance` preserves the incoming stanza's root namespace (e.g. `xmlns="jabber:client"`) when synthesizing `<iq type="error"/>` or `<iq type="result"/>` replies.

## 2. Transports & Peer Identities (ACL SANs)

1. **Unix domain socket (`AF_UNIX`)** — recommended for same-host C2S edges like Apache `mod_xmpp`:
   - Configure `listen_unix = "/run/accordance/router.sock"` and `unix_mode = "0660"`.
   - Peer identities are extracted from `SO_PEERCRED` as:
     - `unix:uid=<uid>`
     - `unix:gid=<gid>`
2. **TCP (loopback / trusted private network)** — default `127.0.0.1:5347`.
3. **TLS 1.3 mutual TLS (`rustls`, client cert required)** — for cross-host services and peer routers:
   - Identities extracted from peer certificate `subjectAltName`:
     - `DNS:<name>`
     - `URI:<uri>`
     - `IP:<addr>`
     - `email:<addr>`
     - `xmppAddr:<jid>` (OID `1.3.6.1.5.5.7.8.5`, RFC 6120 / RFC 7590)

## 3. Framing & Per-Peer Encoding Negotiation

Every message is framed as a **4-byte big-endian unsigned length prefix** followed by one complete XML 1.0 or EXI 1.0 document (maximum size configurable, default 1 MiB).

Inbound frames are auto-detected per frame via `exi::header::sniff`. Outbound frames to each peer are encoded in **that peer's negotiated encoding** (XML or EXI), so an XML C2S edge (`mod_xmpp`) and EXI microservices can run on the same router simultaneously.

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
  - Authorization failure: `<error id="bind-1" type="auth"><forbidden xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/><text xmlns="urn:ietf:params:xml:ns:xmpp-stanzas">...</text></error>`
  - Invalid interest / XPath: `<error id="bind-1" type="modify"><bad-request xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/><text xmlns="urn:ietf:params:xml:ns:xmpp-stanzas">...</text></error>`
- When `id` is omitted, updates apply without sending an acknowledgement (preserves fire-and-forget compatibility).

## 6. JID Pattern Matching & Specificity Order

`to` patterns are matched and ranked from least specific to most specific:

| `to_rank` | Pattern | Example | Matches |
| ---: | --- | --- | --- |
| `0` | `*` | `*` | Any JID |
| `1` | `*.domain` | `*.example.com` | `example.com` and `sub.example.com` |
| `2` | `domain` | `example.com` | Any JID in `example.com` (exact domain) |
| `3` | `local@domain/*` | `alice@example.com/*` | Any full JID `alice@example.com/<resource>` (not bare) |
| `4` | `local@domain` | `alice@example.com` | Exact bare JID |
| `5` | `local@domain/resource` | `alice@example.com/web` | Exact full JID |

Full specificity tuple (higher wins): `(priority, kind_rank, to_rank, payload_rank, type_rank, xpath_rank)`.

## 7. IQ Reply Correlation

IQ requests (`type="get"` or `"set"`) are tracked by `(id, requester_full_jid)` with a bounded TTL so two users (`alice@example.com/web` and `bob@example.com/mobile`) may concurrently send `id="1"` without colliding.

When an IQ reply (`type="result"` or `"error"`) arrives:
1. If `(id, to_full_jid)` (or legacy `(id, None)`) matches an in-flight origin tracker entry, the reply is delivered straight back to that originating connection (encoded in that peer's negotiated format).
2. Otherwise, the reply falls through to normal `to`-based routing so pooled workers can route replies to whichever worker owns the recipient's bound resource.

## 8. Apache httpd `mod_xmpp` C2S Integration Recipe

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
   - Send `<interests xmlns="urn:xmpp:interest:0" mode="add" id="bind-<seq>">` registering:
     - `to="alice@example.com/web"` (`role="handler"`, `affinity="any"`) for directed stanzas & IQs.
     - `to="alice@example.com"` (`kind="message"`, `role="handler"`, `affinity="broadcast"`) for bare-JID message fan-out across all active resources/workers.
     - Optionally `to="alice@example.com/*"` (`kind="message"`, `role="handler"`, `affinity="any"`) for message fallback when a full JID disconnects.
   - Wait for `<interests-ack id="bind-<seq>"/>` before returning the bound JID to the client.
3. **On outbound client stanza**: forward the standalone `<iq/>`, `<message/>`, or `<presence/>` document with `xmlns="jabber:client"` and **authoritative `from="alice@example.com/web"`** stamped by `mod_xmpp`.
4. **On inbound stanza from `accordance`**: dispatch to the matching local WebSocket/TCP client session using the stanza's `to` attribute.
5. **On client disconnect / unbind**: send `<interests xmlns="urn:xmpp:interest:0" mode="remove" id="unbind-<seq>">` with the same interest descriptors.
6. **On worker exit**: closing the socket automatically withdraws every interest owned by that httpd worker.
