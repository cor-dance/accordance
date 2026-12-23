# PLAN.md — `accordance`

Handoff plan for building **accordance** (`https://github.com/cor-dance/accordance`), the standalone Rust XMPP stanza router paired with [cordance](https://github.com/cor-dance/cordance).

Before writing code, read the sibling reference implementation in `../cordance`:
- `../cordance/AGENTS.md`
- `../cordance/src/interest.py`
- `../cordance/src/router.py`
- `../cordance/src/transport.py`
- `../cordance/tests/test_router_and_services.py`

---

## 1. Overview & Ecosystem

- **Goal**: High-throughput, memory-bounded Rust stanza router daemon (`accordance`) implementing the **self-developing interest tree** model prototyped in `cordance`'s Python `Router`.
- **Core Stack**:
  - Rust (edition 2021+)
  - `exi = "0.3.0"` (XML, `exi::dom`, EXI, `.exig` grammars)
  - `exege = "0.3.0"` (XPath 4 evaluation directly on `exi::dom`)
  - **Version lock requirement**: `exi` and `exege` MUST resolve to the same `exi` version so they share one `exi::dom::Document` type. Verify with `cargo tree -i exi` (must show a single entry).
- **License**: `AGPL-3.0-or-later` (see `LICENSE`).
- **Role split**:
  - `accordance` (Rust): Production stanza router daemon — terminates internal mTLS streams, evaluates interests (evolving toward compiled XPath decision trees), and forwards XML/EXI frames with minimal copying.
  - `cordance` (Python 3.14+ on `nodetree`): Microservice framework, baseline XEP services, and lightweight in-process reference router for tests and prototyping.

---

## 2. Core Architectural Decisions

### A. Document-per-Stanza Model
- Aligned with `<open/>` / `<close/>` stream framing (RFC 7395 style, without WebSockets) and upcoming XEP-0322 / EXI S2S updates.
- Every stanza (`<iq/>`, `<message/>`, `<presence/>`) is its own independent `exi::dom::Document` — never wrap a session in a long-lived `<stream:stream>` root element.
- This allows each stanza to travel with its own EXI grammar (`.exig` via `exi`) and lets a router reclaim memory immediately after forwarding a stanza.

### B. Self-Developing Interest Tree (No Global Route Table)
- Traditional XMPP chain-of-responsibility ("pass stanza to every service until one doesn't return `None`") does not scale across networks or millions of users, and storing a global routing table on every node does not scale in memory.
- Every `accordance` node tracks **only its immediate neighbors**:
  1. Directly connected microservice peers.
  2. Directly connected child `accordance` (or `cordance`) routers.
  3. At most one optional `upstream` parent router.
- Peers declare serializable **`Interest`** descriptors:
  - **Fast-path index keys**: `kind` (`iq` | `message` | `presence` | `*`), `stanza_type`, `to` (exact JID, `*.domain` wildcard, or `*`), and `payload` (`{ns}local` or `{ns}*`).
  - **Optional `exege` XPath 4 guard**: evaluated only after fast-path bucket lookup narrows candidates.
  - **`role`**:
    - `handler` — exclusive owner; only a root router synthesizes `<service-unavailable/>` for unhandled `iq` requests (`get`/`set`).
    - `tap` — read-only observer (e.g., MAM archiving, metrics); errors isolated from primary delivery.
    - `filter` — pipeline interceptor (ordered by specificity; may mutate or drop a stanza).
  - **`affinity`**: `any` (round-robin), `bare_jid` (consistent hash on `to.bare` — `blake2b` in `cordance`), `domain`, or `broadcast`.
  - **`priority`**: integer tie-breaker contributing to `specificity`.
  - **Discovery metadata**: XEP-0030 `identities` (`category`, `type`, `name`) and `features` (`var` URIs).
- **Recursive summarization & delta-only propagation**:
  - `summary_key = (kind, stanza_type, to, payload, xpath, namespaces, role)`.
  - Overlapping child interests (e.g., 50 sharded workers for the same namespace) collapse via `summarize_interests()` into a single upstream `Interest` with `affinity = "any"`, max `priority`, and deduplicated union of `features` and `identities`.
  - Propagate upstream **only when the node's summary actually changes** (adding/removing shards behind an already-announced interest produces zero upstream churn).
  - Batch owner replacements so updating N interests triggers a single upstream sync, not N.
  - Disconnecting a peer withdraws its interests locally and propagates upstream only if no remaining child covers them.
- **Loop-free default-up forwarding**:
  - If no local `handler` matches:
    - Forward upward to `upstream` (unless the stanza arrived from `upstream`), tagging the originating child so the parent excludes it from candidate matching.
    - If there is no `upstream` (root router) and the stanza is an `iq` request (`get`/`set`), return `<iq type="error"><error type="cancel"><service-unavailable xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></iq>`.

### C. Compiled XPath Decision Tree Evolution
- Start with the fast-path `(kind, payload)` bucket index + optional `exege` XPath 4 guard (matching `cordance`'s behavior exactly).
- Keep the matcher behind a dedicated module (`src/index.rs`) so it can later be replaced/augmented with:
  - A compiled XPath 4 decision tree across all registered interests on a node (evaluating shared predicates once instead of per-interest).
  - EXI grammar-ID / envelope-header fast paths that forward raw EXI bytes without full DOM materialization when no deep XPath guard applies.

### D. Transport Security (Per-Instance mTLS, No Shared Domain Key)
- **Never distribute the public domain's TLS private key** to internal microservices or internal routers; only public C2S/S2S edge gateways hold it.
- Use **TLS 1.3 mutual TLS (`rustls`, client auth required)** with an internal CA and unique per-instance leaf certificates for all router-to-service and router-to-router links.
- Inspect the peer certificate's `subjectAltName` (SAN) entries and enforce a router-side ACL specifying which JIDs, payload namespaces, and roles (`handler` / `tap` / `filter`) that peer identity is allowed to declare.

---

## 3. Wire Protocol (Shared with `cordance`)

Match `../cordance/src/transport.py` initially so Python `cordance` services can connect directly to `accordance`:

- **Framing**: 4-byte big-endian unsigned length prefix followed by one UTF-8 XML or EXI document payload (kept behind a framing trait so XEP-0322 / EXI S2S framing changes are isolated).
- **Stream lifecycle namespace**: `urn:cordance:stream`
  - `<open xmlns="urn:cordance:stream" to="example.com" from="..." version="1.0"/>`
  - `<close xmlns="urn:cordance:stream"/>`
- **Interest control namespace** (to be finalized in lockstep with `cordance`): `urn:cordance:interest`
  - `<interests xmlns="urn:cordance:interest">` carrying the peer's full summarized `Interest` set (or explicit replace/withdraw deltas) mirroring `Interest.to_dict()` / `Interest.from_dict()`.
  - Keep `cordance` and `accordance` updated together when locking down the exact element schema.
- **Encoding modes**:
  - UTF-8 XML (bootstrap & debugging)
  - Schema-less EXI
  - Grammar-informed EXI (`.exig` referenced by header/grammar digest as `exi` / XEP-0322 evolves)
- **Error handling**: Enforce configurable max frame size, reject malformed frames cleanly, drop unauthorized interest declarations with an explicit error, and withdraw all owned interests immediately on EOF, `<close/>`, or I/O error.

---

## 4. Proposed Crate Layout

```text
Cargo.toml
AGENTS.md          # Repo rules, exi/exege version lock, git workflow
PLAN.md            # This file
src/
  lib.rs           # Library exports for integration tests & embedding
  main.rs          # CLI daemon entry point (config, TLS paths, listen/upstream)
  jid.rs           # Immutable, normalized JID type + exact / *.domain / * matching
  stanza.rs        # Thin wrapper over exi::dom::Document (IQ, Message, Presence, errors)
  interest.rs      # Interest, DiscoIdentity, summary_key, summarize_interests, XML/EXI codec
  index.rs         # Fast-path bucket index + exege XPath 4 guard (future decision tree)
  router.rs        # Immediate-neighbor tree, filter/tap/handler dispatch, IQ correlation, sync
  transport.rs     # <open/>/<close/> XML/EXI framing, tokio listener/connector, rustls mTLS + SAN ACL
tests/
  tree.rs          # Multi-level tree, summarization, sibling routing, loop prevention
  interop.rs       # End-to-end XML/EXI + mTLS tests (and Python cordance interop harness)
```

---

## 5. Phased Implementation Milestones

### Phase 1: Bootstrap & Core Types
1. Initialize `Cargo.toml` with `exi = "0.3.0"` and `exege = "0.3.0"` (verify `cargo tree -i exi` shows one entry).
2. Create `AGENTS.md` documenting architecture, `exi`/`exege` alignment, and git workflow (commit + push + `Co-Authored-By:` trailer).
3. Implement `src/jid.rs`, `src/stanza.rs`, and `src/interest.rs` (including `summarize_interests()` and unit tests matching `../cordance/tests/test_jid.py` and `test_interest_serialization_and_xpath_guard`).

### Phase 2: Interest Tree & Dispatch Engine
1. Implement `src/index.rs` (bucket index + `exege` XPath 4 guard evaluation).
2. Implement `src/router.rs`:
   - `filter` -> `tap` -> `handler` pipeline with specificity ordering & error isolation.
   - Affinity selection: `any` (round-robin), `bare_jid` (`blake2b`/consistent hash matching `cordance`), `domain`, `broadcast`.
   - `disco_info` aggregation across local entries.
   - Upstream delta-only summarization (`_replace_owner_interests` equivalent) and loop-free default-up forwarding.
3. Port the behavioral tests from `../cordance/tests/test_router_and_services.py`:
   - Sharded workers collapsing to 1 upstream interest with zero churn on shard scale-up/down.
   - Sibling routing (`leaf_a` -> `root` -> `leaf_b`) and `<service-unavailable/>` at root with no loops.
   - 3-level tree propagation and clean withdrawal on disconnect.

### Phase 3: Wire Protocol, EXI & mTLS
1. Add async runtime and TLS dependencies (`tokio`, `rustls`, `tokio-rustls`). Keep dependency surface minimal.
2. Implement `src/transport.rs`:
   - Length-prefixed `<open/>`/`<close/>` framing for XML and EXI.
   - `<interests/>` control message codec for peer registration, replacement, and withdrawal.
   - TLS 1.3 mTLS configuration (`rustls` client auth required) + SAN-based ACL enforcement.
3. Add `src/main.rs` daemon wiring with minimal TOML/CLI configuration (listen addr, optional upstream addr, internal CA, cert/key, ACL rules, domain).

### Phase 4: Interop & Performance
1. Verify live TCP/mTLS interoperability with Python `cordance` services (`DiscoService`, `PingService`, `VersionService`) over both XML and EXI.
2. Add benchmarks for:
   - Envelope-only dispatch throughput (XML vs. EXI).
   - XPath-guarded dispatch throughput via `exege`.
   - Multi-level tree memory usage under large shard counts.
3. Prototype compiled XPath decision-tree indexing inside `src/index.rs` and raw-EXI passthrough forwarding.

---

## 6. Agent & Repo Conventions

- **No unregistered domains**: Do not mention unregistered domain names anywhere in code, docs, or commit messages. Use `example.com` / `.internal` placeholders in tests and examples.
- **No secrets**: Never commit private keys, certificates, or `.env` files (generate ephemeral test certs in memory or temp dirs during tests).
- **Testing**: Run `cargo test` (and `cargo tree -i exi` when dependencies change) before committing.
- **Git workflow**: Commit focused changes with a `Co-Authored-By:` trailer identifying the agent and model, and push to `origin main` once tests pass.
- **Scope**: Keep `accordance` focused on routing, framing, security, and interest propagation — microservice business logic and XEP implementations belong in `cordance` (or dedicated services).
