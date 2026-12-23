# AGENTS.md

Guidance for agents working on **accordance** (`https://github.com/cor-dance/accordance`).

## Project Overview

**accordance** is a standalone Rust XMPP stanza router daemon implementing a **self-developing interest tree** directly on top of **`exi`** and **`exege`** (XPath 4.0).

- **Protocol-neutral, XEP-oriented design**: `accordance` is designed as a general XMPP stanza router for any compatible microservice, component, or peer router — not tied to a single framework or stack. Never hardcode implementation-specific XML namespaces (such as `urn:cordance:*`) into the protocol.
  - Stream framing (`<open/>`, `<close/>`): `urn:ietf:params:xml:ns:xmpp-framing` (RFC 7395).
  - Declarative interest control (`<interests/>`): `urn:xmpp:interest:0` (proto-XEP versioned namespace per XEP-0053).
  - Stanza errors: `urn:ietf:params:xml:ns:xmpp-stanzas` (RFC 6120).
  - Service discovery: `http://jabber.org/protocol/disco#info` and `http://jabber.org/protocol/disco#items` (XEP-0030).
  - XMPP certificate identity SAN OID: `1.3.6.1.5.5.7.8.5` (`id-on-xmppAddr`, RFC 6120 / RFC 7590).
  - Framing and interest namespaces are configurable via `ProtocolNamespaces` so deployments or future XEP versions can evolve cleanly.
- **Document-per-stanza model**: Every `<iq/>`, `<message/>`, and `<presence/>` stanza is its own independent `exi::dom::Document<'g>`. Do not build a parallel DOM representation.
- **License**: `AGPL-3.0-or-later` (see `LICENSE`).

## Architecture & Module Layout

```text
Cargo.toml
AGENTS.md          # Repo guidance, exi/exege version lock, git workflow
PLAN.md            # Initial design handoff plan
WISHLIST.md        # Feature/API requests for exi & exege 0.4
src/
  lib.rs           # Public library exports
  main.rs          # CLI daemon entry point (config, TLS, listen/upstream)
  protocol.rs      # Stack-neutral namespaces, wire encoding, EXI grammar config
  jid.rs           # Immutable normalized JID + exact / *.domain / * matching
  stanza.rs        # Thin Stanza<'g> wrapper over exi::dom::Document<'g>
  interest.rs      # Interest, DiscoIdentity, summarize_interests, XML/EXI codec
  index.rs         # Fast-path (kind, payload) index + compiled exege XPath guards
  router.rs        # Immediate-neighbor tree, filter/tap/handler dispatch, affinity
  transport.rs     # Length-prefixed XML/EXI framing, TLS 1.3 mTLS, SAN ACL, server/client
tests/
  tree.rs          # Multi-level tree, summarization, sibling routing, loop prevention
  interop.rs       # End-to-end TCP XML/EXI, TLS 1.3 mTLS + SAN ACL, 2-node tree tests
```

## Concurrency Model (`exi` / `exege` 0.3)

In `exi = "0.3.0"` and `exege = "0.3.0"`:
- `exi::grammar::GrammarSet` is `Send + Sync`.
- `exi::strings::GlobalStrings` is `Send` but `!Sync`.
- `exi::dom::Document<'g>` borrows `&'g GlobalStrings` and is `!Send + !Sync`.
- `exege::xpath::CompiledXPath` and `StaticContext` use `Rc` internally (`!Send + !Sync`).

Accordingly:
- Core routing types (`Stanza<'g>`, `InterestIndex`, `Router<'g>`) execute single-threaded inside a `tokio::task::LocalSet` owning `GlobalStrings` with zero `unsafe`.
- Network I/O and TLS 1.3 encryption/decryption run on async tokio tasks exchanging length-prefixed `Vec<u8>` frames over `tokio::sync::mpsc` channels.
- Plain configuration, policy, and descriptor types (`JID`, `Interest`, `DiscoIdentity`, `ProtocolNamespaces`, `WireEncoding`, `AclPolicy`) are `'static + Send + Sync`.
- Never hold a `RefCell` borrow across `.await`.

## `exi` & `exege` Version Lock (Required)

`exi` and `exege` **must** resolve to the exact same `exi` version so they share a single `exi::dom::Document` type. After any dependency change, verify:

```sh
cargo tree -i exi
```

It must display a single `exi` entry.

## Development & Conventions

- **Testing**: Run `cargo test` before committing. Keep builds warning-free.
- **No unregistered domains**: Use `example.com` and `.internal` placeholders in tests, docs, and examples.
- **No secrets**: Never commit private keys, certificates, or `.env` files. Generate ephemeral certs in memory during tests.
- **Git workflow**: Commit focused changes with a `Co-Authored-By:` trailer identifying the agent and model, and push to `origin main` once tests pass.
- **Scope**: Keep `accordance` focused on routing, framing, security, and interest propagation — microservice business logic and XEP service implementations belong in external services.
