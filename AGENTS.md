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

## Concurrency Model (`exi` / `exege` 0.3 → 0.4)

In `exi = "0.3.0"` and `exege = "0.3.0"`:
- `exi::grammar::GrammarSet` is `Send + Sync`.
- `exi::strings::GlobalStrings` is `Send` but `!Sync`.
- `exi::dom::Document<'g>` borrows `&'g GlobalStrings` and is `!Send + !Sync`.
- `exege::xpath::CompiledXPath` and `StaticContext` use `Rc` internally (`!Send + !Sync`).

On `exege` `main` (0.4):
- `exege::xpath::CompiledXPath` and `StaticContext` are now **`Send + Sync`** (backed by `Arc`). Runtime evaluation (`Sequence`, `XdmMap`, `XdmArray`) stays single-threaded and lock-free.
- `CompiledXPath::matches_doc(&doc)` evaluates boolean guards directly, and `expr()` / `static_context()` expose the AST for DoS/ACL checks and fast-path key extraction.
- On `exi` `main` (0.4): `Document::attribute_str`, `set_attributes`, `try_clone`, `parse_exi`, `to_exi`, `parse_wire`, and `GrammarRegistry` are available.

Accordingly:
- Core routing types (`Stanza<'g>`, `InterestIndex`, `Router<'g>`) execute single-threaded inside a `tokio::task::LocalSet` owning `GlobalStrings` with zero `unsafe`. Once on `exege` 0.4, you can scale to **sharded `LocalSet` workers** that each own a `GlobalStrings` while sharing `Arc<CompiledXPath>` and `Arc<GrammarSet>` across threads.
- Network I/O and TLS 1.3 encryption/decryption run on async tokio tasks exchanging length-prefixed `Vec<u8>` frames over `tokio::sync::mpsc` channels.
- Plain configuration, policy, and descriptor types (`JID`, `Interest`, `DiscoIdentity`, `ProtocolNamespaces`, `WireEncoding`, `AclPolicy`) are `'static + Send + Sync`.
- Never hold a `RefCell` borrow across `.await`.

## Coworking with Arc

- Consider Arc an expert in Python with more than 30 years of experience (starting with Python 1.2 on 68k NetBSD); framing tradeoffs in PEP-8 and PEP-20 terms works well.
- Use direct, simple language; avoid double negatives and nested conditions.
- Say what happens and why.
- Keep separate: what you **changed**, what you **recommend**, and what you are **asking**.
- Read the actual files before giving advice; ask when unclear instead of guessing.
- **Two-way doors**: most decisions can be revisited cleanly once code exists. Move forward with a simple, revisitable choice and pause up front only for rare one-way doors (wire protocol breaks, public crate invariants, security boundaries).
- **Keep upstream crates generic**: XMPP-specific concepts (`to`/`from`/`type`/`id`, stanza errors, disco) belong in `accordance`, not in `exi` or `exege`. Request generic primitives upstream and build protocol logic here.

## Multi-Agent Coordination

Several agents (Codex, Antigravity, Gemini, Claude) may work across `accordance`, `exi`, and `exege`:
- Before editing, read `git status`, `git log -n 5`, and `target/LLM.Notes.md` (if present).
- Leave alone files another agent has uncommitted changes in; stage only your own files when committing.
- Write brief handoff notes in `target/LLM.Notes.md` for anything the next agent needs to know.
- Do not edit sibling repos (`../exi`, `../exege`) unless Arc explicitly asks; record needed upstream bugs or APIs in `WISHLIST.md` or `target/LLM.Notes.md`.

## `exi` & `exege` Version Lock (Required)

`exi` and `exege` **must** resolve to the exact same `exi` version so they share a single `exi::dom::Document` type. After any dependency change, verify:

```sh
cargo tree -i exi
```

It must display a single `exi` entry.

## Development & Conventions

- **Testing & checks**: Give each public item a working doctest. Before committing, run:
  ```sh
  cargo test
  cargo fmt --check
  cargo clippy --all-targets -- -D warnings
  RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
  ```
- **No unregistered domains**: Use `example.com` and `.internal` placeholders in tests, docs, and examples.
- **No secrets**: Never commit private keys, certificates, or `.env` files. Generate ephemeral certs in memory during tests.
- **Git workflow**: Commit focused changes with a `Co-Authored-By:` trailer identifying the agent and model, and push to `origin main` once tests pass.
- **Scope**: Keep `accordance` focused on routing, framing, security, and interest propagation — microservice business logic and XEP service implementations belong in external services.
