# WISHLIST.md — `exi` & `exege` 0.4

Feature requests, ergonomic improvements, and performance gaps identified while building `accordance` on `exi = "0.3.0"` and `exege = "0.3.0"`.

Both crates already unified cleanly to a single `exi` dependency in `cargo tree -i exi` and handled document-per-stanza XML/EXI round-tripping, namespace-aware DOM construction, and XPath 4.0 guard compilation cleanly. The items below are what would unlock multi-threaded scaling, zero-copy fast paths, and tighter ergonomics in `0.4`.

---

## `exi` 0.4

### 1. Thread-safe `GlobalStrings` (`Sync`) and owned / `Send` `Document`
- **Current 0.3 behavior**: `GlobalStrings` is `Send` but `!Sync` (uses `UnsafeCell`), and `Document<'g>` borrows `&'g GlobalStrings` and is `!Send + !Sync`.
- **Impact in `accordance`**: Core routing (`Stanza<'g>`, `InterestIndex`, `Router<'g>`) must run on a single-threaded `tokio::task::LocalSet` while separate async tasks only handle TLS and raw `Vec<u8>` framing. We also cannot move parsed stanzas across worker threads without re-serializing to bytes.
- **Wish**: A `Sync` / `Arc`-backed string pool option (e.g. feature `sync` or `SharedGlobalStrings`) and an owned `Document` variant (`Document<Arc<SharedStrings>>` or `Send + Sync` handle) so routers can dispatch parsed stanzas across multi-threaded executors (`tokio::spawn`).

### 2. Borrowing attribute accessor (`attribute_str`)
- **Current 0.3 behavior**: `Document::attribute(&self, el, name) -> Option<String>` always allocates a new `String`.
- **Impact in `accordance`**: Routing inspects `to`, `from`, `type`, and `id` on every single stanza. Avoiding 4+ heap allocations per stanza matters significantly on the hot path.
- **Wish**: `Document::attribute_str(&self, el: NodeId, name: impl AsName) -> Option<&str>` (returning `None` or falling back when stored as a non-string typed value).

### 3. `Document::try_clone` / `Clone`
- **Current 0.3 behavior**: Deep-cloning a `Document` requires creating a new `Document::new(strings)`, calling `new_doc.import(&src, root, true)`, and calling `new_doc.set_root(new_root)`.
- **Impact in `accordance`**: Needed for `tap` fan-out (read-only observers like archiving/metrics) and `broadcast` handlers.
- **Wish**: Built-in `Document::try_clone(&self) -> Result<Document<'g>>` (or `Clone`) — ideally with copy-on-write / shared immutable nodes for read-only taps!

### 4. Convenience `Document::parse_exi` / `Document::to_exi`
- **Current 0.3 behavior**: XML has `Document::parse_xml` and `Document::to_xml`, whereas EXI requires constructing `Reader`/`ReaderConfig` (`feed`, `end_input`, `Document::read`) and `Writer`/`WriterConfig` (`doc.write`, `into_sink`).
- **Wish**: Symmetric `Document::parse_exi(strings, bytes, grammars)` and `Document::to_exi(grammars, opts)` helpers (and optionally `Document::parse_wire` using `header::sniff`).

### 5. Streaming envelope-peek / raw-EXI passthrough
- **Current 0.3 behavior**: Even when a stanza matches only fast-path envelope interests (no XPath guard), `accordance` parses the entire stanza into a `Document` and re-encodes it when forwarding.
- **Wish**: A lightweight helper over `Reader` (using `skip_element()` after reading root element name, attributes, and the first child element's QName) that extracts `{kind, type, to, from, id, payload_ns, payload_local}` without materializing a DOM, enabling raw-EXI byte passthrough on non-XPath routes.

### 6. Grammar registry / `schemaId` lookup for per-stanza `.exig` streams
- **Current 0.3 behavior**: `exi::reader` notes that a `schemaId` naming a schema is not resolved automatically; the caller must already know which `Grammars` to attach before decoding the header.
- **Impact in `accordance`**: With XEP-0322 / document-per-stanza EXI, consecutive frames on the same connection may use different per-namespace `.exig` grammars identified by the header's `schemaId` (or grammar digest).
- **Wish**: A `GrammarRegistry` / `parse_header` -> `schemaId` -> `ReaderConfig` dispatch helper (plus built-in framing/error/interest digest helpers) so routers can decode mixed-grammar stanza streams cleanly.

### 7. Optional `Document::new_child_attr` / small builder ergonomics
- Minor quality-of-life request: `exi::dom::Document` already feels very clean; a small fluent helper or `set_attributes(&mut self, el, &[(&str, &str)])` would trim repetitive error-propagating attribute calls when constructing stanzas and `<interests/>` control documents.

---

## `exege` 0.4

### 1. `Send + Sync` `CompiledXPath` and `StaticContext`
- **Current 0.3 behavior**: `StaticContext`, `CompiledXPath`, and internal `XdmMap`/`XdmArray`/`Sequence` representations use `Rc` instead of `Arc`, making them `!Send + !Sync`.
- **Impact in `accordance`**: Same as `exi` — prevents sharing compiled XPath route guards across worker threads in a multi-threaded router.
- **Wish**: Replace internal `Rc` with `Arc` (or gate behind a `sync` feature) so `CompiledXPath: Send + Sync`.

### 2. Zero-clone boolean guard evaluation (`matches_doc`)
- **Current 0.3 behavior**: Evaluating a `CompiledXPath` requires constructing `DynamicContext::from_doc(&doc)`, and inside `CompiledXPath::evaluate` it clones both `DynamicContext` and `self.scope` (`StaticContext`) on every call.
- **Impact in `accordance`**: `InterestIndex` evaluates guards strictly as boolean predicates over a single document with no dynamic variables.
- **Wish**: `CompiledXPath::matches_doc(&self, doc: &Document<'_>) -> Result<bool>` (or `evaluate_ebv`) that borrows `&self.scope` without cloning `StaticContext`/`DynamicContext` per stanza.

### 3. Multi-expression / compiled XPath decision tree API
- **Current 0.3 behavior**: Each registered `Interest` holds an independent `CompiledXPath`, evaluated one by one against every candidate stanza.
- **Impact in `accordance`**: Core `accordance` roadmap goal (`PLAN.md` §2.C) — evaluating shared path steps and attribute predicates once across hundreds/thousands of interests.
- **Wish**: A multi-pattern / decision-tree compiler API (e.g. `XPathSet` / `DecisionTree`) accepting `(id, expr, static_ctx)` pairs and returning all matching `id`s in a single pass over the document.

### 4. Public AST / predicate inspection on `CompiledXPath`
- **Current 0.3 behavior**: `CompiledXPath`'s `expression` and `scope` fields are private.
- **Impact in `accordance`**: Prevents a router from inspecting an incoming peer's XPath guard to verify ACL safety, estimate evaluation cost (DoS protection against expensive `//` or recursive expressions), or automatically derive fast-path envelope index keys (`kind`, `type`, `payload`).
- **Wish**: Read-only accessors (e.g. `CompiledXPath::expr() -> &Expr`, complexity/depth estimate, or helper to detect envelope-only predicates).

### 5. Streaming XPath subset over `exi::EventSource`
- **Current 0.3 behavior**: XPath evaluation requires a materialized `exi::dom::Document` via `TreeView`.
- **Wish**: Forward-only streaming evaluator for simple downward paths and attribute predicates (e.g. `/iq/c:command[@node='restart']`) directly over `exi::EventSource`, avoiding DOM allocation altogether for common routing guards.
