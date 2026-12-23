# WISHLIST.md — `exi` & `exege` 0.4

Feature requests, ergonomic improvements, and performance gaps identified while building `accordance` on `exi = "0.3.0"` and `exege = "0.3.0"`.

**Status update (2026-12-23):** The high-ROI 0.4 quick wins are now implemented on `exi` `main` and `exege` `main` (and `exi`'s `.exig` global-attribute & `schemaId ""` support landed earlier in `exi` `5c7b1af`). The remaining items explain what should stay in `accordance` first and why.

---

## `exi` 0.4

### 1. Thread-safe `GlobalStrings` (`Sync`) and owned / `Send` `Document` — **Deferred (prefer sharded `LocalSet` first)**
- **Current behavior**: `GlobalStrings` is `Send` but `!Sync` (uses `UnsafeCell`), and `Document<'g>` borrows `&'g GlobalStrings` and is `!Send + !Sync`.
- **Why deferred & what to do in `accordance`**:
  - Making `GlobalStrings` `Sync` (sharded `RwLock` or atomics on every string intern/lookup) adds contention and complexity to `exi`'s hottest path — including embedded/`no_std` builds.
  - Because `exege`'s `CompiledXPath` and `StaticContext` are now `Send + Sync` (see `exege` #1 below), `accordance` can scale across cores with a **thread-per-core / sharded `LocalSet` router**: each worker owns its own `GlobalStrings` and `GrammarRegistry`, shares immutable `Arc<CompiledXPath>` guards and `Arc<GrammarSet>` across workers, and passes raw `Vec<u8>` frames between threads.
  - Revisit `Sync` `GlobalStrings` only if profiling shows cross-worker document handoff without bytes is a real bottleneck.

### 2. Borrowing attribute accessor (`attribute_str`) — **Done on `exi` `main` (0.4)**
- Added `Document::attribute_str(&self, element: NodeId, name: impl AsName) -> Option<&str>` in `src/dom/attr.rs`.
- Returns `Some(s)` when the attribute is stored as `Value::Str(s)`, and `None` when absent or stored as a non-string typed value.
- **In `accordance`**: switch `stanza.rs` hot-path reads of `to`, `from`, `type`, and `id` from `attribute()` to `attribute_str()` to eliminate 4+ `String` allocations per stanza.

### 3. `Document::try_clone` / `Clone` — **Done on `exi` `main` (0.4)**
- Added `Document::try_clone(&self) -> Result<Document<'g>>` in `src/dom/copy.rs`.
- Preserves `url()` and all top-level nodes (element root, comments, PIs, and DOCTYPE) sharing the same `GlobalStrings` pool.
- Currently performs a deep copy via `import`; copy-on-write / shared immutable nodes can be evaluated later if `tap` fan-out profiling justifies it.

### 4. Convenience `Document::parse_exi` / `Document::to_exi` / `parse_wire` — **Done on `exi` `main` (0.4)**
- Added in `src/dom/io.rs`:
  - `Document::parse_exi(strings: &'g GlobalStrings, exi: &[u8], grammars: &Grammars<'g>) -> Result<Document<'g>>`
  - `Document::to_exi(&self, grammars: &Grammars<'g>, opts: Options) -> Result<Vec<u8>>`
  - `Document::parse_wire(strings: &'g GlobalStrings, bytes: &[u8], grammars: &Grammars<'g>) -> Result<Document<'g>>` (dispatches EXI vs XML via `header::sniff`, gated on `feature = "xml"`).

### 5. Streaming envelope-peek / raw-EXI passthrough — **Belongs in `accordance`**
- **Why in `accordance`**: `{kind, type, to, from, id, payload_ns, payload_local}` are XMPP stanza concepts, not EXI concepts. Keeping `exi` protocol-neutral keeps it reusable across unrelated formats.
- **How to build it in `accordance`**: use `exi::Reader` directly (read root `StartElement`, envelope `Attribute`s, and the first child `StartElement`'s QName, then stop — without constructing a `Document`). If no matched `Interest` has an XPath guard, forward the original raw EXI byte slice untouched. If any `Reader` ergonomics are missing for early stop / skipping subtrees, request *generic* event-stream helpers from `exi`.

### 6. Grammar registry / `schemaId` lookup for per-stanza `.exig` streams — **Done on `exi` `main` (0.4)**
- Added `exi::grammar::GrammarRegistry<'g>` in `src/grammar/registry.rs`:
  - `GrammarRegistry::new(default: &'g Grammars<'g>) -> Self`
  - `with_builtin_types(self, grammars: &'g Grammars<'g>) -> Self`
  - `register(&mut self, schema_id: impl Into<Box<str>>, grammars: &'g Grammars<'g>)`
  - `resolve(&self, schema_id: &SchemaId) -> Option<&'g Grammars<'g>>`
  - `grammars_for_stream(&self, bytes: &[u8], limits: &Limits) -> Result<&'g Grammars<'g>>`
- Handles `SchemaId::Absent`, `SchemaId::Nil`, `SchemaId::BuiltinTypes` (`""`), and `SchemaId::Id(id)` via `header::parse_header`, returning `ErrorKind::Schema` for unregistered explicit ids.
- **Also note**: `exi` now has `exi::validate::{ValidationMode, Validator, ValidationResult}` and `Document::validate` / `validate_node` for schema validation without encoding EXI bytes.

### 7. Optional `set_attributes` / small builder ergonomics — **Done on `exi` `main` (0.4)**
- Added `Document::set_attributes(&mut self, element: NodeId, attrs: &[(&str, &str)]) -> Result<()>` in `src/dom/attr.rs`.

---

## `exege` 0.4

### 1. `Send + Sync` `CompiledXPath` and `StaticContext` — **Done on `exege` `main` (0.4)**
- Switched `StaticContext`, `Expr` (`Construct`, `Namespaces`, `InlineFunction`), and `Scope` internal `Rc` fields to `Arc` (including `StaticContext::with_schema` / `schema()`).
- Compile-time `Send + Sync` assertions are now enforced in doctests on both `StaticContext` and `CompiledXPath`.
- Note: runtime `Sequence`, `XdmMap`, and `XdmArray` still use `Rc` (evaluated within a single worker), keeping hot-path runtime evaluation lock-free.

### 2. Zero-clone boolean guard evaluation (`matches_doc`) — **Done on `exege` `main` (0.4)**
- Added `CompiledXPath::matches_doc(&self, doc: &Document<'_>) -> Result<bool>` in `src/xpath/eval/compile.rs`.
- Evaluates the expression's effective boolean value directly over `doc` using `&self.scope` without cloning `DynamicContext` twice. Also trimmed an extra `StaticContext` clone in `CompiledXPath::evaluate`.
- **In `accordance`**: replace `DynamicContext::from_doc` + `query.evaluate` + `effective_boolean_value` in `index.rs` with `query.matches_doc(&doc)`.

### 3. Multi-expression / compiled XPath decision tree API — **Build in `accordance` first**
- **Why in `accordance` first**: a real decision tree benefits heavily from `accordance`'s exact stanza shape (fixed 3 root kinds, envelope attributes, single primary payload element). Now that `exege` exposes `CompiledXPath::expr()` and `static_context()`, `accordance` can inspect each guard AST, hoist common checks (`kind`, `type`, `payload` QName, simple `@attr='literal'` tests) into a shared trie/table, and only evaluate residual predicates via `matches_doc`.
- Once the pattern settles and shows clear reuse beyond XMPP, graduating a generic `XPathSet` into `exege` is a clean two-way door.

### 4. Public AST / predicate inspection on `CompiledXPath` — **Done on `exege` `main` (0.4)**
- Added `CompiledXPath::expr(&self) -> &Expr` and `CompiledXPath::static_context(&self) -> &StaticContext` in `src/xpath/eval/compile.rs`.
- **In `accordance`**: use these on incoming peer `<interests/>` guards to:
  1. Reject unsafe or expensive constructs (e.g. `Axis::Descendant` / `Axis::DescendantOrSelf`, deep nesting, arbitrary function calls) as an ACL/DoS gate.
  2. Derive fast-path envelope index keys (`kind`, `type`, payload namespace/local name) automatically so guards don't have to be duplicated manually.

### 5. Streaming XPath subset over `exi::EventSource` — **Deferred (post-0.4)**
- Streaming Layer 1 XPath evaluation is explicitly out of scope for `exege` 0.4 and is a large standalone project.
- In `accordance`, combine the streaming envelope peek (`exi` #5 above) with `CompiledXPath::matches_doc` (`exege` #2) first; only revisit a streaming XPath engine if profiling shows DOM construction for *XPath-guarded* stanzas dominates latency.
