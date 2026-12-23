// Copyright (C) 2026 Arc Riley
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Fast-path `(kind, payload)` bucket index with compiled `exege` XPath 4.0 guards.
//!
//! Kept behind a dedicated module so it can later evolve into a compiled XPath
//! decision tree evaluating shared predicates once across registered interests.

use std::collections::{HashMap, HashSet};
use std::fmt;

use exege::xpath::{CompiledXPath, DynamicContext, StaticContext};

use crate::interest::{Interest, sequence_is_truthy};
use crate::stanza::Stanza;

/// Opaque identifier for a peer / service / child router owning interests.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OwnerId(pub u64);

/// Opaque identifier for a single registered interest entry.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EntryId(pub u64);

/// Error returned when inserting or compiling an interest rule.
#[derive(Debug)]
pub struct IndexError {
    pub xpath: Option<String>,
    pub message: String,
}

impl fmt::Display for IndexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.xpath {
            Some(expr) => write!(f, "invalid XPath guard {expr:?}: {}", self.message),
            None => f.write_str(&self.message),
        }
    }
}

impl std::error::Error for IndexError {}

/// A single indexed interest entry paired with its target handle `T`.
pub struct IndexedInterest<T> {
    pub id: EntryId,
    pub owner: OwnerId,
    pub interest: Interest,
    pub compiled_xpath: Option<CompiledXPath>,
    pub target: T,
}

/// Fast-path bucket index over `(kind, payload)` with wildcard fallback.
pub struct InterestIndex<T> {
    buckets: HashMap<(String, String), Vec<EntryId>>,
    entries: HashMap<EntryId, IndexedInterest<T>>,
    order: Vec<EntryId>,
    next_id: u64,
}

impl<T> Default for InterestIndex<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> InterestIndex<T> {
    /// Create an empty index.
    pub fn new() -> Self {
        Self {
            buckets: HashMap::new(),
            entries: HashMap::new(),
            order: Vec::new(),
            next_id: 1,
        }
    }

    /// Number of currently indexed entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the index is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterate over all indexed entries in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = &IndexedInterest<T>> {
        self.order.iter().filter_map(|id| self.entries.get(id))
    }

    /// Compile `interest`'s optional XPath guard and insert into the index.
    pub fn insert(
        &mut self,
        owner: OwnerId,
        interest: Interest,
        target: T,
    ) -> Result<EntryId, IndexError> {
        let compiled_xpath = compile_guard(&interest)?;
        let id = EntryId(self.next_id);
        self.next_id += 1;

        let bucket_key = (interest.kind.clone(), interest.payload.clone());
        self.buckets.entry(bucket_key).or_default().push(id);
        self.order.push(id);
        self.entries.insert(
            id,
            IndexedInterest {
                id,
                owner,
                interest,
                compiled_xpath,
                target,
            },
        );
        Ok(id)
    }

    /// Remove all entries owned by `owner`. Returns the number of entries removed.
    pub fn remove_owner(&mut self, owner: OwnerId) -> usize {
        let mut removed = HashSet::new();
        self.entries.retain(|id, entry| {
            if entry.owner == owner {
                removed.insert(*id);
                false
            } else {
                true
            }
        });
        if removed.is_empty() {
            return 0;
        }
        self.order.retain(|id| !removed.contains(id));
        self.buckets.retain(|_, ids| {
            ids.retain(|id| !removed.contains(id));
            !ids.is_empty()
        });
        removed.len()
    }

    /// Atomically validate/compile all new entries and replace `owner`'s set.
    ///
    /// If any new interest has an invalid XPath guard, the existing entries
    /// for `owner` are left untouched.
    pub fn replace_owner(
        &mut self,
        owner: OwnerId,
        new_entries: Vec<(Interest, T)>,
    ) -> Result<Vec<EntryId>, IndexError> {
        let mut compiled = Vec::with_capacity(new_entries.len());
        for (interest, target) in new_entries {
            let xp = compile_guard(&interest)?;
            compiled.push((interest, xp, target));
        }

        self.remove_owner(owner);
        let mut ids = Vec::with_capacity(compiled.len());
        for (interest, compiled_xpath, target) in compiled {
            let id = EntryId(self.next_id);
            self.next_id += 1;
            let bucket_key = (interest.kind.clone(), interest.payload.clone());
            self.buckets.entry(bucket_key).or_default().push(id);
            self.order.push(id);
            self.entries.insert(
                id,
                IndexedInterest {
                    id,
                    owner,
                    interest,
                    compiled_xpath,
                    target,
                },
            );
            ids.push(id);
        }
        Ok(ids)
    }

    /// Retrieve fast-path candidate entries matching `(kind, payload)` buckets.
    pub fn candidates(&self, stanza: &Stanza<'_>) -> Vec<&IndexedInterest<T>> {
        let kind = stanza.kind().as_str();
        let pname = stanza.payload_name();
        let payload_key = pname.as_deref().unwrap_or("*");
        let ns_wild = pname
            .as_deref()
            .and_then(|p| p.split_once('}').map(|(ns, _)| format!("{ns}}}*")));

        let mut keys = Vec::with_capacity(6);
        keys.push((kind, payload_key));
        if payload_key != "*" {
            keys.push((kind, "*"));
        }
        keys.push(("*", payload_key));
        if payload_key != "*" {
            keys.push(("*", "*"));
        }
        if let Some(ref wild) = ns_wild {
            keys.push((kind, wild.as_str()));
            keys.push(("*", wild.as_str()));
        }

        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for (k, p) in keys {
            if let Some(ids) = self.buckets.get(&(k.to_owned(), p.to_owned())) {
                for id in ids {
                    if seen.insert(*id)
                        && let Some(entry) = self.entries.get(id)
                    {
                        out.push(entry);
                    }
                }
            }
        }
        out
    }

    /// Return all entries matching `stanza` (fast-path envelope + compiled XPath guard),
    /// excluding `exclude_owner` if provided.
    pub fn matches(
        &self,
        stanza: &Stanza<'_>,
        exclude_owner: Option<OwnerId>,
    ) -> Vec<&IndexedInterest<T>> {
        let mut out = Vec::new();
        for entry in self.candidates(stanza) {
            if exclude_owner.is_some_and(|ex| entry.owner == ex) {
                continue;
            }
            if !entry.interest.matches_envelope(stanza) {
                continue;
            }
            if let Some(compiled) = &entry.compiled_xpath {
                let ctx = DynamicContext::from_doc(stanza.document());
                match compiled.evaluate(&ctx) {
                    Ok(seq) if sequence_is_truthy(&seq) => {}
                    Ok(_) => continue,
                    Err(err) => {
                        tracing::warn!(
                            xpath = ?entry.interest.xpath,
                            error = %err,
                            "XPath guard evaluation failed; treating as non-match"
                        );
                        continue;
                    }
                }
            }
            out.push(entry);
        }
        out
    }
}

fn compile_guard(interest: &Interest) -> Result<Option<CompiledXPath>, IndexError> {
    let Some(expr) = &interest.xpath else {
        return Ok(None);
    };
    let mut sc = StaticContext::new();
    for (prefix, uri) in &interest.namespaces {
        sc.bind_namespace(prefix, uri);
    }
    let compiled = sc.compile(expr).map_err(|err| IndexError {
        xpath: Some(expr.clone()),
        message: err.to_string(),
    })?;
    Ok(Some(compiled))
}

#[cfg(test)]
mod tests {
    use super::*;
    use exi::strings::{GlobalConfig, GlobalStrings};

    #[test]
    fn bucket_lookup_wildcards_and_xpath() {
        let strings = GlobalStrings::new(GlobalConfig::new()).unwrap();
        let mut index = InterestIndex::new();

        let o1 = OwnerId(1);
        let o2 = OwnerId(2);
        let o3 = OwnerId(3);

        index
            .insert(
                o1,
                Interest::default()
                    .with_kind("iq")
                    .with_payload("{urn:xmpp:ping}ping"),
                "exact",
            )
            .unwrap();
        index
            .insert(
                o2,
                Interest::default()
                    .with_kind("iq")
                    .with_payload("{urn:xmpp:ping}*"),
                "ns-wild",
            )
            .unwrap();
        index
            .insert(
                o3,
                Interest::default()
                    .with_kind("iq")
                    .with_type("set")
                    .with_payload("{http://jabber.org/protocol/commands}command")
                    .with_xpath("/iq/c:command[@node='restart']")
                    .with_namespace("c", "http://jabber.org/protocol/commands"),
                "xpath-restart",
            )
            .unwrap();

        let ping = Stanza::iq_get(
            &strings,
            Some("example.com"),
            None,
            Some("1"),
            Some(("urn:xmpp:ping", "ping")),
        )
        .unwrap();
        let matched: Vec<_> = index.matches(&ping, None).into_iter().map(|e| e.target).collect();
        assert_eq!(matched, vec!["exact", "ns-wild"]);

        let excluded: Vec<_> = index
            .matches(&ping, Some(o1))
            .into_iter()
            .map(|e| e.target)
            .collect();
        assert_eq!(excluded, vec!["ns-wild"]);

        let restart = Stanza::from_xml(
            &strings,
            br#"<iq type="set" id="2"><command xmlns="http://jabber.org/protocol/commands" node="restart"/></iq>"#,
        )
        .unwrap();
        let m: Vec<_> = index
            .matches(&restart, None)
            .into_iter()
            .map(|e| e.target)
            .collect();
        assert_eq!(m, vec!["xpath-restart"]);

        let status = Stanza::from_xml(
            &strings,
            br#"<iq type="set" id="3"><command xmlns="http://jabber.org/protocol/commands" node="status"/></iq>"#,
        )
        .unwrap();
        assert!(index.matches(&status, None).is_empty());

        assert_eq!(index.remove_owner(o1), 1);
        assert_eq!(index.len(), 2);
    }

    #[test]
    fn invalid_xpath_is_rejected_atomically() {
        let mut index = InterestIndex::new();
        let owner = OwnerId(1);
        index
            .insert(owner, Interest::default().with_kind("iq"), "good")
            .unwrap();

        let bad = Interest::default()
            .with_kind("iq")
            .with_xpath("///[[[not valid xpath");
        assert!(index.replace_owner(owner, vec![(bad, "bad")]).is_err());
        assert_eq!(index.len(), 1);
    }
}
