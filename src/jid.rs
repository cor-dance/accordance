// Copyright (C) 2026 Arc Riley
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Immutable, normalized XMPP Jabber ID (`[local@]domain[/resource]`).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Error returned when parsing or constructing an invalid [`JID`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JidError {
    pub raw: String,
    pub reason: &'static str,
}

impl fmt::Display for JidError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid JID {:?}: {}", self.raw, self.reason)
    }
}

impl std::error::Error for JidError {}

/// An immutable, hashable XMPP address (`[local@]domain[/resource]`).
///
/// Normalization rules match the reference implementation:
/// - `local` is lowercased.
/// - `domain` has trailing `.` stripped and is lowercased.
/// - `resource` preserves case.
///
/// ```
/// use accordance::JID;
/// let jid = JID::parse("Alice@Example.COM./Mobile").unwrap();
/// assert_eq!(jid.full(), "alice@example.com/Mobile");
/// assert!(jid.matches("*.example.com"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct JID {
    local: Option<String>,
    domain: String,
    resource: Option<String>,
}

impl JID {
    /// Parse and normalize a JID string.
    pub fn parse(raw: &str) -> Result<Self, JidError> {
        if raw.is_empty() || raw.starts_with('/') {
            return Err(JidError {
                raw: raw.to_owned(),
                reason: "empty JID or leading slash",
            });
        }

        let (bare_part, resource) = match raw.split_once('/') {
            Some((bare, res)) => {
                if res.is_empty() {
                    return Err(JidError {
                        raw: raw.to_owned(),
                        reason: "empty resourcepart",
                    });
                }
                (bare, Some(res.to_owned()))
            }
            None => (raw, None),
        };

        let (local, domain_raw) = match bare_part.split_once('@') {
            Some((loc, dom)) => {
                if loc.is_empty() || dom.contains('@') {
                    return Err(JidError {
                        raw: raw.to_owned(),
                        reason: "invalid localpart",
                    });
                }
                (Some(loc.to_lowercase()), dom)
            }
            None => (None, bare_part),
        };

        let domain = domain_raw.trim_end_matches('.').to_lowercase();
        if domain.is_empty() {
            return Err(JidError {
                raw: raw.to_owned(),
                reason: "empty domainpart",
            });
        }

        Ok(Self {
            local,
            domain,
            resource,
        })
    }

    /// Construct a normalized JID from individual parts.
    pub fn from_parts(
        local: Option<&str>,
        domain: &str,
        resource: Option<&str>,
    ) -> Result<Self, JidError> {
        let norm_domain = domain.trim_end_matches('.').to_lowercase();
        if norm_domain.is_empty() {
            return Err(JidError {
                raw: domain.to_owned(),
                reason: "empty domainpart",
            });
        }
        let norm_local = match local {
            Some("") | None => None,
            Some(l) if l.contains('@') || l.contains('/') => {
                return Err(JidError {
                    raw: l.to_owned(),
                    reason: "invalid localpart",
                });
            }
            Some(l) => Some(l.to_lowercase()),
        };
        let norm_resource = match resource {
            Some("") | None => None,
            Some(r) => Some(r.to_owned()),
        };
        Ok(Self {
            local: norm_local,
            domain: norm_domain,
            resource: norm_resource,
        })
    }

    /// Return the normalized localpart, if present.
    pub fn local(&self) -> Option<&str> {
        self.local.as_deref()
    }

    /// Return the normalized domainpart.
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// Return the resourcepart (case-preserved), if present.
    pub fn resource(&self) -> Option<&str> {
        self.resource.as_deref()
    }

    /// Return the bare JID (`[local@]domain`, without resource).
    pub fn bare(&self) -> Self {
        Self {
            local: self.local.clone(),
            domain: self.domain.clone(),
            resource: None,
        }
    }

    /// Return the serialized full JID string.
    pub fn full(&self) -> String {
        self.to_string()
    }

    /// Whether this JID has no resourcepart.
    pub fn is_bare(&self) -> bool {
        self.resource.is_none()
    }

    /// Whether this JID is a bare domain (no localpart and no resourcepart).
    pub fn is_domain(&self) -> bool {
        self.local.is_none() && self.resource.is_none()
    }

    /// Match this JID against an exact JID or wildcard pattern.
    ///
    /// Rules:
    /// - `"*"` matches every JID.
    /// - `"*.example.com"` matches `example.com` and any `*.example.com` subdomain.
    /// - `"*@example.com/*"` matches any full user JID (`local@example.com/<resource>`).
    /// - `"*@example.com"` matches any bare user JID (`local@example.com`, no resource).
    /// - `"alice@example.com/*"` matches any full JID (`alice@example.com/<resource>`)
    ///   with a non-empty resourcepart, and does not match the bare JID.
    /// - `""` (empty string) never matches a parsed JID; omitted-`to` matching is
    ///   handled at the envelope layer (`Interest::matches_envelope`).
    /// - Otherwise, exact normalized equality is required — a bare domain like
    ///   `"example.com"` matches **only** the server JID `example.com`, never user JIDs.
    pub fn matches(&self, pattern: &str) -> bool {
        if pattern.is_empty() {
            return false;
        }
        if pattern == "*" {
            return true;
        }
        if let Some(suffix_raw) = pattern.strip_prefix("*.") {
            let suffix = suffix_raw.trim_end_matches('.').to_lowercase();
            if suffix.is_empty() {
                return false;
            }
            return domain_within(&self.domain, &suffix);
        }
        if let Some(rest) = pattern.strip_prefix("*@") {
            let (dom_raw, require_resource) = match rest.strip_suffix("/*") {
                Some(d) => (d, true),
                None => (rest, false),
            };
            let dom = dom_raw.trim_end_matches('.').to_lowercase();
            if dom.is_empty() || dom.contains('@') || dom.contains('/') {
                return false;
            }
            return self.local.is_some()
                && self.domain == dom
                && self.resource.is_some() == require_resource;
        }
        if let Some(bare_str) = pattern.strip_suffix("/*") {
            let Ok(target) = JID::parse(bare_str) else {
                return false;
            };
            if target.is_bare() {
                return self.local == target.local
                    && self.domain == target.domain
                    && self.resource.is_some();
            }
            return false;
        }
        let Ok(target) = JID::parse(pattern) else {
            return false;
        };
        self == &target
    }

    /// Check whether this JID equals `other`.
    pub fn matches_jid(&self, other: &JID) -> bool {
        self == other
    }
}

pub(crate) fn domain_within(domain: &str, suffix: &str) -> bool {
    domain == suffix
        || (domain.len() > suffix.len()
            && domain.ends_with(suffix)
            && domain.as_bytes()[domain.len() - suffix.len() - 1] == b'.')
}

impl fmt::Display for JID {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(local) = &self.local {
            write!(f, "{local}@{}", self.domain)?;
        } else {
            f.write_str(&self.domain)?;
        }
        if let Some(resource) = &self.resource {
            write!(f, "/{resource}")?;
        }
        Ok(())
    }
}

impl FromStr for JID {
    type Err = JidError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for JID {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for JID {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        JID::parse(&s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsing_and_normalization() {
        let jid = JID::parse("Alice@Example.COM./Mobile").unwrap();
        assert_eq!(jid.local(), Some("alice"));
        assert_eq!(jid.domain(), "example.com");
        assert_eq!(jid.resource(), Some("Mobile"));
        assert_eq!(jid.full(), "alice@example.com/Mobile");
        assert_eq!(jid.bare(), JID::parse("alice@example.com").unwrap());
        assert!(!jid.is_bare());
        assert!(!jid.is_domain());
        assert!(JID::parse("example.com").unwrap().is_domain());
        assert!(JID::parse("alice@example.com").unwrap().is_bare());
        assert_eq!(
            JID::parse("alice@example.com").unwrap(),
            JID::from_parts(Some("Alice"), "Example.COM.", None).unwrap()
        );
    }

    #[test]
    fn matching_rules() {
        let room = JID::parse("dev@muc.example.com/nick").unwrap();
        let server = JID::parse("example.com").unwrap();
        let alice_bare = JID::parse("alice@example.com").unwrap();
        let alice_full = JID::parse("alice@example.com/web").unwrap();

        // Global and subdomain wildcards.
        assert!(room.matches("*"));
        assert!(room.matches("*.example.com"));
        assert!(room.matches("*.muc.example.com"));
        assert!(server.matches("*.example.com"));
        assert!(alice_bare.matches("*.example.com"));
        assert!(alice_full.matches("*.example.com"));
        assert!(!room.matches("*.other.org"));
        assert!(!room.matches("*.xample.com"));

        // Exact domain matches ONLY the domain JID itself.
        assert!(server.matches("example.com"));
        assert!(server.matches("Example.COM."));
        assert!(!alice_bare.matches("example.com"));
        assert!(!alice_full.matches("example.com"));
        assert!(!room.matches("muc.example.com"));

        // User-in-domain wildcards (`*@domain` and `*@domain/*`).
        assert!(alice_bare.matches("*@example.com"));
        assert!(!alice_full.matches("*@example.com"));
        assert!(!server.matches("*@example.com"));
        assert!(!room.matches("*@example.com"));
        assert!(alice_full.matches("*@example.com/*"));
        assert!(!alice_bare.matches("*@example.com/*"));
        assert!(!server.matches("*@example.com/*"));
        assert!(room.matches("*@muc.example.com/*"));
        assert!(!room.matches("*@example.com/*"));

        // Empty pattern never matches a parsed JID.
        assert!(!server.matches(""));
        assert!(!alice_bare.matches(""));

        // Exact bare JID matching.
        assert!(alice_bare.matches("alice@example.com"));
        assert!(!alice_bare.matches("bob@example.com"));
        assert!(!alice_full.matches("alice@example.com"));

        // Resource-wildcard matching (`local@domain/*`).
        assert!(alice_full.matches("alice@example.com/*"));
        assert!(
            JID::parse("Alice@Example.COM/Mobile")
                .unwrap()
                .matches("alice@example.com/*")
        );
        assert!(!alice_bare.matches("alice@example.com/*"));
        assert!(
            !JID::parse("bob@example.com/web")
                .unwrap()
                .matches("alice@example.com/*")
        );
    }

    #[test]
    fn invalid_jids() {
        for bad in [
            "",
            "/res",
            "alice@",
            "@example.com",
            "alice@example.com/",
            "a@b@c",
            ".",
        ] {
            assert!(JID::parse(bad).is_err(), "expected {bad:?} to be invalid");
        }
    }
}
