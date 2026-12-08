//! Unified role-based data visibility policy.
//!
//! Every SDKWork catalog that can restrict its rows to IAM roles shares this
//! vocabulary. A catalog stores one policy row per tenant
//! (`role_restriction_enabled`) and one grant row per `(resource, role_code)`;
//! this module is the single definition of normalization, membership, and the
//! SQL predicate, so a new catalog adds a table and a predicate call instead of
//! a second semantics.
//!
//! ## Semantics
//!
//! - **Policy disabled** — role grants are ignored and every viewer sees the
//!   same published catalog (subject only to tenant and audience scope).
//! - **Policy enabled** — a record with no grant is open to every role; a record
//!   with grants is visible only to a viewer holding one of them. An empty
//!   viewer role list therefore reaches open records only, never a restricted
//!   one. Enabling the policy always narrows; disabling it never does.
//! - Role codes are canonical lowercase identifiers (`NAMING_SPEC.md`); storage
//!   keeps them canonical and comparisons are case-insensitive as a safety net.
//!
//! ## Database shape (identical in every catalog)
//!
//! ```sql
//! CREATE TABLE <catalog>_visibility_policy (
//!   tenant_id BIGINT PRIMARY KEY,
//!   role_restriction_enabled BOOLEAN NOT NULL DEFAULT FALSE,
//!   version BIGINT NOT NULL DEFAULT 1,
//!   updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
//!   updated_by BIGINT NOT NULL DEFAULT 0
//! );
//!
//! CREATE TABLE <catalog>_visibility_grant (
//!   tenant_id BIGINT NOT NULL,
//!   resource_id BIGINT NOT NULL,
//!   role_code VARCHAR(128) NOT NULL,
//!   created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
//!   PRIMARY KEY (tenant_id, resource_id, role_code)
//! );
//! CREATE INDEX <catalog>_visibility_grant_role_idx
//!   ON <catalog>_visibility_grant (tenant_id, role_code, resource_id);
//! ```
//!
//! The owning table keeps a denormalized `role_restricted BOOLEAN NOT NULL
//! DEFAULT FALSE` column, maintained in the same transaction as the grants. It
//! lets the list predicate skip the `EXISTS` subquery for open rows; the role
//! index serves the restricted rows.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Audience scope stored on a catalog record.
///
/// This is orthogonal to role grants: audience decides *where* a record may
/// appear (owner, organization, tenant, public), roles decide *who* among that
/// audience sees it when the policy is enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VisibilityAudience {
    Private,
    Organization,
    Tenant,
    Public,
}

impl VisibilityAudience {
    /// Numeric wire/storage value used by the catalog tables (`0..=3`).
    pub fn as_i16(self) -> i16 {
        match self {
            Self::Private => 0,
            Self::Organization => 1,
            Self::Tenant => 2,
            Self::Public => 3,
        }
    }

    /// Parses the numeric storage value, rejecting out-of-range rows.
    pub fn from_i16(value: i16) -> Option<Self> {
        match value {
            0 => Some(Self::Private),
            1 => Some(Self::Organization),
            2 => Some(Self::Tenant),
            3 => Some(Self::Public),
            _ => None,
        }
    }

    /// Stable string form used by the admin API.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::Organization => "organization",
            Self::Tenant => "tenant",
            Self::Public => "public",
        }
    }

    /// Parses the admin API string form (case-insensitive).
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "private" => Some(Self::Private),
            "organization" => Some(Self::Organization),
            "tenant" => Some(Self::Tenant),
            "public" => Some(Self::Public),
            _ => None,
        }
    }
}

/// One tenant's role-restriction switch for one catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VisibilityPolicy {
    /// When false, every viewer sees the same published catalog.
    pub role_restriction_enabled: bool,
    /// Optimistic-concurrency version, incremented on every admin change.
    pub version: u64,
}

impl VisibilityPolicy {
    /// The default for a tenant that never configured the catalog.
    pub fn all_roles() -> Self {
        Self {
            role_restriction_enabled: false,
            version: 1,
        }
    }

    /// A policy that restricts records to their granted roles.
    pub fn role_restricted() -> Self {
        Self {
            role_restriction_enabled: true,
            version: 1,
        }
    }
}

impl Default for VisibilityPolicy {
    fn default() -> Self {
        Self::all_roles()
    }
}

/// The IAM role codes of one authenticated viewer.
///
/// It is resolved by the identity provider from role bindings and must never be
/// built from a request parameter.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VisibilityViewer {
    role_codes: Vec<String>,
}

impl VisibilityViewer {
    /// Builds a viewer from raw role codes, normalizing them.
    pub fn new(values: impl IntoIterator<Item = String>) -> Self {
        Self {
            role_codes: normalize_role_codes(values),
        }
    }

    /// The canonical role codes this viewer holds.
    pub fn role_codes(&self) -> &[String] {
        &self.role_codes
    }

    /// True when the credential carries no role binding.
    pub fn is_empty(&self) -> bool {
        self.role_codes.is_empty()
    }

    /// True when the viewer holds `role_code` (case-insensitive).
    pub fn holds(&self, role_code: &str) -> bool {
        self.role_codes
            .iter()
            .any(|code| code.eq_ignore_ascii_case(role_code.trim()))
    }

    /// Applies the visibility rule to one record.
    ///
    /// `role_restricted` is the denormalized owning-table flag; when it is
    /// false the record is open regardless of the viewer. When true, at least
    /// one granted role must match.
    pub fn allows(&self, role_restricted: bool, granted_role_codes: &[String]) -> bool {
        if !role_restricted {
            return true;
        }
        granted_role_codes
            .iter()
            .any(|code| self.holds(code.as_str()))
    }
}

/// The policy plus the viewer it applies to, for in-memory filtering.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisibilityFilter {
    enabled: bool,
    viewer: VisibilityViewer,
}

impl VisibilityFilter {
    /// Builds a filter from a tenant policy and the authenticated viewer.
    pub fn new(policy: &VisibilityPolicy, viewer: VisibilityViewer) -> Self {
        Self {
            enabled: policy.role_restriction_enabled,
            viewer,
        }
    }

    /// True when role restriction is active for this catalog.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// The viewer whose roles participate in the check.
    pub fn viewer(&self) -> &VisibilityViewer {
        &self.viewer
    }

    /// True when the viewer may see the record in the current policy mode.
    pub fn allows_record(&self, role_restricted: bool, granted_role_codes: &[String]) -> bool {
        !self.enabled || self.viewer.allows(role_restricted, granted_role_codes)
    }
}

/// Normalizes role codes to trim/lowercase/sorted/deduped canonical form.
pub fn normalize_role_codes(values: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut codes: Vec<String> = values
        .into_iter()
        .map(|code| code.trim().to_ascii_lowercase())
        .filter(|code| !code.is_empty())
        .collect();
    codes.sort();
    codes.dedup();
    codes
}

/// True when a grant list restricts visibility (an empty list means "all roles").
pub fn grants_restrict_visibility(granted_role_codes: &[String]) -> bool {
    granted_role_codes
        .iter()
        .any(|code| !code.trim().is_empty())
}

/// SQL predicate that hides role-restricted rows from a viewer without a match.
///
/// Callers append this to a list query only when the tenant policy is enabled;
/// when the policy is disabled the predicate is not in the statement at all, so
/// the planner never pays for the subquery. The owning table must expose
/// `role_restricted`; the grant table is the catalog's own.
///
/// `resource_alias`, `grant_table`, and `role_param` are compile-time constants
/// of the calling repository (an alias such as `p`, the catalog's grant table,
/// and a positional placeholder such as `$8`). Never pass caller input.
pub fn role_restricted_predicate(
    resource_alias: &str,
    grant_table: &str,
    role_param: &str,
) -> String {
    format!(
        "({resource_alias}.role_restricted = FALSE
          OR EXISTS (
              SELECT 1
              FROM {grant_table} visibility_grant
              WHERE visibility_grant.tenant_id = {resource_alias}.tenant_id
                AND visibility_grant.resource_id = {resource_alias}.id
                AND visibility_grant.role_code = ANY({role_param}::text[])
          ))"
    )
}

/// Bounded, TTL'd in-process cache of one catalog's tenant policies.
///
/// The consumer list path reads the policy on every request; the policy changes
/// only through the admin write, which calls [`VisibilityPolicyCache::invalidate`].
/// A short TTL therefore only bounds staleness if an invalidation is missed (a
/// second process instance), while the common case is one map lookup.
pub struct VisibilityPolicyCache {
    ttl: Duration,
    max_entries: usize,
    entries: Mutex<HashMap<(String, u64), (Instant, VisibilityPolicy)>>,
}

impl VisibilityPolicyCache {
    /// `ttl_seconds` bounds cross-process staleness; `max_entries` bounds memory.
    pub fn new(ttl_seconds: u64, max_entries: usize) -> Self {
        Self {
            ttl: Duration::from_secs(ttl_seconds),
            max_entries,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Reads a cached policy for `(catalog_scope, tenant_id)`.
    pub fn get(&self, catalog_scope: &str, tenant_id: u64) -> Option<VisibilityPolicy> {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let key = (catalog_scope.to_owned(), tenant_id);
        let now = Instant::now();
        if let Some((inserted_at, policy)) = entries.get(&key) {
            if now.duration_since(*inserted_at) > self.ttl {
                entries.remove(&key);
                return None;
            }
            return Some(policy.clone());
        }
        None
    }

    /// Stores a policy; a full cache is cleared rather than partially evicted.
    pub fn insert(&self, catalog_scope: &str, tenant_id: u64, policy: VisibilityPolicy) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if entries.len() >= self.max_entries {
            entries.clear();
        }
        entries.insert(
            (catalog_scope.to_owned(), tenant_id),
            (Instant::now(), policy),
        );
    }

    /// Drops the cached policy after an admin write.
    pub fn invalidate(&self, catalog_scope: &str, tenant_id: u64) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        entries.remove(&(catalog_scope.to_owned(), tenant_id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn codes(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    #[test]
    fn audience_round_trips() {
        for audience in [
            VisibilityAudience::Private,
            VisibilityAudience::Organization,
            VisibilityAudience::Tenant,
            VisibilityAudience::Public,
        ] {
            assert_eq!(
                VisibilityAudience::from_i16(audience.as_i16()),
                Some(audience)
            );
            assert_eq!(VisibilityAudience::parse(audience.as_str()), Some(audience));
        }
        assert_eq!(VisibilityAudience::from_i16(4), None);
        assert_eq!(VisibilityAudience::parse("unknown"), None);
    }

    #[test]
    fn viewer_normalizes_and_matches_case_insensitively() {
        let viewer = VisibilityViewer::new(codes(&[" Org_Admin ", "org_AUDITOR", "org_admin"]));
        assert_eq!(viewer.role_codes(), codes(&["org_admin", "org_auditor"]));
        assert!(viewer.holds("ORG_ADMIN"));
        assert!(!viewer.holds("org_finance"));
    }

    #[test]
    fn open_rows_are_visible_and_restricted_rows_require_a_match() {
        let viewer = VisibilityViewer::new(codes(&["org_admin"]));
        assert!(viewer.allows(false, &codes(&["org_finance"])));
        assert!(viewer.allows(true, &codes(&["org_admin"])));
        assert!(!viewer.allows(true, &codes(&["org_finance"])));
        assert!(!VisibilityViewer::default().allows(true, &codes(&["org_admin"])));
    }

    #[test]
    fn disabled_policy_ignores_grants() {
        let filter = VisibilityFilter::new(
            &VisibilityPolicy::all_roles(),
            VisibilityViewer::new(codes(&["org_finance"])),
        );
        assert!(!filter.is_enabled());
        assert!(filter.allows_record(true, &codes(&["org_admin"])));
    }

    #[test]
    fn enabled_policy_narrows_to_grants() {
        let filter = VisibilityFilter::new(
            &VisibilityPolicy::role_restricted(),
            VisibilityViewer::new(codes(&["org_admin"])),
        );
        assert!(filter.allows_record(false, &[]));
        assert!(filter.allows_record(true, &codes(&["org_admin"])));
        assert!(!filter.allows_record(true, &codes(&["org_finance"])));
    }

    #[test]
    fn grant_lists_are_restrictive_only_when_non_blank() {
        assert!(!grants_restrict_visibility(&[]));
        assert!(!grants_restrict_visibility(&codes(&["", "  "])));
        assert!(grants_restrict_visibility(&codes(&["org_admin"])));
    }

    #[test]
    fn predicate_uses_the_denormalized_flag_and_role_index() {
        let predicate = role_restricted_predicate("p", "skills_visibility_grant", "$8");
        assert!(predicate.contains("p.role_restricted = FALSE"));
        assert!(predicate.contains("skills_visibility_grant"));
        assert!(predicate.contains("visibility_grant.resource_id = p.id"));
        assert!(predicate.contains("visibility_grant.role_code = ANY($8::text[])"));
    }

    #[test]
    fn policy_cache_scopes_tenants_and_honours_invalidation() {
        let cache = VisibilityPolicyCache::new(60, 16);
        cache.insert("skills", 1, VisibilityPolicy::role_restricted());
        cache.insert("mcp", 1, VisibilityPolicy::all_roles());

        assert_eq!(
            cache
                .get("skills", 1)
                .map(|policy| policy.role_restriction_enabled),
            Some(true)
        );
        assert_eq!(
            cache
                .get("mcp", 1)
                .map(|policy| policy.role_restriction_enabled),
            Some(false)
        );
        assert!(cache.get("plugins", 1).is_none());

        cache.invalidate("skills", 1);
        assert!(cache.get("skills", 1).is_none());
        assert!(cache.get("mcp", 1).is_some());
    }
}
