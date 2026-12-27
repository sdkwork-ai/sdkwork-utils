use rand::{distributions::Alphanumeric, Rng};
use uuid::Uuid;

pub fn uuid() -> String {
    Uuid::new_v4().to_string()
}

/// Deterministic numeric scope for a non-numeric organization id.
///
/// IAM organization principals carry the string-plane organization id
/// (`iamorg-<uuid>` for legacy organizations; `SUBJECT_ID_SPEC` snowflake
/// ids for new ones), while the intelligence catalog lanes (agents,
/// plugins, mcp, llm, memory, knowledgebase, deployments) key rows by a
/// numeric `u64` organization scope. This pure mapping projects any
/// organization id onto that numeric plane: FNV-1a 64 with a splitmix64
/// avalanche finalizer, masked into the positive `BIGINT` range and never
/// `0`, so a mapped enterprise scope can never alias the tenant-wide
/// sentinel or another enterprise's scope. The mapping is stable across
/// processes and restarts — persisted rows are keyed by it, so the
/// algorithm MUST NOT change.
pub fn mapped_organization_scope_id(value: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in value.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let mut mixed = hash.wrapping_add(0x9e37_79b9_7f4a_7c15);
    mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    mixed ^= mixed >> 31;
    let mapped = mixed & ((1u64 << 63) - 1);
    if mapped == 0 {
        1
    } else {
        mapped
    }
}

/// Resolve a server-resolved organization id to its numeric scope.
///
/// Numeric ids (tenant sentinel `0`, snowflake organization ids) pass
/// through unchanged; blank or absent values resolve to `None` (callers
/// apply the tenant-wide sentinel); any other organization id maps
/// deterministically via [`mapped_organization_scope_id`] so an
/// enterprise session only ever accesses its own organization's rows.
pub fn organization_scope_id(organization_id: Option<&str>) -> Option<u64> {
    let value = organization_id?.trim();
    if value.is_empty() {
        return None;
    }
    Some(
        value
            .parse::<u64>()
            .unwrap_or_else(|_| mapped_organization_scope_id(value)),
    )
}

pub fn random_string(length: usize) -> String {
    rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(length)
        .map(char::from)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn id_helpers() {
        assert_eq!(random_string(8).len(), 8);
        assert_eq!(uuid().len(), 36);
    }

    #[test]
    fn organization_scope_id_passes_numeric_ids_through() {
        assert_eq!(organization_scope_id(Some("0")), Some(0));
        assert_eq!(organization_scope_id(Some("200001")), Some(200001));
        assert_eq!(organization_scope_id(Some(" 42 ")), Some(42));
    }

    #[test]
    fn organization_scope_id_maps_string_plane_ids_deterministically() {
        let enterprise_a = "iamorg-25d391c8-2a37-41f4-8b66-5d03f235147e";
        let enterprise_b = "iamorg-00000000-0000-4000-8000-000000000001";
        let mapped_a = organization_scope_id(Some(enterprise_a)).expect("mapped scope");
        assert_eq!(
            mapped_a,
            organization_scope_id(Some(enterprise_a)).expect("mapped scope")
        );
        assert_eq!(mapped_a, mapped_organization_scope_id(enterprise_a));
        assert_ne!(
            mapped_a,
            organization_scope_id(Some(enterprise_b)).expect("mapped scope")
        );
        assert_ne!(
            mapped_a, 0,
            "a mapped enterprise scope is never the tenant sentinel"
        );
        assert!(
            mapped_a < (1u64 << 63),
            "mapped scope must fit a BIGINT column"
        );
    }

    #[test]
    fn organization_scope_id_resolves_blank_to_none() {
        assert_eq!(organization_scope_id(None), None);
        assert_eq!(organization_scope_id(Some("")), None);
        assert_eq!(organization_scope_id(Some("   ")), None);
    }
}
