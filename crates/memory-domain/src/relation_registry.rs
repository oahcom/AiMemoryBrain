use std::collections::BTreeMap;

use crate::{DomainError, RelationDefinition, RelationExtension, ScopeRef};

/// A registry of versioned relation definitions keyed by `(relation_type, version)`.
///
/// Supports multi-version vocabulary evolution while rejecting duplicate
/// `(relation_type, version)` pairs, whitespace-only `relation_type`, and empty
/// endpoint allowlists.
#[derive(Clone, Debug, Default)]
pub struct RelationTypeRegistry {
    definitions: BTreeMap<(String, u64), RelationDefinition>,
}

impl RelationTypeRegistry {
    /// Creates an empty relation type registry.
    pub fn new() -> Self {
        Self {
            definitions: BTreeMap::new(),
        }
    }

    /// Registers a relation definition with its vocabulary version.
    ///
    /// Rejects:
    /// - `version == 0`
    /// - empty or whitespace-only `relation_type`
    /// - empty `allowed_subject_kinds` or `allowed_object_kinds`
    /// - duplicate `(relation_type, version)` pair
    pub fn register(
        &mut self,
        version: u64,
        definition: RelationDefinition,
    ) -> Result<(), DomainError> {
        if version == 0 {
            return Err(DomainError::InvalidVersionNumber);
        }

        if definition.relation_type.trim().is_empty() {
            return Err(DomainError::EmptyRequiredField("relation_type"));
        }

        if definition.allowed_subject_kinds.is_empty() || definition.allowed_object_kinds.is_empty()
        {
            return Err(DomainError::InvalidRelationEndpoint);
        }

        let key = (definition.relation_type.clone(), version);
        if self.definitions.contains_key(&key) {
            return Err(DomainError::DuplicateRelationType);
        }

        self.definitions.insert(key, definition);
        Ok(())
    }

    /// Returns whether any version of the given relation type is registered.
    pub fn contains_relation_type(&self, relation_type: &str) -> bool {
        self.latest_entry(relation_type).is_some()
    }

    /// Looks up the latest registered definition for `relation_type`.
    pub fn lookup(&self, relation_type: &str) -> Option<&RelationDefinition> {
        self.latest_entry(relation_type).map(|(_, def)| def)
    }

    /// Looks up a specific `(relation_type, version)` definition.
    pub fn lookup_version(&self, relation_type: &str, version: u64) -> Option<&RelationDefinition> {
        self.definitions.get(&(relation_type.to_owned(), version))
    }

    /// Returns the latest vocabulary version associated with `relation_type`.
    pub fn version(&self, relation_type: &str) -> Option<u64> {
        self.latest_entry(relation_type).map(|(v, _)| v)
    }

    fn latest_entry(&self, relation_type: &str) -> Option<(u64, &RelationDefinition)> {
        self.definitions
            .range((relation_type.to_owned(), 0)..=(relation_type.to_owned(), u64::MAX))
            .next_back()
            .map(|((_, version), def)| (*version, def))
    }

    /// Validates that `relation_type` is registered and that `extension`
    /// satisfies its endpoint allowlists, non-self-loop constraint, endpoint
    /// identifier validity, and scope validity.
    pub fn validate_against_registry(
        &self,
        relation_type: &str,
        extension: &RelationExtension,
    ) -> Result<(), DomainError> {
        let definition = self
            .lookup(relation_type)
            .ok_or(DomainError::UnregisteredRelationType)?;

        Self::validate_extension_against_definition(extension, definition)
    }

    /// Validates `extension` against a specific `(relation_type, version)`.
    pub fn validate_against_version(
        &self,
        relation_type: &str,
        version: u64,
        extension: &RelationExtension,
    ) -> Result<(), DomainError> {
        let definition = self
            .lookup_version(relation_type, version)
            .ok_or(DomainError::UnregisteredRelationType)?;

        Self::validate_extension_against_definition(extension, definition)
    }

    fn validate_extension_against_definition(
        extension: &RelationExtension,
        definition: &RelationDefinition,
    ) -> Result<(), DomainError> {
        extension.validate(definition)?;

        // Reject self-loops (same endpoint on both sides).
        if extension.subject == extension.object {
            return Err(DomainError::InvalidRelationEndpoint);
        }

        // Validate scope_refs when present.
        extension
            .scope_refs
            .iter()
            .try_for_each(ScopeRef::validate)?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ClaimRef, EntityRef, EpistemicStatus, RelationDirectionality, RelationEndpoint,
        RelationEndpointKind, RelationLifecycleState, ScopeRef,
    };

    fn definition(
        relation_type: &str,
        subject: Vec<RelationEndpointKind>,
        object: Vec<RelationEndpointKind>,
    ) -> RelationDefinition {
        RelationDefinition {
            relation_type: relation_type.to_string(),
            allowed_subject_kinds: subject,
            allowed_object_kinds: object,
        }
    }

    fn entity(id: &str) -> RelationEndpoint {
        RelationEndpoint::Entity(EntityRef::new(id).unwrap())
    }

    fn extension(subject: RelationEndpoint, object: RelationEndpoint) -> RelationExtension {
        RelationExtension {
            subject,
            object,
            directionality: RelationDirectionality::Directed,
            qualifiers: Vec::new(),
            valid_time: None,
            epistemic_status: EpistemicStatus::Observed,
            evidence_refs: Vec::new(),
            lifecycle_state: RelationLifecycleState::Active,
            scope_refs: Vec::<ScopeRef>::new(),
        }
    }

    #[test]
    fn zero_version_and_whitespace_relation_type_and_empty_endpoints_are_rejected() {
        let mut registry = RelationTypeRegistry::new();

        assert_eq!(
            registry.register(
                0,
                definition(
                    "owns",
                    vec![RelationEndpointKind::Entity],
                    vec![RelationEndpointKind::Entity]
                )
            ),
            Err(DomainError::InvalidVersionNumber)
        );
        assert_eq!(
            registry.register(
                1,
                definition(
                    "   ",
                    vec![RelationEndpointKind::Entity],
                    vec![RelationEndpointKind::Entity]
                )
            ),
            Err(DomainError::EmptyRequiredField("relation_type"))
        );
        assert_eq!(
            registry.register(
                1,
                definition("owns", vec![], vec![RelationEndpointKind::Entity])
            ),
            Err(DomainError::InvalidRelationEndpoint)
        );
        assert_eq!(
            registry.register(
                1,
                definition("owns", vec![RelationEndpointKind::Entity], vec![])
            ),
            Err(DomainError::InvalidRelationEndpoint)
        );
    }

    #[test]
    fn multi_version_registration_and_duplicate_same_version_rejection() {
        let mut registry = RelationTypeRegistry::new();
        let v1 = definition(
            "owns",
            vec![RelationEndpointKind::Entity],
            vec![RelationEndpointKind::Entity],
        );
        let v2 = definition(
            "owns",
            vec![RelationEndpointKind::Entity],
            vec![RelationEndpointKind::Entity, RelationEndpointKind::Claim],
        );

        assert_eq!(registry.register(1, v1.clone()), Ok(()));
        assert_eq!(
            registry.register(1, v1.clone()),
            Err(DomainError::DuplicateRelationType)
        );
        assert_eq!(registry.register(2, v2.clone()), Ok(()));

        assert_eq!(registry.version("owns"), Some(2));
        assert_eq!(registry.lookup("owns"), Some(&v2));
        assert_eq!(registry.lookup_version("owns", 1), Some(&v1));
        assert_eq!(registry.lookup_version("owns", 2), Some(&v2));
    }

    #[test]
    fn self_loop_and_disallowed_endpoints_are_rejected() {
        let mut registry = RelationTypeRegistry::new();
        registry
            .register(
                1,
                definition(
                    "relates",
                    vec![RelationEndpointKind::Entity],
                    vec![RelationEndpointKind::Entity],
                ),
            )
            .unwrap();

        // Self-loop rejected.
        let self_loop = extension(entity("e-1"), entity("e-1"));
        assert_eq!(
            registry.validate_against_registry("relates", &self_loop),
            Err(DomainError::InvalidRelationEndpoint)
        );

        // Valid distinct endpoints pass.
        let valid = extension(entity("e-1"), entity("e-2"));
        assert_eq!(
            registry.validate_against_registry("relates", &valid),
            Ok(())
        );

        // Disallowed kind rejected.
        let bad_kind = extension(
            entity("e-1"),
            RelationEndpoint::Claim(ClaimRef::new("c-1").unwrap()),
        );
        assert_eq!(
            registry.validate_against_registry("relates", &bad_kind),
            Err(DomainError::InvalidRelationEndpoint)
        );
    }
}
