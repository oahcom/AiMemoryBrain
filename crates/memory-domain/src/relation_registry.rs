use std::collections::BTreeMap;

use crate::{DomainError, RelationDefinition, RelationExtension};

/// A registry of relation definitions, each associated with a vocabulary version.
///
/// Relation types are unique within a registry, regardless of version.
#[derive(Clone, Debug, Default)]
pub struct RelationTypeRegistry {
    definitions: BTreeMap<String, VersionedRelationDefinition>,
}

/// A relation definition together with the vocabulary version in which it is registered.
#[derive(Clone, Debug)]
struct VersionedRelationDefinition {
    version: u64,
    definition: RelationDefinition,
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
    /// A version number of zero is invalid. Registering a relation type that
    /// already exists in this registry is rejected, even if the new definition
    /// specifies a different version.
    pub fn register(
        &mut self,
        version: u64,
        definition: RelationDefinition,
    ) -> Result<(), DomainError> {
        if version == 0 {
            return Err(DomainError::InvalidVersionNumber);
        }

        if definition.relation_type.is_empty() {
            return Err(DomainError::EmptyRequiredField("relation_type"));
        }

        if self.definitions.contains_key(&definition.relation_type) {
            return Err(DomainError::DuplicateRelationType);
        }

        self.definitions.insert(
            definition.relation_type.clone(),
            VersionedRelationDefinition {
                version,
                definition,
            },
        );

        Ok(())
    }

    /// Returns whether the given relation type is registered.
    pub fn contains_relation_type(&self, relation_type: &str) -> bool {
        self.definitions.contains_key(relation_type)
    }

    /// Looks up a registered relation definition by its relation type.
    pub fn lookup(&self, relation_type: &str) -> Option<&RelationDefinition> {
        self.definitions
            .get(relation_type)
            .map(|entry| &entry.definition)
    }

    /// Returns the vocabulary version associated with a registered relation type.
    pub fn version(&self, relation_type: &str) -> Option<u64> {
        self.definitions
            .get(relation_type)
            .map(|entry| entry.version)
    }

    /// Validates that the given relation type is registered and that the
    /// extension's endpoints satisfy its registered definition.
    ///
    /// `RelationExtension` carries no `relation_type` field, so the type must be
    /// supplied explicitly rather than inferred from endpoints or qualifiers.
    pub fn validate_against_registry(
        &self,
        relation_type: &str,
        extension: &RelationExtension,
    ) -> Result<(), DomainError> {
        let definition = self
            .lookup(relation_type)
            .ok_or(DomainError::UnregisteredRelationType)?;

        extension.validate(definition)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ClaimRef, EntityRef, EpistemicStatus, RelationDirectionality, RelationEndpoint,
        RelationEndpointKind, RelationLifecycleState, ScopeRef,
    };

    // test-side helper: not a production API.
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

    // test-side helper: not a production API.
    fn entity(id: &str) -> RelationEndpoint {
        RelationEndpoint::Entity(
            EntityRef::new(id).expect("test fixture must construct a non-empty entity reference"),
        )
    }

    // test-side helper: not a production API.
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
    // invariant: I1 — A vocabulary version of zero is always rejected.
    fn zero_version_is_rejected() {
        let mut registry = RelationTypeRegistry::new();
        let definition = definition(
            "owns",
            vec![RelationEndpointKind::Entity],
            vec![RelationEndpointKind::Entity],
        );

        let result = registry.register(0, definition);

        assert_eq!(
            result,
            Err(DomainError::InvalidVersionNumber),
            "I1: zero vocabulary version must be rejected"
        );
        assert!(
            !registry.contains_relation_type("owns"),
            "I1: invalid version must not register a relation type"
        );
        assert_eq!(
            registry.version("owns"),
            None,
            "I1: invalid version must not create a version entry"
        );
    }

    #[test]
    // invariant: I2 — A relation type identifier must not be empty.
    fn empty_relation_type_is_rejected() {
        let mut registry = RelationTypeRegistry::new();
        let definition = definition(
            "",
            vec![RelationEndpointKind::Entity],
            vec![RelationEndpointKind::Entity],
        );

        let result = registry.register(1, definition);

        assert_eq!(
            result,
            Err(DomainError::EmptyRequiredField("relation_type")),
            "I2: empty relation_type must be rejected as a missing required field"
        );
        assert!(
            !registry.contains_relation_type(""),
            "I2: empty relation_type must not enter the registry"
        );
        assert_eq!(
            registry.version(""),
            None,
            "I2: rejected empty relation_type must not acquire a version"
        );
    }

    #[test]
    // invariant: I3 — Relation type uniqueness is independent of vocabulary version and preserves the first registration.
    fn duplicate_relation_type_is_rejected_without_overwriting_first_registration() {
        let mut registry = RelationTypeRegistry::new();

        let original = definition(
            "owns",
            vec![RelationEndpointKind::Entity],
            vec![RelationEndpointKind::Entity],
        );

        let replacement = definition(
            "owns",
            vec![RelationEndpointKind::Claim],
            vec![RelationEndpointKind::Fact],
        );

        assert_eq!(
            registry.register(1, original.clone()),
            Ok(()),
            "I3: the first registration of a relation type must succeed"
        );

        let result = registry.register(2, replacement);

        assert_eq!(
            result,
            Err(DomainError::DuplicateRelationType),
            "I3: duplicate relation_type must be rejected regardless of version"
        );
        assert_eq!(
            registry.version("owns"),
            Some(1),
            "I3: duplicate registration must preserve the original vocabulary version"
        );
        assert_eq!(
            registry.lookup("owns"),
            Some(&original),
            "I3: duplicate registration must not overwrite the original relation definition"
        );
    }

    #[test]
    // invariant: I4 — Every rejected registration leaves the registry unchanged.
    fn rejected_registration_does_not_leave_partial_state() {
        let mut registry = RelationTypeRegistry::new();

        let invalid_version_definition = definition(
            "invalid-version",
            vec![RelationEndpointKind::Entity],
            vec![RelationEndpointKind::Entity],
        );

        let version_result = registry.register(0, invalid_version_definition);

        assert_eq!(
            version_result,
            Err(DomainError::InvalidVersionNumber),
            "I4: rejected zero-version registration must return its validation error"
        );
        assert!(
            !registry.contains_relation_type("invalid-version"),
            "I4: rejected zero-version registration must not leave a partial registry entry"
        );
        assert_eq!(
            registry.version("invalid-version"),
            None,
            "I4: rejected zero-version registration must not leave a partial version entry"
        );

        let invalid_name_definition = definition(
            "",
            vec![RelationEndpointKind::Entity],
            vec![RelationEndpointKind::Entity],
        );

        let name_result = registry.register(1, invalid_name_definition);

        assert_eq!(
            name_result,
            Err(DomainError::EmptyRequiredField("relation_type")),
            "I4: rejected empty-name registration must return its validation error"
        );
        assert!(
            !registry.contains_relation_type(""),
            "I4: rejected empty-name registration must not leave a partial registry entry"
        );
        assert_eq!(
            registry.version(""),
            None,
            "I4: rejected empty-name registration must not leave a partial version entry"
        );
    }

    #[test]
    // invariant: I5 — Contains, lookup, and version expose consistent registrations and preserve each independently registered definition.
    // hardening: two distinct registrations defeat a constant-version stub and cross-type lookup substitution.
    fn registry_queries_are_consistent_for_registered_and_unregistered_types() {
        let mut registry = RelationTypeRegistry::new();

        assert!(
            !registry.contains_relation_type("owns"),
            "I5: an unregistered relation type must not be contained in the registry"
        );
        assert_eq!(
            registry.lookup("owns"),
            None,
            "I5: an unregistered relation type must have no lookup result"
        );
        assert_eq!(
            registry.version("owns"),
            None,
            "I5: an unregistered relation type must have no vocabulary version"
        );

        let owns = definition(
            "owns",
            vec![RelationEndpointKind::Entity],
            vec![RelationEndpointKind::Claim],
        );

        let supports = definition(
            "supports",
            vec![RelationEndpointKind::Claim],
            vec![RelationEndpointKind::Fact],
        );

        assert_eq!(
            registry.register(3, owns.clone()),
            Ok(()),
            "I5: the first distinct relation definition must register successfully"
        );
        assert_eq!(
            registry.register(7, supports.clone()),
            Ok(()),
            "I5: the second distinct relation definition must register successfully"
        );

        assert!(
            registry.contains_relation_type("owns"),
            "I5: the first registered relation type must be reported as contained"
        );
        assert!(
            registry.contains_relation_type("supports"),
            "I5: the second registered relation type must be reported as contained"
        );

        assert_eq!(
            registry.lookup("owns"),
            Some(&owns),
            "I5: lookup of owns must return exactly its own registered definition"
        );
        assert_eq!(
            registry.lookup("supports"),
            Some(&supports),
            "I5: lookup of supports must return exactly its own registered definition"
        );
        assert_ne!(
            registry.lookup("owns"),
            registry.lookup("supports"),
            "I5: distinct relation types must not resolve to the same registered definition"
        );

        assert_eq!(
            registry.version("owns"),
            Some(3),
            "I5: owns must retain its independently registered vocabulary version 3"
        );
        assert_eq!(
            registry.version("supports"),
            Some(7),
            "I5: supports must retain its independently registered vocabulary version 7"
        );
        assert_ne!(
            registry.version("owns"),
            registry.version("supports"),
            "I5: distinct relation registrations must not share an incorrectly substituted version"
        );

        assert!(
            !registry.contains_relation_type("unknown"),
            "I5: an unknown relation type must remain outside the registered vocabulary"
        );
        assert_eq!(
            registry.lookup("unknown"),
            None,
            "I5: lookup of an unknown relation type must return None"
        );
        assert_eq!(
            registry.version("unknown"),
            None,
            "I5: an unknown relation type must not expose another type's version"
        );
    }

    #[test]
    // invariant: I6 — An unregistered relation type is rejected even when supplied endpoints are otherwise valid.
    fn unregistered_type_is_rejected_even_with_valid_endpoints() {
        let registry = RelationTypeRegistry::new();

        let valid_endpoints = extension(entity("subject-1"), entity("object-1"));

        let result = registry.validate_against_registry("unknown", &valid_endpoints);

        assert_eq!(
            result,
            Err(DomainError::UnregisteredRelationType),
            "I6: an unregistered relation type must be rejected even when supplied endpoints are otherwise valid"
        );
    }

    #[test]
    // invariant: I6 — A registered relation type delegates independent subject and object allowlist validation to its definition.
    // hardening: asymmetric endpoint allowlists defeat same-kind-only validation and incorrect type-parameter substitutions.
    fn registered_type_rejects_disallowed_endpoint_kinds() {
        let mut registry = RelationTypeRegistry::new();

        let registered = definition(
            "claims",
            vec![RelationEndpointKind::Entity],
            vec![RelationEndpointKind::Claim],
        );

        assert_eq!(
            registry.register(1, registered),
            Ok(()),
            "I6: valid asymmetric relation definition must be registered before endpoint validation"
        );

        let allowed_endpoints = extension(
            entity("subject-1"),
            RelationEndpoint::Claim(
                ClaimRef::new("claim-1")
                    .expect("test fixture must construct a non-empty claim reference"),
            ),
        );

        let allowed_result = registry.validate_against_registry("claims", &allowed_endpoints);

        assert_eq!(
            allowed_result,
            Ok(()),
            "I6: Entity-to-Claim endpoints must pass the registered asymmetric allowlist"
        );

        let disallowed_same_kind_endpoints = extension(
            RelationEndpoint::Claim(
                ClaimRef::new("claim-2")
                    .expect("test fixture must construct a non-empty claim reference"),
            ),
            RelationEndpoint::Claim(
                ClaimRef::new("claim-3")
                    .expect("test fixture must construct a non-empty claim reference"),
            ),
        );

        let same_kind_result =
            registry.validate_against_registry("claims", &disallowed_same_kind_endpoints);

        assert_eq!(
            same_kind_result,
            Err(DomainError::InvalidRelationEndpoint),
            "I6: Claim-to-Claim endpoints must be rejected even though both endpoint kinds match each other"
        );

        let disallowed_entity_endpoints = extension(entity("subject-2"), entity("object-2"));

        let entity_result =
            registry.validate_against_registry("claims", &disallowed_entity_endpoints);

        assert_eq!(
            entity_result,
            Err(DomainError::InvalidRelationEndpoint),
            "I6: Entity-to-Entity endpoints must be rejected because the registered object allowlist requires Claim"
        );
    }
}
