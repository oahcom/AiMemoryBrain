use agent_integration::capability::{
    Capability, CapabilityRegistry, CapabilitySet, CapabilitySetError, NegotiationError,
    RegistryError, VERSION,
};

#[test]
fn direct_declaration_is_recognized() {
    let capabilities = CapabilitySet::new()
        .with("memory.read")
        .with("memory.write");

    assert!(capabilities.contains("memory.read"));
    assert!(capabilities.declares("memory.read"));
    assert!(capabilities.contains("memory.write"));
    assert!(capabilities.declares("memory.write"));

    assert!(!capabilities.contains("memory.delete"));
    assert!(!capabilities.declares("memory.delete"));

    let collected: Vec<String> = capabilities
        .iter()
        .map(|capability| capability.as_str().to_owned())
        .collect();

    assert_eq!(
        collected,
        vec!["memory.read".to_owned(), "memory.write".to_owned()]
    );
}

#[test]
fn undeclared_capability_is_rejected_with_exact_error_fields() {
    let mut registry = CapabilityRegistry::new();

    registry
        .register("provider-a", CapabilitySet::new().with("memory.read"))
        .expect("registration should succeed");

    let result = registry.negotiate("provider-a", vec![Capability::from("memory.delete")]);

    assert_eq!(
        result,
        Err(NegotiationError::UnsupportedCapability {
            provider: "provider-a".to_owned(),
            capability: Capability::from("memory.delete"),
        })
    );
}

#[test]
fn explicit_downgrade_succeeds_and_reports_alternative() {
    let capabilities = CapabilitySet::new()
        .with("memory.read.basic")
        .with_downgrade("memory.read.advanced", "memory.read.basic");

    assert!(!capabilities.contains("memory.read.advanced"));
    assert!(capabilities.declares("memory.read.advanced"));
    assert!(capabilities.contains("memory.read.basic"));

    let mut registry = CapabilityRegistry::new();

    registry
        .register("provider-a", capabilities)
        .expect("registration should succeed");

    let result = registry
        .negotiate("provider-a", vec![Capability::from("memory.read.advanced")])
        .expect("explicit downgrade should succeed");

    assert_eq!(result.provider, "provider-a");
    assert_eq!(result.capabilities.len(), 1);
    assert!(result.has_downgrades());

    let negotiated = result
        .get("memory.read.advanced")
        .expect("negotiated capability should exist");

    assert_eq!(
        negotiated.requested,
        Capability::from("memory.read.advanced")
    );
    assert_eq!(negotiated.provided, Capability::from("memory.read.basic"));
    assert!(negotiated.downgraded);
}

#[test]
fn undeclared_downgrade_target_is_rejected() {
    let capabilities =
        CapabilitySet::new().with_downgrade("memory.read.advanced", "memory.read.basic");

    assert!(capabilities.declares("memory.read.advanced"));
    assert!(capabilities.declares("memory.read.basic"));
    assert!(!capabilities.contains("memory.read.basic"));

    let mut registry = CapabilityRegistry::new();

    registry
        .register("provider-a", capabilities)
        .expect("registration should succeed");

    let result = registry.negotiate("provider-a", vec![Capability::from("memory.read.advanced")]);

    assert_eq!(
        result,
        Err(NegotiationError::UnsupportedCapability {
            provider: "provider-a".to_owned(),
            capability: Capability::from("memory.read.advanced"),
        })
    );
}

#[test]
fn duplicate_provider_registration_is_rejected() {
    let mut registry = CapabilityRegistry::new();

    registry
        .register("provider-a", CapabilitySet::new().with("memory.read"))
        .expect("first registration should succeed");

    let result = registry.register("provider-a", CapabilitySet::new().with("memory.write"));

    assert_eq!(
        result,
        Err(RegistryError::DuplicateProvider {
            provider: "provider-a".to_owned(),
        })
    );

    let registered = registry
        .resolve("provider-a")
        .expect("original provider should remain registered");

    assert!(registered.contains("memory.read"));
    assert!(!registered.contains("memory.write"));
}

#[test]
fn unknown_provider_returns_exact_error() {
    let registry = CapabilityRegistry::new();

    assert_eq!(
        registry.resolve("missing-provider"),
        Err(RegistryError::UnknownProvider {
            provider: "missing-provider".to_owned(),
        })
    );

    assert_eq!(
        registry.negotiate("missing-provider", vec![Capability::from("memory.read")],),
        Err(NegotiationError::UnknownProvider {
            provider: "missing-provider".to_owned(),
        })
    );
}

#[test]
fn negotiation_is_deterministic_across_repeated_calls() {
    let mut registry = CapabilityRegistry::new();

    registry
        .register(
            "provider-a",
            CapabilitySet::new()
                .with("memory.read")
                .with("memory.write")
                .with("memory.read.basic")
                .with_downgrade("memory.read.advanced", "memory.read.basic"),
        )
        .expect("registration should succeed");

    let first = registry
        .negotiate(
            "provider-a",
            vec![
                Capability::from("memory.write"),
                Capability::from("memory.read.advanced"),
                Capability::from("memory.read"),
            ],
        )
        .expect("negotiation should succeed");

    let second = registry
        .negotiate(
            "provider-a",
            vec![
                Capability::from("memory.write"),
                Capability::from("memory.read.advanced"),
                Capability::from("memory.read"),
            ],
        )
        .expect("repeated negotiation should succeed");

    assert_eq!(first, second);

    let requested: Vec<String> = first
        .capabilities
        .iter()
        .map(|item| item.requested.as_str().to_owned())
        .collect();

    assert_eq!(
        requested,
        vec![
            "memory.read".to_owned(),
            "memory.read.advanced".to_owned(),
            "memory.write".to_owned(),
        ]
    );
}

#[test]
fn negotiation_is_deterministic_across_requirement_insertion_orders() {
    let mut registry = CapabilityRegistry::new();

    registry
        .register(
            "provider-a",
            CapabilitySet::new()
                .with("memory.read")
                .with("memory.write")
                .with("memory.read.basic")
                .with_downgrade("memory.read.advanced", "memory.read.basic"),
        )
        .expect("registration should succeed");

    let first = registry
        .negotiate(
            "provider-a",
            vec![
                Capability::from("memory.write"),
                Capability::from("memory.read.advanced"),
                Capability::from("memory.read"),
            ],
        )
        .expect("first negotiation should succeed");

    let second = registry
        .negotiate(
            "provider-a",
            vec![
                Capability::from("memory.read"),
                Capability::from("memory.read.advanced"),
                Capability::from("memory.write"),
            ],
        )
        .expect("second negotiation should succeed");

    assert_eq!(first, second);
}

#[test]
fn first_unsupported_capability_is_lexicographically_smallest() {
    let mut registry = CapabilityRegistry::new();

    registry
        .register("provider-a", CapabilitySet::new())
        .expect("registration should succeed");

    let result = registry.negotiate(
        "provider-a",
        vec![
            Capability::from("memory.z"),
            Capability::from("memory.a"),
            Capability::from("memory.m"),
        ],
    );

    assert_eq!(
        result,
        Err(NegotiationError::UnsupportedCapability {
            provider: "provider-a".to_owned(),
            capability: Capability::from("memory.a"),
        })
    );
}

#[test]
fn capability_set_serialization_round_trips_with_version() {
    let original = CapabilitySet::new()
        .with("memory.write")
        .with("memory.read")
        .with_downgrade("memory.read.advanced", "memory.read");

    assert_eq!(original.version(), VERSION);

    let bytes = original.to_bytes().expect("serialization should succeed");

    let decoded = CapabilitySet::from_bytes(&bytes).expect("deserialization should succeed");

    assert_eq!(decoded, original);
    assert_eq!(decoded.version(), VERSION);
    assert!(decoded.contains("memory.read"));
    assert!(decoded.declares("memory.read.advanced"));
    assert_eq!(
        decoded.downgrade_for("memory.read.advanced"),
        Some(&Capability::from("memory.read"))
    );
}

#[test]
fn unsupported_serialization_versions_are_rejected() {
    assert_eq!(
        CapabilitySet::from_version(2, Vec::<Capability>::new()),
        Err(CapabilitySetError::InvalidVersion {
            found: 2,
            expected: VERSION,
        })
    );

    let mut bytes = CapabilitySet::new()
        .to_bytes()
        .expect("serialization should succeed");

    bytes[0] = 0;
    bytes[1] = 2;

    assert_eq!(
        CapabilitySet::from_bytes(&bytes),
        Err(CapabilitySetError::InvalidVersion {
            found: 2,
            expected: VERSION,
        })
    );
}

#[test]
fn malformed_serialization_is_rejected() {
    assert_eq!(
        CapabilitySet::from_bytes(&[0]),
        Err(CapabilitySetError::InvalidEncoding)
    );

    let mut bytes = CapabilitySet::new()
        .to_bytes()
        .expect("serialization should succeed");

    bytes.push(0);

    assert_eq!(
        CapabilitySet::from_bytes(&bytes),
        Err(CapabilitySetError::InvalidEncoding)
    );
}
