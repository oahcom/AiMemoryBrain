use bmcp_protocol::parse_dispatch;
use bmcp_protocol::unified_1_2_17::{
    specs::{AdditionalProperties, BranchSpec, PatternSpec, SchemaNode, Trigger, BRANCHES},
    Unified1217Error,
};
use bmcp_protocol::{DispatchError, DispatchMessage, DispatchValidationState};
use serde_json::{json, Map, Value};

fn trigger_matches(trigger: &Trigger, value: &Value) -> bool {
    match trigger {
        Trigger::Const(expected) => value.as_str() == Some(expected),
        Trigger::Enum(allowed) => value
            .as_str()
            .is_some_and(|actual| allowed.contains(&actual)),
        Trigger::IsNull => value.is_null(),
        Trigger::IsString => value.is_string(),
    }
}

fn literal(text: &str) -> Value {
    serde_json::from_str(text).expect("generated schema JSON literal")
}

fn fixture_matches(schema: &SchemaNode, value: &Value) -> bool {
    if !schema.types.is_empty()
        && !schema.types.iter().any(|t| match *t {
            "null" => value.is_null(),
            "object" => value.is_object(),
            "array" => value.is_array(),
            "string" => value.is_string(),
            "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
            "number" => value.is_number(),
            "boolean" => value.is_boolean(),
            _ => false,
        })
    {
        return false;
    }

    if let Some(c) = schema.const_json {
        if *value != literal(c) {
            return false;
        }
    }

    if !schema.enum_json.is_empty() && !schema.enum_json.iter().any(|e| *value == literal(e)) {
        return false;
    }

    if let Some(s) = value.as_str() {
        if schema.min_length.is_some_and(|n| s.chars().count() < n)
            || schema.max_length.is_some_and(|n| s.chars().count() > n)
        {
            return false;
        }

        if let Some(pattern) = schema.pattern {
            let matches = match pattern {
                PatternSpec::Sha256HexLower => {
                    s.len() == 64
                        && s.bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                }
                PatternSpec::CanonicalUnsignedDecimal => {
                    s == "0"
                        || (!s.is_empty()
                            && s.as_bytes()[0].is_ascii_digit()
                            && s.as_bytes()[0] != b'0'
                            && s.bytes().all(|b| b.is_ascii_digit()))
                }
            };
            if !matches {
                return false;
            }
        }

        if schema.format == Some("date-time") && !valid_fixture_date_time(s) {
            return false;
        }
    }

    if let Some(n) = value.as_i64() {
        if schema.minimum.is_some_and(|min| n < min) || schema.maximum.is_some_and(|max| n > max) {
            return false;
        }
    }

    if let Some(array) = value.as_array() {
        if schema.min_items.is_some_and(|n| array.len() < n)
            || schema.max_items.is_some_and(|n| array.len() > n)
        {
            return false;
        }

        if schema.unique_items {
            for i in 0..array.len() {
                if array[..i].contains(&array[i]) {
                    return false;
                }
            }
        }

        if let Some(items) = schema.items {
            if !array.iter().all(|item| fixture_matches(items, item)) {
                return false;
            }
        }
    }

    if let Some(object) = value.as_object() {
        if schema
            .required
            .iter()
            .any(|field| !object.contains_key(*field))
        {
            return false;
        }

        for property in schema.properties {
            if let Some(actual) = object.get(property.name) {
                if !fixture_matches(property.schema, actual) {
                    return false;
                }
            }
        }

        for key in object.keys() {
            if schema.properties.iter().any(|p| p.name == key) {
                continue;
            }

            match schema.additional_properties {
                AdditionalProperties::Bool(false) => return false,
                AdditionalProperties::Schema(child) => {
                    if !fixture_matches(child, &object[key]) {
                        return false;
                    }
                }
                AdditionalProperties::Unspecified | AdditionalProperties::Bool(true) => {}
            }

            if matches!(
                schema.unevaluated_properties,
                AdditionalProperties::Bool(false)
            ) {
                return false;
            }
        }
    }

    if !schema
        .all_of
        .iter()
        .all(|child| fixture_matches(child, value))
    {
        return false;
    }

    if !schema.one_of.is_empty() {
        let matching = schema
            .one_of
            .iter()
            .filter(|child| fixture_matches(child, value))
            .count();

        if matching != 1 {
            return false;
        }
    }

    if let Some(not_schema) = schema.not_schema {
        if fixture_matches(not_schema, value) {
            return false;
        }
    }

    if let Some(condition) = schema.if_then {
        if fixture_matches(condition.if_schema, value)
            && !fixture_matches(condition.then_schema, value)
        {
            return false;
        }
    }

    true
}

fn valid_fixture_date_time(value: &str) -> bool {
    // Fixtures use a canonical UTC RFC 3339 representation.
    let bytes = value.as_bytes();
    bytes.len() == 20
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[10] == b'T'
        && bytes[13] == b':'
        && bytes[16] == b':'
        && bytes[19] == b'Z'
        && [0..4, 5..7, 8..10, 11..13, 14..16, 17..19]
            .iter()
            .all(|range| bytes[range.clone()].iter().all(u8::is_ascii_digit))
}
fn fixture_string(schema: &SchemaNode) -> Value {
    if let Some(c) = schema.const_json {
        return literal(c);
    }
    if let Some(e) = schema.enum_json.first() {
        return literal(e);
    }
    if schema.format == Some("date-time") {
        return json!("2026-01-01T00:00:00Z");
    }
    if let Some(pattern) = schema.pattern {
        return match pattern {
            PatternSpec::Sha256HexLower => json!("0".repeat(64)),
            PatternSpec::CanonicalUnsignedDecimal => json!("0"),
        };
    }
    let min = schema.min_length.unwrap_or(1);
    let max = schema.max_length.unwrap_or(64).max(min);
    let len = min.min(max).max(1);
    json!("x".repeat(len))
}

fn find_property(schema: &'static SchemaNode, name: &str) -> Option<&'static SchemaNode> {
    if let Some(property) = schema.properties.iter().find(|p| p.name == name) {
        return Some(property.schema);
    }

    for child in schema.all_of {
        if let Some(found) = find_property(child, name) {
            return Some(found);
        }
    }

    for child in schema.one_of {
        if let Some(found) = find_property(child, name) {
            return Some(found);
        }
    }

    if let Some(condition) = schema.if_then {
        if let Some(found) = find_property(condition.then_schema, name) {
            return Some(found);
        }
    }

    if let Some(items) = schema.items {
        if let Some(found) = find_property(items, name) {
            return Some(found);
        }
    }

    None
}

fn fixture_value(schema: &SchemaNode) -> Value {
    if let Some(c) = schema.const_json {
        return literal(c);
    }
    if let Some(e) = schema.enum_json.first() {
        return literal(e);
    }

    if !schema.one_of.is_empty() {
        let candidates: Vec<(usize, Value)> = schema
            .one_of
            .iter()
            .enumerate()
            .map(|(index, branch)| (index, fixture_value(branch)))
            .filter(|(index, candidate)| fixture_matches(schema.one_of[*index], candidate))
            .collect();

        let (selected_index, candidate) = candidates.into_iter().next().unwrap_or_else(|| {
            let attempted: Vec<(usize, Value)> = schema
                .one_of
                .iter()
                .enumerate()
                .map(|(index, branch)| (index, fixture_value(branch)))
                .collect();

            panic!(
                "oneOf fixture construction failed: no candidate matched its own branch; \
                 attempted index/value pairs={attempted:?}"
            );
        });

        let matching_indices: Vec<usize> = schema
            .one_of
            .iter()
            .enumerate()
            .filter_map(|(index, branch)| fixture_matches(branch, &candidate).then_some(index))
            .collect();

        if matching_indices.len() != 1 {
            panic!(
                "oneOf fixture overlap: selected branch index={selected_index}, \
                 matching branch indices={matching_indices:?}, candidate={candidate:?}"
            );
        }

        return candidate;
    }
    // Construct a base value, then merge allOf constraints into it.
    let mut value = if schema.types.contains(&"null") && schema.types.len() == 1 {
        Value::Null
    } else if schema.types.contains(&"string") {
        fixture_string(schema)
    } else if schema.types.contains(&"integer") || schema.types.contains(&"number") {
        json!(schema.minimum.unwrap_or(0))
    } else if schema.types.contains(&"boolean") {
        json!(false)
    } else if schema.types.contains(&"array") {
        let count = schema.min_items.unwrap_or(0);
        let mut values = Vec::with_capacity(count);
        for i in 0..count {
            let item_schema = schema.items;
            let mut item = item_schema.map(fixture_value).unwrap_or(Value::Null);

            if schema.unique_items && values.contains(&item) {
                item = json!(format!("fixture-{i}"));
            }
            values.push(item);
        }
        Value::Array(values)
    } else if schema.types.contains(&"object")
        || !schema.properties.is_empty()
        || !schema.required.is_empty()
    {
        let mut object = Map::new();
        fill_object(schema, &mut object);
        Value::Object(object)
    } else {
        Value::String("fixture".to_owned())
    };

    // allOf schemas constrain the same instance. For object schemas, merge
    // each child's required/property fixture into the shared object.
    if let Value::Object(ref mut object) = value {
        for child in schema.all_of {
            fill_object(child, object);
        }

        // Apply if/then requirements to a fixed point.
        for _ in 0..=schema.properties.len() + schema.required.len() + 16 {
            let before = object.clone();

            if let Some(condition) = schema.if_then {
                let current = Value::Object(object.clone());
                if fixture_matches(condition.if_schema, &current) {
                    fill_object(condition.then_schema, object);
                }
            }

            if *object == before {
                break;
            }
        }
    } else {
        // For non-object instances, allOf branches must validate the same
        // value; they cannot be merged by replacing the instance.
        for child in schema.all_of {
            if !fixture_matches(child, &value) {
                panic!("allOf branch cannot be satisfied by fixture: {value:#?}");
            }
        }

        if let Some(condition) = schema.if_then {
            if fixture_matches(condition.if_schema, &value)
                && !fixture_matches(condition.then_schema, &value)
            {
                panic!("if/then fixture cannot satisfy then-schema: {value:#?}");
            }
        }
    }

    value
}
fn merge_object(target: &mut Map<String, Value>, source: Value) {
    if let Value::Object(source) = source {
        for (key, value) in source {
            target.entry(key).or_insert(value);
        }
    }
}

fn fill_object(schema: &SchemaNode, object: &mut Map<String, Value>) {
    // Only properties explicitly declared on this node are eligible.
    for name in schema.required {
        if !object.contains_key(*name) {
            if let Some(property) = schema.properties.iter().find(|p| p.name == *name) {
                object.insert((*name).to_owned(), fixture_value(property.schema));
            }
        }
    }

    // allOf contributes constraints to the same instance.
    for child in schema.all_of {
        fill_object(child, object);
    }

    // A oneOf fixture uses the first branch that can be materialized.
    if !schema.one_of.is_empty() {
        for child in schema.one_of {
            let candidate = fixture_value(child);
            if fixture_matches(child, &candidate) {
                merge_object(object, candidate);
                break;
            }
        }
    }

    // Materialize conditional requirements to a fixed point. This also
    // supports nested if_then nodes reached through properties/allOf.
    for _ in 0..=schema.properties.len() + schema.required.len() + 16 {
        let before = object.clone();

        if let Some(condition) = schema.if_then {
            let current = Value::Object(object.clone());
            if fixture_matches(condition.if_schema, &current) {
                let then_value = fixture_value(condition.then_schema);
                merge_object(object, then_value);
                fill_object(condition.then_schema, object);
            }
        }

        for property in schema.properties {
            if schema.required.contains(&property.name) && !object.contains_key(property.name) {
                object.insert(property.name.to_owned(), fixture_value(property.schema));
            }
            if let Some(value) = object.get_mut(property.name) {
                if value.is_object() {
                    if let Some(nested) = value.as_object_mut() {
                        fill_object(property.schema, nested);
                    }
                }
            }
        }

        // A `not: { required: [...] }` object is satisfied by removing those
        // forbidden keys from this instance.
        if let Some(not_schema) = schema.not_schema {
            for forbidden in not_schema.required {
                object.remove(*forbidden);
            }
        }

        if *object == before {
            break;
        }
    }

    // Do not synthesize arbitrary keys: additionalProperties=false is thereby
    // respected, and schema-valued additionalProperties has no need to be
    // populated unless a declared key exists.
    match schema.additional_properties {
        AdditionalProperties::Unspecified
        | AdditionalProperties::Bool(_)
        | AdditionalProperties::Schema(_) => {}
    }
}

fn minimal_valid_message(spec: &BranchSpec) -> Value {
    let mut object = Map::new();
    fill_object(spec.schema, &mut object);

    // Keep the discriminator explicit even if a schema refactor accidentally
    // omits it from a required list.
    object.insert(
        "message_type".to_owned(),
        Value::String(spec.message_type.to_owned()),
    );

    for (field, expected) in spec.envelope_consts {
        object.insert((*field).to_owned(), Value::String((*expected).to_owned()));
    }

    // Retain the legacy table conditions as a final fixed-point pass. The
    // schema tree remains authoritative for nested constraints.
    for _ in 0..=spec.conditions.len() {
        let before = object.clone();

        for condition in spec.conditions {
            let current = object.get(condition.field).cloned().unwrap_or(Value::Null);
            if !trigger_matches(&condition.trigger, &current) {
                continue;
            }

            for field in condition.then_required {
                if !object.contains_key(*field) {
                    if let Some(property_schema) = find_property(spec.schema, field) {
                        object.insert((*field).to_owned(), fixture_value(property_schema));
                    }
                }
            }
            for field in condition.then_forbidden {
                object.remove(*field);
            }
            for (field, expected) in condition.then_consts {
                object.insert((*field).to_owned(), Value::String((*expected).to_owned()));
            }
        }

        if object == before {
            break;
        }
    }

    Value::Object(object)
}

fn branch(message_type: &str) -> &'static BranchSpec {
    BRANCHES
        .iter()
        .find(|spec| spec.message_type == message_type)
        .expect("branch must exist in unified 1.2.17 specs")
}

fn dispatch_error(value: &Value) -> DispatchError {
    let raw = serde_json::to_vec(value).unwrap();
    parse_dispatch(&raw).expect_err("message must be rejected")
}

fn assert_validated(spec: &'static BranchSpec) {
    let value = minimal_valid_message(spec);
    let raw = serde_json::to_vec(&value).unwrap();

    let message = parse_dispatch(&raw).expect("valid unified message");

    assert_eq!(message.message_type(), spec.message_type);
    assert_eq!(
        message.validation_state(),
        DispatchValidationState::SchemaValidatedUnverified
    );
    assert!(!message.is_structurally_unvalidated());

    match message {
        DispatchMessage::Unified1217Validated(validated) => {
            assert_eq!(validated.branch().message_type, spec.message_type);
            assert_eq!(validated.value(), &value);
        }
        other => panic!("expected unified validated variant, got {other:?}"),
    }
}

#[test]
fn all_eleven_unified_branches_validate() {
    assert_eq!(BRANCHES.len(), 11);

    for spec in BRANCHES {
        assert_validated(spec);
    }
}

#[test]
fn discriminator_only_unified_message_is_rejected() {
    let error = dispatch_error(&serde_json::json!({
        "message_type": "COC_RECOVERY_CUTOFF_BATCH"
    }));

    assert!(matches!(error, DispatchError::InvalidUnified1217(_)));
}

#[test]
fn missing_payload_digest_is_reported() {
    let spec = branch("COC_RECOVERY_CUTOFF_BATCH");
    let mut value = minimal_valid_message(spec);

    value.as_object_mut().unwrap().remove("payload_digest");

    let error = dispatch_error(&value);

    match error {
        DispatchError::InvalidUnified1217(Unified1217Error::MissingRequiredField {
            field, ..
        }) => assert_eq!(field, "payload_digest"),
        other => panic!("expected missing payload_digest error, got {other:?}"),
    }
}

#[test]
fn commit_won_requires_receipt_consumption_proof() {
    let spec = branch("JF10_I_TERMINAL_DECISION_OBSERVED");
    let mut value = minimal_valid_message(spec);

    value
        .as_object_mut()
        .unwrap()
        .remove("receipt_consumption_proof_ref");

    let error = dispatch_error(&value);

    assert!(matches!(
        error,
        DispatchError::InvalidUnified1217(Unified1217Error::MissingRequiredField {
            field: "receipt_consumption_proof_ref",
            ..
        })
    ));
}

#[test]
fn committed_rejects_non_publication_proof() {
    let spec = branch("JF10_STORAGE_PARTICIPANT_RESOLVED");
    let mut value = minimal_valid_message(spec);

    let object = value.as_object_mut().unwrap();
    object.insert(
        "storage_resolution_outcome".to_owned(),
        Value::String("COMMITTED".to_owned()),
    );
    object.insert(
        "publication_receipt_ref".to_owned(),
        Value::String("fixture".to_owned()),
    );
    object.insert(
        "non_publication_proof_ref".to_owned(),
        Value::String("fixture".to_owned()),
    );

    let error = dispatch_error(&value);

    assert!(matches!(
        error,
        DispatchError::InvalidUnified1217(Unified1217Error::ForbiddenFieldPresent {
            field: "non_publication_proof_ref"
        })
    ));
}

#[test]
fn not_invoked_rejects_provider_receipt() {
    let spec = branch("C_PROVIDER_OUTCOME_RECORDED");
    let mut value = minimal_valid_message(spec);

    let object = value.as_object_mut().unwrap();
    object.insert(
        "provider_outcome".to_owned(),
        Value::String("NOT_INVOKED".to_owned()),
    );
    object.insert(
        "provider_receipt_ref".to_owned(),
        Value::String("fixture".to_owned()),
    );
    object.insert(
        "not_invoked_proof_ref".to_owned(),
        Value::String("fixture".to_owned()),
    );

    let error = dispatch_error(&value);

    assert!(matches!(
        error,
        DispatchError::InvalidUnified1217(Unified1217Error::ForbiddenFieldPresent {
            field: "provider_receipt_ref"
        })
    ));
}

fn assert_root_discriminator_only(message_type: &str) {
    let value = serde_json::json!({
        "message_type": message_type,
        "envelope": {
            "preserved": true
        }
    });

    let raw = serde_json::to_vec(&value).unwrap();
    let message = parse_dispatch(&raw).expect("legacy dispatch should succeed");

    assert_eq!(message.message_type(), message_type);
    assert_eq!(
        message.validation_state(),
        DispatchValidationState::RootDiscriminatorOnly
    );
    assert!(message.is_structurally_unvalidated());
}

#[test]
fn legacy_coc_participant_manifest_remains_unvalidated() {
    assert_root_discriminator_only("COC_PARTICIPANT_MANIFEST");
}

#[test]
fn retired_legacy_i_jf10_terminal_decision_is_rejected() {
    let error = dispatch_error(&serde_json::json!({
        "message_type": "I_JF10_TERMINAL_DECISION_OBSERVED",
        "envelope": {"preserved": true}
    }));
    assert_eq!(
        error,
        DispatchError::RetiredLegacyAlias("I_JF10_TERMINAL_DECISION_OBSERVED")
    );
}

#[test]
fn legacy_storage_resolution_proof_remains_unvalidated() {
    assert_root_discriminator_only("Storage.StorageResolutionProof");
}
