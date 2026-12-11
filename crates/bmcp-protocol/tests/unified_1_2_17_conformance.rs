use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use bmcp_protocol::unified_1_2_17::{
    specs::{self, AdditionalProperties, PatternSpec, SchemaNode, Trigger},
    validate_unified_1_2_17_envelope, validate_unified_1_2_17_envelope_report,
    OwnerSpecificHighWatersD, Unified1217Error,
};

#[derive(Clone, Debug, Eq, PartialEq)]
enum ExpectedTrigger {
    Const(String),
    Enum(Vec<String>),
    IsNull,
    IsString,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ExpectedCondition {
    path: String,
    field: String,
    trigger: ExpectedTrigger,
    then_required: Vec<String>,
    then_forbidden: Vec<String>,
    then_consts: Vec<(String, String)>,
}

fn schema_path() -> std::path::PathBuf {
    Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../08-bmcp-protocol/schemas/bmcp.coc-jf10-unified-1.2.17.schema.json"
    ))
    .to_path_buf()
}

fn schema() -> Value {
    let path = schema_path();
    let absolute = path.canonicalize().unwrap_or_else(|_| {
        if path.is_absolute() {
            path.clone()
        } else {
            std::env::current_dir()
                .unwrap_or_else(|error| panic!("cannot resolve current directory: {error}"))
                .join(&path)
        }
    });
    let contents = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read schema {}: {error}", absolute.display()));
    serde_json::from_str(&contents)
        .unwrap_or_else(|error| panic!("cannot parse schema {}: {error}", absolute.display()))
}

fn definitions(schema: &Value) -> &Map<String, Value> {
    schema["$defs"]
        .as_object()
        .unwrap_or_else(|| panic!("schema $defs is not an object"))
}

fn branches(schema: &Value) -> &[Value] {
    schema["oneOf"]
        .as_array()
        .unwrap_or_else(|| panic!("schema oneOf is not an array"))
}

fn schema_message_type(branch: &Value) -> String {
    branch["allOf"][1]["properties"]["message_type"]["const"]
        .as_str()
        .unwrap_or_else(|| panic!("branch allOf[1] has no message_type const"))
        .to_owned()
}

fn inline_schemas(branch: &Value) -> Vec<&Value> {
    let mut result = Vec::new();
    if let Some(items) = branch["allOf"].as_array() {
        for item in items.iter().skip(1) {
            result.push(item);
        }
    }
    result
}

fn collect_required(node: &Value, output: &mut BTreeSet<String>) {
    if let Some(fields) = node["required"].as_array() {
        for field in fields {
            if let Some(field) = field.as_str() {
                output.insert(field.to_owned());
            }
        }
    }
    for keyword in ["allOf", "anyOf", "oneOf"] {
        if let Some(items) = node[keyword].as_array() {
            for item in items {
                collect_required(item, output);
            }
        }
    }
}

fn collect_refs(node: &Value, output: &mut Vec<String>) {
    if let Some(reference) = node.get("$ref").and_then(Value::as_str) {
        output.push(reference.to_owned());
    }
    if let Some(object) = node.as_object() {
        for value in object.values() {
            collect_refs(value, output);
        }
    } else if let Some(items) = node.as_array() {
        for item in items {
            collect_refs(item, output);
        }
    }
}

fn common_properties(schema: &Value) -> &Map<String, Value> {
    definitions(schema)["commonEnvelope"]["properties"]
        .as_object()
        .unwrap_or_else(|| panic!("commonEnvelope.properties is not an object"))
}

fn schema_envelope_consts(schema: &Value) -> BTreeMap<String, String> {
    common_properties(schema)
        .iter()
        .filter_map(|(field, property)| {
            property
                .get("const")
                .and_then(Value::as_str)
                .map(|value| (field.clone(), value.to_owned()))
        })
        .collect()
}

fn required_for(schema: &Value, branch: &Value) -> BTreeSet<String> {
    let mut result = BTreeSet::new();
    if let Some(required) = definitions(schema)["commonEnvelope"]["required"].as_array() {
        for field in required {
            if let Some(field) = field.as_str() {
                result.insert(field.to_owned());
            }
        }
    }
    for inline in inline_schemas(branch) {
        collect_required(inline, &mut result);
    }
    result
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
            specs::PatternSpec::Sha256HexLower => json!("0".repeat(64)),
            specs::PatternSpec::CanonicalUnsignedDecimal => json!("0"),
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

fn trigger_matches(trigger: Trigger, value: &Value) -> bool {
    match (trigger, Some(value)) {
        (Trigger::Const(expected), Some(value)) => value.as_str() == Some(expected),
        (Trigger::Enum(allowed), Some(value)) => value
            .as_str()
            .is_some_and(|actual| allowed.contains(&actual)),
        (Trigger::IsNull, Some(value)) => value.is_null(),
        (Trigger::IsString, Some(value)) => value.is_string(),
        _ => false,
    }
}

fn minimal_object(_schema: &Value, branch: &Value) -> Value {
    let message_type = schema_message_type(branch);
    let spec = specs::BRANCHES
        .iter()
        .find(|candidate| candidate.message_type == message_type)
        .unwrap_or_else(|| panic!("no generated spec for {message_type}"));

    let mut object = Map::new();
    fill_object(spec.schema, &mut object);

    object.insert("message_type".to_owned(), Value::String(message_type));

    // Preserve the existing table-condition fixture behavior as a final
    // fixed-point pass; recursive nested construction is schema-driven.
    for _ in 0..=spec.conditions.len() {
        let before = object.clone();

        for condition in spec.conditions {
            let actual = object.get(condition.field).cloned().unwrap_or(Value::Null);
            if !trigger_matches(condition.trigger, &actual) {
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

fn sorted(values: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut result: Vec<_> = values.into_iter().collect();
    result.sort();
    result
}

fn inline_properties(branch: &Value) -> BTreeMap<String, Value> {
    let mut result = BTreeMap::new();
    for inline in inline_schemas(branch) {
        if let Some(properties) = inline["properties"].as_object() {
            for (field, property) in properties {
                result.insert(field.clone(), property.clone());
            }
        }
    }
    result
}

fn schema_enums(branch: &Value) -> BTreeMap<String, Vec<String>> {
    let mut result = BTreeMap::new();
    for (field, property) in inline_properties(branch) {
        if field == "message_type" {
            continue;
        }
        if let Some(value) = property.get("const").and_then(Value::as_str) {
            result.insert(field, vec![value.to_owned()]);
        } else if let Some(values) = property.get("enum").and_then(Value::as_array) {
            result.insert(
                field,
                values
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect(),
            );
        }
    }
    result
}

fn schema_trigger(if_node: &Value) -> (String, ExpectedTrigger) {
    let properties = if_node["properties"]
        .as_object()
        .unwrap_or_else(|| panic!("conditional if has no properties object"));
    assert_eq!(
        properties.len(),
        1,
        "conditional if must constrain exactly one property: {if_node}"
    );
    let (field, constraint) = properties
        .iter()
        .next()
        .unwrap_or_else(|| panic!("conditional if has no property constraint"));

    if let Some(value) = constraint.get("const") {
        return (
            field.clone(),
            ExpectedTrigger::Const(
                value
                    .as_str()
                    .unwrap_or_else(|| panic!("conditional const is not a string: {value}"))
                    .to_owned(),
            ),
        );
    }
    if let Some(values) = constraint.get("enum").and_then(Value::as_array) {
        return (
            field.clone(),
            ExpectedTrigger::Enum(
                values
                    .iter()
                    .map(|value| {
                        value
                            .as_str()
                            .unwrap_or_else(|| panic!("conditional enum value is not a string"))
                            .to_owned()
                    })
                    .collect(),
            ),
        );
    }
    match constraint.get("type").and_then(Value::as_str) {
        Some("null") => (field.clone(), ExpectedTrigger::IsNull),
        Some("string") => (field.clone(), ExpectedTrigger::IsString),
        other => panic!("unsupported conditional trigger type: {other:?}"),
    }
}

fn collect_then_constraints(
    then_node: &Value,
    required: &mut Vec<String>,
    forbidden: &mut Vec<String>,
    consts: &mut Vec<(String, String)>,
) {
    if let Some(fields) = then_node["required"].as_array() {
        required.extend(fields.iter().filter_map(Value::as_str).map(str::to_owned));
    }
    if let Some(fields) = then_node["not"]["required"].as_array() {
        forbidden.extend(fields.iter().filter_map(Value::as_str).map(str::to_owned));
    }
    if let Some(properties) = then_node["properties"].as_object() {
        for (field, property) in properties {
            if let Some(value) = property.get("const").and_then(Value::as_str) {
                consts.push((field.clone(), value.to_owned()));
            }
        }
    }
    if let Some(items) = then_node["allOf"].as_array() {
        for item in items {
            collect_then_constraints(item, required, forbidden, consts);
        }
    }
}

fn collect_schema_conditions(node: &Value, path: &str, output: &mut Vec<ExpectedCondition>) {
    if let (Some(if_node), Some(then_node)) = (node.get("if"), node.get("then")) {
        let (field, trigger) = schema_trigger(if_node);
        let mut then_required = Vec::new();
        let mut then_forbidden = Vec::new();
        let mut then_consts = Vec::new();
        collect_then_constraints(
            then_node,
            &mut then_required,
            &mut then_forbidden,
            &mut then_consts,
        );
        output.push(ExpectedCondition {
            path: path.to_owned(),
            field,
            trigger,
            then_required,
            then_forbidden,
            then_consts,
        });
    }

    if let Some(items) = node["allOf"].as_array() {
        for (index, item) in items.iter().enumerate() {
            let child_path = if path.is_empty() {
                format!("allOf/{index}")
            } else {
                format!("{path}/allOf/{index}")
            };
            collect_schema_conditions(item, &child_path, output);
        }
    }
}

fn schema_conditions(branch: &Value) -> Vec<ExpectedCondition> {
    let mut result = Vec::new();
    collect_schema_conditions(branch, "", &mut result);
    result
}

fn table_conditions(spec: &specs::BranchSpec) -> Vec<ExpectedCondition> {
    spec.conditions
        .iter()
        .map(|condition| ExpectedCondition {
            path: condition.path.to_owned(),
            field: condition.field.to_owned(),
            trigger: match condition.trigger {
                Trigger::Const(value) => ExpectedTrigger::Const(value.to_owned()),
                Trigger::Enum(values) => {
                    ExpectedTrigger::Enum(values.iter().map(|value| (*value).to_owned()).collect())
                }
                Trigger::IsNull => ExpectedTrigger::IsNull,
                Trigger::IsString => ExpectedTrigger::IsString,
            },
            then_required: condition
                .then_required
                .iter()
                .map(|field| (*field).to_owned())
                .collect(),
            then_forbidden: condition
                .then_forbidden
                .iter()
                .map(|field| (*field).to_owned())
                .collect(),
            then_consts: condition
                .then_consts
                .iter()
                .map(|(field, value)| ((*field).to_owned(), (*value).to_owned()))
                .collect(),
        })
        .collect()
}

fn error_for_missing(
    result: Result<&'static specs::BranchSpec, Unified1217Error>,
    message_type: &str,
    field: &str,
) {
    match result {
        Err(Unified1217Error::MissingRequiredField {
            message_type: actual_message_type,
            field: actual_field,
        }) => {
            assert_eq!(actual_message_type, message_type);
            assert_eq!(actual_field, field);
        }
        other => panic!(
            "expected MissingRequiredField {{ message_type: {message_type:?}, field: {field:?} }}, got {other:?}"
        ),
    }
}

#[test]
fn common_envelope_consts_are_enforced() {
    let schema = schema();
    let expected = schema_envelope_consts(&schema);

    assert_eq!(expected.len(), 5);

    for spec in specs::BRANCHES {
        let generated: BTreeMap<String, String> = spec
            .envelope_consts
            .iter()
            .map(|(field, value)| ((*field).to_owned(), (*value).to_owned()))
            .collect();

        assert_eq!(
            generated, expected,
            "{}: envelope consts differ from schema",
            spec.message_type
        );

        let branch = branches(&schema)
            .iter()
            .find(|branch| schema_message_type(branch) == spec.message_type)
            .unwrap_or_else(|| panic!("schema branch missing: {}", spec.message_type));

        for (field, value) in spec.envelope_consts {
            let mut fixture = minimal_object(&schema, branch);
            fixture[*field] = json!("deliberately-wrong-envelope-const");

            match validate_unified_1_2_17_envelope(&fixture) {
                Err(Unified1217Error::ConstMismatch {
                    field: actual_field,
                    expected: actual_expected,
                    ..
                }) => {
                    assert_eq!(actual_field, *field);
                    assert_eq!(actual_expected, *value);
                }
                other => panic!(
                    "{}: expected ConstMismatch for {field}, got {other:?}",
                    spec.message_type
                ),
            }
        }
    }
}

#[test]
fn generated_table_matches_schema_for_all_branches() {
    let schema = schema();
    let schema_types: BTreeSet<String> =
        branches(&schema).iter().map(schema_message_type).collect();
    let table_types: BTreeSet<String> = specs::BRANCHES
        .iter()
        .map(|spec| spec.message_type.to_owned())
        .collect();
    assert_eq!(
        schema_types.difference(&table_types).collect::<Vec<_>>(),
        Vec::<&String>::new(),
        "schema-only message_type values"
    );
    assert_eq!(
        table_types.difference(&schema_types).collect::<Vec<_>>(),
        Vec::<&String>::new(),
        "table-only message_type values"
    );
    assert_eq!(schema_types.len(), 11);
    assert_eq!(specs::BRANCHES.len(), 11);

    let common_required: Vec<String> = definitions(&schema)["commonEnvelope"]["required"]
        .as_array()
        .unwrap_or_else(|| panic!("commonEnvelope.required is not an array"))
        .iter()
        .map(|value| {
            value
                .as_str()
                .unwrap_or_else(|| panic!("non-string common required field"))
                .to_owned()
        })
        .collect();

    for branch in branches(&schema) {
        let message_type = schema_message_type(branch);
        let spec = specs::BRANCHES
            .iter()
            .find(|spec| spec.message_type == message_type)
            .unwrap_or_else(|| panic!("no generated spec for {message_type}"));

        assert_eq!(
            spec.envelope_required
                .iter()
                .map(|field| (*field).to_owned())
                .collect::<Vec<_>>(),
            common_required,
            "{message_type}: envelope_required differs, including order"
        );

        let mut schema_branch_required = BTreeSet::new();
        for inline in inline_schemas(branch) {
            collect_required(inline, &mut schema_branch_required);
        }
        let table_branch_required: BTreeSet<String> = spec
            .branch_required
            .iter()
            .map(|field| (*field).to_owned())
            .collect();
        assert_eq!(
            sorted(schema_branch_required),
            sorted(table_branch_required),
            "{message_type}: branch_required differs"
        );

        let mut schema_declared: BTreeSet<String> =
            common_properties(&schema).keys().cloned().collect();
        for inline in inline_schemas(branch) {
            if let Some(properties) = inline["properties"].as_object() {
                schema_declared.extend(properties.keys().cloned());
            }
        }
        let table_declared: BTreeSet<String> = spec
            .declared
            .iter()
            .map(|field| (*field).to_owned())
            .collect();
        assert_eq!(
            sorted(schema_declared),
            sorted(table_declared),
            "{message_type}: declared differs"
        );
        let expected_envelope_consts = schema_envelope_consts(&schema);
        let actual_envelope_consts: BTreeMap<String, String> = spec
            .envelope_consts
            .iter()
            .map(|(field, value)| ((*field).to_owned(), (*value).to_owned()))
            .collect();

        assert_eq!(
            actual_envelope_consts, expected_envelope_consts,
            "{message_type}: envelope_consts differs"
        );

        let expected_enums = schema_enums(branch);
        let actual_enums: BTreeMap<String, Vec<String>> = spec
            .enums
            .iter()
            .map(|(field, allowed)| {
                (
                    (*field).to_owned(),
                    allowed.iter().map(|value| (*value).to_owned()).collect(),
                )
            })
            .collect();
        assert_eq!(expected_enums, actual_enums, "{message_type}: enums differ");

        let expected_conditions = schema_conditions(branch);
        let actual_conditions = table_conditions(spec);
        assert_eq!(
            actual_conditions, expected_conditions,
            "{message_type}: conditionals differ in path, content, order, or multiplicity\n\
             table: {actual_conditions:#?}\n\
             schema: {expected_conditions:#?}"
        );
    }

    let expected_paths = [
        (7, vec!["allOf/2"]),
        (8, vec!["allOf/2", "allOf/3"]),
        (
            10,
            vec![
                "allOf/1/allOf/0",
                "allOf/1/allOf/1",
                "allOf/1/allOf/2",
                "allOf/1/allOf/3",
                "allOf/2",
                "allOf/3",
                "allOf/4",
                "allOf/5",
                "allOf/6",
                "allOf/7",
                "allOf/8",
                "allOf/9",
            ],
        ),
    ];
    for (index, expected) in expected_paths {
        let actual: Vec<String> = schema_conditions(&branches(&schema)[index])
            .into_iter()
            .map(|condition| condition.path)
            .collect();
        assert_eq!(
            actual,
            expected.into_iter().map(str::to_owned).collect::<Vec<_>>(),
            "unexpected conditional paths in /oneOf/{index}"
        );
    }
    for (index, branch) in branches(&schema).iter().enumerate() {
        if ![7, 8, 10].contains(&index) {
            assert!(
                schema_conditions(branch).is_empty(),
                "/oneOf/{index} unexpectedly contains conditionals"
            );
        }
    }
}

#[test]
fn minimum_schema_fixtures_validate_and_report_all_conditionals() {
    let schema = schema();
    for branch in branches(&schema) {
        let message_type = schema_message_type(branch);
        let fixture = minimal_object(&schema, branch);
        let expected_conditions = schema_conditions(branch).len();
        let report = validate_unified_1_2_17_envelope_report(&fixture).unwrap_or_else(|error| {
            panic!("{message_type}: generated minimum fixture rejected: {error}; fixture={fixture}")
        });
        assert_eq!(report.spec.message_type, message_type);
        assert_eq!(
            report.conditionals_total, expected_conditions,
            "{message_type}"
        );
        assert_eq!(
            report.conditionals_evaluated, expected_conditions,
            "{message_type}"
        );
    }
}

#[test]
fn discriminator_only_payload_fails_on_first_envelope_requirement() {
    let schema = schema();
    let required = definitions(&schema)["commonEnvelope"]["required"]
        .as_array()
        .unwrap_or_else(|| panic!("commonEnvelope.required missing"));
    assert_eq!(required.first().and_then(Value::as_str), Some("schema_id"));
    for spec in specs::BRANCHES {
        let fixture = json!({"message_type": spec.message_type});
        error_for_missing(
            validate_unified_1_2_17_envelope(&fixture),
            spec.message_type,
            spec.envelope_required[0],
        );
    }
}

#[test]
fn deleting_payload_digest_fails_for_every_branch() {
    let schema = schema();
    for branch in branches(&schema) {
        let message_type = schema_message_type(branch);
        let mut fixture = minimal_object(&schema, branch);
        fixture
            .as_object_mut()
            .expect("fixture object")
            .remove("payload_digest");
        let spec = specs::BRANCHES
            .iter()
            .find(|spec| spec.message_type == message_type)
            .unwrap_or_else(|| panic!("no generated spec for {message_type}"));
        let field = spec
            .envelope_required
            .iter()
            .find(|field| **field == "payload_digest")
            .copied()
            .unwrap_or_else(|| panic!("{message_type}: payload_digest absent from envelope table"));
        error_for_missing(
            validate_unified_1_2_17_envelope(&fixture),
            spec.message_type,
            field,
        );
    }
}

#[test]
fn deleting_each_required_field_fails_for_every_branch() {
    let schema = schema();
    for branch in branches(&schema) {
        let message_type = schema_message_type(branch);
        let spec = specs::BRANCHES
            .iter()
            .find(|spec| spec.message_type == message_type)
            .unwrap_or_else(|| panic!("no generated spec for {message_type}"));
        let required = required_for(&schema, branch);
        for field in required {
            let mut fixture = minimal_object(&schema, branch);
            fixture
                .as_object_mut()
                .expect("fixture object")
                .remove(&field);
            if field == "message_type" {
                assert_eq!(
                    validate_unified_1_2_17_envelope(&fixture),
                    Err(Unified1217Error::MissingDiscriminator),
                    "{message_type}: deleting discriminator"
                );
            } else {
                let expected_field = spec
                    .envelope_required
                    .iter()
                    .chain(spec.branch_required.iter())
                    .chain(
                        spec.conditions
                            .iter()
                            .flat_map(|condition| condition.then_required.iter()),
                    )
                    .find(|candidate| **candidate == field)
                    .copied()
                    .unwrap_or_else(|| {
                        panic!("{message_type}: required field {field} absent from table")
                    });
                error_for_missing(
                    validate_unified_1_2_17_envelope(&fixture),
                    spec.message_type,
                    expected_field,
                );
            }
        }
    }
}

#[test]
fn undeclared_field_is_rejected() {
    let schema = schema();
    for branch in branches(&schema) {
        let message_type = schema_message_type(branch);
        let mut fixture = minimal_object(&schema, branch);
        fixture
            .as_object_mut()
            .expect("fixture object")
            .insert("zz_undeclared_probe".to_owned(), json!("x"));
        assert_eq!(
            validate_unified_1_2_17_envelope(&fixture),
            Err(Unified1217Error::UndeclaredField {
                field: "zz_undeclared_probe".to_owned()
            }),
            "{message_type}"
        );
    }
}

#[test]
fn discriminator_errors_are_distinct_and_non_panicking() {
    assert_eq!(
        validate_unified_1_2_17_envelope(&json!({})),
        Err(Unified1217Error::MissingDiscriminator)
    );
    assert_eq!(
        validate_unified_1_2_17_envelope(&json!({"message_type": 7})),
        Err(Unified1217Error::DiscriminatorNotString)
    );
    assert_eq!(
        validate_unified_1_2_17_envelope(&json!({"message_type": "UNKNOWN"})),
        Err(Unified1217Error::UnknownDiscriminator("UNKNOWN".to_owned()))
    );
    assert_eq!(
        validate_unified_1_2_17_envelope(&json!(null)),
        Err(Unified1217Error::RootNotObject)
    );
}

#[test]
fn one_of_three_release_type_enum_is_enforced() {
    let schema = schema();
    let branch = &branches(&schema)[3];
    let mut fixture = minimal_object(&schema, branch);
    fixture["release_type"] = json!("NOT_THE_RELEASE_TYPE");
    assert!(matches!(
        validate_unified_1_2_17_envelope(&fixture),
        Err(Unified1217Error::EnumMismatch {
            field: "release_type",
            ..
        })
    ));
}

#[test]
fn one_of_ten_owner_authority_const_is_enforced() {
    let schema = schema();
    let branch = &branches(&schema)[10];
    let mut fixture = minimal_object(&schema, branch);
    fixture["owner_authority"] = json!("I");
    assert!(matches!(
        validate_unified_1_2_17_envelope(&fixture),
        Err(Unified1217Error::ConstMismatch {
            field: "owner_authority",
            expected: "C",
            ..
        })
    ));
}

#[test]
fn one_of_ten_origin_received_at_is_required() {
    let schema = schema();
    let branch = &branches(&schema)[10];
    let mut fixture = minimal_object(&schema, branch);
    fixture
        .as_object_mut()
        .expect("fixture object")
        .remove("origin_received_at");
    error_for_missing(
        validate_unified_1_2_17_envelope(&fixture),
        &schema_message_type(branch),
        "origin_received_at",
    );
}

#[test]
fn one_of_ten_not_invoked_forbids_provider_receipt() {
    let schema = schema();
    let branch = &branches(&schema)[10];
    let mut fixture = minimal_object(&schema, branch);
    fixture["provider_outcome"] = json!("NOT_INVOKED");
    fixture["not_invoked_proof_ref"] = json!("x");
    fixture["provider_receipt_ref"] = json!("x");
    assert_eq!(
        validate_unified_1_2_17_envelope(&fixture),
        Err(Unified1217Error::ForbiddenFieldPresent {
            field: "provider_receipt_ref"
        })
    );
}

#[test]
fn branch_eight_committed_requires_publication_receipt() {
    let schema = schema();
    let branch = &branches(&schema)[8];
    let mut fixture = minimal_object(&schema, branch);
    fixture["storage_resolution_outcome"] = json!("COMMITTED");
    fixture
        .as_object_mut()
        .expect("fixture object")
        .remove("publication_receipt_ref");
    let message_type = schema_message_type(branch);
    let spec = specs::BRANCHES
        .iter()
        .find(|spec| spec.message_type == message_type)
        .unwrap_or_else(|| panic!("no generated spec for {message_type}"));
    let field = spec
        .conditions
        .iter()
        .flat_map(|condition| condition.then_required.iter())
        .find(|field| **field == "publication_receipt_ref")
        .copied()
        .unwrap_or_else(|| panic!("publication_receipt_ref absent from conditional table"));
    error_for_missing(
        validate_unified_1_2_17_envelope(&fixture),
        spec.message_type,
        field,
    );
}

#[test]
fn branch_eight_committed_forbids_non_publication_proof() {
    let schema = schema();
    let branch = &branches(&schema)[8];
    let mut fixture = minimal_object(&schema, branch);
    fixture["storage_resolution_outcome"] = json!("COMMITTED");
    fixture["publication_receipt_ref"] = json!("x");
    fixture["non_publication_proof_ref"] = json!("x");
    assert_eq!(
        validate_unified_1_2_17_envelope(&fixture),
        Err(Unified1217Error::ForbiddenFieldPresent {
            field: "non_publication_proof_ref"
        })
    );
}

#[test]
fn branch_seven_commit_won_requires_receipt_consumption_proof() {
    let schema = schema();
    let branch = &branches(&schema)[7];
    let mut fixture = minimal_object(&schema, branch);
    fixture["i_terminal_outcome"] = json!("COMMIT_WON");
    fixture
        .as_object_mut()
        .expect("fixture object")
        .remove("receipt_consumption_proof_ref");
    let message_type = schema_message_type(branch);
    let spec = specs::BRANCHES
        .iter()
        .find(|spec| spec.message_type == message_type)
        .unwrap_or_else(|| panic!("no generated spec for {message_type}"));
    let field = spec
        .conditions
        .iter()
        .flat_map(|condition| condition.then_required.iter())
        .find(|field| **field == "receipt_consumption_proof_ref")
        .copied()
        .unwrap_or_else(|| panic!("receipt_consumption_proof_ref absent from conditional table"));
    error_for_missing(
        validate_unified_1_2_17_envelope(&fixture),
        spec.message_type,
        field,
    );
}

#[test]
fn every_schema_ref_is_local_and_resolves() {
    let schema = schema();
    let definitions = definitions(&schema);
    let mut references = Vec::new();
    collect_refs(&schema, &mut references);
    assert!(!references.is_empty(), "schema contains no $ref values");
    for reference in &references {
        assert!(
            reference.starts_with("#/$defs/"),
            "non-local or non-$defs reference: {reference:?}"
        );
        let name = &reference["#/$defs/".len()..];
        assert!(
            definitions.contains_key(name),
            "unresolved schema ref {reference:?}; definition name {name:?}"
        );
    }
    assert!(
        references
            .iter()
            .filter(|reference| reference.as_str() == "#/$defs/commonEnvelope")
            .count()
            >= 11,
        "commonEnvelope reference count is below 11"
    );
    assert!(
        references.len() >= 11,
        "total schema reference count is below 11"
    );

    for (index, branch) in branches(&schema).iter().enumerate() {
        assert_eq!(
            branch["allOf"][0],
            json!({"$ref": "#/$defs/commonEnvelope"}),
            "{} does not reference commonEnvelope at allOf[0]",
            schema_message_type(branch)
        );
        assert!(index < 11, "unexpected branch index {index}");
    }
}

const HASH_64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn d_high_waters() -> Value {
    json!({
        "producer_registration_high_water": "producer-registration-3",
        "work_item_high_water": "work-item-9",
        "attempt_high_water": "attempt-4",
        "barrier_generation": "barrier-generation-2",
        "barrier_root": HASH_64,
        "forget_fence_generation_high_water": "forget-fence-generation-7",
        "dependency_closure_cursor": "closure-cursor-11",
        "dependency_closure_root": HASH_64,
    })
}

fn sorted_keys(value: &Value) -> Vec<String> {
    let mut keys: Vec<String> = value
        .as_object()
        .expect("value must be an object")
        .keys()
        .cloned()
        .collect();
    keys.sort();
    keys
}

fn sorted_strings(value: &Value) -> Vec<String> {
    let mut items: Vec<String> = value
        .as_array()
        .expect("value must be an array")
        .iter()
        .map(|item| item.as_str().expect("entries must be strings").to_owned())
        .collect();
    items.sort();
    items
}

fn sorted_spec_names(names: &[&'static str]) -> Vec<String> {
    let mut items: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
    items.sort();
    items
}

#[test]
fn forget_fence_field_matches_schema_in_model_and_spec_table() {
    let schema = schema();
    let definition = &definitions(&schema)["ownerSpecificHighWatersD"];

    let schema_properties = sorted_keys(&definition["properties"]);
    let schema_required = sorted_strings(&definition["required"]);
    let model_keys =
        sorted_keys(&serde_json::to_value(d_high_waters()).expect("model fixture must serialize"));

    let table = &specs::DEF_OWNERSPECIFICHIGHWATERSD;
    let mut table_properties: Vec<String> = table
        .properties
        .iter()
        .map(|property| property.name.to_owned())
        .collect();
    table_properties.sort();
    let table_required = sorted_spec_names(table.required);

    assert_eq!(
        model_keys, schema_properties,
        "OwnerSpecificHighWatersD fields must equal $defs.ownerSpecificHighWatersD properties"
    );
    assert_eq!(
        model_keys, schema_required,
        "OwnerSpecificHighWatersD fields must equal $defs.ownerSpecificHighWatersD required"
    );
    assert_eq!(
        model_keys, table_properties,
        "the generated spec table must expose the same property set as the Rust mirror"
    );
    assert_eq!(
        model_keys, table_required,
        "the generated spec table must require the same field set as the Rust mirror"
    );
    assert!(
        model_keys
            .iter()
            .any(|key| key == "forget_fence_generation_high_water"),
        "the D mirror must carry forget_fence_generation_high_water"
    );
    assert_eq!(
        model_keys.len(),
        8,
        "the D mirror must have exactly 8 fields"
    );
    assert_eq!(
        definition["additionalProperties"],
        Value::Bool(false),
        "ownerSpecificHighWatersD must not allow additional properties"
    );
    assert_eq!(
        table.additional_properties,
        AdditionalProperties::Bool(false),
        "the generated spec table must forbid additional properties"
    );
}

#[test]
fn owner_specific_high_waters_d_round_trips_and_requires_forget_field() {
    let original = d_high_waters();

    let parsed: OwnerSpecificHighWatersD = serde_json::from_value(original.clone())
        .expect("a complete D high-water object must parse");
    assert_eq!(
        serde_json::to_value(&parsed).expect("model must serialize"),
        original,
        "round-trip must reproduce the exact object"
    );

    let mut missing = original.clone();
    missing
        .as_object_mut()
        .expect("fixture is an object")
        .remove("forget_fence_generation_high_water");
    assert!(
        serde_json::from_value::<OwnerSpecificHighWatersD>(missing).is_err(),
        "a D high-water object without forget_fence_generation_high_water must be rejected"
    );

    let mut unknown = original;
    unknown
        .as_object_mut()
        .expect("fixture is an object")
        .insert("barrier_generation_high_water".to_owned(), json!("extra"));
    assert!(
        serde_json::from_value::<OwnerSpecificHighWatersD>(unknown).is_err(),
        "unknown keys must be rejected by the D mirror"
    );
}

fn assert_schema_violation(value: &Value, keyword: &'static str, path: &str) {
    match validate_unified_1_2_17_envelope(value) {
        Err(Unified1217Error::SchemaViolation {
            path: actual_path,
            keyword: actual_keyword,
        }) => {
            assert_eq!(actual_keyword, keyword);
            assert_eq!(actual_path, path);
        }
        other => panic!(
            "expected SchemaViolation {{ keyword: {keyword:?}, path: {path:?} }}, got {other:?}"
        ),
    }
}

#[test]
fn common_envelope_owner_authority_enum_is_enforced() {
    let schema = schema();
    let branch = &branches(&schema)[0];
    let mut fixture = minimal_object(&schema, branch);
    fixture["owner_authority"] = json!("NOT_AN_OWNER");

    assert_schema_violation(&fixture, "enum", "owner_authority");
}
#[test]
fn common_envelope_scalar_constraints_are_enforced() {
    let schema = schema();
    let branch = &branches(&schema)[0];

    let mut fixture = minimal_object(&schema, branch);
    fixture["coc_participant_count"] = json!("not-an-int");
    assert_schema_violation(&fixture, "type", "coc_participant_count");

    let mut fixture = minimal_object(&schema, branch);
    fixture["manifest_member_count"] = json!(-5);
    assert_schema_violation(&fixture, "minimum", "manifest_member_count");

    let mut fixture = minimal_object(&schema, branch);
    fixture["payload_digest"] = json!("zz");
    assert_schema_violation(&fixture, "pattern", "payload_digest");

    let mut fixture = minimal_object(&schema, branch);
    fixture["coc_entry_digest"] = json!(123);
    assert_schema_violation(&fixture, "type", "coc_entry_digest");

    let mut fixture = minimal_object(&schema, branch);
    fixture["created_at"] = json!("yesterday");
    assert_schema_violation(&fixture, "format", "created_at");

    let mut fixture = minimal_object(&schema, branch);
    fixture["message_id"] = json!("");
    assert_schema_violation(&fixture, "minLength", "message_id");

    let mut fixture = minimal_object(&schema, branch);
    fixture["signature"] = json!("");
    assert_schema_violation(&fixture, "minLength", "signature");

    let mut fixture = minimal_object(&schema, branch);
    fixture["recovery_epoch_ref"] = json!("x".repeat(513));
    assert_schema_violation(&fixture, "maxLength", "recovery_epoch_ref");
}
#[test]
fn prefix_nested_object_constraints_are_enforced() {
    let schema = schema();
    let branch = &branches(&schema)[0];

    let mut fixture = minimal_object(&schema, branch);
    fixture["prefix"] = json!([]);
    assert_schema_violation(&fixture, "type", "prefix");

    let mut fixture = minimal_object(&schema, branch);
    fixture["prefix"] = json!({});
    assert_schema_violation(&fixture, "required", "prefix.coordinator_epoch");

    let mut fixture = minimal_object(&schema, branch);
    fixture["prefix"]["unexpected"] = json!(true);
    assert_schema_violation(&fixture, "additionalProperties", "prefix.unexpected");
}

#[test]
fn owner_snapshot_nested_enum_and_required_constraints_are_enforced() {
    let schema = schema();
    let branch = &branches(&schema)[0];

    let mut fixture = minimal_object(&schema, branch);
    fixture["owner_snapshots"]["I"]["owner"] = json!("NOT_AN_OWNER");
    assert_schema_violation(&fixture, "enum", "owner_snapshots.I.owner");

    let mut fixture = minimal_object(&schema, branch);
    fixture["owner_snapshots"] = json!({
        "I": {},
        "D": {},
        "C": {}
    });
    assert_schema_violation(&fixture, "required", "owner_snapshots.I.owner");
}

#[test]
fn manifest_member_nested_const_and_item_constraints_are_enforced() {
    let schema = schema();
    let branch = &branches(&schema)[1];
    let spec = specs::BRANCHES
        .iter()
        .find(|spec| spec.message_type == schema_message_type(branch))
        .expect("generated branch spec exists");

    let members_schema =
        find_property(spec.schema, "manifest_members").expect("manifest_members schema exists");
    let item_schema = members_schema.items.expect("manifest_members has items");
    let participant_schema = item_schema
        .one_of
        .first()
        .expect("manifest_members item has first oneOf branch");

    let mut member = fixture_value(participant_schema);
    member["member_kind"] = json!("WRONG_MEMBER_KIND");

    let mut fixture = minimal_object(&schema, branch);
    fixture["manifest_members"] = json!([member]);

    assert_schema_violation(&fixture, "oneOf", "manifest_members.0");
}
#[test]
fn manifest_members_unique_items_constraint_is_enforced() {
    let schema = schema();
    let branch = &branches(&schema)[1];
    let spec = specs::BRANCHES
        .iter()
        .find(|spec| spec.message_type == schema_message_type(branch))
        .expect("generated branch spec exists");

    let members_schema =
        find_property(spec.schema, "manifest_members").expect("manifest_members schema exists");
    let item_schema = members_schema.items.expect("manifest_members has items");
    let participant_schema = item_schema
        .one_of
        .first()
        .expect("manifest_members item has first oneOf branch");

    let member = fixture_value(participant_schema);
    let mut fixture = minimal_object(&schema, branch);
    fixture["manifest_members"] = json!([member.clone(), member]);

    assert_schema_violation(&fixture, "uniqueItems", "manifest_members");
}
