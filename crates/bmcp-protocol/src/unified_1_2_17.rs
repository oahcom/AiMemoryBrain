//! Table-driven validator for Unified COC/JF-10 schema 1.2.17.

#[path = "unified_1_2_17_specs.rs"]
pub mod specs;

use serde::Serialize;
use serde_json::Value;
use std::{collections::HashSet, error::Error, fmt};

use specs::{AdditionalProperties, BranchSpec, PatternSpec, SchemaNode};

/// Owner-specific currentness high-waters for the D authority.
///
/// Mirrors `$defs.ownerSpecificHighWatersD` of
/// `08-bmcp-protocol/schemas/bmcp.coc-jf10-unified-1.2.17.schema.json`: exactly
/// its eight `required` keys, in schema order, all opaque strings.
/// `forget_fence_generation_high_water` is the D-authoritative Forget fence
/// generation and stays distinct from `barrier_generation`.
/// Sealed wire type: deliberately omits `Deserialize` and keeps all fields
/// private so callers must construct via `parse_strict` or `try_from_value`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OwnerSpecificHighWatersD {
    producer_registration_high_water: String,
    work_item_high_water: String,
    attempt_high_water: String,
    barrier_generation: String,
    barrier_root: String,
    forget_fence_generation_high_water: String,
    dependency_closure_cursor: String,
    dependency_closure_root: String,
}

impl OwnerSpecificHighWatersD {
    pub fn parse_strict(raw: &[u8]) -> Result<Self, Unified1217Error> {
        let value = crate::strict_json::parse_strict(raw)
            .map_err(|_| Unified1217Error::RootNotObject)?;
        Self::try_from_value(&value)
    }

    pub fn try_from_value(value: &Value) -> Result<Self, Unified1217Error> {
        const FIELDS: &[&str] = &[
            "producer_registration_high_water",
            "work_item_high_water",
            "attempt_high_water",
            "barrier_generation",
            "barrier_root",
            "forget_fence_generation_high_water",
            "dependency_closure_cursor",
            "dependency_closure_root",
        ];
        let obj = value.as_object().ok_or(Unified1217Error::RootNotObject)?;
        for key in obj.keys() {
            if !FIELDS.contains(&key.as_str()) {
                return Err(Unified1217Error::UndeclaredField { field: key.clone() });
            }
        }
        let get_str = |field: &'static str| -> Result<String, Unified1217Error> {
            let s = obj
                .get(field)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| Unified1217Error::SchemaViolation {
                    path: field.to_owned(),
                    keyword: "required",
                })?;
            Ok(s.to_owned())
        };

        let producer_registration_high_water = get_str("producer_registration_high_water")?;
        let work_item_high_water = get_str("work_item_high_water")?;
        let attempt_high_water = get_str("attempt_high_water")?;
        let barrier_generation = get_str("barrier_generation")?;
        let barrier_root = get_str("barrier_root")?;
        let forget_fence_generation_high_water = get_str("forget_fence_generation_high_water")?;
        let dependency_closure_cursor = get_str("dependency_closure_cursor")?;
        let dependency_closure_root = get_str("dependency_closure_root")?;

        Ok(Self {
            producer_registration_high_water,
            work_item_high_water,
            attempt_high_water,
            barrier_generation,
            barrier_root,
            forget_fence_generation_high_water,
            dependency_closure_cursor,
            dependency_closure_root,
        })
    }

    pub fn producer_registration_high_water(&self) -> &str {
        &self.producer_registration_high_water
    }
    pub fn work_item_high_water(&self) -> &str {
        &self.work_item_high_water
    }
    pub fn attempt_high_water(&self) -> &str {
        &self.attempt_high_water
    }
    pub fn barrier_generation(&self) -> &str {
        &self.barrier_generation
    }
    pub fn barrier_root(&self) -> &str {
        &self.barrier_root
    }
    pub fn forget_fence_generation_high_water(&self) -> &str {
        &self.forget_fence_generation_high_water
    }
    pub fn dependency_closure_cursor(&self) -> &str {
        &self.dependency_closure_cursor
    }
    pub fn dependency_closure_root(&self) -> &str {
        &self.dependency_closure_root
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Unified1217ValidationReport {
    pub spec: &'static BranchSpec,
    pub conditionals_total: usize,
    pub conditionals_evaluated: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Unified1217ValidatedMessage {
    branch: &'static BranchSpec,
    value: Value,
}

impl Unified1217ValidatedMessage {
    pub(crate) fn new(branch: &'static BranchSpec, value: Value) -> Self {
        Self { branch, value }
    }
    pub const fn branch(&self) -> &'static BranchSpec {
        self.branch
    }
    pub fn value(&self) -> &Value {
        &self.value
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Unified1217Error {
    RootNotObject,
    MissingDiscriminator,
    DiscriminatorNotString,
    UnknownDiscriminator(String),
    MissingRequiredField {
        message_type: &'static str,
        field: &'static str,
    },
    ConstMismatch {
        field: &'static str,
        expected: &'static str,
        actual: String,
    },
    EnumMismatch {
        field: &'static str,
        allowed: &'static [&'static str],
        actual: String,
    },
    UndeclaredField {
        field: String,
    },
    ForbiddenFieldPresent {
        field: &'static str,
    },
    SchemaViolation {
        path: String,
        keyword: &'static str,
    },
}

impl fmt::Display for Unified1217Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RootNotObject => write!(f, "root value must be an object"),
            Self::MissingDiscriminator => write!(f, "missing message_type"),
            Self::DiscriminatorNotString => write!(f, "message_type must be a string"),
            Self::UnknownDiscriminator(v) => write!(f, "unknown message_type: {v}"),
            Self::MissingRequiredField {
                message_type,
                field,
            } => write!(f, "{message_type}: missing required field {field}"),
            Self::ConstMismatch {
                field,
                expected,
                actual,
            } => write!(f, "{field}: expected constant {expected}, got {actual}"),
            Self::EnumMismatch {
                field,
                allowed,
                actual,
            } => write!(f, "{field}: value {actual} is not in {allowed:?}"),
            Self::UndeclaredField { field } => write!(f, "undeclared field {field}"),
            Self::ForbiddenFieldPresent { field } => {
                write!(f, "forbidden field {field} is present")
            }
            Self::SchemaViolation { path, keyword } => {
                write!(f, "{path}: schema constraint {keyword} failed")
            }
        }
    }
}

impl Error for Unified1217Error {}

fn missing(spec: &'static BranchSpec, field: &'static str) -> Unified1217Error {
    Unified1217Error::MissingRequiredField {
        message_type: spec.message_type,
        field,
    }
}

fn violation(path: &str, keyword: &'static str) -> Unified1217Error {
    Unified1217Error::SchemaViolation {
        path: path.to_owned(),
        keyword,
    }
}

fn child_path(parent: &str, child: &str) -> String {
    if parent.is_empty() {
        child.to_owned()
    } else {
        format!("{parent}.{child}")
    }
}

fn trigger_matches(trigger: specs::Trigger, value: Option<&Value>) -> bool {
    match (trigger, value) {
        (specs::Trigger::Const(expected), Some(v)) => v.as_str() == Some(expected),
        (specs::Trigger::Enum(allowed), Some(v)) => {
            v.as_str().is_some_and(|actual| allowed.contains(&actual))
        }
        (specs::Trigger::IsNull, Some(v)) => v.is_null(),
        (specs::Trigger::IsString, Some(v)) => v.is_string(),
        _ => false,
    }
}

fn json_literal(text: &str) -> Value {
    serde_json::from_str(text)
        .unwrap_or_else(|e| panic!("invalid JSON literal in generated schema table: {e}"))
}

fn type_matches(types: &[&str], value: &Value) -> bool {
    types.is_empty()
        || types.iter().any(|kind| match *kind {
            "null" => value.is_null(),
            "object" => value.is_object(),
            "array" => value.is_array(),
            "string" => value.is_string(),
            "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
            "number" => value.is_number(),
            "boolean" => value.is_boolean(),
            _ => false,
        })
}

fn pattern_matches(pattern: PatternSpec, value: &str) -> bool {
    match pattern {
        PatternSpec::Sha256HexLower => {
            value.len() == 64
                && value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }
        PatternSpec::CanonicalUnsignedDecimal => {
            value == "0"
                || (!value.is_empty()
                    && value.as_bytes()[0].is_ascii_digit()
                    && value.as_bytes()[0] != b'0'
                    && value.bytes().all(|b| b.is_ascii_digit()))
        }
    }
}

// RFC 3339 date-time shape plus calendar/range validation. Accepts Z/z and
// numeric offsets; seconds are 00..60 (leap-second representation).
fn valid_date_time(s: &str) -> bool {
    crate::validate::is_rfc3339_datetime_compat(s)
}

#[derive(Default)]
struct NodeValidation {
    evaluated_properties: HashSet<String>,
}

impl NodeValidation {
    fn merge(&mut self, other: Self) {
        self.evaluated_properties.extend(other.evaluated_properties);
    }
}

fn validate_node(
    schema: &SchemaNode,
    value: &Value,
    path: &str,
) -> Result<NodeValidation, Unified1217Error> {
    if !type_matches(schema.types, value) {
        return Err(violation(path, "type"));
    }

    if let Some(expected) = schema.const_json {
        if *value != json_literal(expected) {
            return Err(violation(path, "const"));
        }
    }

    if !schema.enum_json.is_empty()
        && !schema
            .enum_json
            .iter()
            .any(|item| *value == json_literal(item))
    {
        return Err(violation(path, "enum"));
    }

    if let Some(s) = value.as_str() {
        if schema.min_length.is_some_and(|n| s.chars().count() < n) {
            return Err(violation(path, "minLength"));
        }
        if schema.max_length.is_some_and(|n| s.chars().count() > n) {
            return Err(violation(path, "maxLength"));
        }
        if let Some(pattern) = schema.pattern {
            if !pattern_matches(pattern, s) {
                return Err(violation(path, "pattern"));
            }
        }
        if schema.format == Some("date-time") && !valid_date_time(s) {
            return Err(violation(path, "format"));
        }
    }

    if let Some(n) = value.as_i64() {
        if schema.minimum.is_some_and(|min| n < min) {
            return Err(violation(path, "minimum"));
        }
        if schema.maximum.is_some_and(|max| n > max) {
            return Err(violation(path, "maximum"));
        }
    } else if value.is_number() && (schema.minimum.is_some() || schema.maximum.is_some()) {
        return Err(violation(path, "integer"));
    }

    if let Some(array) = value.as_array() {
        if schema.min_items.is_some_and(|n| array.len() < n) {
            return Err(violation(path, "minItems"));
        }
        if schema.max_items.is_some_and(|n| array.len() > n) {
            return Err(violation(path, "maxItems"));
        }
        if schema.unique_items {
            let mut seen: HashSet<Vec<u8>> = HashSet::with_capacity(array.len());
            for item in array {
                let key = crate::jcs::to_canonical_vec(item)
                    .unwrap_or_else(|_| serde_json::to_vec(item).unwrap_or_default());
                if !seen.insert(key) {
                    return Err(violation(path, "uniqueItems"));
                }
            }
        }
        if let Some(items) = schema.items {
            for (i, item) in array.iter().enumerate() {
                validate_node(items, item, &child_path(path, &i.to_string()))?;
            }
        }
    }

    let mut result = NodeValidation::default();

    if let Some(object) = value.as_object() {
        for required in schema.required {
            if !object.contains_key(*required) {
                return Err(violation(&child_path(path, required), "required"));
            }
        }

        // `properties` evaluates only keys actually present on this instance.
        for property in schema.properties {
            if let Some(child) = object.get(property.name) {
                validate_node(property.schema, child, &child_path(path, property.name))?;
                result.evaluated_properties.insert(property.name.to_owned());
            }
        }

        // `additionalProperties` remains local to this schema node. Names
        // evaluated by allOf/oneOf/if_then do not exempt a key here.
        for (key, child) in object {
            if schema.properties.iter().any(|p| p.name == key) {
                continue;
            }

            match schema.additional_properties {
                AdditionalProperties::Unspecified => {}
                AdditionalProperties::Bool(false) => {
                    return Err(violation(&child_path(path, key), "additionalProperties"));
                }
                AdditionalProperties::Bool(true) => {
                    result.evaluated_properties.insert(key.clone());
                }
                AdditionalProperties::Schema(child_schema) => {
                    validate_node(child_schema, child, &child_path(path, key))?;
                    result.evaluated_properties.insert(key.clone());
                }
            }
        }
    }

    // Successful allOf children all contribute their evaluated-property sets.
    for child in schema.all_of {
        let child_result = validate_node(child, value, path)?;
        result.merge(child_result);
    }

    // Only the unique successful oneOf branch contributes annotations.
    if !schema.one_of.is_empty() {
        let mut successful_result = None;
        let mut successful_count = 0usize;

        for child in schema.one_of {
            if let Ok(child_result) = validate_node(child, value, path) {
                successful_count += 1;
                if successful_count == 1 {
                    successful_result = Some(child_result);
                }
            }
        }

        if successful_count != 1 {
            return Err(violation(path, "oneOf"));
        }

        if let Some(child_result) = successful_result {
            result.merge(child_result);
        }
    }

    // `not` is an assertion only; its successful or failed evaluation never
    // contributes evaluated properties to the enclosing schema.
    if let Some(not_schema) = schema.not_schema {
        if validate_node(not_schema, value, path).is_ok() {
            return Err(violation(path, "not"));
        }
    }

    // The generated schema has if/then but no else. The `if` result itself
    // contributes no annotations; only a successfully evaluated then-schema
    // contributes its evaluated-property set.
    if let Some(if_then) = schema.if_then {
        if validate_node(if_then.if_schema, value, path).is_ok() {
            let then_result = validate_node(if_then.then_schema, value, path)
                .map_err(|_| violation(path, "if/then"))?;
            result.merge(then_result);
        }
    }

    // Apply unevaluatedProperties only after local properties,
    // additionalProperties, and successful applicators have contributed.
    if let Some(object) = value.as_object() {
        for (key, child) in object {
            if result.evaluated_properties.contains(key) {
                continue;
            }

            match schema.unevaluated_properties {
                AdditionalProperties::Unspecified => {}
                AdditionalProperties::Bool(false) => {
                    return Err(violation(&child_path(path, key), "unevaluatedProperties"));
                }
                AdditionalProperties::Bool(true) => {
                    result.evaluated_properties.insert(key.clone());
                }
                AdditionalProperties::Schema(child_schema) => {
                    validate_node(child_schema, child, &child_path(path, key))?;
                    result.evaluated_properties.insert(key.clone());
                }
            }
        }
    }

    Ok(result)
}

pub fn validate_unified_1_2_17_envelope(
    value: &Value,
) -> Result<&'static BranchSpec, Unified1217Error> {
    validate_unified_1_2_17_envelope_report(value).map(|report| report.spec)
}

pub fn validate_unified_1_2_17_envelope_report(
    value: &Value,
) -> Result<Unified1217ValidationReport, Unified1217Error> {
    let object = value.as_object().ok_or(Unified1217Error::RootNotObject)?;
    let discriminator = object
        .get("message_type")
        .ok_or(Unified1217Error::MissingDiscriminator)?
        .as_str()
        .ok_or(Unified1217Error::DiscriminatorNotString)?;

    let spec = specs::BRANCHES
        .iter()
        .find(|branch| branch.message_type == discriminator)
        .ok_or_else(|| Unified1217Error::UnknownDiscriminator(discriminator.to_owned()))?;

    // Preserve established error precedence exactly.
    for field in spec.envelope_required.iter().chain(spec.branch_required) {
        if !object.contains_key(*field) {
            return Err(missing(spec, field));
        }
    }

    for (field, expected) in spec.envelope_consts {
        if object.get(*field).and_then(Value::as_str) != Some(*expected) {
            let actual = object
                .get(*field)
                .map(Value::to_string)
                .unwrap_or_else(|| "<missing>".to_owned());

            return Err(Unified1217Error::ConstMismatch {
                field,
                expected,
                actual,
            });
        }
    }

    for (field, allowed) in spec.enums {
        let actual = object.get(*field).and_then(Value::as_str).unwrap_or("");
        if !allowed.contains(&actual) {
            return Err(Unified1217Error::EnumMismatch {
                field,
                allowed,
                actual: actual.to_owned(),
            });
        }
    }

    for field in object.keys() {
        if !spec.declared.contains(&field.as_str()) {
            return Err(Unified1217Error::UndeclaredField {
                field: field.clone(),
            });
        }
    }

    for condition in spec.conditions {
        if !trigger_matches(condition.trigger, object.get(condition.field)) {
            continue;
        }

        for field in condition.then_required {
            if !object.contains_key(*field) {
                return Err(missing(spec, field));
            }
        }

        for field in condition.then_forbidden {
            if object.contains_key(*field) {
                return Err(Unified1217Error::ForbiddenFieldPresent { field });
            }
        }

        for (field, expected) in condition.then_consts {
            if object.get(*field).and_then(Value::as_str) != Some(*expected) {
                let actual = object
                    .get(*field)
                    .map(Value::to_string)
                    .unwrap_or_else(|| "<missing>".to_owned());

                return Err(Unified1217Error::ConstMismatch {
                    field,
                    expected,
                    actual,
                });
            }
        }
    }

    // Recursive constraints deliberately run only after the legacy checks.
    validate_node(spec.schema, value, "")?;

    Ok(Unified1217ValidationReport {
        spec,
        conditionals_total: spec.conditions.len(),
        conditionals_evaluated: spec.conditions.len(),
    })
}
