#!/usr/bin/env python3
"""Generate the BMCP unified 1.2.17 Rust schema tables.

Source of truth:
  08-bmcp-protocol/schemas/bmcp.coc-jf10-unified-1.2.17.schema.json

Regenerate:
  python -X utf8 crates/bmcp-protocol/tools/gen_branch_specs.py

Do not edit the generated Rust file by hand.
"""
import argparse
import hashlib
import json
import os
import tempfile
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CRATE = os.path.dirname(HERE)
REPO = os.path.dirname(os.path.dirname(CRATE))
SCHEMA = os.path.join(
    REPO, "08-bmcp-protocol", "schemas",
    "bmcp.coc-jf10-unified-1.2.17.schema.json",
)
OUT = os.path.join(CRATE, "src", "unified_1_2_17_specs.rs")

SCHEMA_KEYS = {
    "type", "const", "enum", "required", "properties",
    "additionalProperties", "unevaluatedProperties",
    "items", "allOf", "oneOf", "not", "if", "then",
    "minLength", "maxLength", "pattern", "format",
    "minimum", "maximum", "minItems", "maxItems",
    "uniqueItems",
}

METADATA_KEYS = {
    "$schema", "$id", "$defs", "$ref", "title",
    "description", "$comment",
}

PATTERNS = {
    "^[0-9a-f]{64}$": "Sha256HexLower",
    "^(0|[1-9][0-9]*)$": "CanonicalUnsignedDecimal",
}

NODES = []
NODE_NAMES = {}
DEF_NAMES = {}
BRANCH_ROOTS = []


def rust_str(value):
    """Encode a Python string as a valid Rust string literal."""
    result = ['"']
    for char in value:
        code = ord(char)
        if char == "\\":
            result.append("\\\\")
        elif char == '"':
            result.append('\\"')
        elif char == "\n":
            result.append("\\n")
        elif char == "\r":
            result.append("\\r")
        elif char == "\t":
            result.append("\\t")
        elif code < 32 or code == 127:
            result.append("\\u{%x}" % code)
        else:
            result.append(char)
    result.append('"')
    return "".join(result)


def rust_list(items, indent):
    pad = " " * indent
    if not items:
        return "&[]"
    body = "".join("%s    %s,\n" % (pad, item) for item in items)
    return "&[\n%s%s]" % (body, pad)


def compact_json(value):
    return json.dumps(
        value, ensure_ascii=False, separators=(",", ":")
    )


def fail(message):
    raise SystemExit("gen_branch_specs.py: " + message)


def collect_conditions(node, out, path=""):
    """Preserve the original top-level branch conditional extraction."""
    if "if" in node and "then" in node:
        out.append((path, node))
    for index, child in enumerate(node.get("allOf") or []):
        child_path = (
            "%s%d" % ("allOf/" if not path else path + "/allOf/", index)
        )
        collect_conditions(child, out, child_path)


def parse_condition(path, node):
    src = node["if"]
    props = src["properties"]
    if len(props) != 1:
        fail("unexpected if.properties: " + compact_json(src))

    field = next(iter(props))
    rule = props[field]

    if "const" in rule:
        trigger = ("Const", rust_str(rule["const"]))
    elif "enum" in rule:
        trigger = ("Enum", [str(v) for v in rule["enum"]])
    elif rule.get("type") == "null":
        trigger = ("IsNull", None)
    elif rule.get("type") == "string":
        trigger = ("IsString", None)
    else:
        fail("unsupported conditional trigger: " + compact_json(rule))

    then = node["then"]
    required = then.get("required") or []
    forbidden = ((then.get("not") or {}).get("required")) or []
    consts = [
        (key, value["const"])
        for key, value in (then.get("properties") or {}).items()
        if "const" in value
    ]

    return {
        "path": path,
        "field": field,
        "trigger": trigger,
        "required": required,
        "forbidden": forbidden,
        "consts": consts,
    }


def ref_name(ref):
    prefix = "#/$defs/"
    if not isinstance(ref, str) or not ref.startswith(prefix):
        fail("unsupported non-local $ref: %r" % ref)

    name = ref[len(prefix):]
    if not name or "/" in name or name not in DEF_NAMES:
        fail("unresolved $ref: %s" % ref)
    return DEF_NAMES[name]


def validate_node(node, path):
    if not isinstance(node, dict):
        fail("%s: schema node must be an object" % path)

    unknown = set(node) - SCHEMA_KEYS - METADATA_KEYS
    if unknown:
        fail("%s: unsupported schema keywords: %s" % (
            path, sorted(unknown)
        ))

    if "$ref" in node:
        non_metadata_siblings = set(node.keys()) - {"$ref"} - METADATA_KEYS
        if non_metadata_siblings:
            fail(
                "%s: unsupported $ref siblings: %s"
                % (path, ", ".join(sorted(non_metadata_siblings)))
            )
        ref_name(node["$ref"])
        return

    if "pattern" in node and node["pattern"] not in PATTERNS:
        fail("%s: unsupported pattern %r" % (path, node["pattern"]))

    if "format" in node and node["format"] != "date-time":
        fail("%s: unsupported format %r" % (path, node["format"]))

    for key in ("minimum", "maximum"):
        if key in node and (
            isinstance(node[key], bool) or not isinstance(node[key], int)
        ):
            fail("%s: %s must be an integer" % (path, key))

    for key in ("minLength", "maxLength", "minItems", "maxItems"):
        if key in node and (
            isinstance(node[key], bool)
            or not isinstance(node[key], int)
            or node[key] < 0
        ):
            fail("%s: invalid %s" % (path, key))

    for key in ("additionalProperties", "unevaluatedProperties"):
        if key in node and not isinstance(node[key], (bool, dict)):
            fail("%s: invalid %s" % (path, key))

    if "uniqueItems" in node and not isinstance(node["uniqueItems"], bool):
        fail("%s: uniqueItems must be boolean" % path)

    if "type" in node:
        types = node["type"]
        if isinstance(types, str):
            types = [types]
        if not isinstance(types, list) or not all(
            isinstance(item, str) for item in types
        ):
            fail("%s: invalid type declaration" % path)

    if "required" in node and not all(
        isinstance(item, str) for item in node["required"]
    ):
        fail("%s: invalid required list" % path)

    if "properties" in node:
        if not isinstance(node["properties"], dict):
            fail("%s: properties must be an object" % path)
        for key, child in node["properties"].items():
            validate_node(child, path + ".properties." + key)

    for key in ("items", "additionalProperties", "unevaluatedProperties"):
        child = node.get(key)
        if isinstance(child, dict):
            validate_node(child, path + "." + key)

    for key in ("allOf", "oneOf"):
        for index, child in enumerate(node.get(key) or []):
            validate_node(child, "%s.%s[%d]" % (path, key, index))

    for key in ("not", "if", "then"):
        if key in node:
            validate_node(node[key], path + "." + key)


def allocate_nodes(schema):
    """Allocate deterministic static names for definitions and inline nodes."""
    for name in schema["$defs"]:
        symbol = "DEF_" + re.sub(
            r"[^A-Za-z0-9_]", "_", name
        ).upper()
        if symbol in DEF_NAMES.values():
            fail("duplicate definition symbol: " + symbol)
        DEF_NAMES[name] = symbol

    def visit(node, suggested):
        if not isinstance(node, dict):
            fail("invalid node at " + suggested)

        if "$ref" in node:
            validate_node(node, suggested)
            return

        identity = id(node)
        if identity in NODE_NAMES:
            return

        name = DEF_NAMES.get(suggested)
        if name is None:
            name = "NODE_%04d" % len(NODES)

        NODE_NAMES[identity] = name
        NODES.append((name, node, suggested))

        validate_node(node, suggested)

        for key, child in (node.get("properties") or {}).items():
            visit(child, suggested + "_" + key)

        for key in ("items", "additionalProperties",
                    "unevaluatedProperties", "not", "if", "then"):
            child = node.get(key)
            if isinstance(child, dict):
                visit(child, suggested + "_" + key)

        for key in ("allOf", "oneOf"):
            for index, child in enumerate(node.get(key) or []):
                visit(child, "%s_%s_%d" % (suggested, key, index))

    for name, definition in schema["$defs"].items():
        visit(definition, name)

    for index, branch in enumerate(schema["oneOf"]):
        synthetic = {
            "allOf": branch["allOf"],
        }
        if "unevaluatedProperties" in branch:
            synthetic["unevaluatedProperties"] = (
                branch["unevaluatedProperties"]
            )
        visit(synthetic, "BRANCH_%02d" % index)
        BRANCH_ROOTS.append(synthetic)


def node_expr(node):
    if "$ref" in node:
        return "&" + ref_name(node["$ref"])

    name = NODE_NAMES.get(id(node))
    if name is None:
        fail("unregistered inline schema node")
    return "&" + name


def optional_int(node, key):
    if key not in node:
        return "None"
    return "Some(%d)" % node[key]


def bool_schema(node, key):
    if key not in node:
        return "AdditionalProperties::Unspecified"

    value = node[key]
    if isinstance(value, bool):
        return "AdditionalProperties::Bool(%s)" % str(value).lower()

    return "AdditionalProperties::Schema(%s)" % node_expr(value)


def emit_schema_node(name, node):
    lines = []
    lines.append("pub static %s: SchemaNode = SchemaNode {\n" % name)

    types = node.get("type", [])
    if isinstance(types, str):
        types = [types]
    lines.append(
        "    types: %s,\n" %
        rust_list([rust_str(v) for v in types], 4)
    )

    if "const" in node:
        lines.append(
            "    const_json: Some(%s),\n" %
            rust_str(compact_json(node["const"]))
        )
    else:
        lines.append("    const_json: None,\n")

    enum_values = node.get("enum") or []
    lines.append(
        "    enum_json: %s,\n" %
        rust_list(
            [rust_str(compact_json(v)) for v in enum_values], 4
        )
    )

    lines.append(
        "    required: %s,\n" %
        rust_list(
            [rust_str(v) for v in node.get("required", [])], 4
        )
    )

    properties = []
    for key, child in (node.get("properties") or {}).items():
        properties.append(
            "PropertySpec { name: %s, schema: %s }" %
            (rust_str(key), node_expr(child))
        )
    lines.append(
        "    properties: %s,\n" % rust_list(properties, 4)
    )

    lines.append(
        "    additional_properties: %s,\n" %
        bool_schema(node, "additionalProperties")
    )
    lines.append(
        "    unevaluated_properties: %s,\n" %
        bool_schema(node, "unevaluatedProperties")
    )

    if "items" in node:
        lines.append("    items: Some(%s),\n" % node_expr(node["items"]))
    else:
        lines.append("    items: None,\n")

    for key, field in (("allOf", "all_of"), ("oneOf", "one_of")):
        children = [node_expr(child) for child in node.get(key, [])]
        lines.append(
            "    %s: %s,\n" % (field, rust_list(children, 4))
        )

    if "not" in node:
        lines.append("    not_schema: Some(%s),\n" % node_expr(node["not"]))
    else:
        lines.append("    not_schema: None,\n")

    if "if" in node and "then" in node:
        lines.append(
            "    if_then: Some(IfThenSpec { if_schema: %s, then_schema: %s }),\n"
            % (node_expr(node["if"]), node_expr(node["then"]))
        )
    else:
        lines.append("    if_then: None,\n")

    for key, field in (
        ("minLength", "min_length"),
        ("maxLength", "max_length"),
        ("minimum", "minimum"),
        ("maximum", "maximum"),
        ("minItems", "min_items"),
        ("maxItems", "max_items"),
    ):
        lines.append(
            "    %s: %s,\n" % (field, optional_int(node, key))
        )

    if "pattern" in node:
        lines.append(
            "    pattern: Some(PatternSpec::%s),\n" %
            PATTERNS[node["pattern"]]
        )
    else:
        lines.append("    pattern: None,\n")

    if "format" in node:
        lines.append(
            "    format: Some(%s),\n" % rust_str(node["format"])
        )
    else:
        lines.append("    format: None,\n")

    lines.append(
        "    unique_items: %s,\n" %
        str(node.get("uniqueItems", False)).lower()
    )
    lines.append("};\n\n")
    return "".join(lines)


def emit_condition(spec):
    kind, arg = spec["trigger"]

    if arg is None:
        trigger = "Trigger::%s" % kind
    elif kind == "Const":
        trigger = "Trigger::Const(%s)" % arg
    else:
        trigger = "Trigger::Enum(%s)" % rust_list(
            [rust_str(v) for v in arg], 0
        )

    lines = ["            ConditionSpec {\n"]
    lines.append("                path: %s,\n" % rust_str(spec["path"]))
    lines.append("                field: %s,\n" % rust_str(spec["field"]))
    lines.append("                trigger: %s,\n" % trigger)

    for key, field in (
        ("required", "then_required"),
        ("forbidden", "then_forbidden"),
    ):
        lines.append(
            "                %s: %s,\n" %
            (
                field,
                rust_list(
                    [rust_str(v) for v in spec[key]], 16
                ),
            )
        )

    if spec["consts"]:
        lines.append("                then_consts: &[\n")
        for field, value in spec["consts"]:
            lines.append(
                "                    (%s, %s),\n" %
                (rust_str(field), rust_str(value))
            )
        lines.append("                ],\n")
    else:
        lines.append("                then_consts: &[],\n")

    lines.append("            },\n")
    return "".join(lines)


def extract_branch(branch, defs, seen_envelope):
    ref = branch["allOf"][0]["$ref"]
    envelope_name = ref_name(ref)
    envelope = defs[ref[len("#/$defs/"):]]

    envelope_required = list(envelope["required"])
    if seen_envelope is not None and envelope_required != seen_envelope:
        fail("envelope required varies across branches")

    inline = [
        part for part in branch["allOf"][1:]
        if "required" in part or "properties" in part
    ]

    branch_required = []
    declared = list(envelope["properties"].keys())
    envelope_consts = [
        (field, rule["const"])
        for field, rule in envelope["properties"].items()
        if "const" in rule
    ]
    enums = []

    for part in inline:
        for field in part.get("required") or []:
            if field not in branch_required:
                branch_required.append(field)

        for field, rule in (part.get("properties") or {}).items():
            if field not in declared:
                declared.append(field)
            if field == "message_type":
                continue
            if "enum" in rule:
                enums.append((field, list(rule["enum"])))
            elif "const" in rule:
                enums.append((field, [rule["const"]]))

    conditions = []
    collect_conditions(branch, conditions)
    condition_specs = [
        parse_condition(path, node) for path, node in conditions
    ]

    message_type = branch["allOf"][1]["properties"]["message_type"]["const"]

    return {
        "message_type": message_type,
        "envelope_required": envelope_required,
        "branch_required": branch_required,
        "declared": declared,
        "envelope_consts": envelope_consts,
        "enums": enums,
        "conditions": condition_specs,
        "schema": envelope_name,
    }, envelope_required


def emit_branch(spec):
    lines = ["    BranchSpec {\n"]
    lines.append(
        "        message_type: %s,\n" % rust_str(spec["message_type"])
    )

    for key in ("envelope_required", "branch_required", "declared"):
        lines.append(
            "        %s: %s,\n" %
            (
                key,
                rust_list(
                    [rust_str(v) for v in spec[key]], 8
                ),
            )
        )

    if spec["envelope_consts"]:
        lines.append("        envelope_consts: &[\n")
        for field, value in spec["envelope_consts"]:
            lines.append(
                "            (%s, %s),\n" % (rust_str(field), rust_str(value))
            )
        lines.append("        ],\n")
    else:
        lines.append("        envelope_consts: &[],\n")

    if spec["enums"]:
        lines.append("        enums: &[\n")
        for field, values in spec["enums"]:
            lines.append(
                "            (%s, %s),\n" %
                (
                    rust_str(field),
                    rust_list(
                        [rust_str(v) for v in values], 12
                    ),
                )
            )
        lines.append("        ],\n")
    else:
        lines.append("        enums: &[],\n")

    if spec["conditions"]:
        lines.append("        conditions: &[\n")
        for condition in spec["conditions"]:
            lines.append(emit_condition(condition))
        lines.append("        ],\n")
    else:
        lines.append("        conditions: &[],\n")

    lines.append("        schema: %s,\n" % node_expr(spec["_root"]))
    lines.append("    },\n")
    return "".join(lines)


def emit_file(schema, source_sha256):
    lines = []
    lines.append(
        "// @generated by crates/bmcp-protocol/tools/gen_branch_specs.py "
        "-- do not edit.\n"
    )
    lines.append(
        "//! Generated static schema and branch tables for BMCP 1.2.17.\n"
    )
    lines.append(
        "//! All local $ref targets are resolved to shared static references.\n\n"
    )
    lines.append("#![allow(clippy::all)]\n\n")

    lines.append("#[derive(Clone, Copy, Debug, Eq, PartialEq)]\n")
    lines.append("pub enum Trigger {\n")
    lines.append("    Const(&'static str),\n")
    lines.append("    Enum(&'static [&'static str]),\n")
    lines.append("    IsNull,\n")
    lines.append("    IsString,\n")
    lines.append("}\n\n")

    lines.append("#[derive(Clone, Copy, Debug, Eq, PartialEq)]\n")
    lines.append("pub enum PatternSpec {\n")
    lines.append("    Sha256HexLower,\n")
    lines.append("    CanonicalUnsignedDecimal,\n")
    lines.append("}\n\n")

    lines.append("#[derive(Clone, Copy, Debug, Eq, PartialEq)]\n")
    lines.append("pub enum AdditionalProperties {\n")
    lines.append("    Unspecified,\n")
    lines.append("    Bool(bool),\n")
    lines.append("    Schema(&'static SchemaNode),\n")
    lines.append("}\n\n")

    lines.append("#[derive(Clone, Copy, Debug, Eq, PartialEq)]\n")
    lines.append("pub struct PropertySpec {\n")
    lines.append("    pub name: &'static str,\n")
    lines.append("    pub schema: &'static SchemaNode,\n")
    lines.append("}\n\n")

    lines.append("#[derive(Clone, Copy, Debug, Eq, PartialEq)]\n")
    lines.append("pub struct IfThenSpec {\n")
    lines.append("    pub if_schema: &'static SchemaNode,\n")
    lines.append("    pub then_schema: &'static SchemaNode,\n")
    lines.append("}\n\n")

    lines.append("#[derive(Clone, Copy, Debug, Eq, PartialEq)]\n")
    lines.append("pub struct SchemaNode {\n")
    lines.append("    pub types: &'static [&'static str],\n")
    lines.append("    pub const_json: Option<&'static str>,\n")
    lines.append("    pub enum_json: &'static [&'static str],\n")
    lines.append("    pub required: &'static [&'static str],\n")
    lines.append("    pub properties: &'static [PropertySpec],\n")
    lines.append("    pub additional_properties: AdditionalProperties,\n")
    lines.append("    pub unevaluated_properties: AdditionalProperties,\n")
    lines.append("    pub items: Option<&'static SchemaNode>,\n")
    lines.append("    pub all_of: &'static [&'static SchemaNode],\n")
    lines.append("    pub one_of: &'static [&'static SchemaNode],\n")
    lines.append("    pub not_schema: Option<&'static SchemaNode>,\n")
    lines.append("    pub if_then: Option<IfThenSpec>,\n")
    lines.append("    pub min_length: Option<usize>,\n")
    lines.append("    pub max_length: Option<usize>,\n")
    lines.append("    pub pattern: Option<PatternSpec>,\n")
    lines.append("    pub format: Option<&'static str>,\n")
    lines.append("    pub minimum: Option<i64>,\n")
    lines.append("    pub maximum: Option<i64>,\n")
    lines.append("    pub min_items: Option<usize>,\n")
    lines.append("    pub max_items: Option<usize>,\n")
    lines.append("    pub unique_items: bool,\n")
    lines.append("}\n\n")

    lines.append("#[derive(Clone, Copy, Debug, Eq, PartialEq)]\n")
    lines.append("pub struct ConditionSpec {\n")
    lines.append("    pub path: &'static str,\n")
    lines.append("    pub field: &'static str,\n")
    lines.append("    pub trigger: Trigger,\n")
    lines.append("    pub then_required: &'static [&'static str],\n")
    lines.append("    pub then_forbidden: &'static [&'static str],\n")
    lines.append("    pub then_consts: &'static [(&'static str, &'static str)],\n")
    lines.append("}\n\n")

    lines.append("#[derive(Clone, Copy, Debug, Eq, PartialEq)]\n")
    lines.append("pub struct BranchSpec {\n")
    lines.append("    pub message_type: &'static str,\n")
    lines.append("    pub envelope_required: &'static [&'static str],\n")
    lines.append("    pub branch_required: &'static [&'static str],\n")
    lines.append("    pub declared: &'static [&'static str],\n")
    lines.append("    pub envelope_consts: &'static [(&'static str, &'static str)],\n")
    lines.append("    pub enums: &'static [(&'static str, &'static [&'static str])],\n")
    lines.append("    pub conditions: &'static [ConditionSpec],\n")
    lines.append("    pub schema: &'static SchemaNode,\n")
    lines.append("}\n\n")

    for name, node, _path in NODES:
        lines.append(emit_schema_node(name, node))

    branch_specs = []
    seen_envelope = None

    for index, branch in enumerate(schema["oneOf"]):
        spec, seen_envelope = extract_branch(
            branch, schema["$defs"], seen_envelope
        )
        spec["_root"] = BRANCH_ROOTS[index]
        branch_specs.append(spec)

    schema_json = json.dumps(
        schema,
        ensure_ascii=True,
        separators=(",", ":"),
    )
    if '"###' in schema_json:
        fail('schema JSON contains the raw-string terminator for r###"..."###')

    lines.append(
        'pub const SCHEMA_JSON: &str = r###"%s"###;\n\n' % schema_json
    )
    lines.append(
        'pub const SOURCE_SCHEMA_SHA256: &str = %s;\n\n'
        % rust_str(source_sha256)
    )

    lines.append("pub static BRANCHES: &[BranchSpec] = &[\n")
    for spec in branch_specs:
        lines.append(emit_branch(spec))
    lines.append("];\n")

    return "".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="Generate or verify BMCP 1.2.17 Rust schema tables."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Fail non-zero if unified_1_2_17_specs.rs differs from generated output.",
    )
    args = parser.parse_args()

    with open(SCHEMA, "rb") as handle:
        raw_schema_bytes = handle.read()
    source_sha256 = hashlib.sha256(raw_schema_bytes).hexdigest()
    schema = json.loads(raw_schema_bytes.decode("utf-8"))

    if not isinstance(schema.get("$defs"), dict):
        fail("schema has no $defs object")

    if not isinstance(schema.get("oneOf"), list):
        fail("schema has no top-level oneOf array")

    allocate_nodes(schema)

    generated = emit_file(schema, source_sha256)

    output_dir = os.path.dirname(OUT)
    os.makedirs(output_dir, exist_ok=True)

    temp_path = None

    try:
        fd, temp_path = tempfile.mkstemp(
            prefix=".unified_1_2_17_specs.",
            suffix=".rs",
            dir=output_dir,
        )

        # Write and durably flush the complete generated source before
        # allowing rustfmt to inspect or modify it.
        with os.fdopen(
            fd,
            "w",
            encoding="utf-8",
            newline="\n",
        ) as handle:
            handle.write(generated)
            handle.flush()
            os.fsync(handle.fileno())

        # Preserve ordinary generated-source permissions.
        os.chmod(temp_path, 0o644)

        # rustfmt operates exclusively on the temporary file.
        # A missing rustfmt executable or formatting failure must leave
        # the existing OUT completely untouched.
        subprocess.run(
            ["rustfmt", "--edition", "2021", temp_path],
            check=True,
        )

        if args.check:
            with open(temp_path, "r", encoding="utf-8") as handle:
                expected = handle.read()
            try:
                with open(OUT, "r", encoding="utf-8") as handle:
                    actual = handle.read()
            except FileNotFoundError:
                fail("missing generated file: %s" % OUT)
            if actual != expected:
                fail(
                    "%s is out of date with %s; rerun gen_branch_specs.py"
                    % (OUT, SCHEMA)
                )
            print(
                "OK: %s matches %s (sha256=%s, %d branches, %d static nodes)"
                % (OUT, SCHEMA, source_sha256, len(schema["oneOf"]), len(NODES))
            )
            return 0

        # Publish only after successful formatting.
        os.replace(temp_path, OUT)
        temp_path = None

    finally:
        # Also clean up after write, fsync, chmod, rustfmt, or replace errors.
        if temp_path is not None:
            try:
                os.unlink(temp_path)
            except FileNotFoundError:
                pass

    print(
        "wrote %s (%d bytes, %d branches, %d static nodes, %d definitions)"
        % (
            OUT,
            os.path.getsize(OUT),
            len(schema["oneOf"]),
            len(NODES),
            len(DEF_NAMES),
        )
    )


if __name__ == "__main__":
    sys.exit(main())
