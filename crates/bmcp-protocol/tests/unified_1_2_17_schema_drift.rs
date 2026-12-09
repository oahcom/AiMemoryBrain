use bmcp_protocol::unified_1_2_17::specs;

const SOURCE_SCHEMA: &str =
    include_str!("../../../08-bmcp-protocol/schemas/bmcp.coc-jf10-unified-1.2.17.schema.json");

#[test]
fn embedded_schema_matches_source_schema() {
    let embedded: serde_json::Value =
        serde_json::from_str(specs::SCHEMA_JSON).expect("embedded schema must be valid JSON");
    let source: serde_json::Value =
        serde_json::from_str(SOURCE_SCHEMA).expect("source schema must be valid JSON");

    assert_eq!(
        embedded, source,
        "generated SCHEMA_JSON is stale; rerun tools/gen_branch_specs.py"
    );
}

#[test]
fn message_type_constant_matches_generated_branch_table() {
    let generated: Vec<&str> = specs::BRANCHES
        .iter()
        .map(|branch| branch.message_type)
        .collect();

    assert_eq!(
        generated.as_slice(),
        bmcp_protocol::UNIFIED_1_2_17_MESSAGE_TYPES,
        "UNIFIED_1_2_17_MESSAGE_TYPES must match the generated branch table"
    );
}
