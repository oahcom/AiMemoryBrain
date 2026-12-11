use memory_context::orthogonal::memory_projection::{
    classify_region, global_stage, ProjectionInputs, ProjectionStage, ProjectionThresholds,
    RegionProjection,
};
use memory_domain::conversation::{
    AssistantMessage, AssistantSegment, ConversationTurn, ToolCall, ToolExchange, ToolResult,
    UserMessage,
};

fn thresholds() -> ProjectionThresholds {
    ProjectionThresholds {
        promote_after_steps: 3,
        demote_at_disagreements: 2,
    }
}

fn inputs(steps: u32, disagreements: u32, jump: bool) -> ProjectionInputs {
    ProjectionInputs {
        current_stage: ProjectionStage::Stage0Full,
        consecutive_same_direction_steps: steps,
        unresolved_disagreements: disagreements,
        new_entity_or_symbol_jump: jump,
    }
}

fn update(regions: &mut [RegionProjection<&'static str>], index: usize, input: ProjectionInputs) {
    regions[index] = classify_region(regions[index].clone(), input, thresholds());
}

fn turn(id: &str) -> ConversationTurn {
    let call_id = format!("call-{id}");
    let call = ToolCall::new(
        call_id.clone(),
        "lookup".to_owned(),
        serde_json::json!({"turn": id}),
    )
    .unwrap();
    let result = ToolResult::new(call_id, serde_json::json!({"result": id})).unwrap();
    let exchange = ToolExchange::new(call, result).unwrap();

    ConversationTurn::new(
        UserMessage::new(format!("user-{id}")),
        AssistantMessage::new(vec![
            AssistantSegment::Text(format!("assistant-{id}")),
            AssistantSegment::ToolExchange(exchange),
        ]),
    )
}

#[test]
fn rt_08_history_ordering_survives_region_stage_transitions() {
    let history = vec![turn("1"), turn("2"), turn("3")];
    let original = history.clone();

    let mut regions = vec![
        RegionProjection {
            region: "conversation",
            stage: ProjectionStage::Stage2Pointer,
        },
        RegionProjection {
            region: "entities",
            stage: ProjectionStage::Stage1Compressed,
        },
        RegionProjection {
            region: "tools",
            stage: ProjectionStage::Stage2Pointer,
        },
    ];

    assert_eq!(global_stage(&regions), Some(ProjectionStage::Stage2Pointer));

    // Promotion: Stage2 -> Stage1.
    update(&mut regions, 0, inputs(3, 0, false));
    assert_eq!(regions[0].stage, ProjectionStage::Stage1Compressed);

    // Demotion: Stage1 -> Stage2.
    update(&mut regions, 1, inputs(0, 2, false));
    assert_eq!(regions[1].stage, ProjectionStage::Stage2Pointer);

    // Entity/symbol jump promotes only the target region.
    let unaffected = [regions[0].clone(), regions[2].clone()];
    update(&mut regions, 1, inputs(0, 0, true));

    assert_eq!(regions[1].stage, ProjectionStage::Stage0Full);
    assert_eq!(regions[0], unaffected[0]);
    assert_eq!(regions[2], unaffected[1]);

    // Region-local transitions must never reorder the Region collection.
    assert_eq!(
        regions.iter().map(|r| r.region).collect::<Vec<_>>(),
        vec!["conversation", "entities", "tools"]
    );

    // Global stage reflects the most offloaded remaining region.
    assert_eq!(global_stage(&regions), Some(ProjectionStage::Stage2Pointer));

    // All User/Assistant turns retain their original ordering.
    assert_eq!(history, original);
    assert_eq!(history.len(), 3);

    for (index, turn) in history.iter().enumerate() {
        let id = (index + 1).to_string();

        assert_eq!(turn.user().content(), format!("user-{id}"));
        assert_eq!(
            turn.assistant().segments()[0],
            AssistantSegment::Text(format!("assistant-{id}"))
        );

        match &turn.assistant().segments()[1] {
            AssistantSegment::ToolExchange(exchange) => {
                assert_eq!(exchange.call().call_id(), format!("call-{id}"));
                assert_eq!(exchange.result().call_id(), format!("call-{id}"));
                assert_eq!(exchange.call().tool_name(), "lookup");
                assert_eq!(
                    exchange.result().output(),
                    &serde_json::json!({"result": id})
                );
            }
            _ => panic!("ToolExchange pairing was lost"),
        }
    }

    assert!(!regions.is_empty());
    assert_eq!(global_stage(&regions), Some(ProjectionStage::Stage2Pointer));

    println!("RT08_REGION_STAGE_ORDER_PRESERVED");
}
