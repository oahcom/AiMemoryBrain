use memory_context::conversation::{rotate_high_cache_tail, RotationLimits, RotationOutcome};
use memory_domain::conversation::{
    AssistantMessage, AssistantSegment, ConversationTurn, ToolCall, ToolExchange, ToolResult,
    UserMessage,
};
use serde_json::json;

fn make_exchange(call_id: &str) -> ToolExchange {
    let call = ToolCall::new(
        call_id.to_string(),
        "test_tool".to_string(),
        json!({"argument": call_id}),
    )
    .expect("valid test fixture");

    let result = ToolResult::new(call_id.to_string(), json!({"result": call_id}))
        .expect("valid test fixture");

    ToolExchange::new(call, result).expect("valid test fixture")
}

fn make_turn_1() -> ConversationTurn {
    ConversationTurn::new(
        UserMessage::new("u1".to_string()),
        AssistantMessage::new(vec![AssistantSegment::Text("a1".to_string())]),
    )
}

fn make_turn_2() -> ConversationTurn {
    ConversationTurn::new(
        UserMessage::new("u2".to_string()),
        AssistantMessage::new(vec![
            AssistantSegment::Text("a2a".to_string()),
            AssistantSegment::ToolExchange(make_exchange("call-2a")),
            AssistantSegment::Text("a2b".to_string()),
            AssistantSegment::ToolExchange(make_exchange("call-2b")),
            AssistantSegment::Text("a2c".to_string()),
        ]),
    )
}

fn make_turn_3() -> ConversationTurn {
    ConversationTurn::new(
        UserMessage::new("u3".to_string()),
        AssistantMessage::new(vec![AssistantSegment::Text("a3".to_string())]),
    )
}

fn make_turns() -> Vec<ConversationTurn> {
    vec![make_turn_1(), make_turn_2(), make_turn_3()]
}

fn assert_turn_2_exchanges_are_intact(turn: &ConversationTurn) {
    assert_eq!(turn.user().content(), "u2");

    assert_eq!(
        turn.assistant().segments(),
        &vec![
            AssistantSegment::Text("a2a".to_string()),
            AssistantSegment::ToolExchange(make_exchange("call-2a")),
            AssistantSegment::Text("a2b".to_string()),
            AssistantSegment::ToolExchange(make_exchange("call-2b")),
            AssistantSegment::Text("a2c".to_string()),
        ],
        "turn 2 must retain all five original assistant segments in order"
    );

    let segments = turn.assistant().segments();

    match &segments[1] {
        AssistantSegment::ToolExchange(exchange) => {
            assert_eq!(exchange.call().call_id(), "call-2a");
            assert_eq!(exchange.result().call_id(), "call-2a");
            assert_eq!(exchange.call().call_id(), exchange.result().call_id());
        }
        other => panic!("expected first tool exchange, got {other:?}"),
    }

    match &segments[3] {
        AssistantSegment::ToolExchange(exchange) => {
            assert_eq!(exchange.call().call_id(), "call-2b");
            assert_eq!(exchange.result().call_id(), "call-2b");
            assert_eq!(exchange.call().call_id(), exchange.result().call_id());
        }
        other => panic!("expected second tool exchange, got {other:?}"),
    }
}

fn assert_all_turns_kept(outcome: &RotationOutcome, expected_turns: &[ConversationTurn]) {
    assert_eq!(
        outcome.kept,
        expected_turns.to_vec(),
        "all original turns must be retained in their original order"
    );

    assert_eq!(
        outcome.dropped,
        Vec::<ConversationTurn>::new(),
        "no turns must be dropped when the retention limit covers all turns"
    );

    assert_turn_2_exchanges_are_intact(&outcome.kept[1]);
}

#[test]
fn max_turns_one_drops_oldest_two_complete_turns_and_keeps_newest() {
    let turn_1 = make_turn_1();
    let turn_2 = make_turn_2();
    let turn_3 = make_turn_3();

    let turns = vec![turn_1.clone(), turn_2.clone(), turn_3.clone()];

    let outcome = rotate_high_cache_tail(turns, &RotationLimits { max_turns: 1 });

    assert_eq!(
        outcome.dropped,
        vec![turn_1.clone(), turn_2.clone()],
        "the dropped prefix must contain turn 1 followed by turn 2"
    );

    assert_eq!(
        outcome.kept,
        vec![turn_3.clone()],
        "the retained tail must contain exactly turn 3"
    );

    assert_turn_2_exchanges_are_intact(&outcome.dropped[1]);

    assert_eq!(
        outcome
            .kept
            .iter()
            .map(|turn| turn.user().content())
            .collect::<Vec<_>>(),
        vec!["u3"],
        "neither dropped turn u1 nor dropped turn u2 may appear in kept"
    );

    assert_eq!(
        outcome
            .dropped
            .iter()
            .map(|turn| turn.user().content())
            .collect::<Vec<_>>(),
        vec!["u1", "u2"],
        "the dropped turns must remain in their original order"
    );

    assert!(
        outcome
            .kept
            .iter()
            .all(|kept| outcome.dropped.iter().all(|dropped| kept != dropped)),
        "no kept turn may also appear in dropped"
    );

    assert!(
        outcome
            .dropped
            .iter()
            .all(|dropped| outcome.kept.iter().all(|kept| dropped != kept)),
        "no dropped turn may also appear in kept"
    );

    println!("RT11_COMPLETE_CONVERSATION_TURN_ROTATION");
}

#[test]
fn max_turns_zero_drops_every_complete_turn() {
    let turn_1 = make_turn_1();
    let turn_2 = make_turn_2();
    let turn_3 = make_turn_3();

    let expected_turns = vec![turn_1.clone(), turn_2.clone(), turn_3.clone()];

    let outcome = rotate_high_cache_tail(expected_turns.clone(), &RotationLimits { max_turns: 0 });

    assert_eq!(
        outcome.kept,
        Vec::<ConversationTurn>::new(),
        "zero retention must keep no turns"
    );

    assert_eq!(
        outcome.dropped, expected_turns,
        "zero retention must drop all three turns in their original order"
    );

    assert_turn_2_exchanges_are_intact(&outcome.dropped[1]);

    assert_eq!(outcome.dropped[0].user().content(), "u1");

    assert_eq!(outcome.dropped[1].user().content(), "u2");

    assert_eq!(outcome.dropped[2].user().content(), "u3");
}

#[test]
fn max_turns_equal_to_length_keeps_every_turn() {
    let expected_turns = make_turns();

    let outcome = rotate_high_cache_tail(expected_turns.clone(), &RotationLimits { max_turns: 3 });

    assert_all_turns_kept(&outcome, &expected_turns);
}

#[test]
fn max_turns_greater_than_length_keeps_every_turn() {
    let expected_turns = make_turns();

    let outcome = rotate_high_cache_tail(expected_turns.clone(), &RotationLimits { max_turns: 5 });

    assert_all_turns_kept(&outcome, &expected_turns);
}

#[test]
fn max_turns_one_retains_turn_two_from_a_two_turn_input() {
    let turn_1 = make_turn_1();
    let turn_2 = make_turn_2();

    let outcome = rotate_high_cache_tail(
        vec![turn_1.clone(), turn_2.clone()],
        &RotationLimits { max_turns: 1 },
    );

    assert_eq!(
        outcome.dropped,
        vec![turn_1],
        "the oldest turn must be dropped"
    );

    assert_eq!(
        outcome.kept,
        vec![turn_2.clone()],
        "the newest turn must be retained"
    );

    assert_eq!(
        outcome.kept[0].user().content(),
        "u2",
        "the retained turn must be turn 2"
    );

    assert_turn_2_exchanges_are_intact(&outcome.kept[0]);
}
