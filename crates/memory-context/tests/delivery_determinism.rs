use memory_context::{
    AckOutcome, ContextError, DeliveryAck, DeliveryAttempt, DeliveryAttemptId, DeliveryId,
    DeliveryLifecycle, DeliveryState,
};

fn delivery(raw: &str) -> DeliveryId {
    DeliveryId::new(raw).unwrap()
}

fn attempt_id(raw: &str) -> DeliveryAttemptId {
    DeliveryAttemptId::new(raw).unwrap()
}

fn first(id: &DeliveryId, attempt: &str) -> DeliveryAttempt {
    DeliveryAttempt::first(id.clone(), attempt_id(attempt))
}

fn ack(id: &DeliveryId, attempt: &str) -> DeliveryAck {
    DeliveryAck::new(id.clone(), attempt_id(attempt))
}

fn setup(max_attempts: u32) -> (DeliveryLifecycle, DeliveryId) {
    let id = delivery("delivery-1");
    let mut lifecycle = DeliveryLifecycle::new(max_attempts).unwrap();
    lifecycle.enqueue(id.clone()).unwrap();
    (lifecycle, id)
}

fn outcome_counts(outcomes: &[AckOutcome]) -> [usize; 5] {
    let mut counts = [0; 5];

    for outcome in outcomes {
        let index = match outcome {
            AckOutcome::Accepted => 0,
            AckOutcome::Duplicate => 1,
            AckOutcome::Late { .. } => 2,
            AckOutcome::UnknownDelivery => 3,
            AckOutcome::StaleAttempt => 4,
        };

        counts[index] += 1;
    }

    counts
}

fn setup_two_attempts() -> (DeliveryLifecycle, DeliveryId) {
    let (mut lifecycle, id) = setup(4);

    let first_attempt = first(&id, "attempt-1");
    lifecycle.record_attempt(first_attempt.clone()).unwrap();

    let second_attempt = DeliveryAttempt::retry(&first_attempt, attempt_id("attempt-2")).unwrap();

    lifecycle.record_attempt(second_attempt).unwrap();
    lifecycle.mark_delivered(&id).unwrap();

    (lifecycle, id)
}

#[test]
fn twenty_input_orders_produce_identical_batch_results() {
    let (base, id) = setup_two_attempts();

    let events = [
        ack(&id, "attempt-1"),
        ack(&id, "attempt-2"),
        ack(&id, "never-recorded"),
        ack(&delivery("unknown-delivery"), "attempt-x"),
    ];

    // Twenty distinct arrival orders over the same event set.
    let permutations = [
        [0, 1, 2, 3],
        [0, 1, 3, 2],
        [0, 2, 1, 3],
        [0, 2, 3, 1],
        [0, 3, 1, 2],
        [0, 3, 2, 1],
        [1, 0, 2, 3],
        [1, 0, 3, 2],
        [1, 2, 0, 3],
        [1, 2, 3, 0],
        [1, 3, 0, 2],
        [1, 3, 2, 0],
        [2, 0, 1, 3],
        [2, 0, 3, 1],
        [2, 1, 0, 3],
        [2, 1, 3, 0],
        [2, 3, 0, 1],
        [2, 3, 1, 0],
        [3, 0, 1, 2],
        [3, 0, 2, 1],
    ];

    let mut baseline = None;

    for permutation in permutations {
        let ordered: Vec<DeliveryAck> = permutation
            .iter()
            .map(|index| events[*index].clone())
            .collect();

        let mut lifecycle = base.clone();
        let outcomes = lifecycle.consume_acks(&ordered).unwrap();
        let record = lifecycle.record(&id).unwrap();

        let snapshot = (
            *lifecycle.state(&id).unwrap(),
            record.ack_count(),
            record.late_ack_count(),
            record.unknown_ack_count(),
            lifecycle.ledger().attempt_count(&id),
            outcome_counts(&outcomes),
        );

        assert_eq!(snapshot.0, DeliveryState::Acknowledged);
        assert_eq!(snapshot.1, 3);
        assert_eq!(snapshot.2, 1);
        assert_eq!(snapshot.3, 1);
        assert_eq!(snapshot.4, 2);
        assert_eq!(snapshot.5, [1, 0, 0, 2, 1]);

        if let Some(expected) = baseline {
            assert_eq!(snapshot, expected);
        } else {
            baseline = Some(snapshot);
        }
    }
}

#[test]
fn unknown_delivery_ack_does_not_change_any_delivery_state() {
    let (mut lifecycle, id) = setup(3);

    let outcome = lifecycle
        .consume_ack(&ack(&delivery("missing"), "attempt-1"))
        .unwrap();

    assert_eq!(outcome, AckOutcome::UnknownDelivery);
    assert_eq!(lifecycle.state(&id), Some(&DeliveryState::Pending));

    let record = lifecycle.record(&id).unwrap();
    assert_eq!(record.ack_count(), 0);
    assert_eq!(record.late_ack_count(), 0);
    assert_eq!(record.unknown_ack_count(), 0);
}

#[test]
fn unknown_attempt_on_existing_delivery_is_retained_as_unknown() {
    let (mut lifecycle, id) = setup_two_attempts();

    let outcome = lifecycle.consume_ack(&ack(&id, "never-recorded")).unwrap();

    assert_eq!(outcome, AckOutcome::UnknownDelivery);
    assert_eq!(lifecycle.state(&id), Some(&DeliveryState::Delivered));

    let record = lifecycle.record(&id).unwrap();
    assert_eq!(record.ack_count(), 1);
    assert_eq!(record.late_ack_count(), 0);
    assert_eq!(record.unknown_ack_count(), 1);
}

#[test]
fn current_ack_while_pending_is_not_accepted() {
    let (mut lifecycle, id) = setup(3);
    lifecycle.record_attempt(first(&id, "attempt-1")).unwrap();

    let outcome = lifecycle.consume_ack(&ack(&id, "attempt-1")).unwrap();

    assert_eq!(outcome, AckOutcome::UnknownDelivery);
    assert_eq!(lifecycle.state(&id), Some(&DeliveryState::Pending));

    let record = lifecycle.record(&id).unwrap();
    assert_eq!(record.ack_count(), 1);
    assert_eq!(record.unknown_ack_count(), 1);
    assert_eq!(record.late_ack_count(), 0);
}

#[test]
fn duplicate_attempt_replay_does_not_consume_budget_or_history() {
    let (mut lifecycle, id) = setup(2);
    let attempt = first(&id, "attempt-1");

    lifecycle.record_attempt(attempt.clone()).unwrap();

    assert_eq!(lifecycle.ledger().attempt_count(&id), 1);
    assert_eq!(lifecycle.ledger().attempts_for(&id).len(), 1);
    assert!(lifecycle.can_retry(&id));

    lifecycle.record_attempt(attempt.clone()).unwrap();

    assert_eq!(lifecycle.ledger().attempt_count(&id), 1);
    assert_eq!(lifecycle.ledger().attempts_for(&id).len(), 1);
    assert!(lifecycle.can_retry(&id));
    assert_eq!(lifecycle.state(&id), Some(&DeliveryState::Pending));

    lifecycle.record_attempt(attempt).unwrap();

    assert_eq!(lifecycle.ledger().attempt_count(&id), 1);
    assert_eq!(lifecycle.ledger().attempts_for(&id).len(), 1);
    assert!(lifecycle.can_retry(&id));
}

#[test]
fn duplicate_attempt_replay_after_terminal_state_is_idempotent() {
    let (mut lifecycle, id) = setup(1);
    let attempt = first(&id, "attempt-1");

    lifecycle.record_attempt(attempt.clone()).unwrap();

    assert_eq!(lifecycle.state(&id), Some(&DeliveryState::Abandoned));

    lifecycle.record_attempt(attempt).unwrap();

    assert_eq!(lifecycle.state(&id), Some(&DeliveryState::Abandoned));
    assert_eq!(lifecycle.ledger().attempt_count(&id), 1);
    assert_eq!(lifecycle.ledger().attempts_for(&id).len(), 1);
    assert!(!lifecycle.can_retry(&id));
}

#[test]
fn stale_ack_remains_stale_after_current_ack_is_accepted() {
    let (mut lifecycle, id) = setup_two_attempts();

    assert_eq!(
        lifecycle.consume_ack(&ack(&id, "attempt-2")).unwrap(),
        AckOutcome::Accepted
    );

    assert_eq!(
        lifecycle.consume_ack(&ack(&id, "attempt-1")).unwrap(),
        AckOutcome::StaleAttempt
    );

    let record = lifecycle.record(&id).unwrap();

    assert_eq!(record.state(), &DeliveryState::Acknowledged);
    assert_eq!(record.ack_count(), 2);
    assert_eq!(record.late_ack_count(), 1);
    assert_eq!(record.unknown_ack_count(), 0);
}

#[test]
fn unrecorded_attempt_is_not_classified_as_late() {
    let (mut lifecycle, id) = setup(3);

    lifecycle.record_attempt(first(&id, "attempt-1")).unwrap();

    let outcome = lifecycle.consume_ack(&ack(&id, "attempt-unknown")).unwrap();

    assert_eq!(outcome, AckOutcome::UnknownDelivery);

    let record = lifecycle.record(&id).unwrap();
    assert_eq!(record.late_ack_count(), 0);
    assert_eq!(record.unknown_ack_count(), 1);
}

#[test]
fn replaying_a_recorded_attempt_does_not_duplicate_ledger_evidence() {
    let id = delivery("delivery-1");
    let attempt = first(&id, "attempt-1");
    let mut lifecycle = DeliveryLifecycle::new(3).unwrap();

    lifecycle.enqueue(id.clone()).unwrap();
    lifecycle.record_attempt(attempt.clone()).unwrap();
    lifecycle.record_attempt(attempt.clone()).unwrap();

    let history = lifecycle.ledger().attempts_for(&id);

    assert_eq!(history.len(), 1);
    assert_eq!(history[0], &attempt);
    assert_eq!(lifecycle.ledger().attempt_count(&id), 1);
}

#[test]
fn conflicting_reuse_of_attempt_id_is_rejected() {
    let (mut lifecycle, id) = setup(3);
    let other = delivery("delivery-2");

    lifecycle.enqueue(other.clone()).unwrap();

    let original = first(&id, "attempt-1");
    lifecycle.record_attempt(original).unwrap();

    let conflicting = DeliveryAttempt::first(other, attempt_id("attempt-1"));

    // The ID is globally occupied, but this is not an exact replay.
    let result = lifecycle.record_attempt(conflicting);

    assert_eq!(result, Err(ContextError::DuplicateOperationId));
    assert_eq!(lifecycle.ledger().attempt_count(&id), 1);
}
