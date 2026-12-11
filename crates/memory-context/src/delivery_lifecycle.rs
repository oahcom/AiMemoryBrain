//! In-memory delivery lifecycle state machine and deterministic ACK consumer.
//!
//! ACK classification is based on immutable attempt history, not on the
//! arrival-dependent lifecycle state.
//!
//! Exact attempt replays are idempotent, including after terminal transitions.
//! Unknown ACKs are retained as observations and never become successful ACKs.
//!
//! Supersession policy:
//! - An Acknowledged delivery cannot be superseded.
//! - A Superseded delivery cannot be superseded again.
//! - An Abandoned delivery cannot be superseded.
//! - The replacement delivery must already be enqueued.
//!
//! Abandoned is reached only when recording an attempt exhausts the budget.

use std::cmp::Ordering;
use std::collections::HashMap;

use super::{
    AckDisposition, ContextError, DeliveryAck, DeliveryAttempt, DeliveryAttemptId, DeliveryId,
    DeliveryLedger,
};

/// Delivery lifecycle state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryState {
    Pending,
    Delivered,
    Acknowledged,
    Superseded,
    Abandoned,
}

impl DeliveryState {
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Acknowledged | Self::Superseded | Self::Abandoned
        )
    }
}

/// Complete in-memory lifecycle record for one delivery.
#[derive(Clone, Debug)]
pub struct DeliveryRecord {
    state: DeliveryState,
    current_attempt: Option<DeliveryAttempt>,
    ack_count: u64,
    late_ack_count: u64,
    unknown_ack_count: u64,
    superseded_by: Option<DeliveryId>,
}

impl DeliveryRecord {
    fn new() -> Self {
        Self {
            state: DeliveryState::Pending,
            current_attempt: None,
            ack_count: 0,
            late_ack_count: 0,
            unknown_ack_count: 0,
            superseded_by: None,
        }
    }

    pub fn state(&self) -> &DeliveryState {
        &self.state
    }

    pub fn current_attempt(&self) -> Option<&DeliveryAttempt> {
        self.current_attempt.as_ref()
    }

    /// Total number of ACK messages consumed for this delivery.
    pub fn ack_count(&self) -> u64 {
        self.ack_count
    }

    /// Number of ACK messages classified as late.
    pub fn late_ack_count(&self) -> u64 {
        self.late_ack_count
    }

    /// Number of ACK messages whose attempt could not be established.
    pub fn unknown_ack_count(&self) -> u64 {
        self.unknown_ack_count
    }

    pub fn superseded_by(&self) -> Option<&DeliveryId> {
        self.superseded_by.as_ref()
    }
}

/// Result of consuming an ACK.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AckOutcome {
    /// ACK accepted; delivery transitioned to Acknowledged.
    Accepted,

    /// The same current attempt was acknowledged again.
    Duplicate,

    /// ACK received for a superseded delivery and a recorded attempt.
    Late { superseded_by: DeliveryId },

    /// Delivery or acknowledged attempt is not established.
    UnknownDelivery,

    /// ACK references a recorded obsolete attempt.
    StaleAttempt,
}

/// In-memory delivery lifecycle and ACK consumer.
#[derive(Clone, Debug)]
pub struct DeliveryLifecycle {
    max_attempts: u32,
    ledger: DeliveryLedger,
    records: HashMap<DeliveryId, DeliveryRecord>,
}

impl DeliveryLifecycle {
    /// Create a lifecycle manager with a positive maximum attempt count.
    pub fn new(max_attempts: u32) -> Result<Self, ContextError> {
        if max_attempts == 0 {
            return Err(ContextError::InvalidBudget);
        }

        Ok(Self {
            max_attempts,
            ledger: DeliveryLedger::new(),
            records: HashMap::new(),
        })
    }

    /// Enqueue a new delivery.
    pub fn enqueue(&mut self, delivery: DeliveryId) -> Result<(), ContextError> {
        if self.records.contains_key(&delivery) {
            return Err(ContextError::DuplicateOperationId);
        }

        self.records.insert(delivery, DeliveryRecord::new());
        Ok(())
    }

    /// Record an attempt and enforce the attempt budget.
    ///
    /// Exact replay is an idempotent success and does not consume budget.
    /// The attempt that reaches the configured budget is recorded before
    /// transitioning to Abandoned.
    pub fn record_attempt(&mut self, attempt: DeliveryAttempt) -> Result<(), ContextError> {
        let delivery = attempt.delivery_id().clone();

        let record = self
            .records
            .get(&delivery)
            .ok_or(ContextError::MissingEntry)?;

        // Replay detection must precede the terminal-state check.
        if self.ledger.contains_attempt(&attempt) {
            return Ok(());
        }

        if record.state.is_terminal() {
            return Err(ContextError::IneligibleLifecycle);
        }

        let next_count = self
            .ledger
            .attempt_count(&delivery)
            .checked_add(1)
            .ok_or(ContextError::SequenceOverflow)?;

        self.ledger.record(attempt.clone())?;

        let record = self
            .records
            .get_mut(&delivery)
            .ok_or(ContextError::MissingEntry)?;

        record.current_attempt = Some(attempt);

        if next_count >= self.max_attempts as usize {
            record.state = DeliveryState::Abandoned;
        }

        Ok(())
    }

    /// Mark a delivery as delivered.
    ///
    /// At least one attempt must have been recorded.
    pub fn mark_delivered(&mut self, delivery: &DeliveryId) -> Result<(), ContextError> {
        let record = self
            .records
            .get_mut(delivery)
            .ok_or(ContextError::MissingEntry)?;

        if record.state.is_terminal() {
            return Err(ContextError::IneligibleLifecycle);
        }

        if record.current_attempt.is_none() {
            return Err(ContextError::IneligibleLifecycle);
        }

        record.state = DeliveryState::Delivered;
        Ok(())
    }

    /// Consume one ACK.
    ///
    /// Classification is based on the attempt ledger before lifecycle state.
    /// Unknown observations are counted and returned as UnknownDelivery.
    pub fn consume_ack(&mut self, ack: &DeliveryAck) -> Result<AckOutcome, ContextError> {
        let delivery = ack.delivery_id();

        let Some(record) = self.records.get(delivery) else {
            return Ok(AckOutcome::UnknownDelivery);
        };

        // Copy out the two state-dependent values so the record borrow ends
        // before the counters are mutated.
        let state = record.state;
        let superseded_by = record.superseded_by.clone();

        if state == DeliveryState::Abandoned {
            return Err(ContextError::IneligibleLifecycle);
        }

        let disposition = self.ledger.classify_ack(ack);

        match disposition {
            AckDisposition::UnknownDelivery | AckDisposition::UnknownAttempt => {
                self.increment_ack_counts(delivery, false, true)?;
                Ok(AckOutcome::UnknownDelivery)
            }

            AckDisposition::Late => {
                self.increment_ack_counts(delivery, true, false)?;

                if state == DeliveryState::Superseded {
                    Ok(AckOutcome::Late {
                        superseded_by: superseded_by.ok_or(ContextError::ContextMismatch)?,
                    })
                } else {
                    Ok(AckOutcome::StaleAttempt)
                }
            }

            AckDisposition::Current => match state {
                DeliveryState::Pending => {
                    self.increment_ack_counts(delivery, false, true)?;
                    Ok(AckOutcome::UnknownDelivery)
                }
                DeliveryState::Delivered => {
                    self.increment_ack_counts(delivery, false, false)?;

                    let record = self
                        .records
                        .get_mut(delivery)
                        .ok_or(ContextError::MissingEntry)?;

                    record.state = DeliveryState::Acknowledged;

                    Ok(AckOutcome::Accepted)
                }
                DeliveryState::Acknowledged => {
                    self.increment_ack_counts(delivery, false, false)?;
                    Ok(AckOutcome::Duplicate)
                }
                // A superseded delivery can still be acked for its last
                // recorded attempt: the observation is late, not unknown.
                DeliveryState::Superseded => {
                    self.increment_ack_counts(delivery, true, false)?;
                    Ok(AckOutcome::Late {
                        superseded_by: superseded_by.ok_or(ContextError::ContextMismatch)?,
                    })
                }
                DeliveryState::Abandoned => Err(ContextError::IneligibleLifecycle),
            },
        }
    }

    /// Consume a batch in canonical order.
    ///
    /// ACKs are ordered lexicographically by delivery ID and acknowledged
    /// attempt ID. The returned outcomes correspond to that canonical order.
    /// This makes the final state and all counters independent of input order.
    pub fn consume_acks(&mut self, acks: &[DeliveryAck]) -> Result<Vec<AckOutcome>, ContextError> {
        let mut ordered: Vec<&DeliveryAck> = acks.iter().collect();

        ordered.sort_by(|left, right| {
            let delivery_order = left
                .delivery_id()
                .as_str()
                .cmp(right.delivery_id().as_str());

            if delivery_order == Ordering::Equal {
                left.acknowledged_attempt_id()
                    .as_str()
                    .cmp(right.acknowledged_attempt_id().as_str())
            } else {
                delivery_order
            }
        });

        ordered
            .into_iter()
            .map(|ack| self.consume_ack(ack))
            .collect()
    }

    fn increment_ack_counts(
        &mut self,
        delivery: &DeliveryId,
        late: bool,
        unknown: bool,
    ) -> Result<(), ContextError> {
        let record = self
            .records
            .get_mut(delivery)
            .ok_or(ContextError::MissingEntry)?;

        let ack_count = record
            .ack_count
            .checked_add(1)
            .ok_or(ContextError::SequenceOverflow)?;

        let late_ack_count = if late {
            record
                .late_ack_count
                .checked_add(1)
                .ok_or(ContextError::SequenceOverflow)?
        } else {
            record.late_ack_count
        };

        let unknown_ack_count = if unknown {
            record
                .unknown_ack_count
                .checked_add(1)
                .ok_or(ContextError::SequenceOverflow)?
        } else {
            record.unknown_ack_count
        };

        record.ack_count = ack_count;
        record.late_ack_count = late_ack_count;
        record.unknown_ack_count = unknown_ack_count;

        Ok(())
    }

    /// Supersede an existing delivery with an already-enqueued replacement.
    ///
    /// Acknowledged, Superseded, and Abandoned deliveries cannot be superseded.
    pub fn supersede(&mut self, old: &DeliveryId, by: DeliveryId) -> Result<(), ContextError> {
        if old == &by {
            return Err(ContextError::ContextMismatch);
        }

        if !self.records.contains_key(&by) {
            return Err(ContextError::MissingEntry);
        }

        let old_record = self
            .records
            .get_mut(old)
            .ok_or(ContextError::MissingEntry)?;

        if old_record.state.is_terminal() {
            return Err(ContextError::IneligibleLifecycle);
        }

        old_record.state = DeliveryState::Superseded;
        old_record.superseded_by = Some(by);

        Ok(())
    }

    /// Return a delivery's current state.
    pub fn state(&self, delivery: &DeliveryId) -> Option<&DeliveryState> {
        self.records.get(delivery).map(|record| &record.state)
    }

    /// Return a delivery's complete lifecycle record.
    pub fn record(&self, delivery: &DeliveryId) -> Option<&DeliveryRecord> {
        self.records.get(delivery)
    }

    /// Whether another attempt may be recorded.
    pub fn can_retry(&self, delivery: &DeliveryId) -> bool {
        let Some(record) = self.records.get(delivery) else {
            return false;
        };

        !record.state.is_terminal()
            && self.ledger.attempt_count(delivery) < self.max_attempts as usize
    }

    /// Return the configured maximum number of attempts.
    pub fn max_attempts(&self) -> u32 {
        self.max_attempts
    }

    /// Return the attempt ledger.
    pub fn ledger(&self) -> &DeliveryLedger {
        &self.ledger
    }

    /// Return the current attempt identity, if present.
    pub fn current_attempt_id(&self, delivery: &DeliveryId) -> Option<&DeliveryAttemptId> {
        self.records
            .get(delivery)
            .and_then(|record| record.current_attempt.as_ref())
            .map(DeliveryAttempt::attempt_id)
    }
}
