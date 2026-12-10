use memory_context::{ContextBudget, ContextCandidate};
use memory_domain::{OpaqueId, ScopeRef};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CompilableCandidate {
    pub candidate: ContextCandidate,
    pub identity_key: String,
    pub revision: u64,
    pub required: bool,
}

impl CompilableCandidate {
    pub fn new(
        candidate: ContextCandidate,
        identity_key: impl Into<String>,
        revision: u64,
        required: bool,
    ) -> Result<Self, PipelineError> {
        let identity_key = identity_key.into();

        if identity_key.trim().is_empty() {
            return Err(PipelineError::EmptyIdentityKey {
                entry_id: candidate.entry_id.clone(),
            });
        }

        if candidate.content_hash.trim().is_empty() {
            return Err(PipelineError::EmptyContentHash {
                entry_id: candidate.entry_id.clone(),
            });
        }

        Ok(Self {
            candidate,
            identity_key,
            revision,
            required,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PipelineError {
    InvalidBudget,
    EmptyIdentityKey {
        entry_id: OpaqueId,
    },
    EmptyContentHash {
        entry_id: OpaqueId,
    },
    DuplicateEntryId {
        entry_id: OpaqueId,
    },
    RevisionContentHashConflict {
        identity_key: String,
        revision: u64,
        first_entry_id: OpaqueId,
        conflicting_entry_id: OpaqueId,
    },
    TaintedSupersessionBlocked {
        identity_key: String,
        clean_entry_id: OpaqueId,
        tainted_entry_id: OpaqueId,
    },
    TaintedRequiredCandidate {
        entry_id: OpaqueId,
    },
}

impl fmt::Display for PipelineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidBudget => write!(f, "invalid context budget"),
            Self::EmptyIdentityKey { entry_id } => {
                write!(f, "empty identity key for entry {entry_id:?}")
            }
            Self::EmptyContentHash { entry_id } => {
                write!(f, "empty content hash for entry {entry_id:?}")
            }
            Self::DuplicateEntryId { entry_id } => {
                write!(f, "duplicate entry id {entry_id:?}")
            }
            Self::RevisionContentHashConflict {
                identity_key,
                revision,
                first_entry_id,
                conflicting_entry_id,
            } => write!(
                f,
                "conflicting content hash for identity {identity_key} revision {revision}: {first_entry_id:?} vs {conflicting_entry_id:?}"
            ),
            Self::TaintedSupersessionBlocked {
                identity_key,
                clean_entry_id,
                tainted_entry_id,
            } => write!(
                f,
                "tainted candidate {tainted_entry_id:?} cannot supersede clean candidate {clean_entry_id:?} for identity {identity_key}"
            ),
            Self::TaintedRequiredCandidate { entry_id } => write!(
                f,
                "tainted candidate {entry_id:?} cannot be marked required"
            ),
        }
    }
}

impl std::error::Error for PipelineError {}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DroppedDuplicate {
    pub candidate: ContextCandidate,
    pub kept_entry_id: OpaqueId,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InvalidatedCandidate {
    pub candidate: ContextCandidate,
    pub superseded_by: OpaqueId,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TrimOutcome {
    pub retained: Vec<ContextCandidate>,
    pub dropped: Vec<ContextCandidate>,
    pub required_overflow: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PipelineOutcome {
    pub retained: Vec<ContextCandidate>,
    pub dropped_duplicates: Vec<DroppedDuplicate>,
    pub invalidated: Vec<InvalidatedCandidate>,
    pub dropped_by_budget: Vec<ContextCandidate>,
    pub required_overflow: bool,
}

fn validate_candidates(candidates: &[CompilableCandidate]) -> Result<(), PipelineError> {
    for candidate in candidates {
        if candidate.identity_key.trim().is_empty() {
            return Err(PipelineError::EmptyIdentityKey {
                entry_id: candidate.candidate.entry_id.clone(),
            });
        }

        if candidate.candidate.content_hash.trim().is_empty() {
            return Err(PipelineError::EmptyContentHash {
                entry_id: candidate.candidate.entry_id.clone(),
            });
        }
    }

    let mut entry_ids: Vec<&OpaqueId> = candidates
        .iter()
        .map(|candidate| &candidate.candidate.entry_id)
        .collect();

    entry_ids.sort_unstable();

    for pair in entry_ids.windows(2) {
        if pair[0] == pair[1] {
            return Err(PipelineError::DuplicateEntryId {
                entry_id: pair[0].clone(),
            });
        }
    }

    Ok(())
}

/// Canonical, order-independent scope/tenant partition key so candidates from
/// distinct scopes never deduplicate against, taint, or supersede each other.
fn scope_fingerprint(scope_refs: &[ScopeRef]) -> Vec<(String, String)> {
    let mut pairs: Vec<(String, String)> = scope_refs
        .iter()
        .map(|s| (s.scope_id.as_str().to_owned(), s.namespace_key.clone()))
        .collect();
    pairs.sort();
    pairs.dedup();
    pairs
}

fn sort_by_entry_id(candidates: &mut [CompilableCandidate]) {
    candidates.sort_by(|a, b| a.candidate.entry_id.cmp(&b.candidate.entry_id));
}

pub fn deduplicate(
    mut candidates: Vec<CompilableCandidate>,
) -> Result<(Vec<CompilableCandidate>, Vec<DroppedDuplicate>), PipelineError> {
    validate_candidates(&candidates)?;
    sort_by_entry_id(&mut candidates);

    // 1. Fail closed if two candidates in the same scope share (identity_key, revision)
    //    but disagree on content_hash.
    type IdentityRevKey = (Vec<(String, String)>, String, u64);
    let mut seen_identity_rev: BTreeMap<IdentityRevKey, usize> = BTreeMap::new();
    for (index, candidate) in candidates.iter().enumerate() {
        let key = (
            scope_fingerprint(&candidate.candidate.scope_refs),
            candidate.identity_key.clone(),
            candidate.revision,
        );
        if let Some(&first_index) = seen_identity_rev.get(&key) {
            if candidates[first_index].candidate.content_hash != candidate.candidate.content_hash {
                return Err(PipelineError::RevisionContentHashConflict {
                    identity_key: candidate.identity_key.clone(),
                    revision: candidate.revision,
                    first_entry_id: candidates[first_index].candidate.entry_id.clone(),
                    conflicting_entry_id: candidate.candidate.entry_id.clone(),
                });
            }
        } else {
            seen_identity_rev.insert(key, index);
        }
    }

    // 2. Partition by (scope_fingerprint, content_hash) in O(N log N).
    //    Same-scope candidates with identical (identity_key, revision) are already
    //    guaranteed to share content_hash by step 1.
    type ContentGroupKey = (Vec<(String, String)>, String);
    let mut groups: BTreeMap<ContentGroupKey, Vec<usize>> = BTreeMap::new();
    for (index, candidate) in candidates.iter().enumerate() {
        let key = (
            scope_fingerprint(&candidate.candidate.scope_refs),
            candidate.candidate.content_hash.clone(),
        );
        groups.entry(key).or_default().push(index);
    }

    let mut retained = Vec::new();
    let mut dropped = Vec::new();

    for group in groups.into_values() {
        // `candidates` is already sorted by entry_id, so group[0] has the lowest entry_id.
        let winner_index = *group
            .first()
            .expect("deduplication groups must not be empty");

        let kept_entry_id = candidates[winner_index].candidate.entry_id.clone();
        let mut winner = candidates[winner_index].clone();

        for &index in group.iter().skip(1) {
            // Monotonically union taint (I-12) and preserve required flag across duplicates.
            winner.candidate.taint = winner
                .candidate
                .taint
                .merge(candidates[index].candidate.taint);
            winner.required |= candidates[index].required;
            dropped.push(DroppedDuplicate {
                candidate: candidates[index].candidate.clone(),
                kept_entry_id: kept_entry_id.clone(),
            });
        }
        retained.push(winner);
    }

    sort_by_entry_id(&mut retained);

    dropped.sort_by(|a, b| a.candidate.entry_id.cmp(&b.candidate.entry_id));

    Ok((retained, dropped))
}

pub fn invalidate_superseded(
    mut candidates: Vec<CompilableCandidate>,
) -> Result<(Vec<CompilableCandidate>, Vec<InvalidatedCandidate>), PipelineError> {
    validate_candidates(&candidates)?;
    sort_by_entry_id(&mut candidates);

    // Partition by (scope_fingerprint, identity_key) so cross-tenant/cross-scope
    // candidates cannot invalidate each other.
    type ScopeIdentityKey = (Vec<(String, String)>, String);
    let mut by_scope_identity: BTreeMap<ScopeIdentityKey, Vec<usize>> = BTreeMap::new();
    for (index, candidate) in candidates.iter().enumerate() {
        let key = (
            scope_fingerprint(&candidate.candidate.scope_refs),
            candidate.identity_key.clone(),
        );
        by_scope_identity.entry(key).or_default().push(index);
    }

    let mut winners: BTreeMap<ScopeIdentityKey, usize> = BTreeMap::new();

    for (key, indices) in &by_scope_identity {
        // Pick highest revision (lowest entry_id tie-breaker).
        let mut best_index = indices[0];
        for &idx in indices.iter().skip(1) {
            let cand = &candidates[idx];
            let best = &candidates[best_index];
            let ordering = cand
                .revision
                .cmp(&best.revision)
                .then_with(|| best.candidate.entry_id.cmp(&cand.candidate.entry_id));
            if ordering == Ordering::Greater {
                best_index = idx;
            }
        }

        // I-12: A tainted candidate must never silently supersede a clean candidate.
        if candidates[best_index].candidate.taint.is_tainted() {
            for &idx in indices {
                if idx != best_index && !candidates[idx].candidate.taint.is_tainted() {
                    return Err(PipelineError::TaintedSupersessionBlocked {
                        identity_key: candidates[best_index].identity_key.clone(),
                        clean_entry_id: candidates[idx].candidate.entry_id.clone(),
                        tainted_entry_id: candidates[best_index].candidate.entry_id.clone(),
                    });
                }
            }
        }
        winners.insert(key.clone(), best_index);
    }

    let mut retained = Vec::new();
    let mut invalidated = Vec::new();

    for (index, candidate) in candidates.iter().enumerate() {
        let key = (
            scope_fingerprint(&candidate.candidate.scope_refs),
            candidate.identity_key.clone(),
        );
        let winner_index = *winners
            .get(&key)
            .expect("every identity must have a winner");

        if index == winner_index {
            retained.push(candidate.clone());
        } else {
            invalidated.push(InvalidatedCandidate {
                candidate: candidate.candidate.clone(),
                superseded_by: candidates[winner_index].candidate.entry_id.clone(),
            });
        }
    }

    retained.sort_by(|a, b| a.candidate.entry_id.cmp(&b.candidate.entry_id));

    invalidated.sort_by(|a, b| a.candidate.entry_id.cmp(&b.candidate.entry_id));

    Ok((retained, invalidated))
}

fn candidate_output_order(a: &CompilableCandidate, b: &CompilableCandidate) -> Ordering {
    a.candidate
        .tier
        .cmp(&b.candidate.tier)
        .then_with(|| b.candidate.priority.cmp(&a.candidate.priority))
        .then_with(|| a.candidate.entry_id.cmp(&b.candidate.entry_id))
}

pub fn trim_to_budget(
    budget: &ContextBudget,
    mut candidates: Vec<CompilableCandidate>,
) -> Result<TrimOutcome, PipelineError> {
    budget
        .validate()
        .map_err(|_| PipelineError::InvalidBudget)?;

    validate_candidates(&candidates)?;

    // I-12: Tainted candidates cannot be force-retained via `required: true`.
    for candidate in &candidates {
        if candidate.required && candidate.candidate.taint.is_tainted() {
            return Err(PipelineError::TaintedRequiredCandidate {
                entry_id: candidate.candidate.entry_id.clone(),
            });
        }
    }

    let mut required: Vec<CompilableCandidate> = candidates
        .iter()
        .filter(|candidate| candidate.required)
        .cloned()
        .collect();

    let optional: Vec<CompilableCandidate> = candidates
        .drain(..)
        .filter(|candidate| !candidate.required)
        .collect();

    required.sort_by(candidate_output_order);

    let required_bytes = required.iter().fold(0usize, |total, candidate| {
        total.saturating_add(candidate.candidate.rendered_content.len())
    });

    let required_overflow =
        required.len() > budget.max_entries || required_bytes > budget.max_rendered_bytes;

    let mut retained = required;
    let mut dropped = Vec::new();

    if required_overflow {
        dropped.extend(optional.into_iter().map(|candidate| candidate.candidate));
    } else {
        let mut optional = optional;

        optional.sort_by(|a, b| {
            b.candidate
                .priority
                .cmp(&a.candidate.priority)
                .then_with(|| a.candidate.tier.cmp(&b.candidate.tier))
                .then_with(|| a.candidate.entry_id.cmp(&b.candidate.entry_id))
        });

        let mut used_bytes = retained.iter().fold(0usize, |total, candidate| {
            total.saturating_add(candidate.candidate.rendered_content.len())
        });

        for candidate in optional {
            let candidate_bytes = candidate.candidate.rendered_content.len();

            let fits_entries = retained.len() < budget.max_entries;

            let fits_bytes = candidate_bytes <= budget.max_rendered_bytes - used_bytes;

            if fits_entries && fits_bytes {
                used_bytes += candidate_bytes;
                retained.push(candidate);
            } else {
                dropped.push(candidate.candidate);
            }
        }
    }

    retained.sort_by(candidate_output_order);
    dropped.sort_by(|a, b| a.entry_id.cmp(&b.entry_id));

    Ok(TrimOutcome {
        retained: retained
            .into_iter()
            .map(|candidate| candidate.candidate)
            .collect(),
        dropped,
        required_overflow,
    })
}

pub fn run_minimal_pipeline(
    budget: &ContextBudget,
    candidates: Vec<CompilableCandidate>,
) -> Result<PipelineOutcome, PipelineError> {
    budget
        .validate()
        .map_err(|_| PipelineError::InvalidBudget)?;

    validate_candidates(&candidates)?;

    let (deduplicated, dropped_duplicates) = deduplicate(candidates)?;

    let (non_superseded, invalidated) = invalidate_superseded(deduplicated)?;

    let trim = trim_to_budget(budget, non_superseded)?;

    Ok(PipelineOutcome {
        retained: trim.retained,
        dropped_duplicates,
        invalidated,
        dropped_by_budget: trim.dropped,
        required_overflow: trim.required_overflow,
    })
}
