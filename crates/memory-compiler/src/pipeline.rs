use memory_context::{ContextBudget, ContextCandidate};
use memory_domain::OpaqueId;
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
    EmptyIdentityKey { entry_id: OpaqueId },
    EmptyContentHash { entry_id: OpaqueId },
    DuplicateEntryId { entry_id: OpaqueId },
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

fn find_root(parent: &mut [usize], index: usize) -> usize {
    if parent[index] != index {
        parent[index] = find_root(parent, parent[index]);
    }

    parent[index]
}

fn merge_groups(parent: &mut [usize], a: usize, b: usize) {
    let root_a = find_root(parent, a);
    let root_b = find_root(parent, b);

    if root_a != root_b {
        let (smaller, larger) = if root_a < root_b {
            (root_a, root_b)
        } else {
            (root_b, root_a)
        };

        parent[larger] = smaller;
    }
}

fn sort_by_entry_id(candidates: &mut [CompilableCandidate]) {
    candidates.sort_by(|a, b| a.candidate.entry_id.cmp(&b.candidate.entry_id));
}

pub fn deduplicate(
    mut candidates: Vec<CompilableCandidate>,
) -> Result<(Vec<CompilableCandidate>, Vec<DroppedDuplicate>), PipelineError> {
    validate_candidates(&candidates)?;
    sort_by_entry_id(&mut candidates);

    let len = candidates.len();
    let mut parent: Vec<usize> = (0..len).collect();

    for (i, candidate) in candidates.iter().enumerate() {
        for (j, other) in candidates.iter().enumerate().skip(i + 1) {
            let same_content = candidate.candidate.content_hash == other.candidate.content_hash;

            let same_identity_revision = candidate.identity_key == other.identity_key
                && candidate.revision == other.revision;

            if same_content || same_identity_revision {
                merge_groups(&mut parent, i, j);
            }
        }
    }

    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();

    for index in 0..len {
        let root = find_root(&mut parent, index);
        groups.entry(root).or_default().push(index);
    }

    let mut retained = Vec::new();
    let mut dropped = Vec::new();

    for group in groups.into_values() {
        let winner_index = *group
            .first()
            .expect("deduplication groups must not be empty");

        let kept_entry_id = candidates[winner_index].candidate.entry_id.clone();

        retained.push(candidates[winner_index].clone());

        for &index in group.iter().skip(1) {
            dropped.push(DroppedDuplicate {
                candidate: candidates[index].candidate.clone(),
                kept_entry_id: kept_entry_id.clone(),
            });
        }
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

    let mut winners: BTreeMap<String, usize> = BTreeMap::new();

    for (index, candidate) in candidates.iter().enumerate() {
        match winners.get(&candidate.identity_key) {
            None => {
                winners.insert(candidate.identity_key.clone(), index);
            }
            Some(&current_index) => {
                let current = &candidates[current_index];

                let ordering = candidate.revision.cmp(&current.revision).then_with(|| {
                    current
                        .candidate
                        .entry_id
                        .cmp(&candidate.candidate.entry_id)
                });

                if ordering == Ordering::Greater {
                    winners.insert(candidate.identity_key.clone(), index);
                }
            }
        }
    }

    let mut retained = Vec::new();
    let mut invalidated = Vec::new();

    for (index, candidate) in candidates.iter().enumerate() {
        let winner_index = *winners
            .get(&candidate.identity_key)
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
