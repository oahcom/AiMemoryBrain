use memory_storage::StorageError;

use super::gid_ledger::{GidReplay, TerminalRecord};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GidAuthorityResolution {
    pub gid: String,
    pub terminal: TerminalRecord,
    pub witnesses: usize,
}

impl super::SqliteMemoryStorage {
    /// Pure, deterministic resolution of one GID across one terminal-decision authority replay
    /// and zero or more participant replays. No storage access, no I/O.
    pub fn resolve_gid_terminal_authority(
        authority: &GidReplay,
        witnesses: &[GidReplay],
    ) -> Result<GidAuthorityResolution, StorageError> {
        if authority.gid.trim().is_empty() {
            return Err(StorageError::InvalidSchema);
        }

        for witness in witnesses {
            if witness.gid != authority.gid {
                return Err(StorageError::InvalidReference);
            }
        }

        let terminal = authority
            .terminal
            .clone()
            .ok_or(StorageError::NotFoundOrNotVisible)?;

        for witness in witnesses {
            if witness.terminal.is_some() {
                return Err(StorageError::PublicationStateConflict);
            }
        }

        if authority.participants.is_empty() {
            return Err(StorageError::InvalidSchema);
        }

        for witness in witnesses {
            if witness.participants.is_empty() {
                return Err(StorageError::InvalidSchema);
            }
            for witnessed_participant in &witness.participants {
                if witnessed_participant.gid != authority.gid {
                    return Err(StorageError::InvalidReference);
                }
                let authoritative_participant = authority
                    .participants
                    .iter()
                    .find(|participant| {
                        participant.participant_id == witnessed_participant.participant_id
                    })
                    .ok_or(StorageError::IdempotencyConflict)?;

                if authoritative_participant.participant_tuple_digest
                    != witnessed_participant.participant_tuple_digest
                {
                    return Err(StorageError::IdempotencyConflict);
                }
            }
        }

        Ok(GidAuthorityResolution {
            gid: authority.gid.clone(),
            terminal,
            witnesses: witnesses.len(),
        })
    }
}
