use memory_storage::StorageError;
use rusqlite::{params, Connection, OptionalExtension};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParticipantIdentity {
    pub gid: String,
    pub participant_id: String,
    pub participant_tuple_digest: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TerminalDecision {
    Commit,
    Abort,
}

impl TerminalDecision {
    fn as_str(self) -> &'static str {
        match self {
            Self::Commit => "Commit",
            Self::Abort => "Abort",
        }
    }

    fn parse(value: &str) -> Result<Self, StorageError> {
        match value {
            "Commit" => Ok(Self::Commit),
            "Abort" => Ok(Self::Abort),
            _ => Err(StorageError::InvalidSchema),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TerminalRecord {
    pub gid: String,
    pub decision: TerminalDecision,
    pub decision_authority: String,
    pub d_commit_cursor: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GidReplay {
    pub gid: String,
    pub participants: Vec<ParticipantIdentity>,
    pub terminal: Option<TerminalRecord>,
}

impl super::SqliteMemoryStorage {
    pub fn init_gid_ledger_schema(connection: &Connection) -> Result<(), StorageError> {
        connection
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS gid_participants (
                    gid TEXT NOT NULL,
                    participant_id TEXT NOT NULL,
                    participant_tuple_digest TEXT NOT NULL,
                    PRIMARY KEY(gid, participant_id)
                );
                CREATE TABLE IF NOT EXISTS gid_terminal_decisions (
                    gid TEXT PRIMARY KEY,
                    decision TEXT NOT NULL CHECK(decision IN ('Commit','Abort')),
                    decision_authority TEXT NOT NULL,
                    d_commit_cursor INTEGER NOT NULL CHECK(d_commit_cursor > 0)
                );
                CREATE TRIGGER IF NOT EXISTS gid_terminal_decisions_no_update
                BEFORE UPDATE ON gid_terminal_decisions
                BEGIN
                    SELECT RAISE(ABORT, 'gid_terminal_decisions is immutable');
                END;
                CREATE TRIGGER IF NOT EXISTS gid_terminal_decisions_no_delete
                BEFORE DELETE ON gid_terminal_decisions
                BEGIN
                    SELECT RAISE(ABORT, 'gid_terminal_decisions is immutable');
                END;",
            )
            .map_err(|_| StorageError::TransactionUnavailable)
    }

    pub fn record_participant_prepare(
        &mut self,
        identity: &ParticipantIdentity,
    ) -> Result<(), StorageError> {
        self.require_not_restore_fenced()?;
        let tx = self.begin_write()?;
        Self::record_participant_prepare_in(tx.connection(), identity)?;
        tx.commit()
    }

    /// The participant upsert itself, on a connection the caller already owns.
    pub(crate) fn record_participant_prepare_in(
        connection: &Connection,
        identity: &ParticipantIdentity,
    ) -> Result<(), StorageError> {
        if identity.gid.trim().is_empty()
            || identity.participant_id.trim().is_empty()
            || identity.participant_tuple_digest.trim().is_empty()
        {
            return Err(StorageError::InvalidSchema);
        }

        let terminal_exists: bool = connection
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM gid_terminal_decisions WHERE gid=?1)",
                [&identity.gid],
                |row| row.get(0),
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;

        let existing: Option<String> = connection
            .query_row(
                "SELECT participant_tuple_digest FROM gid_participants
                 WHERE gid=?1 AND participant_id=?2",
                params![identity.gid, identity.participant_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|_| StorageError::TransactionUnavailable)?;

        if let Some(digest) = existing {
            return if digest == identity.participant_tuple_digest {
                Ok(())
            } else {
                Err(StorageError::IdempotencyConflict)
            };
        }

        if terminal_exists {
            return Err(StorageError::PublicationStateConflict);
        }

        connection
            .execute(
                "INSERT INTO gid_participants
                    (gid, participant_id, participant_tuple_digest)
                 VALUES (?1, ?2, ?3)",
                params![
                    identity.gid,
                    identity.participant_id,
                    identity.participant_tuple_digest
                ],
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;
        Ok(())
    }

    pub fn record_terminal_decision(
        &mut self,
        gid: &str,
        decision: TerminalDecision,
        decision_authority: &str,
        d_commit_cursor: u64,
    ) -> Result<TerminalRecord, StorageError> {
        self.require_not_restore_fenced()?;
        let tx = self.begin_write()?;
        let record = Self::record_terminal_decision_in(
            tx.connection(),
            gid,
            decision,
            decision_authority,
            d_commit_cursor,
        )?;
        tx.commit()?;
        Ok(record)
    }

    /// The terminal-decision write itself, on a connection the caller owns.
    pub(crate) fn record_terminal_decision_in(
        connection: &Connection,
        gid: &str,
        decision: TerminalDecision,
        decision_authority: &str,
        d_commit_cursor: u64,
    ) -> Result<TerminalRecord, StorageError> {
        if gid.trim().is_empty()
            || decision_authority.trim().is_empty()
            || d_commit_cursor == 0
            || d_commit_cursor > i64::MAX as u64
        {
            return Err(StorageError::InvalidSchema);
        }

        let existing: Option<(String, String, i64)> = connection
            .query_row(
                "SELECT decision, decision_authority, d_commit_cursor
                 FROM gid_terminal_decisions WHERE gid=?1",
                [gid],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(|_| StorageError::TransactionUnavailable)?;

        if let Some((old_decision, old_authority, old_cursor)) = existing {
            if old_decision == decision.as_str()
                && old_authority == decision_authority
                && old_cursor as u64 == d_commit_cursor
            {
                return Ok(TerminalRecord {
                    gid: gid.to_owned(),
                    decision,
                    decision_authority: old_authority,
                    d_commit_cursor: old_cursor as u64,
                });
            }
            return Err(StorageError::PublicationStateConflict);
        }

        let participant_count: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM gid_participants WHERE gid=?1",
                [gid],
                |row| row.get(0),
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;
        if participant_count <= 0 {
            return Err(StorageError::InvalidSchema);
        }

        connection
            .execute(
                "INSERT INTO gid_terminal_decisions
                    (gid, decision, decision_authority, d_commit_cursor)
                 VALUES (?1, ?2, ?3, ?4)",
                params![
                    gid,
                    decision.as_str(),
                    decision_authority,
                    d_commit_cursor as i64
                ],
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;

        Ok(TerminalRecord {
            gid: gid.to_owned(),
            decision,
            decision_authority: decision_authority.to_owned(),
            d_commit_cursor,
        })
    }

    pub fn replay_gid(&self, gid: &str) -> Result<GidReplay, StorageError> {
        let mut statement = self
            .connection
            .prepare(
                "SELECT gid, participant_id, participant_tuple_digest
                 FROM gid_participants WHERE gid=?1 ORDER BY participant_id ASC",
            )
            .map_err(|_| StorageError::TransactionUnavailable)?;

        let rows = statement
            .query_map([gid], |row| {
                Ok(ParticipantIdentity {
                    gid: row.get(0)?,
                    participant_id: row.get(1)?,
                    participant_tuple_digest: row.get(2)?,
                })
            })
            .map_err(|_| StorageError::TransactionUnavailable)?;

        let mut participants = Vec::new();
        for row in rows {
            participants.push(row.map_err(|_| StorageError::TransactionUnavailable)?);
        }

        let terminal = self
            .connection
            .query_row(
                "SELECT decision, decision_authority, d_commit_cursor
                 FROM gid_terminal_decisions WHERE gid=?1",
                [gid],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(|_| StorageError::TransactionUnavailable)?
            .map(|(decision, authority, cursor)| {
                if cursor <= 0 {
                    return Err(StorageError::InvalidSchema);
                }
                Ok(TerminalRecord {
                    gid: gid.to_owned(),
                    decision: TerminalDecision::parse(&decision)?,
                    decision_authority: authority,
                    d_commit_cursor: u64::try_from(cursor)
                        .map_err(|_| StorageError::InvalidSchema)?,
                })
            })
            .transpose()?;

        Ok(GidReplay {
            gid: gid.to_owned(),
            participants,
            terminal,
        })
    }
}
