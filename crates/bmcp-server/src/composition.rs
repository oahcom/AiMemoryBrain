use std::path::Path;

use memory_storage_sqlite::SqliteMemoryStorage;

use crate::memory_read::MemoryReadPortError;
use crate::sqlite_memory_read::SqliteMemoryReadPort;
use crate::{
    handle_request_body_with_transport_authenticator_and_memory_port, RequestOutcome,
    TransportAuthenticator,
};

/// Production BMCP composition for file-backed SQLite memory reads.
pub struct ProductionMemoryReadComposition {
    read_port: SqliteMemoryReadPort,
}

impl ProductionMemoryReadComposition {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, MemoryReadPortError> {
        let storage =
            SqliteMemoryStorage::open(path).map_err(|_| MemoryReadPortError::Unavailable)?;

        Ok(Self {
            read_port: SqliteMemoryReadPort::new(storage),
        })
    }

    pub fn handle_request(
        &self,
        body: &[u8],
        credential: &[u8],
        authenticator: &dyn TransportAuthenticator,
    ) -> RequestOutcome {
        handle_request_body_with_transport_authenticator_and_memory_port(
            body,
            credential,
            authenticator,
            Some(&self.read_port),
        )
    }
}
