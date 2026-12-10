use std::path::Path;

use crate::memory_read::{MemoryReadPort, MemoryReadPortError};
use crate::sqlite_memory_read::{default_read_pool_size, SqliteMemoryReadPort};
use crate::transport_auth::TransportAuthPolicy;
use crate::{
    handle_request_body_with_production_policy,
    handle_request_body_with_transport_authenticator_and_memory_port, RequestOutcome,
    TransportAuthenticator, DEFAULT_REQUEST_DEADLINE_MS,
};

/// Production BMCP composition for file-backed SQLite memory reads.
///
/// Uses a bounded read-only SQLite connection pool (`SQLITE_OPEN_READ_ONLY` +
/// `PRAGMA query_only = ON`) so concurrent readers do not serialize behind a
/// single mutex.
pub struct ProductionMemoryReadComposition {
    read_port: SqliteMemoryReadPort,
}

impl ProductionMemoryReadComposition {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, MemoryReadPortError> {
        Self::open_with_pool_size(path, default_read_pool_size())
    }

    pub fn open_with_pool_size(
        path: impl AsRef<Path>,
        pool_size: usize,
    ) -> Result<Self, MemoryReadPortError> {
        let read_port = SqliteMemoryReadPort::open_read_only_pool(path, pool_size)?;
        Ok(Self { read_port })
    }

    pub fn pool_size(&self) -> usize {
        self.read_port.pool_size()
    }

    pub fn read_port(&self) -> &dyn MemoryReadPort {
        &self.read_port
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

    /// Zero-trust production request handler enforcing:
    /// - `APPROVED_TOOLS_CATALOG_SHA256` integrity verification,
    /// - `TransportAuthPolicy` (audience, permission epoch, expiry, replay),
    /// - anti-enumeration tool catalog visibility & opaque errors, and
    /// - P0–P3 / CoDel admission quotas.
    pub fn handle_request_zero_trust(
        &self,
        body: &[u8],
        credential: &[u8],
        authenticator: &dyn TransportAuthenticator,
        auth_policy: &TransportAuthPolicy,
    ) -> RequestOutcome {
        handle_request_body_with_production_policy(
            body,
            DEFAULT_REQUEST_DEADLINE_MS,
            credential,
            authenticator,
            auth_policy,
            Some(&self.read_port),
        )
    }
}
