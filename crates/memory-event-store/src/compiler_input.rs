//! Backend-neutral read contract for a durable compile intent.
//!
//! The SQLite event store owns the only trustworthy source of these rows; the
//! compiler only needs the fields below to build its `AcceptedEvent`. Keeping
//! the contract here lets the compiler stay free of any concrete adapter while
//! the SQLite crate implements it for `PendingCompileIntent`.

/// One durable outbox intent, reduced to the fields compiler ingestion reads.
pub trait CompileIntent {
    fn event_id(&self) -> &str;

    fn receipt_id(&self) -> &str;

    /// Digest the store issued for the accepted receipt.
    fn receipt_payload_digest(&self) -> &str;

    /// Digest the producer put on the envelope.
    fn envelope_payload_digest(&self) -> &str;

    /// Exact accepted bytes; callers must not decode lossily.
    fn payload_bytes(&self) -> Vec<u8>;
}
