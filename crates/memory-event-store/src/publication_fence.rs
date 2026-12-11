//! Backend-neutral publication fence projection contract.
//!
//! The compiler's publication gate needs to know the authoritative D/I
//! watermark for a namespace. The SQLite fence store owns the durable rows; the
//! compiler only needs this narrow read, so the contract lives here and the
//! concrete adapter implements it without the compiler linking SQLite.

/// Authoritative watermark for one namespace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FenceProjection {
    pub d_fence_generation: u64,
    pub i_permission_epoch: u64,
}

/// A fence lookup that could not be answered. Never a success.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FenceLookupError {
    /// The fence store could not be opened or read.
    Unavailable,
    /// A stored row or file could not be interpreted or failed verification.
    Corrupt,
}

/// Failure when verifying a D-issued fence projection signature.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FenceVerificationError {
    /// No signature or key ID was attached to the projection.
    MissingSignature,
    /// The signer key ID is unknown or untrusted.
    UnknownKeyId,
    /// The cryptographic signature did not match the canonical projection payload.
    InvalidSignature,
}

/// Cryptographic verifier for D-issued namespace and target fence projections.
pub trait FenceSignatureVerifier {
    #[allow(clippy::too_many_arguments)]
    fn verify_namespace_fence(
        &self,
        key_id: &str,
        signature: &str,
        namespace_key: &str,
        issuer: &str,
        d_fence_generation: u64,
        d_commit_cursor: u64,
        i_permission_epoch: u64,
        reason_digest: &str,
    ) -> Result<(), FenceVerificationError>;

    #[allow(clippy::too_many_arguments)]
    fn verify_target_fence(
        &self,
        key_id: &str,
        signature: &str,
        target_kind: &str,
        target_id: &str,
        namespace_key: &str,
        issuer: &str,
        d_fence_generation: u64,
        d_commit_cursor: u64,
        i_permission_epoch: u64,
        reason_digest: &str,
    ) -> Result<(), FenceVerificationError>;
}

/// Namespace-local fence lookup. A projection only speaks for its namespace.
pub trait PublicationFencePort {
    fn fence_projection(
        &self,
        namespace_key: &str,
    ) -> Result<Option<FenceProjection>, FenceLookupError>;
}
