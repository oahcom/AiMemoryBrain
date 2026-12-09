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
    /// A stored row or file could not be interpreted.
    Corrupt,
}

/// Namespace-local fence lookup. A projection only speaks for its namespace.
pub trait PublicationFencePort {
    fn fence_projection(
        &self,
        namespace_key: &str,
    ) -> Result<Option<FenceProjection>, FenceLookupError>;
}
