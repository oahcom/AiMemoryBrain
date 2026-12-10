//! Authoritative D/I fence adapter for compiler publication.
//!
//! RT-19: the compiler no longer links the SQLite fence store. It consumes the
//! backend-neutral [`PublicationFencePort`] and the concrete store implements
//! that port, so this gate stays generic over any durable fence backend.

use crate::{CompilerError, PublicationAuthority, PublicationProof, StagedDerivative, WorkerLease};
use memory_domain::ScopeRef;
use memory_event_store::publication_fence::{
    FenceLookupError, FenceProjection, PublicationFencePort,
};
use std::error::Error;
use std::fmt;

#[derive(Debug)]
pub enum AuthoritativeCompilerFenceError {
    FenceStore(FenceLookupError),
    EmptyScopeList,
    StaleObservedWatermark {
        observed_d_fence_generation: u64,
        authoritative_d_fence_generation: u64,
        observed_i_permission_epoch: u64,
        authoritative_i_permission_epoch: u64,
    },
}

impl fmt::Display for AuthoritativeCompilerFenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FenceStore(error) => write!(f, "authoritative fence store: {error:?}"),
            Self::EmptyScopeList => write!(f, "publication scope list is empty"),
            Self::StaleObservedWatermark {
                observed_d_fence_generation,
                authoritative_d_fence_generation,
                observed_i_permission_epoch,
                authoritative_i_permission_epoch,
            } => write!(
                f,
                "stale observed authority watermark: D observed={observed_d_fence_generation}, authoritative={authoritative_d_fence_generation}; I observed={observed_i_permission_epoch}, authoritative={authoritative_i_permission_epoch}"
            ),
        }
    }
}

impl Error for AuthoritativeCompilerFenceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::FenceStore(_) => None,
            Self::EmptyScopeList | Self::StaleObservedWatermark { .. } => None,
        }
    }
}

impl From<FenceLookupError> for AuthoritativeCompilerFenceError {
    fn from(error: FenceLookupError) -> Self {
        Self::FenceStore(error)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthoritativeCompilerFenceDecision {
    Allowed,
    Suppressed {
        fenced_namespace_key: String,
        authoritative_projection: FenceProjection,
    },
}

#[derive(Clone, Debug)]
pub struct AuthoritativeCompilerFenceGate<P: PublicationFencePort> {
    fence: P,
}

impl<P: PublicationFencePort> AuthoritativeCompilerFenceGate<P> {
    pub fn from_fence(fence: P) -> Self {
        Self { fence }
    }

    pub fn evaluate_scopes(
        &self,
        scope_refs: &[ScopeRef],
        observed_d_fence_generation: u64,
        observed_i_permission_epoch: u64,
    ) -> Result<AuthoritativeCompilerFenceDecision, AuthoritativeCompilerFenceError> {
        if scope_refs.is_empty() {
            return Err(AuthoritativeCompilerFenceError::EmptyScopeList);
        }

        let Some((namespace_key, fenced)) = self.find_stale_or_fenced(
            scope_refs,
            observed_d_fence_generation,
            observed_i_permission_epoch,
        )?
        else {
            return Ok(AuthoritativeCompilerFenceDecision::Allowed);
        };

        Ok(AuthoritativeCompilerFenceDecision::Suppressed {
            fenced_namespace_key: namespace_key,
            authoritative_projection: fenced,
        })
    }

    /// Namespace-local stance: a projection only speaks for its own namespace.
    ///
    /// There is no cross-namespace maximum, so a scope whose namespace carries
    /// no D projection is unaffected by projections recorded elsewhere.
    ///
    /// All scopes are scanned before returning a suppression decision so that a
    /// stale observed watermark on a later scope is never masked by an earlier
    /// fenced scope.
    fn find_stale_or_fenced(
        &self,
        scope_refs: &[ScopeRef],
        observed_d_fence_generation: u64,
        observed_i_permission_epoch: u64,
    ) -> Result<Option<(String, FenceProjection)>, AuthoritativeCompilerFenceError> {
        let mut first_fenced: Option<(String, FenceProjection)> = None;
        for scope in scope_refs {
            let Some(projection) = self.fence.fence_projection(&scope.namespace_key)? else {
                continue;
            };

            if observed_d_fence_generation < projection.d_fence_generation
                || observed_i_permission_epoch < projection.i_permission_epoch
            {
                return Err(AuthoritativeCompilerFenceError::StaleObservedWatermark {
                    observed_d_fence_generation,
                    authoritative_d_fence_generation: projection.d_fence_generation,
                    observed_i_permission_epoch,
                    authoritative_i_permission_epoch: projection.i_permission_epoch,
                });
            }

            if first_fenced.is_none() {
                first_fenced = Some((scope.namespace_key.clone(), projection));
            }
        }

        Ok(first_fenced)
    }
}

pub struct AuthoritativeFencePublicationAuthority<A: PublicationAuthority, P: PublicationFencePort>
{
    inner: A,
    gate: AuthoritativeCompilerFenceGate<P>,
    scope_refs: Vec<ScopeRef>,
    observed_d_fence_generation: u64,
    observed_i_permission_epoch: u64,
}

impl<A: PublicationAuthority, P: PublicationFencePort>
    AuthoritativeFencePublicationAuthority<A, P>
{
    pub fn new(
        inner: A,
        gate: AuthoritativeCompilerFenceGate<P>,
        scope_refs: Vec<ScopeRef>,
        observed_d_fence_generation: u64,
        observed_i_permission_epoch: u64,
    ) -> Self {
        Self {
            inner,
            gate,
            scope_refs,
            observed_d_fence_generation,
            observed_i_permission_epoch,
        }
    }
}

impl<A: PublicationAuthority, P: PublicationFencePort> PublicationAuthority
    for AuthoritativeFencePublicationAuthority<A, P>
{
    fn obtain_proof(
        &mut self,
        staged: &StagedDerivative,
        lease: &WorkerLease,
    ) -> Result<PublicationProof, CompilerError> {
        match self.gate.evaluate_scopes(
            &self.scope_refs,
            self.observed_d_fence_generation,
            self.observed_i_permission_epoch,
        ) {
            Ok(AuthoritativeCompilerFenceDecision::Suppressed { .. }) => {
                return Err(CompilerError::PublicationSuppressed);
            }
            Err(_) => {
                return Err(CompilerError::AdmissionLedgerFailure);
            }
            Ok(AuthoritativeCompilerFenceDecision::Allowed) => {}
        }

        let proof = self.inner.obtain_proof(staged, lease)?;

        // Re-observe the authoritative D/I fence after proof acquisition.
        // A fence installed while the inner authority is obtaining its proof
        // must suppress this publication.
        match self.gate.evaluate_scopes(
            &self.scope_refs,
            self.observed_d_fence_generation,
            self.observed_i_permission_epoch,
        ) {
            Ok(AuthoritativeCompilerFenceDecision::Allowed) => Ok(proof),
            Ok(AuthoritativeCompilerFenceDecision::Suppressed { .. }) => {
                Err(CompilerError::PublicationSuppressed)
            }
            Err(_) => Err(CompilerError::AdmissionLedgerFailure),
        }
    }
}
