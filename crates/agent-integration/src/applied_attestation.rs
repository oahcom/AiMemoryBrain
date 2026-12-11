//! Content-bound Applied attestations authenticated by an explicit authority.
use sha2::{Digest, Sha256};
use std::fmt;

/// Canonical domain-separated digest algorithm identifier for managed regions
/// across trust boundaries (`AE-02-01A`).
pub const MANAGED_REGION_DIGEST_ALG: &str = "agent-integration/managed-region/v1+sha-256";

/// Identity fields are private; construct validated identities with `new`.
///
/// ```compile_fail
/// use agent_integration::DeliveryIdentity;
/// let _forged = DeliveryIdentity {
///     delivery_id: String::new(),
///     context_id: String::new(),
///     context_session_id: String::new(),
///     target_context_version: 1,
///     adapter_id: String::new(),
///     adapter_instance_id: String::new(),
///     agent_instance_id: String::new(),
///     boundary_id: String::new(),
///     applied_at: String::new(),
/// };
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeliveryIdentity {
    delivery_id: String,
    context_id: String,
    context_session_id: String,
    target_context_version: u64,
    adapter_id: String,
    adapter_instance_id: String,
    agent_instance_id: String,
    boundary_id: String,
    applied_at: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
/// An authority-authenticated proof of application.
///
/// Fields are intentionally private; downstream code must obtain proofs from an authority.
///
/// ```compile_fail
/// use agent_integration::BoundAppliedAttestation;
/// let _forged = BoundAppliedAttestation {
///     delivery_id: String::new(),
///     context_id: String::new(),
///     context_session_id: String::new(),
///     target_context_version: 1,
///     adapter_id: String::new(),
///     adapter_instance_id: String::new(),
///     agent_instance_id: String::new(),
///     boundary_id: String::new(),
///     applied_at: String::new(),
///     managed_region_digest: String::new(),
///     authority_id: String::new(),
///     mac_hex: String::new(),
/// };
/// ```
pub struct BoundAppliedAttestation {
    delivery_id: String,
    context_id: String,
    context_session_id: String,
    target_context_version: u64,
    adapter_id: String,
    adapter_instance_id: String,
    agent_instance_id: String,
    boundary_id: String,
    applied_at: String,
    managed_region_digest: String,
    authority_id: String,
    mac_hex: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BoundDeliveryState {
    Delivered,
    MaterializedLocally,
    Received,
    Accepted,
    Applied,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BoundDeliveryRecord {
    identity: DeliveryIdentity,
    trusted_verifier: AttestationVerifier,
    state: BoundDeliveryState,
    attestation: Option<BoundAppliedAttestation>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AttestationError {
    EmptyField(&'static str),
    IdentityMismatch(&'static str),
    InvalidDigest,
    DigestMismatch,
    InvalidState,
    InvalidAuthority,
    InvalidAttestationSignature,
}

impl fmt::Display for AttestationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyField(field) => write!(f, "empty attestation field: {field}"),
            Self::IdentityMismatch(field) => write!(f, "attestation identity mismatch: {field}"),
            Self::InvalidDigest => f.write_str("invalid managed-region digest"),
            Self::DigestMismatch => f.write_str("managed-region digest mismatch"),
            Self::InvalidState => f.write_str("invalid delivery state"),
            Self::InvalidAuthority => f.write_str("invalid attestation authority"),
            Self::InvalidAttestationSignature => f.write_str("invalid attestation signature"),
        }
    }
}

impl std::error::Error for AttestationError {}

pub struct AttestationAuthority {
    authority_id: String,
    secret_key: [u8; 32],
}

#[derive(Clone, Eq, PartialEq)]
pub struct AttestationVerifier {
    authority_id: String,
    verification_key: [u8; 32],
}

impl fmt::Debug for AttestationVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttestationVerifier")
            .field("authority_id", &self.authority_id)
            .finish_non_exhaustive()
    }
}

pub fn managed_region_digest(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(MANAGED_REGION_DIGEST_ALG.as_bytes());
    append_field(&mut hasher, bytes);
    hex(&hasher.finalize())
}

pub fn verify_managed_region_digest(
    declared: &str,
    actual_bytes: &[u8],
) -> Result<(), AttestationError> {
    if declared.len() != 64
        || !declared
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(AttestationError::InvalidDigest);
    }
    if !constant_time_eq(
        managed_region_digest(actual_bytes).as_bytes(),
        declared.as_bytes(),
    ) {
        return Err(AttestationError::DigestMismatch);
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use fmt::Write;
        write!(&mut output, "{byte:02x}").expect("writing to String cannot fail");
    }
    output
}

fn nonempty(value: &str, field: &'static str) -> Result<(), AttestationError> {
    if value.trim().is_empty() {
        Err(AttestationError::EmptyField(field))
    } else {
        Ok(())
    }
}

fn append_field(hash: &mut Sha256, value: &[u8]) {
    hash.update((value.len() as u64).to_be_bytes());
    hash.update(value);
}

fn mac(key: &[u8; 32], authority_id: &str, identity: &DeliveryIdentity, digest: &str) -> String {
    let mut payload = Sha256::new();
    payload.update(b"agent-integration/applied-attestation/v1");
    append_field(&mut payload, authority_id.as_bytes());
    append_field(&mut payload, identity.delivery_id.as_bytes());
    append_field(&mut payload, identity.context_id.as_bytes());
    append_field(&mut payload, identity.context_session_id.as_bytes());
    append_field(&mut payload, &identity.target_context_version.to_be_bytes());
    append_field(&mut payload, identity.adapter_id.as_bytes());
    append_field(&mut payload, identity.adapter_instance_id.as_bytes());
    append_field(&mut payload, identity.agent_instance_id.as_bytes());
    append_field(&mut payload, identity.boundary_id.as_bytes());
    append_field(&mut payload, identity.applied_at.as_bytes());
    append_field(&mut payload, digest.as_bytes());
    let inner = payload.finalize();

    let mut ipad = [0x36_u8; 64];
    let mut opad = [0x5c_u8; 64];
    for (i, byte) in key.iter().enumerate() {
        ipad[i] ^= byte;
        opad[i] ^= byte;
    }
    let mut inner_hash = Sha256::new();
    inner_hash.update(ipad);
    inner_hash.update(inner);
    let inner_result = inner_hash.finalize();
    let mut outer_hash = Sha256::new();
    outer_hash.update(opad);
    outer_hash.update(inner_result);
    hex(&outer_hash.finalize())
}

impl DeliveryIdentity {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        delivery_id: impl Into<String>,
        context_id: impl Into<String>,
        context_session_id: impl Into<String>,
        target_context_version: u64,
        adapter_id: impl Into<String>,
        adapter_instance_id: impl Into<String>,
        agent_instance_id: impl Into<String>,
        boundary_id: impl Into<String>,
        applied_at: impl Into<String>,
    ) -> Result<Self, AttestationError> {
        let value = Self {
            delivery_id: delivery_id.into(),
            context_id: context_id.into(),
            context_session_id: context_session_id.into(),
            target_context_version,
            adapter_id: adapter_id.into(),
            adapter_instance_id: adapter_instance_id.into(),
            agent_instance_id: agent_instance_id.into(),
            boundary_id: boundary_id.into(),
            applied_at: applied_at.into(),
        };
        value.validate()?;
        Ok(value)
    }

    pub fn validate(&self) -> Result<(), AttestationError> {
        nonempty(&self.delivery_id, "delivery_id")?;
        nonempty(&self.context_id, "context_id")?;
        nonempty(&self.context_session_id, "context_session_id")?;
        nonempty(&self.adapter_id, "adapter_id")?;
        nonempty(&self.adapter_instance_id, "adapter_instance_id")?;
        nonempty(&self.agent_instance_id, "agent_instance_id")?;
        nonempty(&self.boundary_id, "boundary_id")?;
        nonempty(&self.applied_at, "applied_at")
    }

    pub fn delivery_id(&self) -> &str {
        &self.delivery_id
    }
    pub fn context_id(&self) -> &str {
        &self.context_id
    }
    pub fn context_session_id(&self) -> &str {
        &self.context_session_id
    }
    pub fn target_context_version(&self) -> u64 {
        self.target_context_version
    }
    pub fn adapter_id(&self) -> &str {
        &self.adapter_id
    }
    pub fn adapter_instance_id(&self) -> &str {
        &self.adapter_instance_id
    }
    pub fn agent_instance_id(&self) -> &str {
        &self.agent_instance_id
    }
    pub fn boundary_id(&self) -> &str {
        &self.boundary_id
    }
    pub fn applied_at(&self) -> &str {
        &self.applied_at
    }
}

impl AttestationAuthority {
    pub fn verifier(&self) -> AttestationVerifier {
        AttestationVerifier {
            authority_id: self.authority_id.clone(),
            verification_key: self.secret_key,
        }
    }

    pub fn new(
        authority_id: impl Into<String>,
        secret_key: [u8; 32],
    ) -> Result<Self, AttestationError> {
        let authority_id = authority_id.into();
        if authority_id.trim().is_empty() {
            return Err(AttestationError::InvalidAuthority);
        }
        if secret_key.iter().all(|byte| *byte == 0) {
            return Err(AttestationError::InvalidAuthority);
        }
        Ok(Self {
            authority_id,
            secret_key,
        })
    }

    pub fn issue_applied(
        &self,
        identity: &DeliveryIdentity,
        managed_region_bytes: &[u8],
    ) -> Result<BoundAppliedAttestation, AttestationError> {
        identity.validate()?;
        let digest = managed_region_digest(managed_region_bytes);
        let mac_hex = mac(&self.secret_key, &self.authority_id, identity, &digest);
        Ok(BoundAppliedAttestation {
            delivery_id: identity.delivery_id.clone(),
            context_id: identity.context_id.clone(),
            context_session_id: identity.context_session_id.clone(),
            target_context_version: identity.target_context_version,
            adapter_id: identity.adapter_id.clone(),
            adapter_instance_id: identity.adapter_instance_id.clone(),
            agent_instance_id: identity.agent_instance_id.clone(),
            boundary_id: identity.boundary_id.clone(),
            applied_at: identity.applied_at.clone(),
            managed_region_digest: digest,
            authority_id: self.authority_id.clone(),
            mac_hex,
        })
    }

    pub fn verify_applied(
        &self,
        identity: &DeliveryIdentity,
        attestation: &BoundAppliedAttestation,
        managed_region_bytes: &[u8],
    ) -> Result<(), AttestationError> {
        self.verifier()
            .verify_applied(identity, attestation, managed_region_bytes)
    }
}

impl AttestationVerifier {
    pub fn authority_id(&self) -> &str {
        &self.authority_id
    }

    pub fn verify_applied(
        &self,
        identity: &DeliveryIdentity,
        attestation: &BoundAppliedAttestation,
        managed_region_bytes: &[u8],
    ) -> Result<(), AttestationError> {
        attestation.validate_against(identity)?;
        if attestation.authority_id != self.authority_id {
            return Err(AttestationError::InvalidAttestationSignature);
        }
        verify_managed_region_digest(&attestation.managed_region_digest, managed_region_bytes)?;
        let expected = mac(
            &self.verification_key,
            &self.authority_id,
            identity,
            &attestation.managed_region_digest,
        );
        if !constant_time_eq(expected.as_bytes(), attestation.mac_hex.as_bytes()) {
            return Err(AttestationError::InvalidAttestationSignature);
        }
        Ok(())
    }
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0_u8, |diff, (a, b)| diff | (a ^ b))
        == 0
}

impl BoundAppliedAttestation {
    fn validate_against(&self, identity: &DeliveryIdentity) -> Result<(), AttestationError> {
        identity.validate()?;
        for (field, actual, expected) in [
            (
                "delivery_id",
                self.delivery_id.as_str(),
                identity.delivery_id.as_str(),
            ),
            (
                "context_id",
                self.context_id.as_str(),
                identity.context_id.as_str(),
            ),
            (
                "context_session_id",
                self.context_session_id.as_str(),
                identity.context_session_id.as_str(),
            ),
            (
                "adapter_id",
                self.adapter_id.as_str(),
                identity.adapter_id.as_str(),
            ),
            (
                "adapter_instance_id",
                self.adapter_instance_id.as_str(),
                identity.adapter_instance_id.as_str(),
            ),
            (
                "agent_instance_id",
                self.agent_instance_id.as_str(),
                identity.agent_instance_id.as_str(),
            ),
            (
                "boundary_id",
                self.boundary_id.as_str(),
                identity.boundary_id.as_str(),
            ),
            (
                "applied_at",
                self.applied_at.as_str(),
                identity.applied_at.as_str(),
            ),
        ] {
            nonempty(actual, field)?;
            if actual != expected {
                return Err(AttestationError::IdentityMismatch(field));
            }
        }
        if self.target_context_version != identity.target_context_version {
            return Err(AttestationError::IdentityMismatch("target_context_version"));
        }
        nonempty(&self.managed_region_digest, "managed_region_digest")?;
        nonempty(&self.authority_id, "authority_id")?;
        nonempty(&self.mac_hex, "mac_hex")
    }

    pub fn delivery_id(&self) -> &str {
        &self.delivery_id
    }
    pub fn context_id(&self) -> &str {
        &self.context_id
    }
    pub fn context_session_id(&self) -> &str {
        &self.context_session_id
    }
    pub fn target_context_version(&self) -> u64 {
        self.target_context_version
    }
    pub fn adapter_id(&self) -> &str {
        &self.adapter_id
    }
    pub fn adapter_instance_id(&self) -> &str {
        &self.adapter_instance_id
    }
    pub fn agent_instance_id(&self) -> &str {
        &self.agent_instance_id
    }
    pub fn boundary_id(&self) -> &str {
        &self.boundary_id
    }
    pub fn applied_at(&self) -> &str {
        &self.applied_at
    }
    pub fn managed_region_digest(&self) -> &str {
        &self.managed_region_digest
    }
    pub fn authority_id(&self) -> &str {
        &self.authority_id
    }
}

impl BoundDeliveryRecord {
    pub fn new(
        identity: DeliveryIdentity,
        trusted_verifier: AttestationVerifier,
    ) -> Result<Self, AttestationError> {
        identity.validate()?;
        Ok(Self {
            identity,
            trusted_verifier,
            state: BoundDeliveryState::Delivered,
            attestation: None,
        })
    }

    pub fn state(&self) -> BoundDeliveryState {
        self.state
    }

    pub fn mark_materialized_locally(&mut self) -> Result<(), AttestationError> {
        if self.state != BoundDeliveryState::Delivered {
            return Err(AttestationError::InvalidState);
        }
        self.state = BoundDeliveryState::MaterializedLocally;
        Ok(())
    }

    pub fn mark_received(&mut self) -> Result<(), AttestationError> {
        if !matches!(
            self.state,
            BoundDeliveryState::Delivered | BoundDeliveryState::MaterializedLocally
        ) {
            return Err(AttestationError::InvalidState);
        }
        self.state = BoundDeliveryState::Received;
        Ok(())
    }

    pub fn mark_accepted(&mut self) -> Result<(), AttestationError> {
        if self.state != BoundDeliveryState::Received {
            return Err(AttestationError::InvalidState);
        }
        self.state = BoundDeliveryState::Accepted;
        Ok(())
    }

    pub fn verify_and_record_applied(
        &mut self,
        attestation: BoundAppliedAttestation,
        managed_region_bytes: &[u8],
    ) -> Result<(), AttestationError> {
        if self.state != BoundDeliveryState::Accepted {
            return Err(AttestationError::InvalidState);
        }
        self.trusted_verifier
            .verify_applied(&self.identity, &attestation, managed_region_bytes)?;
        self.attestation = Some(attestation);
        self.state = BoundDeliveryState::Applied;
        Ok(())
    }

    pub fn applied_attestation(&self) -> Option<&BoundAppliedAttestation> {
        self.attestation.as_ref()
    }
}
