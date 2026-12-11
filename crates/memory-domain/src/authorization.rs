use std::collections::BTreeSet;

use crate::{is_rfc3339_utc, is_sha256_hex, DomainError, IssuerId, OpaqueId};

pub(crate) const I_DEV_BASELINE_ISSUER_LITERAL: &str = "i-owner-proxy/dev-baseline-v1";
pub(crate) const I_DEV_BASELINE_ATTESTOR_LITERAL: &str = "i-attestor-proxy/dev-baseline-v1";

/// I-owner-proxy dev-baseline trust anchor
/// (`I-OWNER-DECISION-AUTHORIZATION-DECISION-001` §2.2).
///
/// Only exported in test builds or when the `dev-baseline` feature is enabled.
#[cfg(any(test, feature = "dev-baseline"))]
pub const I_DEV_BASELINE_ISSUER: &str = I_DEV_BASELINE_ISSUER_LITERAL;

/// Deliberately distinct from [`I_DEV_BASELINE_ISSUER`].
///
/// Only exported in test builds or when the `dev-baseline` feature is enabled.
#[cfg(any(test, feature = "dev-baseline"))]
pub const I_DEV_BASELINE_ATTESTOR: &str = I_DEV_BASELINE_ATTESTOR_LITERAL;

const fn issuer_str_eq(left: &str, right: &str) -> bool {
    let left = left.as_bytes();
    let right = right.as_bytes();

    if left.len() != right.len() {
        return false;
    }

    let mut i = 0;
    while i < left.len() {
        if left[i] != right[i] {
            return false;
        }
        i += 1;
    }

    true
}

const fn issuer_has_prefix(value: &str, prefix: &str) -> bool {
    let value = value.as_bytes();
    let prefix = prefix.as_bytes();

    if prefix.len() > value.len() {
        return false;
    }

    let mut i = 0;
    while i < prefix.len() {
        if value[i] != prefix[i] {
            return false;
        }
        i += 1;
    }

    true
}

const _: () = {
    assert!(
        !issuer_str_eq(
            I_DEV_BASELINE_ISSUER_LITERAL,
            I_DEV_BASELINE_ATTESTOR_LITERAL
        ),
        "I decision and attestor issuer identifiers must be distinct"
    );

    assert!(
        issuer_has_prefix(I_DEV_BASELINE_ISSUER_LITERAL, "i-owner-proxy/"),
        "I decision issuer must use the i-owner-proxy/ prefix"
    );

    assert!(
        issuer_has_prefix(I_DEV_BASELINE_ATTESTOR_LITERAL, "i-attestor-proxy/"),
        "I attestor issuer must use the i-attestor-proxy/ prefix"
    );

    assert!(
        !issuer_has_prefix(I_DEV_BASELINE_ISSUER_LITERAL, "i-attestor-proxy/"),
        "I decision issuer must not use the attestor issuer prefix"
    );

    assert!(
        !issuer_has_prefix(I_DEV_BASELINE_ATTESTOR_LITERAL, "i-owner-proxy/"),
        "I attestor issuer must not use the decision issuer prefix"
    );
};

// ---------------------------------------------------------------------------
// Trusted issuer policy
// ---------------------------------------------------------------------------

/// Environment-injected allowlist of trusted authorization/attestation issuers.
///
/// Empty policies fail closed: no issuer is trusted unless explicitly allowed.
/// Dev-baseline issuers are rejected unless `allow_dev_baseline` is explicitly
/// enabled in test or `dev-baseline` builds.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TrustedIssuerPolicy {
    allowed_issuers: BTreeSet<String>,
    allow_dev_baseline: bool,
}

impl TrustedIssuerPolicy {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers one trusted production issuer identifier.
    ///
    /// Dev-baseline issuer literals cannot be added via this production API.
    pub fn allow(mut self, issuer: IssuerId) -> Result<Self, DomainError> {
        if is_dev_baseline_literal(issuer.as_str()) {
            return Err(DomainError::InvalidCanonicalCommitField("issuer"));
        }
        self.allowed_issuers.insert(issuer.as_str().to_owned());
        Ok(self)
    }

    /// Constructs a policy trusting the dev-baseline decision issuer.
    #[cfg(any(test, feature = "dev-baseline"))]
    pub fn dev_baseline_decision() -> Self {
        let mut allowed_issuers = BTreeSet::new();
        allowed_issuers.insert(I_DEV_BASELINE_ISSUER_LITERAL.to_owned());
        Self {
            allowed_issuers,
            allow_dev_baseline: true,
        }
    }

    /// Constructs a policy trusting the dev-baseline attestor issuer.
    #[cfg(any(test, feature = "dev-baseline"))]
    pub fn dev_baseline_attestor() -> Self {
        let mut allowed_issuers = BTreeSet::new();
        allowed_issuers.insert(I_DEV_BASELINE_ATTESTOR_LITERAL.to_owned());
        Self {
            allowed_issuers,
            allow_dev_baseline: true,
        }
    }

    pub fn validate_issuer(&self, issuer: &IssuerId) -> Result<(), DomainError> {
        if is_dev_baseline_literal(issuer.as_str()) && !self.allow_dev_baseline {
            return Err(DomainError::InvalidCanonicalCommitField("issuer"));
        }
        if !self.allowed_issuers.contains(issuer.as_str()) {
            return Err(DomainError::InvalidCanonicalCommitField("issuer"));
        }
        Ok(())
    }
}

fn is_dev_baseline_literal(issuer: &str) -> bool {
    issuer == I_DEV_BASELINE_ISSUER_LITERAL || issuer == I_DEV_BASELINE_ATTESTOR_LITERAL
}

// ---------------------------------------------------------------------------
// Authorization decision
// ---------------------------------------------------------------------------

/// Terminal disposition of a recorded authorization decision (§2.1).
///
/// Serialized as `Approved` / `Denied` / `Conditional`, matching the durable
/// `decision_kind` column literal required by §3.1.
#[derive(serde::Serialize, serde::Deserialize, Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthorizationDecisionKind {
    Approved,
    Denied,
    Conditional,
}

/// The content an issued authorization decision carries (§2.1).
///
/// **Deserialization is validated**: `Deserialize` routes through
/// [`validate_authorization_decision_data`] with `deny_unknown_fields`, so a
/// decoded value cannot carry an unsupported issuer, empty id, non-hex digest,
/// non-RFC-3339 timestamp, or the reserved unbound sentinel.
#[derive(serde::Serialize, Clone, Debug, Eq, PartialEq)]
pub struct AuthorizationDecisionData {
    pub decision_id: OpaqueId,
    pub issuer: IssuerId,
    pub subject_digest: OpaqueId,
    pub issued_at: String,
    pub decision_kind: AuthorizationDecisionKind,
}

impl AuthorizationDecisionData {
    pub fn new(
        decision_id: OpaqueId,
        issuer: IssuerId,
        subject_digest: OpaqueId,
        issued_at: String,
        decision_kind: AuthorizationDecisionKind,
    ) -> Result<Self, DomainError> {
        let data = Self {
            decision_id,
            issuer,
            subject_digest,
            issued_at,
            decision_kind,
        };
        validate_authorization_decision_data(&data)?;
        Ok(data)
    }
}

impl<'de> serde::Deserialize<'de> for AuthorizationDecisionData {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;

        let wire = AuthorizationDecisionIssuedWire::deserialize(deserializer)?;
        let data = AuthorizationDecisionData {
            decision_id: wire.decision_id,
            issuer: IssuerId::new(wire.issuer)
                .map_err(|error| Error::custom(format!("invalid issuer: {error:?}")))?,
            subject_digest: wire.subject_digest,
            issued_at: wire.issued_at,
            decision_kind: wire.decision_kind,
        };

        validate_authorization_decision_data(&data).map_err(|error| {
            Error::custom(format!("invalid authorization decision data: {error:?}"))
        })?;
        Ok(data)
    }
}

/// Sealed, non-deserializable proof that an [`AuthorizationDecisionRef`] passed
/// [`TrustedIssuerPolicy`] and approval/expiry verification.
///
/// ```compile_fail
/// use memory_domain::VerifiedAuthorizationProof;
/// let _: VerifiedAuthorizationProof = serde_json::from_str("{}").unwrap();
/// ```
///
/// ```compile_fail
/// use memory_domain::VerifiedAuthorizationProof;
/// let _ = VerifiedAuthorizationProof { decision_id: unreachable!() };
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedAuthorizationProof {
    decision_id: OpaqueId,
    issuer: IssuerId,
    subject_digest: OpaqueId,
    issued_at: String,
    expires_at: Option<String>,
    decision_kind: AuthorizationDecisionKind,
}

impl VerifiedAuthorizationProof {
    /// Verifies that `reference` carries an `Approved` decision from an issuer
    /// trusted by `policy`, issued at or before `now_utc`, and not expired.
    pub fn verify_against_policy(
        reference: &AuthorizationDecisionRef,
        policy: &TrustedIssuerPolicy,
        expires_at: Option<&str>,
        now_utc: &str,
    ) -> Result<Self, DomainError> {
        if !is_rfc3339_utc(now_utc) {
            return Err(DomainError::InvalidCanonicalCommitField("now_utc"));
        }

        let data = reference
            .data()
            .ok_or(DomainError::MissingAuthorizationDecision)?;

        if data.decision_kind != AuthorizationDecisionKind::Approved {
            return Err(DomainError::MissingAuthorizationDecision);
        }

        policy.validate_issuer(&data.issuer)?;

        if !is_sha256_hex(data.subject_digest.as_str()) {
            return Err(DomainError::InvalidCanonicalCommitField("subject_digest"));
        }

        if !is_rfc3339_utc(&data.issued_at) || data.issued_at.as_str() > now_utc {
            return Err(DomainError::InvalidCanonicalCommitField("issued_at"));
        }

        let validated_expires = match expires_at {
            Some(exp) => {
                if !is_rfc3339_utc(exp) || exp <= now_utc {
                    return Err(DomainError::InvalidCanonicalCommitField("expires_at"));
                }
                Some(exp.to_owned())
            }
            None => None,
        };

        Ok(Self {
            decision_id: data.decision_id.clone(),
            issuer: data.issuer.clone(),
            subject_digest: data.subject_digest.clone(),
            issued_at: data.issued_at.clone(),
            expires_at: validated_expires,
            decision_kind: data.decision_kind,
        })
    }

    pub fn decision_id(&self) -> &OpaqueId {
        &self.decision_id
    }

    pub fn issuer(&self) -> &IssuerId {
        &self.issuer
    }

    pub fn subject_digest(&self) -> &OpaqueId {
        &self.subject_digest
    }

    pub fn issued_at(&self) -> &str {
        &self.issued_at
    }

    pub fn expires_at(&self) -> Option<&str> {
        self.expires_at.as_deref()
    }

    pub const fn decision_kind(&self) -> AuthorizationDecisionKind {
        self.decision_kind
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum AuthorizationDecisionRefState {
    Absent,
    Pending,
    Unbound(OpaqueId),
    Issued(AuthorizationDecisionData),
}

/// Authorization decision presence and issued content.
///
/// Four states: `Absent` blocks publication, `Pending` is a legacy placeholder,
/// `Unbound` preserves the legacy id-only candidate without establishing
/// evidence, and `Issued` carries the five fields §4.2 compares against a
/// durable row. No state independently establishes authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthorizationDecisionRef {
    state: AuthorizationDecisionRefState,
}

fn unbound_decision_data(decision_id: OpaqueId) -> AuthorizationDecisionData {
    AuthorizationDecisionData {
        decision_id,
        issuer: IssuerId::new(I_DEV_BASELINE_ISSUER_LITERAL)
            .expect("the dev-baseline issuer literal is a valid opaque id"),
        subject_digest: OpaqueId::new("0".repeat(64))
            .expect("64 lowercase hexadecimal zeroes are a valid opaque id"),
        issued_at: "1970-01-01T00:00:00Z".to_owned(),
        decision_kind: AuthorizationDecisionKind::Conditional,
    }
}

fn is_unbound_decision_data(data: &AuthorizationDecisionData) -> bool {
    data.issuer.as_str() == I_DEV_BASELINE_ISSUER_LITERAL
        && data.subject_digest.as_str()
            == "0000000000000000000000000000000000000000000000000000000000000000"
        && data.issued_at == "1970-01-01T00:00:00Z"
        && data.decision_kind == AuthorizationDecisionKind::Conditional
}

impl AuthorizationDecisionRef {
    /// Explicit absence. `FactRevision::validate` rejects a fact carrying this.
    pub const fn absent() -> Self {
        Self {
            state: AuthorizationDecisionRefState::Absent,
        }
    }

    /// Legacy placeholder. Public, and therefore never proof of an I-issued
    /// decision.
    pub const fn pending_i() -> Self {
        Self {
            state: AuthorizationDecisionRefState::Pending,
        }
    }

    /// Construct an unbound candidate when only an id is at hand.
    ///
    /// The id is retained for legacy wire compatibility, but the candidate
    /// carries no decision evidence. Complete data must be supplied through
    /// `from_issued_data`.
    pub fn issued(decision_id: OpaqueId) -> Self {
        Self {
            state: AuthorizationDecisionRefState::Unbound(decision_id),
        }
    }

    /// Construct a candidate from complete issued data. Confers no authority.
    pub fn from_issued_data(data: AuthorizationDecisionData) -> Result<Self, DomainError> {
        validate_authorization_decision_data(&data)?;
        Ok(Self {
            state: AuthorizationDecisionRefState::Issued(data),
        })
    }

    pub const fn is_absent(&self) -> bool {
        matches!(self.state, AuthorizationDecisionRefState::Absent)
    }

    pub const fn is_pending(&self) -> bool {
        matches!(self.state, AuthorizationDecisionRefState::Pending)
    }

    pub const fn is_unbound(&self) -> bool {
        matches!(self.state, AuthorizationDecisionRefState::Unbound(_))
    }

    /// Returns true only when this reference carries validated issued data with
    /// `AuthorizationDecisionKind::Approved`.
    pub fn is_approved(&self) -> bool {
        matches!(
            &self.state,
            AuthorizationDecisionRefState::Issued(data)
                if data.decision_kind == AuthorizationDecisionKind::Approved
        )
    }

    /// The validated issued content, if this reference carries any.
    ///
    /// An id-only `Unbound` candidate deliberately returns `None`, because
    /// callers use this accessor as the evidence-presence gate.
    pub fn data(&self) -> Option<&AuthorizationDecisionData> {
        match &self.state {
            AuthorizationDecisionRefState::Absent
            | AuthorizationDecisionRefState::Pending
            | AuthorizationDecisionRefState::Unbound(_) => None,
            AuthorizationDecisionRefState::Issued(data) => Some(data),
        }
    }
}

fn validate_authorization_decision_data(
    data: &AuthorizationDecisionData,
) -> Result<(), DomainError> {
    if data.decision_id.as_str().trim().is_empty() {
        return Err(DomainError::EmptyId);
    }
    #[cfg(any(test, feature = "dev-baseline"))]
    if data.issuer.as_str() != I_DEV_BASELINE_ISSUER_LITERAL {
        return Err(DomainError::InvalidCanonicalCommitField("issuer"));
    }
    #[cfg(not(any(test, feature = "dev-baseline")))]
    if is_dev_baseline_literal(data.issuer.as_str()) {
        return Err(DomainError::InvalidCanonicalCommitField("issuer"));
    }
    if !is_sha256_hex(data.subject_digest.as_str()) {
        return Err(DomainError::InvalidCanonicalCommitField("subject_digest"));
    }
    if !is_rfc3339_utc(&data.issued_at) {
        return Err(DomainError::InvalidCanonicalCommitField("issued_at"));
    }
    if is_unbound_decision_data(data) {
        return Err(DomainError::InvalidCanonicalCommitField("issued_data"));
    }
    Ok(())
}

impl serde::Serialize for AuthorizationDecisionRef {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match &self.state {
            AuthorizationDecisionRefState::Absent => serializer.serialize_str("absent"),
            AuthorizationDecisionRefState::Pending => {
                serializer.serialize_unit_struct("AuthorizationDecisionRef")
            }
            AuthorizationDecisionRefState::Unbound(decision_id) => {
                let data = unbound_decision_data(decision_id.clone());
                use serde::ser::SerializeStruct;

                let mut object = serializer.serialize_struct("AuthorizationDecisionRef", 5)?;
                object.serialize_field("decision_id", &data.decision_id)?;
                object.serialize_field("issuer", &data.issuer)?;
                object.serialize_field("subject_digest", &data.subject_digest)?;
                object.serialize_field("issued_at", &data.issued_at)?;
                object.serialize_field("decision_kind", &data.decision_kind)?;
                object.end()
            }
            AuthorizationDecisionRefState::Issued(data) => {
                use serde::ser::SerializeStruct;

                let mut object = serializer.serialize_struct("AuthorizationDecisionRef", 5)?;
                object.serialize_field("decision_id", &data.decision_id)?;
                object.serialize_field("issuer", &data.issuer)?;
                object.serialize_field("subject_digest", &data.subject_digest)?;
                object.serialize_field("issued_at", &data.issued_at)?;
                object.serialize_field("decision_kind", &data.decision_kind)?;
                object.end()
            }
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorizationDecisionIssuedWire {
    decision_id: OpaqueId,
    issuer: String,
    subject_digest: OpaqueId,
    issued_at: String,
    decision_kind: AuthorizationDecisionKind,
}

struct AuthorizationDecisionRefVisitor;

impl<'de> serde::de::Visitor<'de> for AuthorizationDecisionRefVisitor {
    type Value = AuthorizationDecisionRef;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(
            "the absent marker, the legacy pending unit/string value, or a flat issued \
             authorization decision object",
        )
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(AuthorizationDecisionRef::pending_i())
    }

    fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(AuthorizationDecisionRef::pending_i())
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
        match value {
            "absent" => Ok(AuthorizationDecisionRef::absent()),
            "pending_i" => Ok(AuthorizationDecisionRef::pending_i()),
            _ => Err(E::custom("unknown authorization decision reference marker")),
        }
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        use serde::de::Error;

        let wire: AuthorizationDecisionIssuedWire =
            serde::Deserialize::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;

        let data = AuthorizationDecisionData {
            decision_id: wire.decision_id,
            issuer: IssuerId::new(wire.issuer)
                .map_err(|error| Error::custom(format!("invalid issuer: {error:?}")))?,
            subject_digest: wire.subject_digest,
            issued_at: wire.issued_at,
            decision_kind: wire.decision_kind,
        };

        if is_unbound_decision_data(&data) {
            return Ok(AuthorizationDecisionRef::issued(data.decision_id));
        }

        AuthorizationDecisionRef::from_issued_data(data).map_err(|error| {
            Error::custom(format!("invalid issued authorization decision: {error:?}"))
        })
    }
}

impl<'de> serde::Deserialize<'de> for AuthorizationDecisionRef {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(AuthorizationDecisionRefVisitor)
    }
}

// ---------------------------------------------------------------------------
// Attestor
// ---------------------------------------------------------------------------

/// The content an issued attestation carries (§2.3).
///
/// **Deserialization is validated**: `Deserialize` routes through
/// [`validate_attestor_data`] with `deny_unknown_fields`.
#[derive(serde::Serialize, Clone, Debug, Eq, PartialEq)]
pub struct AttestorData {
    pub attestation_id: OpaqueId,
    pub issuer: IssuerId,
    pub subject_digest: OpaqueId,
    pub issued_at: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum AttestorRefState {
    Pending,
    Issued(AttestorData),
}

/// An attestor reference is a candidate only. Authority comes from the matching
/// durable `i_attestations` row, never from this value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AttestorRef {
    state: AttestorRefState,
}

impl AttestorRef {
    pub const fn pending_i() -> Self {
        Self {
            state: AttestorRefState::Pending,
        }
    }

    /// Construct a candidate from complete attestation data. Confers no authority.
    pub fn from_issued_data(data: AttestorData) -> Result<Self, DomainError> {
        validate_attestor_data(&data)?;
        Ok(Self {
            state: AttestorRefState::Issued(data),
        })
    }

    pub const fn is_pending(&self) -> bool {
        matches!(self.state, AttestorRefState::Pending)
    }

    /// The issued content, if this reference carries any.
    pub fn data(&self) -> Option<&AttestorData> {
        match &self.state {
            AttestorRefState::Pending => None,
            AttestorRefState::Issued(data) => Some(data),
        }
    }
}

fn validate_attestor_data(data: &AttestorData) -> Result<(), DomainError> {
    if data.attestation_id.as_str().trim().is_empty() {
        return Err(DomainError::EmptyId);
    }
    #[cfg(any(test, feature = "dev-baseline"))]
    if data.issuer.as_str() != I_DEV_BASELINE_ATTESTOR_LITERAL {
        return Err(DomainError::InvalidCanonicalCommitField("issuer"));
    }
    #[cfg(not(any(test, feature = "dev-baseline")))]
    if is_dev_baseline_literal(data.issuer.as_str()) {
        return Err(DomainError::InvalidCanonicalCommitField("issuer"));
    }
    if !is_sha256_hex(data.subject_digest.as_str()) {
        return Err(DomainError::InvalidCanonicalCommitField("subject_digest"));
    }
    if !is_rfc3339_utc(&data.issued_at) {
        return Err(DomainError::InvalidCanonicalCommitField("issued_at"));
    }
    Ok(())
}

impl<'de> serde::Deserialize<'de> for AttestorData {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;

        let wire = AttestorIssuedWire::deserialize(deserializer)?;
        let data = AttestorData {
            attestation_id: wire.attestation_id,
            issuer: IssuerId::new(wire.issuer)
                .map_err(|error| Error::custom(format!("invalid issuer: {error:?}")))?,
            subject_digest: wire.subject_digest,
            issued_at: wire.issued_at,
        };

        validate_attestor_data(&data)
            .map_err(|error| Error::custom(format!("invalid attestor data: {error:?}")))?;
        Ok(data)
    }
}

impl serde::Serialize for AttestorRef {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match &self.state {
            AttestorRefState::Pending => serializer.serialize_unit_struct("AttestorRef"),
            AttestorRefState::Issued(data) => {
                use serde::ser::SerializeStruct;

                let mut object = serializer.serialize_struct("AttestorRef", 4)?;
                object.serialize_field("attestation_id", &data.attestation_id)?;
                object.serialize_field("issuer", &data.issuer)?;
                object.serialize_field("subject_digest", &data.subject_digest)?;
                object.serialize_field("issued_at", &data.issued_at)?;
                object.end()
            }
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AttestorIssuedWire {
    attestation_id: OpaqueId,
    issuer: String,
    subject_digest: OpaqueId,
    issued_at: String,
}

struct AttestorRefVisitor;

impl<'de> serde::de::Visitor<'de> for AttestorRefVisitor {
    type Value = AttestorRef;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("the legacy attestor unit value or a flat issued attestor object")
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(AttestorRef::pending_i())
    }

    fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(AttestorRef::pending_i())
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
        match value {
            "pending_i" => Ok(AttestorRef::pending_i()),
            _ => Err(E::custom("unknown attestor reference marker")),
        }
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        use serde::de::Error;

        let wire: AttestorIssuedWire =
            serde::Deserialize::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;

        let data = AttestorData {
            attestation_id: wire.attestation_id,
            issuer: IssuerId::new(wire.issuer)
                .map_err(|error| Error::custom(format!("invalid issuer: {error:?}")))?,
            subject_digest: wire.subject_digest,
            issued_at: wire.issued_at,
        };

        AttestorRef::from_issued_data(data)
            .map_err(|error| Error::custom(format!("invalid issued attestor: {error:?}")))
    }
}

impl<'de> serde::Deserialize<'de> for AttestorRef {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(AttestorRefVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_attestor_data() -> AttestorData {
        AttestorData {
            attestation_id: OpaqueId::new("attestation-domain-test").unwrap(),
            issuer: IssuerId::new(I_DEV_BASELINE_ATTESTOR).unwrap(),
            subject_digest: OpaqueId::new("a".repeat(64)).unwrap(),
            issued_at: "2026-11-22T00:00:00Z".to_owned(),
        }
    }

    fn valid_decision_data() -> AuthorizationDecisionData {
        AuthorizationDecisionData {
            decision_id: OpaqueId::new("authorization-domain-test").unwrap(),
            issuer: IssuerId::new(I_DEV_BASELINE_ISSUER).unwrap(),
            subject_digest: OpaqueId::new("a".repeat(64)).unwrap(),
            issued_at: "2026-11-22T00:00:00Z".to_owned(),
            decision_kind: AuthorizationDecisionKind::Approved,
        }
    }

    #[test]
    fn attestor_data_accepts_valid_issued_data() {
        assert!(validate_attestor_data(&valid_attestor_data()).is_ok());
    }

    #[test]
    fn attestor_data_rejects_unsupported_issuer() {
        let mut data = valid_attestor_data();
        data.issuer = IssuerId::new("someone-else").unwrap();

        assert_eq!(
            validate_attestor_data(&data),
            Err(DomainError::InvalidCanonicalCommitField("issuer"))
        );
    }

    #[test]
    fn the_decision_issuer_is_refused() {
        let mut data = valid_attestor_data();
        data.issuer = IssuerId::new(I_DEV_BASELINE_ISSUER).unwrap();
        assert_eq!(
            validate_attestor_data(&data).unwrap_err(),
            DomainError::InvalidCanonicalCommitField("issuer")
        );
    }

    #[test]
    fn attestor_data_rejects_non_hex_subject_digest() {
        let mut data = valid_attestor_data();
        data.subject_digest = OpaqueId::new("not-a-digest").unwrap();

        assert_eq!(
            validate_attestor_data(&data),
            Err(DomainError::InvalidCanonicalCommitField("subject_digest"))
        );
    }

    #[test]
    fn attestor_data_rejects_non_rfc3339_issued_at() {
        let mut data = valid_attestor_data();
        data.issued_at = "yesterday".to_owned();

        assert_eq!(
            validate_attestor_data(&data),
            Err(DomainError::InvalidCanonicalCommitField("issued_at"))
        );
    }

    #[test]
    fn attestor_data_deserialize_rejects_unsupported_issuer() {
        let json = format!(
            r#"{{"attestation_id":"attestation-domain-test","issuer":"someone-else","subject_digest":"{}","issued_at":"2026-11-22T00:00:00Z"}}"#,
            "a".repeat(64)
        );

        assert_eq!(
            serde_json::from_str::<AttestorData>(&json).map_err(|error| error.to_string()),
            Err("invalid attestor data: InvalidCanonicalCommitField(\"issuer\")".to_owned())
        );
    }

    #[test]
    fn attestor_data_deserialize_rejects_empty_attestation_id() {
        let json = format!(
            r#"{{"attestation_id":"","issuer":"{I_DEV_BASELINE_ATTESTOR}","subject_digest":"{}","issued_at":"2026-11-22T00:00:00Z"}}"#,
            "a".repeat(64)
        );

        assert!(serde_json::from_str::<AttestorData>(&json).is_err());
    }

    #[test]
    fn authorization_decision_data_deserialize_validates_fields_and_denies_unknown() {
        let bad_issuer = format!(
            r#"{{"decision_id":"d-1","issuer":"someone-else","subject_digest":"{}","issued_at":"2026-11-22T00:00:00Z","decision_kind":"Approved"}}"#,
            "a".repeat(64)
        );
        assert!(serde_json::from_str::<AuthorizationDecisionData>(&bad_issuer).is_err());

        let unknown_field = format!(
            r#"{{"decision_id":"d-1","issuer":"{I_DEV_BASELINE_ISSUER}","subject_digest":"{}","issued_at":"2026-11-22T00:00:00Z","decision_kind":"Approved","extra":true}}"#,
            "a".repeat(64)
        );
        assert!(serde_json::from_str::<AuthorizationDecisionData>(&unknown_field).is_err());

        let valid = valid_decision_data();
        let wire = serde_json::to_string(&valid).unwrap();
        assert_eq!(
            serde_json::from_str::<AuthorizationDecisionData>(&wire).unwrap(),
            valid
        );
    }

    #[test]
    fn verified_authorization_proof_enforces_policy_approval_and_expiry() {
        let policy = TrustedIssuerPolicy::dev_baseline_decision();
        let approved = AuthorizationDecisionRef::from_issued_data(valid_decision_data()).unwrap();

        let proof = VerifiedAuthorizationProof::verify_against_policy(
            &approved,
            &policy,
            Some("2026-12-31T00:00:00Z"),
            "2026-11-23T00:00:00Z",
        )
        .unwrap();
        assert_eq!(proof.decision_kind(), AuthorizationDecisionKind::Approved);

        // Expired proof is rejected.
        assert!(VerifiedAuthorizationProof::verify_against_policy(
            &approved,
            &policy,
            Some("2026-11-22T12:00:00Z"),
            "2026-11-23T00:00:00Z",
        )
        .is_err());

        // Denied decision is rejected.
        let mut denied_data = valid_decision_data();
        denied_data.decision_kind = AuthorizationDecisionKind::Denied;
        let denied = AuthorizationDecisionRef::from_issued_data(denied_data).unwrap();
        assert!(VerifiedAuthorizationProof::verify_against_policy(
            &denied,
            &policy,
            None,
            "2026-11-23T00:00:00Z",
        )
        .is_err());

        // Empty production policy fails closed.
        let empty_policy = TrustedIssuerPolicy::new();
        assert!(VerifiedAuthorizationProof::verify_against_policy(
            &approved,
            &empty_policy,
            None,
            "2026-11-23T00:00:00Z",
        )
        .is_err());
    }

    #[test]
    fn attestor_data_valid_value_round_trips_through_json() {
        let data = valid_attestor_data();
        let wire = serde_json::to_string(&data).unwrap();

        assert_eq!(
            wire,
            format!(
                r#"{{"attestation_id":"attestation-domain-test","issuer":"{I_DEV_BASELINE_ATTESTOR}","subject_digest":"{}","issued_at":"2026-11-22T00:00:00Z"}}"#,
                "a".repeat(64)
            )
        );
        assert_eq!(serde_json::from_str::<AttestorData>(&wire).unwrap(), data);
    }

    #[test]
    fn attestor_ref_keeps_both_wire_forms() {
        let pending_wire = serde_json::to_string(&AttestorRef::pending_i()).unwrap();
        assert_eq!(pending_wire, "null");
        assert!(serde_json::from_str::<AttestorRef>("null")
            .unwrap()
            .is_pending());

        let issued = AttestorRef::from_issued_data(valid_attestor_data()).unwrap();
        let issued_wire = serde_json::to_string(&issued).unwrap();
        assert!(
            issued_wire.starts_with("{\"attestation_id\""),
            "got {issued_wire}"
        );
        assert_eq!(
            serde_json::from_str::<AttestorRef>(&issued_wire).unwrap(),
            issued
        );

        let bad_issuer = format!(
            r#"{{"attestation_id":"a","issuer":"someone-else","subject_digest":"{}","issued_at":"2026-11-22T00:00:00Z"}}"#,
            "a".repeat(64)
        );
        assert!(serde_json::from_str::<AttestorRef>(&bad_issuer).is_err());
    }

    #[test]
    fn authorization_decision_kind_serde_uses_canonical_pascal_case() {
        let cases = [
            (AuthorizationDecisionKind::Approved, "\"Approved\""),
            (AuthorizationDecisionKind::Denied, "\"Denied\""),
            (AuthorizationDecisionKind::Conditional, "\"Conditional\""),
        ];

        for (kind, expected_json) in cases {
            let serialized = serde_json::to_string(&kind).unwrap();
            assert_eq!(serialized, expected_json);
        }
    }

    #[test]
    fn authorization_decision_kind_serde_rejects_lowercase_values() {
        for legacy_json in [r#""approved""#, r#""denied""#, r#""conditional""#] {
            let result = serde_json::from_str::<AuthorizationDecisionKind>(legacy_json);
            assert!(result.is_err());
        }
    }

    #[test]
    fn id_only_issued_reference_is_not_decision_evidence() {
        let candidate =
            AuthorizationDecisionRef::issued(OpaqueId::new("authorization-never-issued").unwrap());

        assert_eq!(candidate.data(), None);
        assert!(!candidate.is_absent());
        assert!(!candidate.is_pending());
        assert!(candidate.is_unbound());
    }

    #[test]
    fn from_issued_data_rejects_the_reserved_unbound_sentinel() {
        let data = unbound_decision_data(OpaqueId::new("reserved-sentinel-id").unwrap());

        assert_eq!(
            AuthorizationDecisionRef::from_issued_data(data),
            Err(DomainError::InvalidCanonicalCommitField("issued_data"))
        );
    }

    #[test]
    fn unbound_reference_round_trip_preserves_non_evidence_state() {
        let original =
            AuthorizationDecisionRef::issued(OpaqueId::new("round-trip-unbound-id").unwrap());
        let wire = serde_json::to_string(&original).unwrap();

        assert!(wire.starts_with("{\"decision_id\""), "got {wire}");

        let decoded: AuthorizationDecisionRef = serde_json::from_str(&wire).unwrap();

        assert_eq!(decoded, original);
        assert_eq!(decoded.data(), None);
    }

    #[test]
    fn validated_reference_round_trip_preserves_evidence_state() {
        let original = AuthorizationDecisionRef::from_issued_data(valid_decision_data()).unwrap();
        let wire = serde_json::to_string(&original).unwrap();

        assert!(wire.starts_with("{\"decision_id\""), "got {wire}");

        let decoded: AuthorizationDecisionRef = serde_json::from_str(&wire).unwrap();

        assert_eq!(decoded, original);
        assert!(decoded.data().is_some());
    }

    #[test]
    fn legacy_authorization_decision_wire_forms_remain_readable() {
        let absent: AuthorizationDecisionRef = serde_json::from_str("\"absent\"").unwrap();
        let pending_null: AuthorizationDecisionRef = serde_json::from_str("null").unwrap();
        let pending_string: AuthorizationDecisionRef =
            serde_json::from_str("\"pending_i\"").unwrap();

        assert!(absent.is_absent());
        assert!(pending_null.is_pending());
        assert!(pending_string.is_pending());
    }
}
