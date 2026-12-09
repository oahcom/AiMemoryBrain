//! Provenance, content trust, and taint semantics.
//!
//! These are domain-owned concepts. They deliberately contain no IO,
//! cryptographic implementation, transport dependency, or runtime wiring.
//!
//! Trust and taint are independent:
//! - ContentTrust describes the verification state of content.
//! - TaintSet records whether content originates from or derives from
//!   untrusted input.
//!
//! A transformation is never a verification operation. In particular,
//! serializing, reading, indexing, compressing, summarizing, projecting,
//! caching, or forwarding content cannot upgrade its ContentTrust or clear
//! its TaintSet.

use serde::{Deserialize, Serialize};

/// Identifies the kind of object to which a provenance record is bound.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ProvenanceBindingKind {
    /// The provenance record is bound to one protocol message.
    Message,
    /// The provenance record is bound to one memory candidate.
    Candidate,
}

/// Describes the result of signature or integrity verification.
///
/// `Verified` is an assertion supplied by the trusted verification boundary.
/// This enum does not itself perform cryptographic verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ProvenanceVerificationStatus {
    /// A trusted verification boundary reports successful verification.
    Verified,
    /// Verification was not performed or its result is unavailable.
    Unchecked,
    /// Verification was performed and failed.
    Invalid,
}

/// Coarse provenance classification.
///
/// This is descriptive metadata, not an authorization decision.
/// No source level by itself grants Trusted status.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ProvenanceSourceLevel {
    /// A locally authored or locally controlled source.
    Local,
    /// An authenticated external source.
    AuthenticatedExternal,
    /// An external source without a verified identity.
    UnauthenticatedExternal,
    /// A source whose identity or classification is unknown.
    Unknown,
}

/// Provenance metadata bound to one message or memory candidate.
///
/// Required fields are intentionally non-optional. Deserialization of a
/// record missing any field fails rather than silently supplying a trusted
/// default.
///
/// A record is valid only when its source subject and binding identifier
/// are non-empty. A `Verified` or `Invalid` signature status additionally
/// requires a non-empty signature/integrity reference. `Unchecked` may omit
/// that reference because no verification artifact is available.
///
/// This type records verification results; it does not perform verification.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProvenanceRecord {
    /// Stable identifier of the entity that supplied the content.
    pub source_subject: String,

    /// Explicit classification of the source.
    pub source_level: ProvenanceSourceLevel,

    /// Explicit verification result; never inferred from missing metadata.
    pub signature_status: ProvenanceVerificationStatus,

    /// Reference to the signature or integrity-verification artifact.
    ///
    /// Required for `Verified` and `Invalid`; may be absent for `Unchecked`.
    pub signature_ref: Option<String>,

    /// Kind of object to which this record is bound.
    pub binding_kind: ProvenanceBindingKind,

    /// Stable identifier of the bound message or candidate.
    pub binding_id: String,
}

/// Validation failures for a provenance record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProvenanceRecordError {
    EmptySourceSubject,
    EmptyBindingId,
    MissingVerificationReference,
    EmptyVerificationReference,
}

/// Validates required provenance fields.
///
/// Missing or empty identity/binding data fails closed. A verified or
/// explicitly invalid signature state without a verification reference also
/// fails closed.
impl ProvenanceRecord {
    pub fn validate(&self) -> Result<(), ProvenanceRecordError> {
        if self.source_subject.trim().is_empty() {
            return Err(ProvenanceRecordError::EmptySourceSubject);
        }

        if self.binding_id.trim().is_empty() {
            return Err(ProvenanceRecordError::EmptyBindingId);
        }

        match self.signature_status {
            ProvenanceVerificationStatus::Verified | ProvenanceVerificationStatus::Invalid => {
                let reference = self
                    .signature_ref
                    .as_deref()
                    .ok_or(ProvenanceRecordError::MissingVerificationReference)?;

                if reference.trim().is_empty() {
                    return Err(ProvenanceRecordError::EmptyVerificationReference);
                }
            }
            ProvenanceVerificationStatus::Unchecked => {}
        }

        Ok(())
    }

    /// Derives the conservative trust state supported by this record.
    ///
    /// Invalid verification is Rejected. Verified is Trusted only when all
    /// required provenance fields validate. Unchecked is always Unverified.
    /// No source level can override these rules.
    pub fn content_trust(&self) -> ContentTrust {
        if self.validate().is_err() {
            return match self.signature_status {
                ProvenanceVerificationStatus::Invalid => ContentTrust::Rejected,
                ProvenanceVerificationStatus::Verified
                | ProvenanceVerificationStatus::Unchecked => ContentTrust::Unverified,
            };
        }

        match self.signature_status {
            ProvenanceVerificationStatus::Verified => ContentTrust::Trusted,
            ProvenanceVerificationStatus::Unchecked => ContentTrust::Unverified,
            ProvenanceVerificationStatus::Invalid => ContentTrust::Rejected,
        }
    }
}

/// Verification state of content.
///
/// The ordering is deliberately conservative when states are combined:
/// Rejected dominates Unverified, and Unverified dominates Trusted.
/// Transformations must preserve or weaken trust; they must never upgrade it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ContentTrust {
    /// Provenance and integrity have been verified by a trusted boundary.
    Trusted,
    /// No explicit rejection exists, but verification is incomplete.
    Unverified,
    /// Verification failed or the content violates a required integrity rule.
    Rejected,
}

impl ContentTrust {
    /// Combines trust states conservatively.
    ///
    /// This operation is commutative, associative, and idempotent.
    /// It cannot promote Unverified or Rejected content to Trusted.
    pub const fn combine(self, other: Self) -> Self {
        match (self, other) {
            (Self::Rejected, _) | (_, Self::Rejected) => Self::Rejected,
            (Self::Unverified, _) | (_, Self::Unverified) => Self::Unverified,
            (Self::Trusted, Self::Trusted) => Self::Trusted,
        }
    }

    /// Returns true only for content that passed the trust gate.
    pub const fn is_trusted(self) -> bool {
        matches!(self, Self::Trusted)
    }
}

/// Taint metadata propagated through every content transformation.
///
/// `untrusted_source` marks direct untrusted origin.
/// `derived_from_untrusted` marks derivation from any tainted parent.
///
/// Neither field may be cleared by ordinary data transformations.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TaintSet {
    /// The content directly originated from an untrusted source.
    pub untrusted_source: bool,

    /// The content was derived from one or more tainted inputs.
    pub derived_from_untrusted: bool,
}

impl TaintSet {
    /// Constructs an untainted value.
    ///
    /// This constructor is suitable only for data whose clean origin is
    /// established by the caller's trusted boundary. It is not a sanitizer.
    pub const fn clean() -> Self {
        Self {
            untrusted_source: false,
            derived_from_untrusted: false,
        }
    }

    /// Constructs a value whose direct origin is untrusted.
    pub const fn untrusted_source() -> Self {
        Self {
            untrusted_source: true,
            derived_from_untrusted: false,
        }
    }

    /// Returns true when either taint bit is present.
    pub const fn is_tainted(self) -> bool {
        self.untrusted_source || self.derived_from_untrusted
    }

    /// Merges taint from multiple inputs using boolean union.
    ///
    /// The operation is commutative, associative, and idempotent.
    pub const fn merge(self, other: Self) -> Self {
        Self {
            untrusted_source: self.untrusted_source || other.untrusted_source,
            derived_from_untrusted: self.derived_from_untrusted || other.derived_from_untrusted,
        }
    }

    /// Computes taint for a newly derived output.
    ///
    /// The output retains direct-origin taint from any input and is marked
    /// derived-from-untrusted whenever any input is tainted. An empty input
    /// set produces a clean result; callers must not use an empty set to hide
    /// omitted parents.
    pub fn derived_from(inputs: impl IntoIterator<Item = Self>) -> Self {
        let mut merged = Self::clean();
        let mut any_tainted = false;

        for input in inputs {
            any_tainted |= input.is_tainted();
            merged = merged.merge(input);
        }

        if any_tainted {
            merged.derived_from_untrusted = true;
        }

        merged
    }

    /// Rejects tainted input at a trust-sensitive operation boundary.
    pub fn require_untainted(self) -> Result<(), TaintedInputError> {
        if self.is_tainted() {
            Err(TaintedInputError)
        } else {
            Ok(())
        }
    }
}

/// Error returned when a trust-sensitive operation receives tainted input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TaintedInputError;

impl std::fmt::Display for TaintedInputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("tainted input is not permitted for this operation")
    }
}

impl std::error::Error for TaintedInputError {}

/// The trust declaration recorded for one content version.
///
/// A declaration is issued by a trusted boundary (the commit or prepare entry
/// point that accepted the content), never inferred from the content itself.
/// `undeclared()` is the fail-closed projection of "no declaration exists" and
/// is never clean: authorization to read is not evidence of trustworthy content.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ContentTrustState {
    /// Verification state recorded by the declaring boundary.
    pub trust: ContentTrust,

    /// Taint recorded by the declaring boundary.
    pub taint: TaintSet,
}

impl ContentTrustState {
    /// Constructs a declaration from the two values the boundary decided.
    pub const fn new(trust: ContentTrust, taint: TaintSet) -> Self {
        Self { trust, taint }
    }

    /// The projection of a version whose boundary declared nothing.
    ///
    /// Every read that finds no declaration must project this value instead of
    /// a clean one; `Unverified` plus both taint bits is the conservative side
    /// of the hard gate, and a false clean is unrecoverable downstream.
    pub const fn undeclared() -> Self {
        Self {
            trust: ContentTrust::Unverified,
            taint: TaintSet {
                untrusted_source: true,
                derived_from_untrusted: true,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verified_record() -> ProvenanceRecord {
        ProvenanceRecord {
            source_subject: "issuer:example".into(),
            source_level: ProvenanceSourceLevel::AuthenticatedExternal,
            signature_status: ProvenanceVerificationStatus::Verified,
            signature_ref: Some("signature:001".into()),
            binding_kind: ProvenanceBindingKind::Message,
            binding_id: "message:001".into(),
        }
    }

    #[test]
    fn provenance_requires_source_subject_and_binding() {
        let mut record = verified_record();
        record.source_subject.clear();
        assert_eq!(
            record.validate(),
            Err(ProvenanceRecordError::EmptySourceSubject)
        );

        let mut record = verified_record();
        record.binding_id.clear();
        assert_eq!(
            record.validate(),
            Err(ProvenanceRecordError::EmptyBindingId)
        );
    }

    #[test]
    fn verified_and_invalid_status_require_verification_reference() {
        let mut record = verified_record();
        record.signature_ref = None;
        assert_eq!(
            record.validate(),
            Err(ProvenanceRecordError::MissingVerificationReference)
        );
        assert_eq!(record.content_trust(), ContentTrust::Unverified);

        let mut record = verified_record();
        record.signature_status = ProvenanceVerificationStatus::Invalid;
        record.signature_ref = Some("integrity:failed".into());
        assert_eq!(record.content_trust(), ContentTrust::Rejected);
    }

    #[test]
    fn unchecked_provenance_never_becomes_trusted() {
        let mut record = verified_record();
        record.signature_status = ProvenanceVerificationStatus::Unchecked;
        record.signature_ref = None;

        assert_eq!(record.validate(), Ok(()));
        assert_eq!(record.content_trust(), ContentTrust::Unverified);
    }

    #[test]
    fn verified_provenance_is_trusted_only_after_validation() {
        assert_eq!(verified_record().validate(), Ok(()));
        assert_eq!(verified_record().content_trust(), ContentTrust::Trusted);
    }

    #[test]
    fn source_level_does_not_upgrade_unverified_content() {
        let mut record = verified_record();
        record.source_level = ProvenanceSourceLevel::Local;
        record.signature_status = ProvenanceVerificationStatus::Unchecked;
        record.signature_ref = None;

        assert_eq!(record.content_trust(), ContentTrust::Unverified);
    }

    #[test]
    fn content_trust_combination_is_conservative() {
        assert_eq!(
            ContentTrust::Trusted.combine(ContentTrust::Unverified),
            ContentTrust::Unverified
        );
        assert_eq!(
            ContentTrust::Unverified.combine(ContentTrust::Rejected),
            ContentTrust::Rejected
        );
        assert_eq!(
            ContentTrust::Trusted.combine(ContentTrust::Trusted),
            ContentTrust::Trusted
        );
        assert_eq!(
            ContentTrust::Rejected.combine(ContentTrust::Trusted),
            ContentTrust::Rejected
        );
    }

    #[test]
    fn content_trust_combination_is_commutative_and_idempotent() {
        let states = [
            ContentTrust::Trusted,
            ContentTrust::Unverified,
            ContentTrust::Rejected,
        ];

        for left in states {
            assert_eq!(left.combine(left), left);

            for right in states {
                assert_eq!(left.combine(right), right.combine(left));
            }
        }
    }

    #[test]
    fn taint_merge_is_boolean_union() {
        let direct = TaintSet::untrusted_source();
        let clean = TaintSet::clean();

        assert_eq!(
            direct.merge(clean),
            TaintSet {
                untrusted_source: true,
                derived_from_untrusted: false,
            }
        );

        assert_eq!(
            direct.merge(TaintSet {
                untrusted_source: false,
                derived_from_untrusted: true,
            }),
            TaintSet {
                untrusted_source: true,
                derived_from_untrusted: true,
            }
        );
    }

    #[test]
    fn taint_merge_is_commutative_associative_and_idempotent() {
        let values = [
            TaintSet::clean(),
            TaintSet::untrusted_source(),
            TaintSet {
                untrusted_source: false,
                derived_from_untrusted: true,
            },
            TaintSet {
                untrusted_source: true,
                derived_from_untrusted: true,
            },
        ];

        for a in values {
            assert_eq!(a.merge(a), a);

            for b in values {
                assert_eq!(a.merge(b), b.merge(a));

                for c in values {
                    assert_eq!(a.merge(b).merge(c), a.merge(b.merge(c)));
                }
            }
        }
    }

    #[test]
    fn derived_content_inherits_all_parent_taint() {
        let derived = TaintSet::derived_from([TaintSet::clean(), TaintSet::untrusted_source()]);

        assert_eq!(
            derived,
            TaintSet {
                untrusted_source: true,
                derived_from_untrusted: true,
            }
        );
    }

    #[test]
    fn deriving_from_clean_inputs_remains_clean() {
        assert_eq!(
            TaintSet::derived_from([TaintSet::clean(), TaintSet::clean()]),
            TaintSet::clean()
        );
    }

    #[test]
    fn tainted_input_is_rejected_at_sensitive_boundaries() {
        assert_eq!(
            TaintSet::untrusted_source().require_untainted(),
            Err(TaintedInputError)
        );
        assert_eq!(
            TaintSet {
                untrusted_source: false,
                derived_from_untrusted: true,
            }
            .require_untainted(),
            Err(TaintedInputError)
        );
        assert_eq!(TaintSet::clean().require_untainted(), Ok(()));
    }

    #[test]
    fn serde_round_trip_preserves_trust_and_taint_without_defaults() {
        let trust = ContentTrust::Unverified;
        let taint = TaintSet {
            untrusted_source: false,
            derived_from_untrusted: true,
        };

        let trust_json = serde_json::to_string(&trust).unwrap();
        let taint_json = serde_json::to_string(&taint).unwrap();

        assert_eq!(
            serde_json::from_str::<ContentTrust>(&trust_json).unwrap(),
            ContentTrust::Unverified
        );
        assert_eq!(
            serde_json::from_str::<TaintSet>(&taint_json).unwrap(),
            taint
        );
    }

    #[test]
    fn provenance_deserialization_does_not_supply_missing_required_fields() {
        let json = r#"{
            "source_subject": "issuer:example",
            "source_level": "Local",
            "signature_status": "Unchecked",
            "signature_ref": null,
            "binding_kind": "Message"
        }"#;

        assert!(serde_json::from_str::<ProvenanceRecord>(json).is_err());
    }

    #[test]
    fn undeclared_trust_is_never_clean() {
        let undeclared = ContentTrustState::undeclared();

        assert_eq!(undeclared.trust, ContentTrust::Unverified);
        assert!(undeclared.taint.is_tainted());
        assert_ne!(
            undeclared,
            ContentTrustState::new(ContentTrust::Trusted, TaintSet::clean())
        );
    }

    #[test]
    fn declared_trust_round_trips_without_inflation() {
        let declared = ContentTrustState::new(ContentTrust::Trusted, TaintSet::clean());
        let json = serde_json::to_string(&declared).unwrap();

        let decoded: ContentTrustState = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, declared);
        assert!(!decoded.taint.is_tainted());
    }
}
