use std::fmt;
use std::fmt::Write as _;

/// Protocol-neutral representation of memory-domain provenance.
///
/// The field names deliberately match `memory_domain::ProvenanceRecord`.
/// This is a transport DTO, not an authority to assert provenance validity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProvenanceRecordDto {
    pub source_subject: String,
    pub source_level: ProvenanceSourceLevelDto,
    pub signature_status: ProvenanceVerificationStatusDto,
    pub signature_ref: Option<String>,
    pub binding_kind: ProvenanceBindingKindDto,
    pub binding_id: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProvenanceBindingKindDto {
    Message,
    Candidate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProvenanceVerificationStatusDto {
    Verified,
    Unchecked,
    Invalid,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProvenanceSourceLevelDto {
    Local,
    AuthenticatedExternal,
    UnauthenticatedExternal,
    Unknown,
}

/// Protocol-neutral representation of `memory_domain::ContentTrust`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContentTrustDto {
    Trusted,
    Unverified,
    Rejected,
}

/// Protocol-neutral representation of taint state.
///
/// Missing taint evidence must never become a clean value through a default
/// constructor. Callers must explicitly provide both bits.
///
/// ```compile_fail
/// use bmcp_server::memory_read::TaintSetDto;
///
/// let _ = TaintSetDto::default();
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TaintSetDto {
    untrusted_source: bool,
    derived_from_untrusted: bool,
}

impl TaintSetDto {
    /// Constructs a DTO from an explicit taint declaration.
    ///
    /// `false, false` is an explicit clean declaration. The trusted adapter
    /// constructing it is responsible for establishing that declaration.
    pub const fn from_bits(untrusted_source: bool, derived_from_untrusted: bool) -> Self {
        Self {
            untrusted_source,
            derived_from_untrusted,
        }
    }

    pub const fn untrusted_source(self) -> bool {
        self.untrusted_source
    }

    pub const fn derived_from_untrusted(self) -> bool {
        self.derived_from_untrusted
    }

    pub(crate) fn to_json(self) -> String {
        format!(
            "{{\"untrusted_source\":{},\"derived_from_untrusted\":{}}}",
            self.untrusted_source, self.derived_from_untrusted
        )
    }
}

impl ContentTrustDto {
    /// Projects a domain trust declaration; the state is carried verbatim.
    pub(crate) const fn from_domain(trust: memory_domain::ContentTrust) -> Self {
        match trust {
            memory_domain::ContentTrust::Trusted => Self::Trusted,
            memory_domain::ContentTrust::Unverified => Self::Unverified,
            memory_domain::ContentTrust::Rejected => Self::Rejected,
        }
    }
}

impl TaintSetDto {
    /// Projects domain taint. Both bits are carried verbatim: this mapping is
    /// not a sanitizer and cannot widen or narrow taint.
    pub(crate) const fn from_domain(taint: memory_domain::TaintSet) -> Self {
        Self::from_bits(
            taint.is_untrusted_source(),
            taint.is_derived_from_untrusted(),
        )
    }
}

/// Identity-bound candidate search request.
///
/// `principal_id` and `tenant_id` are populated by bmcp-server from the
/// authenticated transport caller. They are never read from tool arguments.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SearchCandidatesRequest {
    pub principal_id: String,
    pub tenant_id: String,
    pub query: String,
    pub limit: u32,
}

/// Identity-bound verified content read request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReadVerifiedRequest {
    pub principal_id: String,
    pub tenant_id: String,
    pub candidate_id: String,
}

/// One candidate returned by the read adapter.
///
/// Candidate metadata is not itself proof that content is trusted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryCandidateDto {
    pub candidate_id: String,

    /// Authoritative tenant ownership of this resource.
    ///
    /// Must be populated by the trusted adapter from the resource's
    /// authoritative ownership record, never from the request. Missing or
    /// mismatched ownership must fail closed.
    pub tenant_id: String,

    pub provenance: ProvenanceRecordDto,
    pub trust: ContentTrustDto,
    pub taint: TaintSetDto,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SearchCandidatesResponse {
    pub candidates: Vec<MemoryCandidateDto>,
}

/// Verified content and its explicit provenance/trust/taint state.
///
/// A successful response must not omit or default any of these fields.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReadVerifiedResponse {
    pub candidate_id: String,

    /// Authoritative tenant ownership of the returned resource.
    ///
    /// Must be populated by the trusted adapter from the resource's
    /// authoritative ownership record, never from the request. Missing or
    /// mismatched ownership must fail closed.
    pub tenant_id: String,

    pub content: String,
    pub provenance: ProvenanceRecordDto,
    pub trust: ContentTrustDto,
    pub taint: TaintSetDto,
}

/// Errors returned by the memory read adapter.
///
/// Details are deliberately not exposed to the caller. The adapter may log
/// internal diagnostics at its own trusted boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryReadPortError {
    Unknown,
    Unavailable,
    InvalidRequest,
    Unauthorized,
    NotFound,
    IntegrityFailure,
}

impl MemoryReadPortError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Unknown => "Unknown",
            Self::Unavailable => "Unavailable",
            Self::InvalidRequest => "InvalidRequest",
            Self::Unauthorized => "Unauthorized",
            Self::NotFound => "NotFound",
            Self::IntegrityFailure => "IntegrityFailure",
        }
    }

    /// Returns the stable tool-result payload for this adapter error.
    ///
    /// All adapter errors are tool execution errors, never JSON-RPC errors.
    pub fn tool_error_text(self) -> String {
        format!("{{\"error\":\"{}\"}}", self.code())
    }
}

impl fmt::Display for MemoryReadPortError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for MemoryReadPortError {}

/// Public adapter contract implemented by the trusted composition root.
///
/// The server constructs requests from `AuthenticatedCaller`; implementors
/// cannot construct or receive `AuthenticatedCaller` itself.
pub trait MemoryReadPort: Send + Sync {
    fn search_candidates(
        &self,
        request: SearchCandidatesRequest,
    ) -> Result<SearchCandidatesResponse, MemoryReadPortError>;

    fn read_verified(
        &self,
        request: ReadVerifiedRequest,
    ) -> Result<ReadVerifiedResponse, MemoryReadPortError>;
}

/// Serializes a DTO string without adding a serde dependency to bmcp-server.
pub(crate) fn json_string(value: &str) -> String {
    let mut output = String::with_capacity(value.len() + 2);
    output.push('"');

    for character in value.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            character if (character as u32) < 0x20 => {
                let _ = write!(output, "\\u{:04x}", character as u32);
            }
            character => output.push(character),
        }
    }

    output.push('"');
    output
}

impl ProvenanceRecordDto {
    pub(crate) fn to_json(&self) -> String {
        let signature_ref = self
            .signature_ref
            .as_deref()
            .map(json_string)
            .unwrap_or_else(|| "null".to_owned());

        format!(
            concat!(
                "{{",
                "\"source_subject\":{},",
                "\"source_level\":\"{}\",",
                "\"signature_status\":\"{}\",",
                "\"signature_ref\":{},",
                "\"binding_kind\":\"{}\",",
                "\"binding_id\":{}",
                "}}"
            ),
            json_string(&self.source_subject),
            self.source_level.as_str(),
            self.signature_status.as_str(),
            signature_ref,
            self.binding_kind.as_str(),
            json_string(&self.binding_id),
        )
    }
}

impl ProvenanceBindingKindDto {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Message => "Message",
            Self::Candidate => "Candidate",
        }
    }
}

impl ProvenanceVerificationStatusDto {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "Verified",
            Self::Unchecked => "Unchecked",
            Self::Invalid => "Invalid",
        }
    }
}

impl ProvenanceSourceLevelDto {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "Local",
            Self::AuthenticatedExternal => "AuthenticatedExternal",
            Self::UnauthenticatedExternal => "UnauthenticatedExternal",
            Self::Unknown => "Unknown",
        }
    }
}

impl ContentTrustDto {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Trusted => "Trusted",
            Self::Unverified => "Unverified",
            Self::Rejected => "Rejected",
        }
    }
}

impl MemoryCandidateDto {
    pub(crate) fn to_json(&self) -> String {
        format!(
            concat!(
                "{{",
                "\"candidate_id\":{},",
                "\"provenance\":{},",
                "\"trust\":\"{}\",",
                "\"taint\":{}",
                "}}"
            ),
            json_string(&self.candidate_id),
            self.provenance.to_json(),
            self.trust.as_str(),
            self.taint.to_json(),
        )
    }
}

impl SearchCandidatesResponse {
    pub(crate) fn to_json(&self) -> String {
        let candidates = self
            .candidates
            .iter()
            .map(MemoryCandidateDto::to_json)
            .collect::<Vec<_>>()
            .join(",");

        format!("{{\"candidates\":[{candidates}]}}")
    }
}

impl ReadVerifiedResponse {
    pub(crate) fn to_json(&self) -> String {
        format!(
            concat!(
                "{{",
                "\"candidate_id\":{},",
                "\"content\":{},",
                "\"provenance\":{},",
                "\"trust\":\"{}\",",
                "\"taint\":{}",
                "}}"
            ),
            json_string(&self.candidate_id),
            json_string(&self.content),
            self.provenance.to_json(),
            self.trust.as_str(),
            self.taint.to_json(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provenance_dto_uses_memory_domain_field_names() {
        let provenance = ProvenanceRecordDto {
            source_subject: "source-1".to_owned(),
            source_level: ProvenanceSourceLevelDto::AuthenticatedExternal,
            signature_status: ProvenanceVerificationStatusDto::Verified,
            signature_ref: Some("signature-1".to_owned()),
            binding_kind: ProvenanceBindingKindDto::Candidate,
            binding_id: "candidate-1".to_owned(),
        };

        let json = provenance.to_json();

        assert!(json.contains("\"source_subject\":\"source-1\""));
        assert!(json.contains("\"source_level\":\"AuthenticatedExternal\""));
        assert!(json.contains("\"signature_status\":\"Verified\""));
        assert!(json.contains("\"signature_ref\":\"signature-1\""));
        assert!(json.contains("\"binding_kind\":\"Candidate\""));
        assert!(json.contains("\"binding_id\":\"candidate-1\""));
    }

    #[test]
    fn taint_dto_preserves_both_bits() {
        let taint = TaintSetDto::from_bits(true, true);

        assert!(taint.untrusted_source());
        assert!(taint.derived_from_untrusted());

        assert_eq!(
            taint.to_json(),
            "{\"untrusted_source\":true,\"derived_from_untrusted\":true}"
        );
    }

    #[test]
    fn taint_dto_requires_explicit_bits() {
        let tainted = TaintSetDto::from_bits(true, false);
        assert!(tainted.untrusted_source());
        assert!(!tainted.derived_from_untrusted());

        let derived = TaintSetDto::from_bits(false, true);
        assert!(!derived.untrusted_source());
        assert!(derived.derived_from_untrusted());

        // Clean is possible only through an explicit declaration.
        let explicitly_clean = TaintSetDto::from_bits(false, false);
        assert!(!explicitly_clean.untrusted_source());
        assert!(!explicitly_clean.derived_from_untrusted());
    }

    #[test]
    fn content_response_contains_all_trust_fields() {
        let response = ReadVerifiedResponse {
            candidate_id: "candidate-1".to_owned(),
            tenant_id: "test-tenant".to_owned(),
            content: "content".to_owned(),
            provenance: ProvenanceRecordDto {
                source_subject: "source-1".to_owned(),
                source_level: ProvenanceSourceLevelDto::Local,
                signature_status: ProvenanceVerificationStatusDto::Verified,
                signature_ref: Some("sig-1".to_owned()),
                binding_kind: ProvenanceBindingKindDto::Candidate,
                binding_id: "candidate-1".to_owned(),
            },
            trust: ContentTrustDto::Trusted,
            taint: TaintSetDto::from_bits(false, false),
        };

        let json = response.to_json();

        assert!(json.contains("\"provenance\":{"));
        assert!(json.contains("\"trust\":\"Trusted\""));
        assert!(json.contains("\"taint\":{"));
        assert!(json.contains("\"untrusted_source\":false"));
        assert!(json.contains("\"derived_from_untrusted\":false"));
    }
}
