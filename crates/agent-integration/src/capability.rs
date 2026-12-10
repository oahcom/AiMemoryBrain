//! Versioned capability sets and deterministic provider capability negotiation.
//!
//! Capability declarations are explicit. A capability is never inferred merely
//! because another capability is available.
//!
//! `contains` checks only directly declared capabilities.
//! `declares` checks whether a capability is explicitly named either as a
//! direct declaration or as an endpoint of an explicit downgrade mapping.
//! Neither method performs implicit capability inference.
//!
//! Negotiation prefers a directly declared capability. If it is unavailable,
//! an explicitly registered downgrade mapping may be used, but only when its
//! target capability is directly declared.
//!
//! Required capabilities are processed in lexicographical order. Consequently,
//! the first unsupported capability reported is always the lexicographically
//! smallest unsupported requirement, independently of insertion order.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Current serialized capability-set format version.
pub const VERSION: u16 = 1;

/// Maximum number of directly declared capabilities accepted when decoding.
pub const MAX_CAPABILITIES: usize = 256;

/// Maximum number of explicit downgrade mappings accepted when decoding.
pub const MAX_DOWNGRADES: usize = 256;

/// Maximum UTF-8 byte length of a single capability name when decoding.
pub const MAX_CAPABILITY_NAME_LEN: usize = 128;

/// Capability prefixes that enforce security boundaries and MUST NOT be
/// silently or explicitly downgraded during negotiation.
pub const NON_DOWNGRADEABLE_PREFIXES: [&str; 4] =
    ["security.", "attestation.", "isolation.", "forget_fence."];

/// Returns `true` if `capability` is a security-critical capability whose
/// downgrade is forbidden.
pub fn is_non_downgradeable_capability(capability: &str) -> bool {
    NON_DOWNGRADEABLE_PREFIXES
        .iter()
        .any(|prefix| capability.starts_with(prefix))
}

/// A named capability.
///
/// Capability names are owned strings so capability sets can be decoded
/// without requiring static string lifetimes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Capability(String);

impl Capability {
    /// Creates a capability from an owned string.
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    /// Returns the capability name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for Capability {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl From<String> for Capability {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Errors produced when constructing or decoding a capability set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapabilitySetError {
    /// The serialized or supplied format version is unsupported.
    InvalidVersion {
        /// The version found in the input.
        found: u16,
        /// The version expected by this implementation.
        expected: u16,
    },

    /// The serialized representation is malformed.
    InvalidEncoding,
}

impl fmt::Display for CapabilitySetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidVersion { found, expected } => {
                write!(
                    f,
                    "unsupported capability-set version {found}; expected {expected}"
                )
            }
            Self::InvalidEncoding => f.write_str("invalid capability-set encoding"),
        }
    }
}

impl std::error::Error for CapabilitySetError {}

/// A versioned collection of explicitly declared capabilities.
///
/// Capabilities and downgrade mappings are stored in ordered collections,
/// ensuring deterministic iteration and serialization.
///
/// A downgrade mapping explicitly associates an unavailable capability with
/// an alternative capability. The alternative must itself be directly
/// declared before negotiation can use the mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilitySet {
    version: u16,
    capabilities: BTreeSet<Capability>,
    downgrades: BTreeMap<Capability, Capability>,
}

impl Default for CapabilitySet {
    fn default() -> Self {
        Self::new()
    }
}

impl CapabilitySet {
    /// Creates an empty capability set using the current format version.
    pub fn new() -> Self {
        Self {
            version: VERSION,
            capabilities: BTreeSet::new(),
            downgrades: BTreeMap::new(),
        }
    }

    /// Creates a capability set containing one directly declared capability.
    pub fn with(mut self, capability: impl Into<Capability>) -> Self {
        self.insert(capability);
        self
    }

    /// Creates a capability set containing one explicit downgrade mapping.
    ///
    /// The mapping is retained even if its target is not directly declared.
    /// Negotiation will reject using it until the target is directly declared.
    pub fn with_downgrade(
        mut self,
        from: impl Into<Capability>,
        to: impl Into<Capability>,
    ) -> Self {
        self.insert_downgrade(from, to);
        self
    }

    /// Returns the capability-set format version.
    pub fn version(&self) -> u16 {
        self.version
    }

    /// Inserts a directly declared capability.
    ///
    /// Returns `true` if the capability was newly inserted.
    pub fn insert(&mut self, capability: impl Into<Capability>) -> bool {
        self.capabilities.insert(capability.into())
    }

    /// Inserts or replaces an explicit downgrade mapping.
    ///
    /// The source capability is the unavailable capability and the target
    /// capability is its explicitly authorized alternative.
    pub fn insert_downgrade(&mut self, from: impl Into<Capability>, to: impl Into<Capability>) {
        self.downgrades.insert(from.into(), to.into());
    }

    /// Checks whether a capability is directly declared in this set.
    ///
    /// This method does not consider downgrade mappings.
    pub fn contains(&self, capability: &str) -> bool {
        self.capabilities.contains(&Capability::new(capability))
    }

    /// Checks whether a capability is explicitly named in this set.
    ///
    /// A capability is considered declared if it appears either as a direct
    /// declaration or as either endpoint of an explicit downgrade mapping.
    ///
    /// Unlike [`Self::contains`], this method also recognizes capabilities
    /// explicitly mentioned in downgrade mappings. It does not imply that
    /// such a capability is directly supported.
    pub fn declares(&self, capability: &str) -> bool {
        let capability = Capability::new(capability);

        self.capabilities.contains(&capability)
            || self.downgrades.contains_key(&capability)
            || self.downgrades.values().any(|target| target == &capability)
    }

    /// Returns the explicitly declared downgrade target for a capability.
    pub fn downgrade_for(&self, capability: &str) -> Option<&Capability> {
        self.downgrades.get(&Capability::new(capability))
    }

    /// Returns directly declared capabilities in lexicographical order.
    pub fn iter(&self) -> impl Iterator<Item = &Capability> {
        self.capabilities.iter()
    }

    /// Returns the number of directly declared capabilities.
    pub fn len(&self) -> usize {
        self.capabilities.len()
    }

    /// Returns whether there are no directly declared capabilities.
    pub fn is_empty(&self) -> bool {
        self.capabilities.is_empty()
    }

    /// Constructs a capability set from an explicit format version.
    ///
    /// Returns an error if the supplied version does not match [`VERSION`].
    pub fn from_version(
        version: u16,
        capabilities: impl IntoIterator<Item = Capability>,
    ) -> Result<Self, CapabilitySetError> {
        if version != VERSION {
            return Err(CapabilitySetError::InvalidVersion {
                found: version,
                expected: VERSION,
            });
        }

        Ok(Self {
            version,
            capabilities: capabilities.into_iter().collect(),
            downgrades: BTreeMap::new(),
        })
    }

    /// Serializes this set into a deterministic binary representation.
    ///
    /// The representation contains the format version, directly declared
    /// capabilities, and explicit downgrade mappings.
    ///
    /// All integers use big-endian encoding. Strings are UTF-8 and are
    /// prefixed with their byte length as a `u32`.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CapabilitySetError> {
        if self.version != VERSION {
            return Err(CapabilitySetError::InvalidVersion {
                found: self.version,
                expected: VERSION,
            });
        }

        let capability_count = u32::try_from(self.capabilities.len())
            .map_err(|_| CapabilitySetError::InvalidEncoding)?;

        let downgrade_count = u32::try_from(self.downgrades.len())
            .map_err(|_| CapabilitySetError::InvalidEncoding)?;

        let mut output = Vec::new();

        output.extend_from_slice(&self.version.to_be_bytes());
        output.extend_from_slice(&capability_count.to_be_bytes());

        for capability in &self.capabilities {
            Self::encode_string(&mut output, capability.as_str())?;
        }

        output.extend_from_slice(&downgrade_count.to_be_bytes());

        for (from, to) in &self.downgrades {
            Self::encode_string(&mut output, from.as_str())?;
            Self::encode_string(&mut output, to.as_str())?;
        }

        Ok(output)
    }

    /// Decodes a capability set from its binary representation.
    ///
    /// The serialized format version is always validated. Malformed UTF-8,
    /// truncated data, duplicate entries, and trailing bytes are rejected.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CapabilitySetError> {
        let mut decoder = Decoder::new(bytes);

        let version = decoder.read_u16()?;

        if version != VERSION {
            return Err(CapabilitySetError::InvalidVersion {
                found: version,
                expected: VERSION,
            });
        }

        let capability_count = decoder.read_u32()? as usize;
        if capability_count > MAX_CAPABILITIES {
            return Err(CapabilitySetError::InvalidEncoding);
        }
        let mut capabilities = BTreeSet::new();

        for _ in 0..capability_count {
            let name = decoder.read_string()?;
            Self::validate_name(&name)?;
            let capability = Capability::new(name);

            if !capabilities.insert(capability) {
                return Err(CapabilitySetError::InvalidEncoding);
            }
        }

        let downgrade_count = decoder.read_u32()? as usize;
        if downgrade_count > MAX_DOWNGRADES {
            return Err(CapabilitySetError::InvalidEncoding);
        }
        let mut downgrades = BTreeMap::new();

        for _ in 0..downgrade_count {
            let from_name = decoder.read_string()?;
            let to_name = decoder.read_string()?;
            Self::validate_name(&from_name)?;
            Self::validate_name(&to_name)?;
            let from = Capability::new(from_name);
            let to = Capability::new(to_name);

            if downgrades.insert(from, to).is_some() {
                return Err(CapabilitySetError::InvalidEncoding);
            }
        }

        if !decoder.is_finished() {
            return Err(CapabilitySetError::InvalidEncoding);
        }

        Ok(Self {
            version,
            capabilities,
            downgrades,
        })
    }

    fn encode_string(output: &mut Vec<u8>, value: &str) -> Result<(), CapabilitySetError> {
        let length = u32::try_from(value.len()).map_err(|_| CapabilitySetError::InvalidEncoding)?;

        output.extend_from_slice(&length.to_be_bytes());
        output.extend_from_slice(value.as_bytes());

        Ok(())
    }

    fn validate_name(name: &str) -> Result<(), CapabilitySetError> {
        if name.trim().is_empty()
            || name.len() > MAX_CAPABILITY_NAME_LEN
            || name.chars().any(|c| c.is_control())
        {
            return Err(CapabilitySetError::InvalidEncoding);
        }
        Ok(())
    }
}

/// A decoder for the capability-set binary representation.
struct Decoder<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Decoder<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn read_exact(&mut self, length: usize) -> Result<&'a [u8], CapabilitySetError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(CapabilitySetError::InvalidEncoding)?;

        let value = self
            .bytes
            .get(self.position..end)
            .ok_or(CapabilitySetError::InvalidEncoding)?;

        self.position = end;

        Ok(value)
    }

    fn read_u16(&mut self) -> Result<u16, CapabilitySetError> {
        let bytes = self.read_exact(2)?;
        let mut value = [0_u8; 2];
        value.copy_from_slice(bytes);

        Ok(u16::from_be_bytes(value))
    }

    fn read_u32(&mut self) -> Result<u32, CapabilitySetError> {
        let bytes = self.read_exact(4)?;
        let mut value = [0_u8; 4];
        value.copy_from_slice(bytes);

        Ok(u32::from_be_bytes(value))
    }

    fn read_string(&mut self) -> Result<String, CapabilitySetError> {
        let length = self.read_u32()? as usize;
        if length > MAX_CAPABILITY_NAME_LEN {
            return Err(CapabilitySetError::InvalidEncoding);
        }
        let bytes = self.read_exact(length)?;

        String::from_utf8(bytes.to_vec()).map_err(|_| CapabilitySetError::InvalidEncoding)
    }

    fn is_finished(&self) -> bool {
        self.position == self.bytes.len()
    }
}

/// Errors produced by provider capability registration and lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryError {
    /// A provider has already been registered.
    DuplicateProvider {
        /// The provider identifier.
        provider: String,
    },

    /// The requested provider has not been registered.
    UnknownProvider {
        /// The provider identifier.
        provider: String,
    },
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateProvider { provider } => {
                write!(f, "provider already registered: {provider}")
            }
            Self::UnknownProvider { provider } => {
                write!(f, "unknown provider: {provider}")
            }
        }
    }
}

impl std::error::Error for RegistryError {}

/// A registry mapping provider identifiers to capability sets.
///
/// Registration preserves the supplied capability set without inferring
/// additional capabilities or changing its downgrade mappings.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CapabilityRegistry {
    providers: BTreeMap<String, CapabilitySet>,
}

impl CapabilityRegistry {
    /// Creates an empty provider registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a provider and its capability set.
    ///
    /// Duplicate registrations are rejected without replacing the existing
    /// registration.
    pub fn register(
        &mut self,
        provider: impl Into<String>,
        capabilities: CapabilitySet,
    ) -> Result<(), RegistryError> {
        let provider = provider.into();

        if self.providers.contains_key(&provider) {
            return Err(RegistryError::DuplicateProvider { provider });
        }

        self.providers.insert(provider, capabilities);

        Ok(())
    }

    /// Resolves a provider to its registered capability set.
    pub fn resolve(&self, provider: &str) -> Result<&CapabilitySet, RegistryError> {
        self.providers
            .get(provider)
            .ok_or_else(|| RegistryError::UnknownProvider {
                provider: provider.to_owned(),
            })
    }

    /// Returns the number of registered providers.
    pub fn len(&self) -> usize {
        self.providers.len()
    }

    /// Returns whether the registry contains no providers.
    pub fn is_empty(&self) -> bool {
        self.providers.is_empty()
    }

    /// Negotiates a set of required capabilities against a provider.
    ///
    /// Requirements are deduplicated and processed in lexicographical order,
    /// making both successful results and the first reported unsupported
    /// capability deterministic regardless of input order.
    ///
    /// Direct declarations always take precedence over downgrade mappings.
    /// A downgrade is accepted only when an explicit mapping exists and its
    /// target is directly declared by the provider.
    ///
    /// The returned result records both the requested and actually provided
    /// capability for every requirement.
    pub fn negotiate(
        &self,
        provider: &str,
        required: impl IntoIterator<Item = Capability>,
    ) -> Result<NegotiationResult, NegotiationError> {
        let capabilities = self.resolve(provider).map_err(|error| match error {
            RegistryError::UnknownProvider { provider } => {
                NegotiationError::UnknownProvider { provider }
            }
            RegistryError::DuplicateProvider { provider } => {
                NegotiationError::UnknownProvider { provider }
            }
        })?;

        let requirements: BTreeSet<Capability> = required.into_iter().collect();

        let mut negotiated = Vec::with_capacity(requirements.len());

        for capability in requirements {
            if capabilities.contains(capability.as_str()) {
                negotiated.push(NegotiatedCapability {
                    requested: capability.clone(),
                    provided: capability,
                    downgraded: false,
                });

                continue;
            }

            if let Some(fallback) = capabilities.downgrade_for(capability.as_str()) {
                if is_non_downgradeable_capability(capability.as_str()) {
                    return Err(NegotiationError::ForbiddenSecurityDowngrade {
                        provider: provider.to_owned(),
                        capability,
                        target: fallback.clone(),
                    });
                }
                if has_downgrade_cycle(capabilities, &capability) {
                    return Err(NegotiationError::CyclicDowngrade {
                        provider: provider.to_owned(),
                        capability,
                    });
                }
                if capabilities.contains(fallback.as_str()) {
                    negotiated.push(NegotiatedCapability {
                        requested: capability,
                        provided: fallback.clone(),
                        downgraded: true,
                    });

                    continue;
                }
            }

            return Err(NegotiationError::UnsupportedCapability {
                provider: provider.to_owned(),
                capability,
            });
        }

        Ok(NegotiationResult {
            provider: provider.to_owned(),
            capabilities: negotiated,
        })
    }
}

/// Errors produced during capability negotiation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NegotiationError {
    /// The requested provider is not registered.
    UnknownProvider {
        /// The provider identifier.
        provider: String,
    },

    /// A required capability is neither directly supported nor covered by
    /// an explicitly declared downgrade to a directly supported capability.
    UnsupportedCapability {
        /// The provider identifier.
        provider: String,
        /// The unsupported requested capability.
        capability: Capability,
    },

    /// A security-critical capability cannot be satisfied via downgrade.
    ForbiddenSecurityDowngrade {
        /// The provider identifier.
        provider: String,
        /// The protected requested capability.
        capability: Capability,
        /// The disallowed downgrade target.
        target: Capability,
    },

    /// A downgrade mapping forms a self-loop or cycle and fails closed.
    CyclicDowngrade {
        /// The provider identifier.
        provider: String,
        /// The requested capability whose downgrade graph contains a cycle.
        capability: Capability,
    },
}

impl fmt::Display for NegotiationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownProvider { provider } => {
                write!(f, "unknown provider: {provider}")
            }
            Self::UnsupportedCapability {
                provider,
                capability,
            } => {
                write!(
                    f,
                    "provider {provider} does not support capability {capability}"
                )
            }
            Self::ForbiddenSecurityDowngrade {
                provider,
                capability,
                target,
            } => {
                write!(
                    f,
                    "provider {provider} may not downgrade security capability {capability} to {target}"
                )
            }
            Self::CyclicDowngrade {
                provider,
                capability,
            } => {
                write!(
                    f,
                    "provider {provider} has cyclic downgrade mapping for capability {capability}"
                )
            }
        }
    }
}

fn has_downgrade_cycle(capabilities: &CapabilitySet, start: &Capability) -> bool {
    let mut visited = BTreeSet::new();
    let mut current = start;
    while let Some(next) = capabilities.downgrade_for(current.as_str()) {
        if !visited.insert(current) || next == start || visited.contains(next) {
            return true;
        }
        current = next;
    }
    false
}

impl std::error::Error for NegotiationError {}

/// Describes the negotiated implementation of one requested capability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiatedCapability {
    /// The originally requested capability.
    pub requested: Capability,

    /// The capability actually provided by the adapter.
    ///
    /// This equals `requested` for direct support and identifies the explicitly
    /// declared alternative when a downgrade was used.
    pub provided: Capability,

    /// Whether an explicit downgrade was used.
    pub downgraded: bool,
}

/// The deterministic result of provider capability negotiation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiationResult {
    /// The provider whose capabilities were negotiated.
    pub provider: String,

    /// Negotiated capabilities in lexicographical order of requested names.
    pub capabilities: Vec<NegotiatedCapability>,
}

impl NegotiationResult {
    /// Returns whether negotiation used at least one downgrade.
    pub fn has_downgrades(&self) -> bool {
        self.capabilities.iter().any(|item| item.downgraded)
    }

    /// Returns the number of successfully negotiated requirements.
    pub fn len(&self) -> usize {
        self.capabilities.len()
    }

    /// Returns whether no requirements were negotiated.
    pub fn is_empty(&self) -> bool {
        self.capabilities.is_empty()
    }

    /// Returns the negotiated entry for a requested capability.
    pub fn get(&self, requested: &str) -> Option<&NegotiatedCapability> {
        self.capabilities
            .iter()
            .find(|item| item.requested.as_str() == requested)
    }
}
