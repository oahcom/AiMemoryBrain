//! canon §14 (decision cache and lease validity), executable.
//!
//! A protected entry is bound to the twelve dimensions of §14: Principal,
//! ActorRef, action, resource identifier, resource class, ownership ScopeRef,
//! the complete applicable ScopeRef set, audience, purpose, environment, policy
//! version, PermissionEpoch and ForgetFence version, plus the delegation chain
//! reference carried over from v1. Because the authorization baseline made the
//! authoritative partition a three-dimensional [`PolicyDomain`], the whole
//! domain (tenant, grant domain, issuer) is a key dimension too: an entry for
//! one domain is never visible to another domain that happens to share an
//! epoch. Key construction is the write gate: a missing dimension is refused
//! before anything is stored.
//!
//! A stored entry dies at the earliest of **eight** events: decision expiry,
//! credential expiry, delegation expiry, session expiry, policy validity end,
//! ownership/applicability Scope binding invalidation, PermissionEpoch
//! advancement, or receipt of an applicable revocation event. Anything
//! undecidable is not cached, and a read that cannot prove currency is a miss
//! that reauthorizes: TTL is an upper bound, never proof of authorization.
//!
//! Owner ruling O-6: [`PolicyDecisionCacheKey::new`] and [`CacheEntry::new`] keep
//! their v1 shape and semantics. §14 is enforced only by the explicit v2 entry
//! points ([`PolicyDecisionCacheKey::v2`], [`CacheEntry::negative`],
//! [`DecisionCache::insert_v2`], [`DecisionCache::lookup_v2`]); a v1 key is
//! never a §14 hit, and a v2 key is never a v1 hit, so the two paths cannot
//! mix.
//!
//! The ten-dimension cache from main is preserved verbatim in the private
//! `legacy` module and re-exported under its original names
//! (`AuthorizationDecisionCache`, `DecisionCacheKey`, ...), so main's consumers
//! keep working unchanged. Nothing in the §14 path consults it, and it binds no
//! PermissionEpoch and no [`PolicyDomain`], so it can never prove epoch
//! currency: §14 decisions go through [`PolicyDecisionCacheKey`] and
//! [`DecisionCache`] only, with no adapter back to the old cache.

use crate::{AuthorizationEffect, PolicyDomain};
use memory_domain::is_rfc3339_utc;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Mutex;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CacheError {
    IncompleteBinding(&'static str),
    ValidityUnknown(&'static str),
    ValidityInvalid(&'static str),
    IndeterminateNotCacheable,
    InvalidCapacity,
}

/// RFC3339 UTC to fixed-width chronological form, or `None` (undecidable).
fn instant(value: &str) -> Option<String> {
    let body = value.strip_suffix('Z').filter(|_| is_rfc3339_utc(value))?;
    let (seconds, fraction) = body.split_once('.').unwrap_or((body, ""));
    let mut fraction = fraction.to_string();
    fraction.truncate(9);
    Some(format!("{seconds}.{fraction:0<9}Z"))
}

fn require(label: &'static str, value: &str) -> Result<(), CacheError> {
    if value.trim().is_empty() {
        return Err(CacheError::IncompleteBinding(label));
    }
    Ok(())
}

/// One length-prefixed segment per dimension, so every dimension is tagged and
/// two dimensions holding the same string can never collide.
fn push(fingerprint: &mut String, label: &str, value: &str) {
    fingerprint.push_str(&format!("{label}:{}:{value}\n", value.len()));
}

/// §14's twelve binding dimensions, the delegation chain reference v1 already
/// bound, and the three-dimensional authorization partition.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DecisionBindings {
    pub principal: String,
    pub actor: String,
    pub action: String,
    pub resource: String,
    pub resource_class: String,
    pub ownership_scope: String,
    pub applicability_scopes: Vec<String>,
    pub audience: String,
    pub purpose: String,
    pub environment: String,
    pub policy_version: String,
    pub permission_epoch: u64,
    pub forget_fence_version: String,
    pub delegation_chain_ref: String,
    pub policy_domain: PolicyDomain,
}

/// One length-prefixed canonical form over all bound dimensions.
/// Construction is the write gate: a missing dimension is refused, not stored.
///
/// This is the §14 key only. It is a distinct type from main's ten-dimension
/// `DecisionCacheKey`, so neither cache path can be fed the other's key and no
/// adapter can downgrade a §14 decision onto the legacy cache:
///
/// ```compile_fail
/// // Expected compiler error: E0308 (expected `DecisionCacheKey`).
/// fn legacy_only(_: &memory_authorization::decision_cache::DecisionCacheKey) {}
/// fn prove(key: &memory_authorization::decision_cache::PolicyDecisionCacheKey) {
///     legacy_only(key)
/// }
/// ```
///
/// ```compile_fail
/// // Expected compiler error: E0308 (expected `PolicyDecisionCacheKey`).
/// fn v2_only(_: &memory_authorization::decision_cache::PolicyDecisionCacheKey) {}
/// fn prove(key: &memory_authorization::decision_cache::DecisionCacheKey) {
///     v2_only(key)
/// }
/// ```
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct PolicyDecisionCacheKey {
    fingerprint: String,
    permission_epoch: u64,
    policy_version: String,
    forget_fence_version: String,
    /// `None` for v1 keys: a v1 key cannot name the domain it was issued in.
    policy_domain: Option<PolicyDomain>,
    /// `false` for v1 keys: they are not §14-complete and never hit in v2.
    complete: bool,
}

impl PolicyDecisionCacheKey {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        principal: impl Into<String>,
        operation: impl Into<String>,
        resource: impl Into<String>,
        ownership_scope: impl Into<String>,
        applicability_scopes: Vec<String>,
        audience: impl Into<String>,
        purpose: impl Into<String>,
        permission_epoch: u64,
        delegation_chain_ref: impl Into<String>,
        environment: impl Into<String>,
    ) -> Result<Self, CacheError> {
        if applicability_scopes.is_empty() {
            return Err(CacheError::IncompleteBinding("applicability_scopes"));
        }
        let mut scopes = Vec::with_capacity(applicability_scopes.len());
        for scope in &applicability_scopes {
            require("applicability_scopes", scope)?;
            scopes.push(scope.to_string());
        }
        scopes.sort();
        scopes.dedup();
        let mut fingerprint = String::new();
        for (label, value) in [
            ("principal", principal.into()),
            ("operation", operation.into()),
            ("resource", resource.into()),
            ("ownership_scope", ownership_scope.into()),
            ("audience", audience.into()),
            ("purpose", purpose.into()),
            ("delegation_chain_ref", delegation_chain_ref.into()),
            ("environment", environment.into()),
        ] {
            require(label, &value)?;
            push(&mut fingerprint, label, &value);
        }
        for scope in &scopes {
            push(&mut fingerprint, "scope", scope);
        }
        push(&mut fingerprint, "epoch", &permission_epoch.to_string());
        Ok(Self {
            fingerprint,
            permission_epoch,
            policy_version: String::new(),
            forget_fence_version: String::new(),
            policy_domain: None,
            complete: false,
        })
    }

    /// v2: the §14 key. Every one of the twelve dimensions and every domain
    /// dimension must be present, and the applicable ScopeRef set is
    /// canonicalised so its order does not matter.
    pub fn v2(bindings: &DecisionBindings) -> Result<Self, CacheError> {
        if bindings.applicability_scopes.is_empty() {
            return Err(CacheError::IncompleteBinding("applicability_scopes"));
        }
        let mut scopes = Vec::with_capacity(bindings.applicability_scopes.len());
        for scope in &bindings.applicability_scopes {
            require("applicability_scopes", scope)?;
            scopes.push(scope.clone());
        }
        scopes.sort();
        scopes.dedup();

        let mut fingerprint = String::from("key:v2");
        for (label, value) in [
            ("principal", &bindings.principal),
            ("actor", &bindings.actor),
            ("action", &bindings.action),
            ("resource", &bindings.resource),
            ("resource_class", &bindings.resource_class),
            ("ownership_scope", &bindings.ownership_scope),
            ("audience", &bindings.audience),
            ("purpose", &bindings.purpose),
            ("environment", &bindings.environment),
            ("policy_version", &bindings.policy_version),
            ("forget_fence_version", &bindings.forget_fence_version),
            ("delegation_chain_ref", &bindings.delegation_chain_ref),
        ] {
            require(label, value)?;
            push(&mut fingerprint, label, value);
        }
        // The partition is bound as three separate dimensions, never as an
        // issuer string alone: two domains sharing an issuer must not collide.
        for (label, value) in [
            ("domain_tenant", bindings.policy_domain.tenant.as_str()),
            (
                "domain_grant_domain",
                bindings.policy_domain.grant_domain.as_str(),
            ),
            ("domain_issuer", bindings.policy_domain.issuer.as_str()),
        ] {
            require(label, value)?;
            push(&mut fingerprint, label, value);
        }
        for scope in &scopes {
            push(&mut fingerprint, "scope", scope);
        }
        push(
            &mut fingerprint,
            "permission_epoch",
            &bindings.permission_epoch.to_string(),
        );
        Ok(Self {
            fingerprint,
            permission_epoch: bindings.permission_epoch,
            policy_version: bindings.policy_version.clone(),
            forget_fence_version: bindings.forget_fence_version.clone(),
            policy_domain: Some(bindings.policy_domain.clone()),
            complete: true,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CacheEntry {
    effect: AuthorizationEffect,
    decision_ref: String,
    expires_at: String,
    /// v2: a DENY is cacheable only when the writer says the negative decision
    /// is authoritative for this exact key.
    deny_declared: bool,
}

impl CacheEntry {
    pub fn new(effect: AuthorizationEffect, decision_ref: &str) -> Result<Self, CacheError> {
        if effect == AuthorizationEffect::Indeterminate {
            return Err(CacheError::IndeterminateNotCacheable);
        }
        require("decision_ref", decision_ref)?;
        Ok(Self {
            effect,
            decision_ref: decision_ref.to_string(),
            expires_at: String::new(), // filled by `insert` with the minimum validity
            deny_declared: false,
        })
    }

    /// v2: an explicitly declared authoritative DENY. [`DecisionCache::insert_v2`]
    /// refuses a DENY that was not declared this way.
    pub fn negative(decision_ref: &str) -> Result<Self, CacheError> {
        require("decision_ref", decision_ref)?;
        Ok(Self {
            effect: AuthorizationEffect::Deny,
            decision_ref: decision_ref.to_string(),
            expires_at: String::new(),
            deny_declared: true,
        })
    }
}

/// The four validity bounds of the v1 contract. `None` (unknown) means no cache.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ValidityWindow {
    pub decision: Option<String>,
    pub credential: Option<String>,
    pub delegation: Option<String>,
    pub policy: Option<String>,
}

/// §14's six expiry bounds. The other two of the eight invalidation events are
/// events, not instants: they live in [`CacheState`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ValidityBounds {
    pub decision: Option<String>,
    pub credential: Option<String>,
    pub delegation: Option<String>,
    pub session: Option<String>,
    pub policy: Option<String>,
    pub scope_binding: Option<String>,
}

/// The authoritative state a caller must have established before a v2 write or
/// read. Every `false` is a fail-closed refusal, never a stale hit. The domain
/// is supplied explicitly; it is never inferred from the key or the principal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CacheState<'a> {
    pub now: &'a str,
    pub policy_domain: &'a PolicyDomain,
    pub permission_epoch: u64,
    pub epoch_current: bool,
    pub epoch_continuous: bool,
    pub revocation_clear: bool,
    pub scope_binding_valid: bool,
    pub policy_version: &'a str,
    pub forget_fence_version: &'a str,
}

impl CacheState<'_> {
    /// Every dimension a §14 read or write must be able to prove.
    fn provable(&self) -> Result<(), CacheError> {
        for (label, ok) in [
            ("epoch_currency", self.epoch_current),
            ("epoch_continuity", self.epoch_continuous),
            ("revocation_state", self.revocation_clear),
            ("scope_binding", self.scope_binding_valid),
        ] {
            if !ok {
                return Err(CacheError::ValidityUnknown(label));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CacheLookup {
    Hit(CacheEntry),
    Miss,
    Stale,
}

#[derive(Clone, Debug)]
struct S3Slot {
    entry: CacheEntry,
    freq: u8,
    in_main: bool,
}

#[derive(Debug)]
struct S3FifoState {
    capacity: usize,
    small_cap: usize,
    main_cap: usize,
    ghost_cap: usize,
    entries: HashMap<PolicyDecisionCacheKey, S3Slot>,
    small_queue: VecDeque<PolicyDecisionCacheKey>,
    main_queue: VecDeque<PolicyDecisionCacheKey>,
    ghost_queue: VecDeque<PolicyDecisionCacheKey>,
    ghost_set: HashSet<PolicyDecisionCacheKey>,
    /// Authoritative monotonic epoch floor per domain, checked atomically
    /// under the cache lock to prevent TOCTOU races between concurrent
    /// invalidations and stale inserts/lookups.
    domain_epochs: HashMap<PolicyDomain, u64>,
}

impl S3FifoState {
    fn new(capacity: usize) -> Self {
        let small_cap = (capacity / 10).max(1);
        let main_cap = capacity.saturating_sub(small_cap);
        Self {
            capacity,
            small_cap,
            main_cap,
            ghost_cap: capacity,
            entries: HashMap::with_capacity(capacity.min(1024)),
            small_queue: VecDeque::new(),
            main_queue: VecDeque::new(),
            ghost_queue: VecDeque::new(),
            ghost_set: HashSet::new(),
            domain_epochs: HashMap::new(),
        }
    }

    fn push_ghost(&mut self, key: PolicyDecisionCacheKey) {
        if self.ghost_cap == 0 || !self.ghost_set.insert(key.clone()) {
            return;
        }
        self.ghost_queue.push_back(key);
        while self.ghost_queue.len() > self.ghost_cap {
            if let Some(old) = self.ghost_queue.pop_front() {
                self.ghost_set.remove(&old);
            }
        }
    }

    fn evict_main(&mut self) -> bool {
        while let Some(candidate) = self.main_queue.pop_front() {
            let Some(slot) = self.entries.get_mut(&candidate) else {
                continue;
            };
            if !slot.in_main {
                continue;
            }
            if slot.freq > 0 {
                slot.freq -= 1;
                self.main_queue.push_back(candidate);
            } else {
                self.entries.remove(&candidate);
                return true;
            }
        }
        false
    }

    fn evict_small(&mut self) -> bool {
        while let Some(candidate) = self.small_queue.pop_front() {
            let Some(slot) = self.entries.get_mut(&candidate) else {
                continue;
            };
            if slot.in_main {
                continue;
            }
            if slot.freq > 0 && self.main_cap > 0 {
                slot.freq = 0;
                slot.in_main = true;
                self.main_queue.push_back(candidate);
                // Keep main queue bounded if it exceeds its target share.
                if self.main_queue.len() > self.main_cap && self.entries.len() > self.capacity {
                    let _ = self.evict_main();
                }
            } else {
                self.entries.remove(&candidate);
                self.push_ghost(candidate);
                return true;
            }
        }
        false
    }

    fn evict_one(&mut self) {
        if self.entries.len() < self.capacity {
            return;
        }
        if !self.small_queue.is_empty()
            && (self.small_queue.len() >= self.small_cap || self.main_queue.is_empty())
            && self.evict_small()
        {
            return;
        }
        if self.evict_main() {
            return;
        }
        if self.evict_small() {
            return;
        }
        // Fallback if queues drifted from map keys: remove one arbitrary entry.
        if let Some(key) = self.entries.keys().next().cloned() {
            self.entries.remove(&key);
        }
    }

    fn insert(&mut self, key: PolicyDecisionCacheKey, entry: CacheEntry) {
        if let Some(slot) = self.entries.get_mut(&key) {
            slot.entry = entry;
            slot.freq = slot.freq.saturating_add(1).min(3);
            return;
        }

        while self.entries.len() >= self.capacity {
            self.evict_one();
        }

        let in_ghost = self.ghost_set.remove(&key);
        if in_ghost && self.main_cap > 0 {
            self.entries.insert(
                key.clone(),
                S3Slot {
                    entry,
                    freq: 0,
                    in_main: true,
                },
            );
            self.main_queue.push_back(key);
        } else {
            self.entries.insert(
                key.clone(),
                S3Slot {
                    entry,
                    freq: 0,
                    in_main: false,
                },
            );
            self.small_queue.push_back(key);
        }
    }

    fn remove(&mut self, key: &PolicyDecisionCacheKey) -> Option<CacheEntry> {
        self.entries.remove(key).map(|slot| slot.entry)
    }
}

/// Bounded, epoch-aware decision cache backed by S3-FIFO eviction and atomic
/// per-domain epoch tracking so the store never grows past `capacity` and
/// concurrent invalidations cannot race with lookups or inserts.
pub struct DecisionCache {
    inner: Mutex<S3FifoState>,
}

impl DecisionCache {
    pub fn new(capacity: usize) -> Result<Self, CacheError> {
        if capacity == 0 {
            return Err(CacheError::InvalidCapacity);
        }
        Ok(Self {
            inner: Mutex::new(S3FifoState::new(capacity)),
        })
    }

    /// Current number of live cached entries (strictly `<= capacity`).
    pub fn len(&self) -> usize {
        self.inner.lock().map_or(0, |state| state.entries.len())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Atomically advances the cache's known epoch floor for `domain` and
    /// purges all entries in `domain` whose epoch is below `new_epoch`.
    pub fn advance_domain_epoch(&self, domain: &PolicyDomain, new_epoch: u64) -> usize {
        let Ok(mut inner) = self.inner.lock() else {
            return 0;
        };
        let floor = inner.domain_epochs.entry(domain.clone()).or_insert(0);
        if new_epoch > *floor {
            *floor = new_epoch;
        }
        let effective_floor = *floor;
        let before = inner.entries.len();
        inner.entries.retain(|key, _| {
            !(key.policy_domain.as_ref() == Some(domain) && key.permission_epoch < effective_floor)
        });
        before.saturating_sub(inner.entries.len())
    }

    /// Write path: anything uncertain is `Err`, so no caller can turn a partial
    /// decision into a cached ALLOW.
    pub fn insert(
        &self,
        key: PolicyDecisionCacheKey,
        entry: CacheEntry,
        validities: &ValidityWindow,
        now: &str,
    ) -> Result<(), CacheError> {
        if key.complete {
            // A §14 key under the four-bound legacy window would publish a
            // decision whose session/fence/scope bounds nobody checked.
            return Err(CacheError::IncompleteBinding("legacy_insert"));
        }
        let now = instant(now).ok_or(CacheError::ValidityInvalid("now"))?;
        let mut earliest: Option<String> = None;
        for (label, value) in [
            ("decision", &validities.decision),
            ("credential", &validities.credential),
            ("delegation", &validities.delegation),
            ("policy", &validities.policy),
        ] {
            let Some(value) = value else {
                return Err(CacheError::ValidityUnknown(label));
            };
            let expiry = instant(value).ok_or(CacheError::ValidityInvalid(label))?;
            if expiry <= now {
                return Err(CacheError::ValidityInvalid(label));
            }
            earliest = match earliest {
                Some(current) if current <= expiry => Some(current),
                _ => Some(expiry),
            };
        }
        let mut entry = entry;
        entry.expires_at = earliest.ok_or(CacheError::ValidityUnknown("decision"))?;
        self.store(key, entry)
    }

    /// v2 write path: the twelve dimensions come from the key, the eight
    /// invalidation events from the bounds and the state. One undecidable
    /// input and nothing is stored.
    pub fn insert_v2(
        &self,
        key: PolicyDecisionCacheKey,
        entry: CacheEntry,
        bounds: &ValidityBounds,
        state: &CacheState<'_>,
    ) -> Result<(), CacheError> {
        if !key.complete {
            return Err(CacheError::IncompleteBinding("v2_key"));
        }
        state.provable()?;
        if key.permission_epoch != state.permission_epoch {
            return Err(CacheError::ValidityInvalid("permission_epoch"));
        }
        if key.policy_domain.as_ref() != Some(state.policy_domain) {
            return Err(CacheError::ValidityInvalid("policy_domain"));
        }
        if key.policy_version != state.policy_version {
            return Err(CacheError::ValidityInvalid("policy_version"));
        }
        if key.forget_fence_version != state.forget_fence_version {
            return Err(CacheError::ValidityInvalid("forget_fence_version"));
        }
        if entry.effect == AuthorizationEffect::Indeterminate {
            return Err(CacheError::IndeterminateNotCacheable);
        }
        if entry.effect == AuthorizationEffect::Deny && !entry.deny_declared {
            return Err(CacheError::IncompleteBinding("deny_declaration"));
        }
        require("decision_ref", &entry.decision_ref)?;

        let now = instant(state.now).ok_or(CacheError::ValidityInvalid("now"))?;
        let mut earliest: Option<String> = None;
        for (label, value) in [
            ("decision", &bounds.decision),
            ("credential", &bounds.credential),
            ("delegation", &bounds.delegation),
            ("session", &bounds.session),
            ("policy", &bounds.policy),
            ("scope_binding", &bounds.scope_binding),
        ] {
            let Some(value) = value else {
                return Err(CacheError::ValidityUnknown(label));
            };
            let expiry = instant(value).ok_or(CacheError::ValidityInvalid(label))?;
            if expiry <= now {
                return Err(CacheError::ValidityInvalid(label));
            }
            earliest = match earliest {
                Some(current) if current <= expiry => Some(current),
                _ => Some(expiry),
            };
        }
        let mut entry = entry;
        entry.expires_at = earliest.ok_or(CacheError::ValidityUnknown("decision"))?;
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| CacheError::ValidityUnknown("state"))?;
        if let Some(&known_epoch) = inner.domain_epochs.get(state.policy_domain) {
            if state.permission_epoch < known_epoch {
                return Err(CacheError::ValidityInvalid("permission_epoch"));
            }
        }
        inner
            .domain_epochs
            .entry(state.policy_domain.clone())
            .and_modify(|floor| {
                if state.permission_epoch > *floor {
                    *floor = state.permission_epoch;
                }
            })
            .or_insert(state.permission_epoch);
        inner.insert(key, entry);
        Ok(())
    }

    fn store(&self, key: PolicyDecisionCacheKey, entry: CacheEntry) -> Result<(), CacheError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| CacheError::ValidityUnknown("state"))?;
        inner.insert(key, entry);
        Ok(())
    }

    /// Read path: `Miss` and `Stale` both mean "reauthorize"; only a live,
    /// fully bound, current-epoch entry returns `Hit`.
    pub fn lookup(
        &self,
        key: &PolicyDecisionCacheKey,
        current_epoch: u64,
        now: &str,
    ) -> CacheLookup {
        if key.complete {
            // Legacy reads cannot prove the session, policy and fence bounds.
            return CacheLookup::Miss;
        }
        let Some(now) = instant(now) else {
            return CacheLookup::Miss;
        };
        let Ok(mut inner) = self.inner.lock() else {
            return CacheLookup::Miss;
        };
        let Some(slot) = inner.entries.get_mut(key) else {
            return CacheLookup::Miss;
        };
        if key.permission_epoch != current_epoch {
            inner.remove(key);
            return CacheLookup::Stale;
        }
        let Some(expiry) = instant(&slot.entry.expires_at) else {
            inner.remove(key);
            return CacheLookup::Miss;
        };
        if slot.entry.effect == AuthorizationEffect::Indeterminate
            || slot.entry.decision_ref.is_empty()
        {
            inner.remove(key);
            return CacheLookup::Miss;
        }
        if expiry <= now {
            inner.remove(key);
            return CacheLookup::Stale;
        }
        slot.freq = slot.freq.saturating_add(1).min(3);
        CacheLookup::Hit(slot.entry.clone())
    }

    /// v2 read path. An unproven epoch, a broken high-water mark, a different
    /// domain, an unparsable clock, a corrupt entry or any bound that is no
    /// longer current is a `Miss` that forces reauthorization, never a hit
    /// carried by TTL.
    pub fn lookup_v2(&self, key: &PolicyDecisionCacheKey, state: &CacheState<'_>) -> CacheLookup {
        if !key.complete || state.provable().is_err() {
            return CacheLookup::Miss;
        }
        let Some(now) = instant(state.now) else {
            return CacheLookup::Miss;
        };
        if key.permission_epoch != state.permission_epoch
            || key.policy_domain.as_ref() != Some(state.policy_domain)
            || key.policy_version != state.policy_version
            || key.forget_fence_version != state.forget_fence_version
        {
            return CacheLookup::Miss;
        }
        let Ok(mut inner) = self.inner.lock() else {
            return CacheLookup::Miss;
        };
        // Atomic TOCTOU guard: reject if an epoch advance already superseded
        // this state after the caller constructed `CacheState`.
        if let Some(&known_epoch) = inner.domain_epochs.get(state.policy_domain) {
            if state.permission_epoch < known_epoch {
                inner.remove(key);
                return CacheLookup::Miss;
            }
        }
        let Some(slot) = inner.entries.get_mut(key) else {
            return CacheLookup::Miss;
        };
        let Some(expiry) = instant(&slot.entry.expires_at) else {
            inner.remove(key);
            return CacheLookup::Miss;
        };
        if slot.entry.effect == AuthorizationEffect::Indeterminate
            || slot.entry.decision_ref.is_empty()
            || expiry <= now
        {
            inner.remove(key);
            return CacheLookup::Miss;
        }
        slot.freq = slot.freq.saturating_add(1).min(3);
        CacheLookup::Hit(slot.entry.clone())
    }

    /// Receipt of an applicable revocation event invalidates the matching
    /// entries immediately, without waiting for TTL or a refresh.
    pub fn invalidate(&self, key: &PolicyDecisionCacheKey) -> bool {
        let Ok(mut inner) = self.inner.lock() else {
            return false;
        };
        inner.remove(key).is_some()
    }

    #[cfg(test)]
    fn inject_corrupt_for_test(&self, key: PolicyDecisionCacheKey, entry: CacheEntry) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.insert(key, entry);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use memory_domain::{IssuerId, OpaqueId};

    const NOW: &str = "2026-12-01T00:00:00Z";

    fn domain(tenant: &str, grant_domain: &str, issuer: &str) -> PolicyDomain {
        PolicyDomain::new(
            OpaqueId::new(tenant).unwrap(),
            OpaqueId::new(grant_domain).unwrap(),
            IssuerId::new(issuer).unwrap(),
        )
    }

    fn policy_domain() -> PolicyDomain {
        domain("tenant-1", "grant-domain-1", "issuer-1")
    }

    fn build(
        scopes: Vec<String>,
        purpose: &str,
        epoch: u64,
    ) -> Result<PolicyDecisionCacheKey, CacheError> {
        PolicyDecisionCacheKey::new(
            "principal-1",
            "memory.read",
            "memory-1",
            "owner-scope-1",
            scopes,
            "audience-1",
            purpose,
            epoch,
            "delegation-1",
            "env-1",
        )
    }

    fn with(dims: &[&str; 8]) -> Result<PolicyDecisionCacheKey, CacheError> {
        PolicyDecisionCacheKey::new(
            dims[0],
            dims[1],
            dims[2],
            dims[3],
            vec!["scope-a".to_string()],
            dims[4],
            dims[5],
            1,
            dims[6],
            dims[7],
        )
    }

    fn key(epoch: u64) -> PolicyDecisionCacheKey {
        build(vec!["scope-b".into(), "scope-a".into()], "purpose-1", epoch).unwrap()
    }

    fn key_for(purpose: &str) -> PolicyDecisionCacheKey {
        build(vec!["scope-a".into()], purpose, 1).unwrap()
    }

    fn validities() -> ValidityWindow {
        ValidityWindow {
            decision: Some("2026-12-02T00:00:00Z".into()),
            credential: Some("2026-12-03T00:00:00Z".into()),
            delegation: Some("2026-12-04T00:00:00Z".into()),
            policy: Some("2026-12-05T00:00:00Z".into()),
        }
    }

    fn allow() -> CacheEntry {
        CacheEntry::new(AuthorizationEffect::Allow, "decision-1").unwrap()
    }

    #[test]
    fn decision_cache_rejects_incomplete_binding() {
        let base = ["p", "op", "res", "own", "aud", "pur", "del", "env"];
        for index in 0..base.len() {
            let mut dims = base;
            dims[index] = "";
            assert!(matches!(with(&dims), Err(CacheError::IncompleteBinding(_))));
        }
        let refused = Err(CacheError::IncompleteBinding("applicability_scopes"));
        assert_eq!(build(Vec::new(), "p", 1), refused);
        assert_eq!(build(vec![String::new()], "p", 1), refused);
    }

    #[test]
    fn decision_cache_key_is_order_insensitive_and_dimension_sensitive() {
        let reordered = build(vec!["scope-a".into(), "scope-b".into()], "purpose-1", 1).unwrap();
        assert_eq!(key(1), reordered);
        assert_eq!(key(1).fingerprint, reordered.fingerprint);
        let swapped = PolicyDecisionCacheKey::new(
            "audience-1",
            "memory.read",
            "memory-1",
            "owner-scope-1",
            vec!["scope-a".into(), "scope-b".into()],
            "principal-1",
            "purpose-1",
            1,
            "delegation-1",
            "env-1",
        )
        .unwrap();
        assert_ne!(swapped, key(1));
        assert_ne!(swapped.fingerprint, key(1).fingerprint);
    }

    #[test]
    fn decision_cache_expiry_is_the_minimum_of_all_validities() {
        for slot in 0..4 {
            let mut bounds = validities();
            let early = Some("2026-12-01T06:00:00Z".to_string());
            match slot {
                0 => bounds.decision = early,
                1 => bounds.credential = early,
                2 => bounds.delegation = early,
                _ => bounds.policy = early,
            }
            let cache = DecisionCache::new(4).unwrap();
            cache.insert(key(1), allow(), &bounds, NOW).unwrap();
            let live = cache.lookup(&key(1), 1, "2026-12-01T05:59:59Z");
            assert!(matches!(live, CacheLookup::Hit(_)));
            assert_eq!(
                cache.lookup(&key(1), 1, "2026-12-01T06:00:00Z"),
                CacheLookup::Stale
            );
        }
    }

    #[test]
    fn decision_cache_unknown_or_elapsed_validity_is_not_stored() {
        let cache = DecisionCache::new(4).unwrap();
        for slot in 0..4 {
            let mut bounds = validities();
            match slot {
                0 => bounds.decision = None,
                1 => bounds.credential = None,
                2 => bounds.delegation = None,
                _ => bounds.policy = None,
            }
            let unknown = cache.insert(key(1), allow(), &bounds, NOW);
            assert!(matches!(unknown, Err(CacheError::ValidityUnknown(_))));
        }
        let mut elapsed = validities();
        elapsed.policy = Some("2026-11-30T00:00:00Z".into());
        let refused = Err(CacheError::ValidityInvalid("policy"));
        assert_eq!(cache.insert(key(1), allow(), &elapsed, NOW), refused);
        assert_eq!(cache.lookup(&key(1), 1, NOW), CacheLookup::Miss);
    }

    #[test]
    fn decision_cache_epoch_advance_invalidates_old_entries() {
        let cache = DecisionCache::new(4).unwrap();
        cache.insert(key(7), allow(), &validities(), NOW).unwrap();
        assert_eq!(cache.lookup(&key(7), 8, NOW), CacheLookup::Stale);
        assert_eq!(cache.lookup(&key(7), 7, NOW), CacheLookup::Miss);
    }

    #[test]
    fn decision_cache_caches_deny_but_never_indeterminate() {
        let cache = DecisionCache::new(4).unwrap();
        let deny = CacheEntry::new(AuthorizationEffect::Deny, "decision-deny").unwrap();
        cache.insert(key(1), deny, &validities(), NOW).unwrap();
        match cache.lookup(&key(1), 1, NOW) {
            CacheLookup::Hit(entry) => assert_eq!(entry.effect, AuthorizationEffect::Deny),
            other => panic!("expected deny hit, got {other:?}"),
        }
        let indeterminate = CacheEntry::new(AuthorizationEffect::Indeterminate, "decision-x");
        assert_eq!(indeterminate, Err(CacheError::IndeterminateNotCacheable));
        let other = cache.lookup(&key_for("purpose-2"), 1, NOW);
        assert_eq!(other, CacheLookup::Miss);
    }

    #[test]
    fn decision_cache_capacity_evicts_least_recently_used() {
        let cache = DecisionCache::new(2).unwrap();
        let (first, second) = (key_for("purpose-a"), key_for("purpose-b"));
        cache
            .insert(first.clone(), allow(), &validities(), NOW)
            .unwrap();
        cache
            .insert(second.clone(), allow(), &validities(), NOW)
            .unwrap();
        assert!(matches!(cache.lookup(&first, 1, NOW), CacheLookup::Hit(_)));
        let third = key_for("purpose-c");
        cache
            .insert(third.clone(), allow(), &validities(), NOW)
            .unwrap();
        assert!(matches!(cache.lookup(&first, 1, NOW), CacheLookup::Hit(_)));
        assert_eq!(cache.lookup(&second, 1, NOW), CacheLookup::Miss);
        assert!(matches!(cache.lookup(&third, 1, NOW), CacheLookup::Hit(_)));
        let zero = DecisionCache::new(0);
        assert_eq!(zero.err(), Some(CacheError::InvalidCapacity));
    }

    #[test]
    fn decision_cache_corruption_and_unreadable_state_are_miss() {
        let cache = std::sync::Arc::new(DecisionCache::new(2).unwrap());
        cache.insert(key(1), allow(), &validities(), NOW).unwrap();
        let broken = CacheEntry {
            effect: AuthorizationEffect::Allow,
            decision_ref: String::new(),
            expires_at: "not-a-time".into(),
            deny_declared: false,
        };
        cache.inject_corrupt_for_test(key(2), broken);
        assert_eq!(cache.lookup(&key(2), 2, NOW), CacheLookup::Miss);
        assert_eq!(cache.lookup(&key(1), 1, "yesterday"), CacheLookup::Miss);
        let poisoned = std::sync::Arc::clone(&cache);
        let _ = std::thread::spawn(move || {
            let _guard = poisoned.inner.lock().unwrap();
            panic!("poison the cache");
        })
        .join();
        assert_eq!(cache.lookup(&key(1), 1, NOW), CacheLookup::Miss);
    }

    // ---------------------------------------------------------------------
    // §14 v2: twelve binding dimensions, eight invalidation events.
    // ---------------------------------------------------------------------

    fn bindings() -> DecisionBindings {
        DecisionBindings {
            principal: "user:acme".into(),
            actor: "actor:acme".into(),
            action: "memory.read".into(),
            resource: "memory-1".into(),
            resource_class: "memory".into(),
            ownership_scope: "project:acme".into(),
            applicability_scopes: vec!["project:acme".into(), "user:acme".into()],
            audience: "audience-1".into(),
            purpose: "purpose-1".into(),
            environment: "env-1".into(),
            policy_version: "policy-1".into(),
            permission_epoch: 3,
            forget_fence_version: "fence-1".into(),
            delegation_chain_ref: "delegation-1".into(),
            policy_domain: policy_domain(),
        }
    }

    /// Blank dimension `index` of the twelve. PermissionEpoch is a `u64`, so it
    /// cannot be absent by type; that dimension is covered by the epoch tests.
    fn blanked(index: usize) -> DecisionBindings {
        let mut dims = bindings();
        match index {
            0 => dims.principal.clear(),
            1 => dims.actor.clear(),
            2 => dims.action.clear(),
            3 => dims.resource.clear(),
            4 => dims.resource_class.clear(),
            5 => dims.ownership_scope.clear(),
            6 => dims.applicability_scopes.clear(),
            7 => dims.audience.clear(),
            8 => dims.purpose.clear(),
            9 => dims.environment.clear(),
            10 => dims.policy_version.clear(),
            _ => dims.forget_fence_version.clear(),
        }
        dims
    }

    fn v2_key() -> PolicyDecisionCacheKey {
        PolicyDecisionCacheKey::v2(&bindings()).unwrap()
    }

    fn bounds8() -> ValidityBounds {
        ValidityBounds {
            decision: Some("2026-12-02T00:00:00Z".into()),
            credential: Some("2026-12-03T00:00:00Z".into()),
            delegation: Some("2026-12-04T00:00:00Z".into()),
            session: Some("2026-12-05T00:00:00Z".into()),
            policy: Some("2026-12-06T00:00:00Z".into()),
            scope_binding: Some("2026-12-07T00:00:00Z".into()),
        }
    }

    fn state() -> CacheState<'static> {
        // `CacheState` borrows its domain, so the fixture hands out one leaked
        // instance for the whole test binary.
        // ponytail: test-only leak; switch to a per-call borrow if the fixture
        // ever needs a domain that varies within one test.
        static DOMAIN: std::sync::OnceLock<PolicyDomain> = std::sync::OnceLock::new();
        let domain = DOMAIN.get_or_init(policy_domain);
        CacheState {
            now: NOW,
            policy_domain: domain,
            permission_epoch: 3,
            epoch_current: true,
            epoch_continuous: true,
            revocation_clear: true,
            scope_binding_valid: true,
            policy_version: "policy-1",
            forget_fence_version: "fence-1",
        }
    }

    #[test]
    fn decision_cache_v2_refuses_key_missing_any_dimension() {
        for index in 0..12 {
            let dims = blanked(index);
            assert!(
                matches!(
                    PolicyDecisionCacheKey::v2(&dims),
                    Err(CacheError::IncompleteBinding(_))
                ),
                "dimension {index} must be required"
            );
        }
        // A blank element inside the applicable set is a missing binding too.
        let mut sparse = bindings();
        sparse.applicability_scopes.push(String::new());
        assert_eq!(
            PolicyDecisionCacheKey::v2(&sparse),
            Err(CacheError::IncompleteBinding("applicability_scopes"))
        );
        // Every dimension of the policy domain is required as well; domain
        // constructors now reject whitespace-only tenant/grant_domain/issuer.
        assert!(OpaqueId::new(" ").is_err());
        assert!(IssuerId::new(" ").is_err());
        assert!(PolicyDecisionCacheKey::v2(&bindings()).unwrap().complete);
        let cache = DecisionCache::new(2).unwrap();
        let legacy = key(3);
        assert_eq!(
            cache.insert_v2(legacy, allow(), &bounds8(), &state()),
            Err(CacheError::IncompleteBinding("v2_key"))
        );
        assert_eq!(cache.lookup_v2(&v2_key(), &state()), CacheLookup::Miss);
    }

    #[test]
    fn decision_cache_v2_key_is_order_insensitive_and_dimension_sensitive() {
        let mut reordered = bindings();
        reordered.applicability_scopes = vec!["user:acme".into(), "project:acme".into()];
        reordered.applicability_scopes.push("user:acme".into());
        assert_eq!(PolicyDecisionCacheKey::v2(&reordered).unwrap(), v2_key());

        // user vs project sharing the literal "acme" must not collide.
        let mut same_value = bindings();
        same_value.ownership_scope = "user:acme".into();
        assert_ne!(PolicyDecisionCacheKey::v2(&same_value).unwrap(), v2_key());

        // Same multiset of values, swapped dimensions: different keys.
        let mut swapped = bindings();
        swapped.principal = bindings().audience;
        swapped.audience = bindings().principal;
        assert_ne!(PolicyDecisionCacheKey::v2(&swapped).unwrap(), v2_key());

        let mut actor_and_principal = bindings();
        actor_and_principal.principal = "same".into();
        actor_and_principal.actor = "same".into();
        let mut principal_and_action = bindings();
        principal_and_action.principal = "same".into();
        principal_and_action.action = "same".into();
        assert_ne!(
            PolicyDecisionCacheKey::v2(&actor_and_principal)
                .unwrap()
                .fingerprint,
            PolicyDecisionCacheKey::v2(&principal_and_action)
                .unwrap()
                .fingerprint
        );
    }

    #[test]
    fn decision_cache_v2_expiry_is_earliest_of_the_six_instants() {
        for slot in 0..6 {
            let mut expired = bounds8();
            let early = Some("2026-12-01T06:00:00Z".to_string());
            match slot {
                0 => expired.decision = early,
                1 => expired.credential = early,
                2 => expired.delegation = early,
                3 => expired.session = early,
                4 => expired.policy = early,
                _ => expired.scope_binding = early,
            }
            let cache = DecisionCache::new(2).unwrap();
            cache
                .insert_v2(v2_key(), allow(), &expired, &state())
                .unwrap();
            let live = CacheState {
                now: "2026-12-01T05:59:59Z",
                ..state()
            };
            assert!(
                matches!(cache.lookup_v2(&v2_key(), &live), CacheLookup::Hit(_)),
                "slot {slot} must still be live before the bound"
            );
            let at_bound = CacheState {
                now: "2026-12-01T06:00:00Z",
                ..state()
            };
            assert_eq!(
                cache.lookup_v2(&v2_key(), &at_bound),
                CacheLookup::Miss,
                "slot {slot} must expire at its own instant"
            );
        }
    }

    #[test]
    fn decision_cache_v2_undecidable_bound_or_state_is_not_stored() {
        let cache = DecisionCache::new(2).unwrap();
        for slot in 0..6 {
            let mut unknown = bounds8();
            match slot {
                0 => unknown.decision = None,
                1 => unknown.credential = None,
                2 => unknown.delegation = None,
                3 => unknown.session = None,
                4 => unknown.policy = None,
                _ => unknown.scope_binding = None,
            }
            assert!(
                matches!(
                    cache.insert_v2(v2_key(), allow(), &unknown, &state()),
                    Err(CacheError::ValidityUnknown(_))
                ),
                "slot {slot} must refuse an undecidable bound"
            );
        }
        for unprovable in [
            CacheState {
                epoch_current: false,
                ..state()
            },
            CacheState {
                epoch_continuous: false,
                ..state()
            },
            CacheState {
                revocation_clear: false,
                ..state()
            },
            CacheState {
                scope_binding_valid: false,
                ..state()
            },
        ] {
            assert!(matches!(
                cache.insert_v2(v2_key(), allow(), &bounds8(), &unprovable),
                Err(CacheError::ValidityUnknown(_))
            ));
        }
        for mismatched in [
            CacheState {
                permission_epoch: 4,
                ..state()
            },
            CacheState {
                policy_version: "policy-2",
                ..state()
            },
            CacheState {
                forget_fence_version: "fence-2",
                ..state()
            },
        ] {
            assert!(matches!(
                cache.insert_v2(v2_key(), allow(), &bounds8(), &mismatched),
                Err(CacheError::ValidityInvalid(_))
            ));
        }
        assert_eq!(cache.lookup_v2(&v2_key(), &state()), CacheLookup::Miss);
    }

    #[test]
    fn decision_cache_v2_read_requires_current_continuous_epoch() {
        let cache = DecisionCache::new(2).unwrap();
        cache
            .insert_v2(v2_key(), allow(), &bounds8(), &state())
            .unwrap();
        assert!(matches!(
            cache.lookup_v2(&v2_key(), &state()),
            CacheLookup::Hit(_)
        ));
        for invalidated in [
            CacheState {
                permission_epoch: 4,
                ..state()
            },
            CacheState {
                epoch_current: false,
                ..state()
            },
            CacheState {
                epoch_continuous: false,
                ..state()
            },
        ] {
            assert_eq!(cache.lookup_v2(&v2_key(), &invalidated), CacheLookup::Miss);
        }
    }

    #[test]
    fn decision_cache_v2_ttl_is_not_proof_of_authorization() {
        let cache = DecisionCache::new(2).unwrap();
        cache
            .insert_v2(v2_key(), allow(), &bounds8(), &state())
            .unwrap();
        // TTL is untouched, but the applicable revocation arrived.
        assert_eq!(
            cache.lookup_v2(
                &v2_key(),
                &CacheState {
                    revocation_clear: false,
                    ..state()
                }
            ),
            CacheLookup::Miss
        );
        // A bound Scope binding was invalidated: same answer.
        assert_eq!(
            cache.lookup_v2(
                &v2_key(),
                &CacheState {
                    scope_binding_valid: false,
                    ..state()
                }
            ),
            CacheLookup::Miss
        );
        // Receipt of the revocation event drops the entry outright.
        assert!(cache.invalidate(&v2_key()));
        assert_eq!(cache.lookup_v2(&v2_key(), &state()), CacheLookup::Miss);
        assert!(!cache.invalidate(&v2_key()));
        // Unexpired TTL is strictly an upper bound, never a hit on its own.
        assert_eq!(cache.lookup_v2(&v2_key(), &state()), CacheLookup::Miss);
    }

    #[test]
    fn decision_cache_v2_fence_advance_and_corruption_are_miss() {
        let cache = DecisionCache::new(2).unwrap();
        cache
            .insert_v2(v2_key(), allow(), &bounds8(), &state())
            .unwrap();
        assert_eq!(
            cache.lookup_v2(
                &v2_key(),
                &CacheState {
                    forget_fence_version: "fence-2",
                    ..state()
                }
            ),
            CacheLookup::Miss
        );
        let broken = CacheEntry {
            effect: AuthorizationEffect::Allow,
            decision_ref: String::new(),
            expires_at: "not-a-time".into(),
            deny_declared: false,
        };
        assert!(cache.invalidate(&v2_key()));
        cache.inject_corrupt_for_test(v2_key(), broken.clone());
        assert_eq!(cache.lookup_v2(&v2_key(), &state()), CacheLookup::Miss);
        cache.inject_corrupt_for_test(v2_key(), broken);
        assert_eq!(
            cache.lookup_v2(
                &v2_key(),
                &CacheState {
                    now: "yesterday",
                    ..state()
                }
            ),
            CacheLookup::Miss
        );
    }

    #[test]
    fn decision_cache_v2_deny_needs_declaration_and_indeterminate_never_stores() {
        let cache = DecisionCache::new(2).unwrap();
        let undeclared = CacheEntry::new(AuthorizationEffect::Deny, "decision-deny").unwrap();
        assert_eq!(
            cache.insert_v2(v2_key(), undeclared, &bounds8(), &state()),
            Err(CacheError::IncompleteBinding("deny_declaration"))
        );
        assert!(matches!(
            CacheEntry::new(AuthorizationEffect::Indeterminate, "decision-x"),
            Err(CacheError::IndeterminateNotCacheable)
        ));
        assert_eq!(cache.lookup_v2(&v2_key(), &state()), CacheLookup::Miss);

        let declared = CacheEntry::negative("decision-deny").unwrap();
        cache
            .insert_v2(v2_key(), declared, &bounds8(), &state())
            .unwrap();
        match cache.lookup_v2(&v2_key(), &state()) {
            CacheLookup::Hit(entry) => {
                assert_eq!(entry.effect, AuthorizationEffect::Deny);
                assert!(entry.deny_declared);
            }
            other => panic!("expected declared deny hit, got {other:?}"),
        }
    }

    #[test]
    fn decision_cache_v2_legacy_and_v2_paths_never_cross() {
        let cache = DecisionCache::new(4).unwrap();
        cache
            .insert_v2(v2_key(), allow(), &bounds8(), &state())
            .unwrap();
        assert_eq!(cache.lookup(&v2_key(), 3, NOW), CacheLookup::Miss);
        assert_eq!(cache.insert(key(1), allow(), &validities(), NOW), Ok(()));
        assert_eq!(cache.lookup_v2(&key(1), &state()), CacheLookup::Miss);
    }

    // ---------------------------------------------------------------------
    // The authorization baseline made the partition three-dimensional, so the
    // key must separate domains that share an epoch. Each domain dimension is
    // exercised on its own: tenant, grant domain and issuer.
    // ---------------------------------------------------------------------

    #[test]
    fn decision_cache_v2_policy_domain_dimensions_never_share_entries() {
        let cache = DecisionCache::new(4).unwrap();
        cache
            .insert_v2(v2_key(), allow(), &bounds8(), &state())
            .unwrap();

        for (label, other) in [
            ("tenant", domain("tenant-2", "grant-domain-1", "issuer-1")),
            (
                "grant_domain",
                domain("tenant-1", "grant-domain-2", "issuer-1"),
            ),
            ("issuer", domain("tenant-1", "grant-domain-1", "issuer-2")),
        ] {
            let mut dims = bindings();
            dims.policy_domain = other.clone();
            let other_key = PolicyDecisionCacheKey::v2(&dims).unwrap();

            // Same twelve dimensions, same epoch, different partition.
            assert_ne!(other_key, v2_key(), "{label} must be a key dimension");

            let other_state = CacheState {
                policy_domain: &other,
                ..state()
            };
            assert_eq!(
                cache.lookup_v2(&other_key, &other_state),
                CacheLookup::Miss,
                "{label} must not read another domain's entry"
            );
            assert_eq!(
                cache.lookup_v2(&v2_key(), &other_state),
                CacheLookup::Miss,
                "a {label} mismatch must not return the stored entry"
            );

            // Only the domain that wrote it can read it back.
            cache
                .insert_v2(other_key.clone(), allow(), &bounds8(), &other_state)
                .unwrap();
            assert!(matches!(
                cache.lookup_v2(&other_key, &other_state),
                CacheLookup::Hit(_)
            ));
            assert!(matches!(
                cache.lookup_v2(&v2_key(), &state()),
                CacheLookup::Hit(_)
            ));
        }
    }

    #[test]
    fn decision_cache_v2_domain_mismatch_is_not_a_write_path() {
        let cache = DecisionCache::new(2).unwrap();
        let other = domain("tenant-1", "grant-domain-1", "issuer-2");
        let other_state = CacheState {
            policy_domain: &other,
            ..state()
        };
        assert_eq!(
            cache.insert_v2(v2_key(), allow(), &bounds8(), &other_state),
            Err(CacheError::ValidityInvalid("policy_domain"))
        );
        assert_eq!(cache.lookup_v2(&v2_key(), &state()), CacheLookup::Miss);
    }
}

/// The ten-dimension decision cache shipped on main, kept as-is (O-4: the root
/// whitelist does not grow; these four names were already exported).
/// `DecisionCacheKey` stays main's ten-dimension key; the §14 key is
/// [`PolicyDecisionCacheKey`]. The legacy cache binds no PermissionEpoch and no
/// [`PolicyDomain`], so it cannot prove epoch currency and is never used by the
/// §14 path: new callers must use [`DecisionCache`].
pub use legacy::{
    AuthorizationDecisionCache, CacheEntryValidity, CachedDecisionEffect, DecisionCacheError,
    DecisionCacheKey,
};

mod legacy {
    use std::collections::{BTreeSet, HashMap, VecDeque};

    use crate::{AuthorizationEffect, PermissionEpoch, Timestamp};

    const DEFAULT_LEGACY_CAPACITY: usize = 4096;

    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    pub struct DecisionCacheKey {
        pub tenant: String,
        pub principal: String,
        pub actor: String,
        pub action: String,
        pub resource: String,
        pub audience: String,
        pub policy_version: String,
        pub environment: String,
        pub purpose: String,
        pub scopes: BTreeSet<String>,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum DecisionCacheError {
        EmptyDimension,
        EmptyScope,
        IndeterminateNotCacheable,
    }

    impl DecisionCacheKey {
        #[allow(clippy::too_many_arguments)]
        pub fn new(
            tenant: String,
            principal: String,
            actor: String,
            action: String,
            resource: String,
            audience: String,
            policy_version: String,
            environment: String,
            purpose: String,
            scopes: BTreeSet<String>,
        ) -> Result<Self, DecisionCacheError> {
            if [
                &tenant,
                &principal,
                &actor,
                &action,
                &resource,
                &audience,
                &policy_version,
                &environment,
                &purpose,
            ]
            .iter()
            .any(|value| value.is_empty())
            {
                return Err(DecisionCacheError::EmptyDimension);
            }

            if scopes.is_empty() {
                return Err(DecisionCacheError::EmptyDimension);
            }

            if scopes.iter().any(String::is_empty) {
                return Err(DecisionCacheError::EmptyScope);
            }

            Ok(Self {
                tenant,
                principal,
                actor,
                action,
                resource,
                audience,
                policy_version,
                environment,
                purpose,
                scopes,
            })
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct CacheEntryValidity {
        pub decision_expires_at: Timestamp,
        pub credential_expires_at: Timestamp,
        pub delegation_expires_at: Option<Timestamp>,
        pub policy_expires_at: Timestamp,
    }

    impl CacheEntryValidity {
        pub fn effective_expiry(&self) -> &Timestamp {
            let mut earliest = &self.decision_expires_at;

            if self.credential_expires_at < *earliest {
                earliest = &self.credential_expires_at;
            }

            if let Some(expiry) = &self.delegation_expires_at {
                if expiry < earliest {
                    earliest = expiry;
                }
            }

            if self.policy_expires_at < *earliest {
                earliest = &self.policy_expires_at;
            }

            earliest
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum CachedDecisionEffect {
        Allow,
        Deny,
    }

    #[derive(Clone, Debug)]
    struct LegacyEntry {
        effect: CachedDecisionEffect,
        epoch: PermissionEpoch,
        validity: CacheEntryValidity,
        corrupt: bool,
    }

    pub struct AuthorizationDecisionCache {
        capacity: usize,
        order: VecDeque<DecisionCacheKey>,
        entries: HashMap<DecisionCacheKey, LegacyEntry>,
    }

    impl Default for AuthorizationDecisionCache {
        fn default() -> Self {
            Self::with_capacity(DEFAULT_LEGACY_CAPACITY)
        }
    }

    impl AuthorizationDecisionCache {
        pub fn new() -> Self {
            Self::default()
        }

        pub fn with_capacity(capacity: usize) -> Self {
            Self {
                capacity: capacity.max(1),
                order: VecDeque::new(),
                entries: HashMap::new(),
            }
        }

        pub fn len(&self) -> usize {
            self.entries.len()
        }

        pub fn is_empty(&self) -> bool {
            self.entries.is_empty()
        }

        pub fn insert(
            &mut self,
            key: DecisionCacheKey,
            effect: AuthorizationEffect,
            epoch: PermissionEpoch,
            validity: CacheEntryValidity,
        ) -> Result<(), DecisionCacheError> {
            let effect = match effect {
                AuthorizationEffect::Allow => CachedDecisionEffect::Allow,
                AuthorizationEffect::Deny => CachedDecisionEffect::Deny,
                AuthorizationEffect::Indeterminate => {
                    return Err(DecisionCacheError::IndeterminateNotCacheable);
                }
            };

            if !self.entries.contains_key(&key) {
                while self.entries.len() >= self.capacity {
                    if let Some(evicted) = self.order.pop_front() {
                        self.entries.remove(&evicted);
                    } else {
                        break;
                    }
                }
                self.order.push_back(key.clone());
            }

            self.entries.insert(
                key,
                LegacyEntry {
                    effect,
                    epoch,
                    validity,
                    corrupt: false,
                },
            );

            Ok(())
        }

        pub fn lookup(
            &self,
            key: &DecisionCacheKey,
            current_epoch: PermissionEpoch,
            now: &Timestamp,
        ) -> Option<CachedDecisionEffect> {
            let entry = self.entries.get(key)?;

            if entry.corrupt
                || entry.epoch != current_epoch
                || now >= entry.validity.effective_expiry()
            {
                return None;
            }

            Some(entry.effect)
        }

        pub fn mark_corrupt(&mut self, key: &DecisionCacheKey) {
            if let Some(entry) = self.entries.get_mut(key) {
                entry.corrupt = true;
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn key() -> DecisionCacheKey {
            DecisionCacheKey::new(
                "tenant".into(),
                "principal".into(),
                "actor".into(),
                "read".into(),
                "resource".into(),
                "audience".into(),
                "policy-v1".into(),
                "production".into(),
                "purpose".into(),
                ["scope-a".to_string(), "scope-b".to_string()]
                    .into_iter()
                    .collect(),
            )
            .unwrap()
        }

        fn timestamp(value: &str) -> Timestamp {
            Timestamp::new(value).unwrap()
        }

        fn validity() -> CacheEntryValidity {
            CacheEntryValidity {
                decision_expires_at: timestamp("2027-01-01T00:00:00Z"),
                credential_expires_at: timestamp("2027-02-01T00:00:00Z"),
                delegation_expires_at: Some(timestamp("2027-03-01T00:00:00Z")),
                policy_expires_at: timestamp("2027-04-01T00:00:00Z"),
            }
        }

        #[test]
        fn decision_cache_rejects_missing_dimension() {
            assert_eq!(
                DecisionCacheKey::new(
                    String::new(),
                    "p".into(),
                    "a".into(),
                    "action".into(),
                    "r".into(),
                    "aud".into(),
                    "v1".into(),
                    "env".into(),
                    "purpose".into(),
                    ["scope".to_string()].into_iter().collect(),
                ),
                Err(DecisionCacheError::EmptyDimension)
            );
        }

        #[test]
        fn decision_cache_scope_order_is_insensitive() {
            let first = key();
            let mut second = first.clone();
            second.scopes = ["scope-b".to_string(), "scope-a".to_string()]
                .into_iter()
                .collect();
            assert_eq!(first, second);
            let mut third = first.clone();
            third.tenant = "principal".into();
            third.principal = "tenant".into();
            assert_ne!(first, third);
        }

        #[test]
        fn decision_cache_uses_minimum_expiry() {
            let value = validity();
            assert_eq!(value.effective_expiry(), &timestamp("2027-01-01T00:00:00Z"));
        }

        #[test]
        fn decision_cache_epoch_advance_invalidates() {
            let mut cache = AuthorizationDecisionCache::new();
            let cache_key = key();
            cache
                .insert(
                    cache_key.clone(),
                    AuthorizationEffect::Allow,
                    PermissionEpoch::new(1),
                    validity(),
                )
                .unwrap();

            assert_eq!(
                cache.lookup(
                    &cache_key,
                    PermissionEpoch::new(2),
                    &timestamp("2026-06-01T00:00:00Z")
                ),
                None
            );
        }

        #[test]
        fn decision_cache_stores_deny_but_rejects_indeterminate() {
            let mut cache = AuthorizationDecisionCache::new();
            let cache_key = key();

            cache
                .insert(
                    cache_key.clone(),
                    AuthorizationEffect::Deny,
                    PermissionEpoch::new(1),
                    validity(),
                )
                .unwrap();

            assert_eq!(
                cache.lookup(
                    &cache_key,
                    PermissionEpoch::new(1),
                    &timestamp("2026-06-01T00:00:00Z")
                ),
                Some(CachedDecisionEffect::Deny)
            );

            assert_eq!(
                cache.insert(
                    cache_key,
                    AuthorizationEffect::Indeterminate,
                    PermissionEpoch::new(1),
                    validity(),
                ),
                Err(DecisionCacheError::IndeterminateNotCacheable)
            );
        }

        #[test]
        fn decision_cache_corruption_forces_miss() {
            let mut cache = AuthorizationDecisionCache::new();
            let cache_key = key();

            cache
                .insert(
                    cache_key.clone(),
                    AuthorizationEffect::Allow,
                    PermissionEpoch::new(1),
                    validity(),
                )
                .unwrap();

            cache.mark_corrupt(&cache_key);

            assert_eq!(
                cache.lookup(
                    &cache_key,
                    PermissionEpoch::new(1),
                    &timestamp("2026-06-01T00:00:00Z")
                ),
                None
            );
        }
    }
}
