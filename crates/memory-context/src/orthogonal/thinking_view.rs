//! ThinkingView and its independent, recoverable history.
//!
//! ThinkingView history is separate from host message history. A view contains
//! a summary, a recoverable body reference, and a configurable retention
//! policy. A digest alone is never accepted as a recoverable reference.
//!
//! This module does not change existing context budget or selection semantics.

use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize};
use std::fmt;

/// A reference to recoverable thinking content.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum RecoverableRef {
    /// Anchor identifying a message in the host's message history.
    HostMessageAnchor {
        /// Host-provided message identifier.
        message_id: String,
    },
    /// Alias identifying a separately stored body.
    BodyAlias {
        /// Recoverable body alias.
        alias: String,
    },
    /// Inline recoverable body content.
    InlineBody {
        /// Original body content.
        content: String,
    },
    /// A digest without a recoverable body.
    ///
    /// This variant is accepted as input data but rejected by
    /// `ThinkingView::new`.
    DigestOnly {
        /// Content digest.
        content_hash: String,
    },
}

impl RecoverableRef {
    fn is_recoverable(&self) -> bool {
        match self {
            Self::HostMessageAnchor { message_id } => !message_id.is_empty(),
            Self::BodyAlias { alias } => !alias.is_empty(),
            Self::InlineBody { content } => !content.is_empty(),
            Self::DigestOnly { .. } => false,
        }
    }
}

/// Retention policy for a thinking view.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum RetentionPolicy {
    /// Retain the view for the specified number of steps.
    RetainSteps(u32),
    /// Retain the view until the specified Unix timestamp.
    RetainUntilUnix(i64),
    /// Retain the view for the lifetime of its session.
    SessionScoped,
}

impl Default for RetentionPolicy {
    /// Returns the experimental default retention policy.
    ///
    /// [待实测校准]
    fn default() -> Self {
        Self::SessionScoped
    }
}

/// Stable identifier for a thinking view.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct ViewId(String);

impl ViewId {
    /// Creates a view identifier.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Returns the identifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Lifecycle of a thinking view.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ViewLifecycle {
    /// The view is currently usable subject to its authority state.
    Active,
    /// The view has expired.
    Expired,
    /// The view has been archived.
    Archived,
}

/// Reference to a view and its lifecycle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ViewRef {
    /// Stable view identifier.
    pub id: ViewId,
    /// Current lifecycle.
    pub lifecycle: ViewLifecycle,
}

/// Orthogonal body authority and recovery state.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum BodyState {
    /// The reference can be located but does not authorize body access.
    ReferenceResolvable,
    /// A recovery path exists but authoritative access is not established.
    BodyRecoverable,
    /// The body is authoritative and may be read.
    BodyAuthoritative,
    /// The body has been forgotten.
    BodyForgotten,
}

/// Visibility of host state read-back.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadbackVisibility {
    /// The body is visible.
    Visible,
    /// The body is redacted.
    Redacted,
    /// The body is hidden.
    Hidden,
}

/// Turn-bound host state read-back.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostStateReadback {
    /// Host conversation turn index.
    pub turn_index: usize,
    /// Visibility policy.
    pub visibility: ReadbackVisibility,
    /// Stored read-back body.
    body: String,
}

impl HostStateReadback {
    /// Constructs a turn-bound host state read-back with private body storage.
    pub fn new(turn_index: usize, visibility: ReadbackVisibility, body: impl Into<String>) -> Self {
        Self {
            turn_index,
            visibility,
            body: body.into(),
        }
    }

    /// Returns the body only when visibility is `Visible`.
    pub fn text(&self) -> &str {
        match self.visibility {
            ReadbackVisibility::Visible => &self.body,
            ReadbackVisibility::Redacted | ReadbackVisibility::Hidden => "",
        }
    }
}

/// Errors raised when constructing or resolving a thinking view.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ViewError {
    DigestOnlyNotRecoverable,
    EmptyRecoverableReference,
    UnboundDigest,
    StaleEpoch,
    BodyForgotten,
    StaleDigest,
    Expired,
    Archived,
    ReferenceNotAuthoritative,
    BodyNotAuthoritative,
}

/// Context supplied when resolving a bound thinking view.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolveContext {
    pub body: String,
    pub epoch: u64,
    pub forget_watermark: u64,
}

/// A thinking history entry with recoverable content.
///
/// Fields are private: [`ThinkingView::new`] and the controlled `Deserialize`
/// implementation are the only construction paths, and both reject
/// [`RecoverableRef::DigestOnly`]. An external struct literal is a compile error:
///
/// ```compile_fail,E0451
/// // Expected compiler error: E0451 (fields of `ThinkingView` are private).
/// let view = memory_context::orthogonal::thinking_view::ThinkingView {
///     summary: String::new(),
///     recoverable_ref: memory_context::orthogonal::thinking_view::RecoverableRef::DigestOnly {
///         content_hash: String::new(),
///     },
///     retention: memory_context::orthogonal::thinking_view::RetentionPolicy::SessionScoped,
/// };
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ThinkingView {
    summary: String,
    recoverable_ref: RecoverableRef,
    retention: RetentionPolicy,
    lifecycle: ViewLifecycle,
    body_state: BodyState,
    bound_digest: Option<String>,
    bound_epoch: u64,
    bound_watermark: u64,
}

/// Errors raised when constructing a thinking view.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ThinkingViewError {
    /// A digest alone cannot recover the original content.
    DigestOnlyNotRecoverable,
    /// The supplied recoverable reference is empty.
    EmptyRecoverableReference,
}

impl fmt::Display for ThinkingViewError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DigestOnlyNotRecoverable => formatter.write_str("digest only, not recoverable"),
            Self::EmptyRecoverableReference => formatter.write_str("empty recoverable reference"),
        }
    }
}

impl std::error::Error for ThinkingViewError {}

impl ThinkingView {
    /// Constructs a thinking view, rejecting digest-only references.
    pub fn new(
        summary: String,
        recoverable_ref: RecoverableRef,
        retention: RetentionPolicy,
    ) -> Result<Self, ThinkingViewError> {
        if matches!(recoverable_ref, RecoverableRef::DigestOnly { .. }) {
            return Err(ThinkingViewError::DigestOnlyNotRecoverable);
        }
        if !recoverable_ref.is_recoverable() {
            return Err(ThinkingViewError::EmptyRecoverableReference);
        }

        Ok(Self {
            summary,
            recoverable_ref,
            retention,
            lifecycle: ViewLifecycle::Active,
            body_state: BodyState::BodyAuthoritative,
            bound_digest: None,
            bound_epoch: 0,
            bound_watermark: 0,
        })
    }

    /// Constructs a view bound to an authoritative body and invalidation baseline.
    pub fn bind(
        summary: String,
        recoverable_ref: RecoverableRef,
        retention: RetentionPolicy,
        body: &str,
        bound_epoch: u64,
        bound_watermark: u64,
    ) -> Result<Self, ViewError> {
        let mut view =
            Self::new(summary, recoverable_ref, retention).map_err(|error| match error {
                ThinkingViewError::DigestOnlyNotRecoverable => ViewError::DigestOnlyNotRecoverable,
                ThinkingViewError::EmptyRecoverableReference => {
                    ViewError::EmptyRecoverableReference
                }
            })?;

        view.bound_digest = Some(crate::content_hash_for(body));
        view.bound_epoch = bound_epoch;
        view.bound_watermark = bound_watermark;
        Ok(view)
    }

    /// Returns the human-readable summary.
    pub fn summary(&self) -> &str {
        &self.summary
    }

    /// Returns the recoverable reference. It is never [`RecoverableRef::DigestOnly`].
    pub fn recoverable_ref(&self) -> &RecoverableRef {
        &self.recoverable_ref
    }

    /// Returns the retention policy.
    pub fn retention(&self) -> &RetentionPolicy {
        &self.retention
    }

    /// Returns the bound body digest, if one exists.
    pub fn digest(&self) -> Option<&str> {
        self.bound_digest.as_deref()
    }

    /// Returns a copy with the specified lifecycle.
    pub fn with_lifecycle(mut self, lifecycle: ViewLifecycle) -> Self {
        self.lifecycle = lifecycle;
        self
    }

    /// Returns a copy with the specified body authority state.
    pub fn with_body_state(mut self, body_state: BodyState) -> Self {
        self.body_state = body_state;
        self
    }

    /// Resolves the body after lifecycle, authority, epoch, forget, and digest checks.
    pub fn resolve<'a>(&self, ctx: &'a ResolveContext) -> Result<&'a str, ViewError> {
        if self.lifecycle == ViewLifecycle::Expired {
            Err(ViewError::Expired)
        } else if self.lifecycle == ViewLifecycle::Archived {
            Err(ViewError::Archived)
        } else if self.body_state == BodyState::BodyForgotten {
            Err(ViewError::BodyForgotten)
        } else if self.body_state != BodyState::BodyAuthoritative {
            Err(ViewError::BodyNotAuthoritative)
        } else if matches!(
            self.recoverable_ref,
            RecoverableRef::HostMessageAnchor { .. }
        ) {
            Err(ViewError::ReferenceNotAuthoritative)
        } else if self.bound_digest.is_none() {
            Err(ViewError::UnboundDigest)
        } else if ctx.epoch > self.bound_epoch {
            Err(ViewError::StaleEpoch)
        } else if ctx.forget_watermark > 0 && ctx.forget_watermark >= self.bound_watermark {
            Err(ViewError::BodyForgotten)
        } else if self.bound_digest.as_deref() != Some(crate::content_hash_for(&ctx.body).as_str())
        {
            Err(ViewError::StaleDigest)
        } else {
            Ok(&ctx.body)
        }
    }
}

/// Controlled deserialization: every decoded value goes through
/// validation and preserves terminal lifecycle, body state, and binding
/// metadata so a serde round-trip can never resurrect `BodyForgotten`,
/// `Expired`, or `Archived` views.
impl<'de> Deserialize<'de> for ThinkingView {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct ThinkingViewParts {
            summary: String,
            recoverable_ref: RecoverableRef,
            retention: RetentionPolicy,
            lifecycle: ViewLifecycle,
            body_state: BodyState,
            bound_digest: Option<String>,
            bound_epoch: u64,
            bound_watermark: u64,
        }

        let parts = ThinkingViewParts::deserialize(deserializer)?;

        let mut view = Self::new(parts.summary, parts.recoverable_ref, parts.retention)
            .map_err(de::Error::custom)?;
        if let Some(ref digest) = parts.bound_digest {
            if digest.trim().is_empty() {
                return Err(de::Error::custom("bound_digest must not be empty"));
            }
        } else if parts.bound_epoch != 0 || parts.bound_watermark != 0 {
            return Err(de::Error::custom(
                "unbound thinking view must not carry non-zero epoch or watermark",
            ));
        }
        view.lifecycle = parts.lifecycle;
        view.body_state = parts.body_state;
        view.bound_digest = parts.bound_digest;
        view.bound_epoch = parts.bound_epoch;
        view.bound_watermark = parts.bound_watermark;
        Ok(view)
    }
}

/// A bounded window of thinking history.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ThinkingWindow {
    /// Maximum number of retained views.
    pub k: usize,
    /// Views ordered from oldest to newest.
    pub views: Vec<ThinkingView>,
}

impl ThinkingWindow {
    /// Creates a thinking window.
    pub fn new(k: usize) -> Self {
        Self {
            k,
            views: Vec::new(),
        }
    }

    /// Removes the oldest views until at most `k` remain.
    ///
    /// The newest views are always retained.
    pub fn trim_to_k(&mut self) {
        let excess = self.views.len().saturating_sub(self.k);

        if excess > 0 {
            self.views.drain(..excess);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(summary: &str) -> ThinkingView {
        ThinkingView::new(
            summary.to_owned(),
            RecoverableRef::HostMessageAnchor {
                message_id: format!("message-{summary}"),
            },
            RetentionPolicy::default(),
        )
        .expect("host message anchor must be recoverable")
    }

    #[test]
    fn digest_only_reference_is_rejected() {
        let result = ThinkingView::new(
            "summary".to_owned(),
            RecoverableRef::DigestOnly {
                content_hash: "sha256-example".to_owned(),
            },
            RetentionPolicy::default(),
        );

        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err(),
            ThinkingViewError::DigestOnlyNotRecoverable
        );
    }

    #[test]
    fn host_message_anchor_is_accepted() {
        let result = ThinkingView::new(
            "summary".to_owned(),
            RecoverableRef::HostMessageAnchor {
                message_id: "host-message-1".to_owned(),
            },
            RetentionPolicy::default(),
        );

        assert!(result.is_ok());
    }

    #[test]
    fn empty_alias_is_rejected() {
        let result = ThinkingView::new(
            "summary".to_owned(),
            RecoverableRef::BodyAlias {
                alias: String::new(),
            },
            RetentionPolicy::default(),
        );

        assert_eq!(
            result.unwrap_err(),
            ThinkingViewError::EmptyRecoverableReference
        );
    }

    #[test]
    fn window_trims_oldest_and_keeps_latest_k() {
        let mut window = ThinkingWindow::new(3);

        for index in 1..=5 {
            window.views.push(view(&index.to_string()));
        }

        window.trim_to_k();

        assert_eq!(window.views.len(), 3);
        assert_eq!(window.views[0].summary(), "3");
        assert_eq!(window.views[1].summary(), "4");
        assert_eq!(window.views[2].summary(), "5");
    }

    #[test]
    fn zero_sized_window_removes_all_views() {
        let mut window = ThinkingWindow::new(0);
        window.views.push(view("1"));

        window.trim_to_k();

        assert!(window.views.is_empty());
    }

    #[test]
    fn default_retention_is_session_scoped() {
        assert_eq!(RetentionPolicy::default(), RetentionPolicy::SessionScoped);
    }

    #[test]
    fn serde_rejects_a_serialized_digest_only_view() {
        let digest_only = r#"{
            "summary": "summary",
            "recoverable_ref": {"DigestOnly": {"content_hash": "sha256-example"}},
            "retention": "SessionScoped"
        }"#;

        let result = serde_json::from_str::<ThinkingView>(digest_only);

        assert!(result.is_err());
    }

    #[test]
    fn serde_accepts_a_recoverable_view() {
        let serialized = serde_json::to_string(&view("1")).expect("serialization must succeed");

        let restored: ThinkingView =
            serde_json::from_str(&serialized).expect("recoverable view must decode");

        assert_eq!(restored, view("1"));
    }

    #[test]
    fn serde_round_trip_cannot_resurrect_forgotten_or_expired_views() {
        let bound = ThinkingView::bind(
            "bound".to_owned(),
            RecoverableRef::BodyAlias {
                alias: "body-1".to_owned(),
            },
            RetentionPolicy::SessionScoped,
            "BODY_ONE",
            7,
            10,
        )
        .expect("bind");

        let forgotten = bound.clone().with_body_state(BodyState::BodyForgotten);
        let forgotten_json = serde_json::to_string(&forgotten).expect("serialize forgotten");
        let restored_forgotten: ThinkingView =
            serde_json::from_str(&forgotten_json).expect("deserialize forgotten");
        let ctx = ResolveContext {
            body: "BODY_ONE".to_owned(),
            epoch: 7,
            forget_watermark: 0,
        };
        assert_eq!(
            restored_forgotten.resolve(&ctx),
            Err(ViewError::BodyForgotten)
        );

        let expired = bound.with_lifecycle(ViewLifecycle::Expired);
        let expired_json = serde_json::to_string(&expired).expect("serialize expired");
        let restored_expired: ThinkingView =
            serde_json::from_str(&expired_json).expect("deserialize expired");
        assert_eq!(restored_expired.resolve(&ctx), Err(ViewError::Expired));
    }

    #[test]
    fn zero_bound_watermark_with_zero_forget_watermark_does_not_false_kill() {
        let bound = ThinkingView::bind(
            "initial".to_owned(),
            RecoverableRef::BodyAlias {
                alias: "body-init".to_owned(),
            },
            RetentionPolicy::SessionScoped,
            "INITIAL_BODY",
            0,
            0,
        )
        .expect("bind at genesis watermark 0");
        let ctx_zero = ResolveContext {
            body: "INITIAL_BODY".to_owned(),
            epoch: 0,
            forget_watermark: 0,
        };
        assert_eq!(bound.resolve(&ctx_zero), Ok("INITIAL_BODY"));

        let ctx_fenced = ResolveContext {
            body: "INITIAL_BODY".to_owned(),
            epoch: 0,
            forget_watermark: 1,
        };
        assert_eq!(bound.resolve(&ctx_fenced), Err(ViewError::BodyForgotten));
    }
}
