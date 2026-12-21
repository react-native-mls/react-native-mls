//! App hooks into mls-rs: proposal approval (`MlsRules`) and credential
//! validation (`IdentityProvider`), with optional callbacks into the app.

use std::cell::Cell;
use std::sync::Arc;

use mls_rs::group::proposal::BorrowedProposal;
use mls_rs::group::Roster;
use mls_rs::identity::basic::BasicIdentityProvider;
use mls_rs::identity::{CredentialType, SigningIdentity};
use mls_rs::mls_rules::{
    CommitDirection, CommitOptions, CommitSource, DefaultMlsRules, EncryptionOptions,
    ProposalBundle, ProposalInfo,
};
use mls_rs::{ExtensionList, IdentityProvider, MlsRules};
use mls_rs_core::group::GroupContext;
use mls_rs_core::identity::MemberValidationContext;
use mls_rs_core::time::MlsTime;
use mls_rs_crypto_rustcrypto::x509::{X509Reader, X509Validator};
use mls_rs_identity_x509::{SubjectIdentityExtractor, X509IdentityProvider};

use crate::error::MlsError;
use crate::types::{
    credential_from, credential_identity, custom_from, extensions_from, member_from, proposal_from,
    sender_from, Credential, Extension, Member, Proposal, ProposalSender,
};

thread_local! {
    /// True while an app callback runs on this thread.
    static IN_CALLBACK: Cell<bool> = const { Cell::new(false) };
}

/// Marks this thread as running an app callback until dropped, also when
/// the callback panics.
struct CallbackScope(bool);

impl CallbackScope {
    fn enter() -> Self {
        Self(IN_CALLBACK.with(|c| c.replace(true)))
    }
}

impl Drop for CallbackScope {
    fn drop(&mut self) {
        IN_CALLBACK.with(|c| c.set(self.0));
    }
}

/// The group replacing a reinitialized one needs a new id: with an empty
/// id, or the current one, it could never be created or joined, as the
/// reinitialized group still holds the id (and the reinit's details).
pub(crate) fn check_reinit_group_id(current: &[u8], new: &[u8]) -> Result<(), MlsError> {
    if new.is_empty() {
        return Err(MlsError::invalid_input(
            "a reinit needs a non-empty group id for the new group",
        ));
    }
    if new == current {
        return Err(MlsError::invalid_input(
            "a reinit needs a new group id: the new group can't reuse the current group's id",
        ));
    }
    Ok(())
}

/// Fails when called from an app callback. The operation that runs the
/// callback holds its group's lock: calling back in would deadlock.
pub(crate) fn ensure_not_in_callback() -> Result<(), MlsError> {
    if IN_CALLBACK.with(Cell::get) {
        return Err(MlsError::invalid_state(
            "react-native-mls can't be called from inside an approveProposal or \
             validateCredential callback; use the members and extensions passed to it",
        ));
    }
    Ok(())
}

/// A proposal about to be committed, for the app to approve.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ProposalApproval {
    pub group_id: Vec<u8>,
    /// The epoch the commit applies to.
    pub epoch: u64,
    /// True when this client is creating the commit, false when it received it.
    pub outgoing: bool,
    /// Leaf index of the member committing; absent for an external join.
    pub committer_index: Option<u32>,
    /// The group's members before the commit.
    pub members: Vec<Member>,
    /// The group context extensions before the commit.
    pub group_context_extensions: Vec<Extension>,
    pub proposal: Proposal,
    pub sender: ProposalSender,
    /// True if the proposal was sent on its own before the commit; false if
    /// it is part of the commit itself.
    pub by_reference: bool,
}

/// A credential to check, for a group member or a member being added.
#[derive(Debug, Clone, uniffi::Record)]
pub struct CredentialCheck {
    pub credential: Credential,
    /// The identity derived from the credential (see `Member.identity`).
    pub identity: Vec<u8>,
    pub signature_key: Vec<u8>,
}

/// Callbacks into the app. They run synchronously while a group operation
/// is in progress: calling this library from them fails with `InvalidState`.
#[uniffi::export(with_foreign)]
pub trait MlsCallbacks: Send + Sync {
    /// Return true to accept a proposal. When receiving a commit, rejecting
    /// any proposal rejects the whole commit. When creating a commit,
    /// rejected proposals received earlier are left out, and rejecting one
    /// of the commit's own proposals fails the commit.
    fn approve_proposal(&self, approval: ProposalApproval) -> Result<bool, MlsError>;

    /// Return true if a credential is acceptable, after the library's own
    /// checks (for X.509: the chain leads to a trust anchor, is valid at the
    /// commit's time and certifies the member's signature key).
    fn validate_credential(&self, check: CredentialCheck) -> Result<bool, MlsError>;
}

pub(crate) type Callbacks = Option<Arc<dyn MlsCallbacks>>;

/// Proposal rules: the default rules, plus the app's approval.
#[derive(Clone)]
pub(crate) struct AppRules {
    pub default: DefaultMlsRules,
    pub callbacks: Callbacks,
}

impl AppRules {
    fn approve(
        callbacks: &Arc<dyn MlsCallbacks>,
        base: &ProposalApproval,
        proposal: Proposal,
        info_sender: &mls_rs::group::Sender,
        by_reference: bool,
    ) -> Result<bool, MlsError> {
        let mut approval = base.clone();
        approval.proposal = proposal;
        approval.sender = sender_from(info_sender);
        approval.by_reference = by_reference;
        let approved = {
            let _scope = CallbackScope::enter();
            callbacks.approve_proposal(approval)?
        };
        if approved {
            return Ok(true);
        }
        // Leave out rejected proposals received earlier when committing
        // (mls-rs advises filtering, not failing, so a commit is still
        // possible); reject everything else.
        if base.outgoing && by_reference {
            return Ok(false);
        }
        Err(MlsError::Rejected {
            message: "proposal rejected by approveProposal".into(),
        })
    }
}

impl MlsRules for AppRules {
    type Error = MlsError;

    fn filter_proposals(
        &self,
        direction: CommitDirection,
        source: CommitSource,
        current_roster: &Roster,
        context: &GroupContext,
        mut proposals: ProposalBundle,
    ) -> Result<ProposalBundle, Self::Error> {
        // Built in, so every client applies it: a reinit to an unusable
        // group id rejects a received commit; when committing, such a
        // proposal received earlier is left out.
        let outgoing = matches!(direction, CommitDirection::Send);
        proposals.retain(|info: &ProposalInfo<BorrowedProposal<'_>>| {
            let BorrowedProposal::ReInit(reinit) = &info.proposal else {
                return Ok(true);
            };
            match check_reinit_group_id(context.group_id(), reinit.group_id()) {
                Ok(()) => Ok(true),
                Err(_) if outgoing && info.is_by_reference() => Ok(false),
                Err(e) => Err(e),
            }
        })?;

        let Some(callbacks) = &self.callbacks else {
            return Ok(proposals);
        };
        let base = ProposalApproval {
            group_id: context.group_id().to_vec(),
            epoch: context.epoch(),
            outgoing: matches!(direction, CommitDirection::Send),
            committer_index: match &source {
                CommitSource::ExistingMember(member) => Some(member.index),
                _ => None,
            },
            members: current_roster
                .members()
                .into_iter()
                .map(member_from)
                .collect(),
            group_context_extensions: extensions_from(&context.extensions),
            proposal: Proposal::ExternalInit,
            sender: ProposalSender::NewMember,
            by_reference: false,
        };
        proposals.retain(|info: &ProposalInfo<BorrowedProposal<'_>>| {
            Self::approve(
                callbacks,
                &base,
                proposal_from(&info.proposal),
                &info.sender,
                info.is_by_reference(),
            )
        })?;
        proposals.retain_custom(|info| {
            Self::approve(
                callbacks,
                &base,
                Proposal::Custom {
                    proposal: custom_from(&info.proposal),
                },
                &info.sender,
                info.is_by_reference(),
            )
        })?;
        Ok(proposals)
    }

    fn commit_options(
        &self,
        roster: &Roster,
        context: &GroupContext,
        proposals: &ProposalBundle,
    ) -> Result<CommitOptions, Self::Error> {
        Ok(self
            .default
            .commit_options(roster, context, proposals)
            .unwrap_or_else(|never| match never {}))
    }

    fn encryption_options(
        &self,
        roster: &Roster,
        context: &GroupContext,
    ) -> Result<EncryptionOptions, Self::Error> {
        Ok(self
            .default
            .encryption_options(roster, context)
            .unwrap_or_else(|never| match never {}))
    }
}

type X509Provider = X509IdentityProvider<SubjectIdentityExtractor<X509Reader>, X509Validator>;

/// Credential validation: basic credentials as before, X.509 chains against
/// the configured trust anchors, then the app's callback.
#[derive(Clone)]
pub(crate) struct AppIdentityProvider {
    basic: BasicIdentityProvider,
    /// None when no trust anchors are configured: X.509 members are rejected.
    x509: Option<Arc<X509Provider>>,
    callbacks: Callbacks,
}

impl AppIdentityProvider {
    pub fn new(trust_anchors: &[Vec<u8>], callbacks: Callbacks) -> Result<Self, MlsError> {
        let x509 = if trust_anchors.is_empty() {
            None
        } else {
            let validator = X509Validator::new(
                trust_anchors
                    .iter()
                    .cloned()
                    .map(mls_rs_identity_x509::DerCertificate::new)
                    .collect(),
            )?;
            Some(Arc::new(X509IdentityProvider::new(
                SubjectIdentityExtractor::new(X509Reader::new()),
                validator,
            )))
        };
        Ok(Self {
            basic: BasicIdentityProvider::new(),
            x509,
            callbacks,
        })
    }

    /// Checks an X.509 chain against the trust anchors, at `timestamp`.
    pub fn validate_x509(
        &self,
        identity: &SigningIdentity,
        timestamp: Option<MlsTime>,
    ) -> Result<(), MlsError> {
        let x509 = self.x509.as_ref().ok_or_else(|| {
            MlsError::invalid_input(
                "X.509 credential, but no x509TrustAnchors are configured to validate it",
            )
        })?;
        x509.validate_member(identity, timestamp, MemberValidationContext::None)
            .map_err(|e| MlsError::invalid_input(format!("invalid X.509 credential: {e}")))
    }

    fn validate(
        &self,
        identity: &SigningIdentity,
        timestamp: Option<MlsTime>,
    ) -> Result<(), MlsError> {
        match identity.credential.credential_type() {
            CredentialType::BASIC => self
                .basic
                .validate_member(identity, timestamp, MemberValidationContext::None)
                .map_err(|e| MlsError::invalid_input(e.to_string()))?,
            CredentialType::X509 => self.validate_x509(identity, timestamp)?,
            other => {
                return Err(MlsError::invalid_input(format!(
                    "unsupported credential type {}",
                    other.raw_value()
                )))
            }
        }
        if let Some(callbacks) = &self.callbacks {
            let check = CredentialCheck {
                credential: credential_from(&identity.credential),
                identity: credential_identity(&identity.credential)?,
                signature_key: identity.signature_key.to_vec(),
            };
            let valid = {
                let _scope = CallbackScope::enter();
                callbacks.validate_credential(check)?
            };
            if !valid {
                return Err(MlsError::Rejected {
                    message: "credential rejected by validateCredential".into(),
                });
            }
        }
        Ok(())
    }
}

impl IdentityProvider for AppIdentityProvider {
    type Error = MlsError;

    fn validate_member(
        &self,
        signing_identity: &SigningIdentity,
        timestamp: Option<MlsTime>,
        _context: MemberValidationContext<'_>,
    ) -> Result<(), Self::Error> {
        self.validate(signing_identity, timestamp)
    }

    fn validate_external_sender(
        &self,
        signing_identity: &SigningIdentity,
        timestamp: Option<MlsTime>,
        _extensions: Option<&ExtensionList>,
    ) -> Result<(), Self::Error> {
        self.validate(signing_identity, timestamp)
    }

    fn identity(
        &self,
        signing_identity: &SigningIdentity,
        _extensions: &ExtensionList,
    ) -> Result<Vec<u8>, Self::Error> {
        credential_identity(&signing_identity.credential)
    }

    fn valid_successor(
        &self,
        predecessor: &SigningIdentity,
        successor: &SigningIdentity,
        _extensions: &ExtensionList,
    ) -> Result<bool, Self::Error> {
        // Same identity, and no downgrade from a CA-checked X.509 credential
        // to a basic one only the app vouches for.
        let downgrade = predecessor.credential.credential_type() == CredentialType::X509
            && successor.credential.credential_type() != CredentialType::X509;
        Ok(!downgrade
            && credential_identity(&predecessor.credential)?
                == credential_identity(&successor.credential)?)
    }

    fn supported_types(&self) -> Vec<CredentialType> {
        vec![CredentialType::BASIC, CredentialType::X509]
    }
}
