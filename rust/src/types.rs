//! Records and enums that cross the FFI, and conversions from mls-rs types.

use mls_rs::group::proposal::{
    AddProposal, BorrowedProposal, CustomProposal as MlsCustomProposal, PreSharedKeyProposal,
};
use mls_rs::identity::basic::BasicCredential;
use mls_rs::identity::{CredentialType, SigningIdentity};
use mls_rs::{ExtensionList, ProtocolVersion};
use mls_rs_codec::{MlsDecode, MlsEncode};
use mls_rs_core::identity::{CertificateChain, Credential as MlsCredential, DerCertificate};
use mls_rs_crypto_rustcrypto::x509::X509Reader;
use mls_rs_identity_x509::SubjectIdentityExtractor;

use crate::error::MlsError;

/// An MLS extension: a type and opaque data. Custom types should be in the
/// private-use range 0xF000-0xFFFF (RFC 9420, section 17.3).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Extension {
    pub extension_type: u16,
    pub data: Vec<u8>,
}

/// A custom proposal: a type and opaque data. Custom types should be in the
/// private-use range 0xF000-0xFFFF (RFC 9420, section 17.4).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CustomProposal {
    pub proposal_type: u16,
    pub data: Vec<u8>,
}

/// A member's credential.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum Credential {
    /// An identifier the app vouches for (MLS does not check it).
    Basic { identity: Vec<u8> },
    /// An X.509 certificate chain, DER-encoded, leaf first.
    X509 { certificate_chain: Vec<Vec<u8>> },
    /// A credential type this library does not interpret.
    Other { credential_type: u16, data: Vec<u8> },
}

/// A member of a group.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Member {
    /// Leaf index of the member. Stable for as long as the member stays in
    /// the group.
    pub index: u32,
    /// The member's identity: the identifier of a basic credential, or for
    /// X.509 the leaf certificate's common name (UTF-8), or its DER-encoded
    /// subject when it has no common name.
    pub identity: Vec<u8>,
    /// The member's signature public key.
    pub signature_key: Vec<u8>,
    pub credential: Credential,
    /// The member's leaf node extensions.
    pub extensions: Vec<Extension>,
}

/// A member being added (from its key package) or a member's new leaf.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct MemberInfo {
    pub identity: Vec<u8>,
    pub signature_key: Vec<u8>,
    pub credential: Credential,
    pub extensions: Vec<Extension>,
}

/// The parameters of a reinitialized group.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ReinitInfo {
    pub group_id: Vec<u8>,
    pub cipher_suite: u16,
    pub extensions: Vec<Extension>,
}

/// What a proposal does.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum Proposal {
    Add {
        member: MemberInfo,
    },
    /// The sender replaces its own leaf (new keys, credential or extensions).
    Update {
        member: MemberInfo,
    },
    Remove {
        index: u32,
    },
    ExternalPsk {
        id: Vec<u8>,
    },
    ResumptionPsk {
        group_id: Vec<u8>,
        epoch: u64,
    },
    Reinit {
        reinit: ReinitInfo,
    },
    /// Part of an external join.
    ExternalInit,
    /// Replaces all group context extensions.
    GroupContextExtensions {
        extensions: Vec<Extension>,
    },
    Custom {
        proposal: CustomProposal,
    },
}

/// Who sent a proposal.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ProposalSender {
    Member {
        index: u32,
    },
    /// A sender listed in the group's external senders extension.
    External {
        index: u32,
    },
    /// A client joining by external commit, or asking to be added.
    NewMember,
}

pub(crate) fn extension_list(extensions: Vec<Extension>) -> Result<ExtensionList, MlsError> {
    let mut list = ExtensionList::new();
    for ext in extensions {
        let ty = mls_rs::extension::ExtensionType::new(ext.extension_type);
        if list.has_extension(ty) {
            return Err(MlsError::invalid_input(format!(
                "extension type {} given twice",
                ext.extension_type
            )));
        }
        list.set(mls_rs::Extension::new(ty, ext.data));
    }
    Ok(list)
}

pub(crate) fn extensions_from(list: &ExtensionList) -> Vec<Extension> {
    list.iter()
        .map(|e| Extension {
            extension_type: e.extension_type.raw_value(),
            data: e.extension_data.clone(),
        })
        .collect()
}

pub(crate) fn credential_from(credential: &MlsCredential) -> Credential {
    match credential {
        MlsCredential::Basic(basic) => Credential::Basic {
            identity: basic.identifier().to_vec(),
        },
        MlsCredential::X509(chain) => Credential::X509 {
            certificate_chain: chain.iter().map(|c| c.to_vec()).collect(),
        },
        other => Credential::Other {
            credential_type: other.credential_type().raw_value(),
            data: other.mls_encode_to_vec().unwrap_or_default(),
        },
    }
}

pub(crate) fn mls_credential(credential: &Credential) -> Result<MlsCredential, MlsError> {
    match credential {
        Credential::Basic { identity } => {
            if identity.is_empty() {
                return Err(MlsError::invalid_input("identity must not be empty"));
            }
            Ok(BasicCredential::new(identity.clone()).into_credential())
        }
        Credential::X509 { certificate_chain } => {
            if certificate_chain.is_empty() {
                return Err(MlsError::invalid_input("empty certificate chain"));
            }
            Ok(certificate_chain_of(certificate_chain).into_credential())
        }
        Credential::Other { .. } => Err(MlsError::invalid_input(
            "only basic and X.509 credentials can be used",
        )),
    }
}

pub(crate) fn certificate_chain_of(chain: &[Vec<u8>]) -> CertificateChain {
    CertificateChain::from(
        chain
            .iter()
            .cloned()
            .map(DerCertificate::new)
            .collect::<Vec<_>>(),
    )
}

/// The identity of a credential: a basic credential's identifier, or the
/// common name (else the DER subject) of an X.509 leaf certificate.
pub(crate) fn credential_identity(credential: &MlsCredential) -> Result<Vec<u8>, MlsError> {
    match credential {
        MlsCredential::Basic(basic) => Ok(basic.identifier().to_vec()),
        MlsCredential::X509(chain) => SubjectIdentityExtractor::new(X509Reader::new())
            .identity(chain)
            .map_err(|e| MlsError::invalid_input(format!("invalid certificate: {e}"))),
        other => Err(MlsError::invalid_input(format!(
            "unsupported credential type {}",
            other.credential_type().raw_value()
        ))),
    }
}

pub(crate) fn member_info(identity: &SigningIdentity, extensions: &ExtensionList) -> MemberInfo {
    MemberInfo {
        identity: credential_identity(&identity.credential).unwrap_or_default(),
        signature_key: identity.signature_key.to_vec(),
        credential: credential_from(&identity.credential),
        extensions: extensions_from(extensions),
    }
}

pub(crate) fn member_from(member: mls_rs::group::Member) -> Member {
    let info = member_info(&member.signing_identity, &member.extensions);
    Member {
        index: member.index,
        identity: info.identity,
        signature_key: info.signature_key,
        credential: info.credential,
        extensions: info.extensions,
    }
}

pub(crate) fn reinit_info(
    group_id: &[u8],
    cipher_suite: u16,
    extensions: &ExtensionList,
) -> ReinitInfo {
    ReinitInfo {
        group_id: group_id.to_vec(),
        cipher_suite,
        extensions: extensions_from(extensions),
    }
}

pub(crate) fn proposal_from(proposal: &BorrowedProposal<'_>) -> Proposal {
    match proposal {
        BorrowedProposal::Add(add) => Proposal::Add {
            member: add_info(add),
        },
        BorrowedProposal::Update(update) => Proposal::Update {
            member: member_info(update.signing_identity(), &update.leaf_node_extensions()),
        },
        BorrowedProposal::Remove(remove) => Proposal::Remove {
            index: remove.to_remove(),
        },
        BorrowedProposal::Psk(psk) => psk_proposal(psk),
        BorrowedProposal::ReInit(reinit) => Proposal::Reinit {
            reinit: reinit_info(
                reinit.group_id(),
                reinit.new_cipher_suite().into(),
                reinit.new_group_context_extensions(),
            ),
        },
        BorrowedProposal::ExternalInit(_) => Proposal::ExternalInit,
        BorrowedProposal::GroupContextExtensions(extensions) => Proposal::GroupContextExtensions {
            extensions: extensions_from(extensions),
        },
        BorrowedProposal::Custom(custom) => Proposal::Custom {
            proposal: custom_from(custom),
        },
    }
}

pub(crate) fn custom_from(custom: &MlsCustomProposal) -> CustomProposal {
    CustomProposal {
        proposal_type: custom.proposal_type().raw_value(),
        data: custom.data().to_vec(),
    }
}

pub(crate) fn mls_custom(custom: CustomProposal) -> MlsCustomProposal {
    MlsCustomProposal::new(custom.proposal_type.into(), custom.data)
}

fn add_info(add: &AddProposal) -> MemberInfo {
    member_info(add.signing_identity(), &add.leaf_node_extensions())
}

/// Reads a PSK proposal through its wire encoding, as mls-rs keeps the
/// resumption fields private: psktype (1 external, 2 resumption), then for
/// external the id, for resumption the usage, group id and epoch.
fn psk_proposal(psk: &PreSharedKeyProposal) -> Proposal {
    if let Some(id) = psk.external_psk_id() {
        return Proposal::ExternalPsk { id: id.to_vec() };
    }
    let decoded = (|| -> Option<Proposal> {
        let bytes = psk.mls_encode_to_vec().ok()?;
        let mut rest = bytes.as_slice();
        if u8::mls_decode(&mut rest).ok()? != 2 {
            return None;
        }
        let _usage = u8::mls_decode(&mut rest).ok()?;
        let group_id = mls_rs_codec::byte_vec::mls_decode(&mut rest).ok()?;
        let epoch = u64::mls_decode(&mut rest).ok()?;
        Some(Proposal::ResumptionPsk { group_id, epoch })
    })();
    decoded.unwrap_or(Proposal::ResumptionPsk {
        group_id: Vec::new(),
        epoch: 0,
    })
}

pub(crate) fn sender_from(sender: &mls_rs::group::Sender) -> ProposalSender {
    match sender {
        mls_rs::group::Sender::Member(index) => ProposalSender::Member { index: *index },
        mls_rs::group::Sender::External(index) => ProposalSender::External { index: *index },
        _ => ProposalSender::NewMember,
    }
}

pub(crate) fn proposal_sender_from(sender: &mls_rs::group::ProposalSender) -> ProposalSender {
    match sender {
        mls_rs::group::ProposalSender::Member(index) => ProposalSender::Member { index: *index },
        mls_rs::group::ProposalSender::External(index) => {
            ProposalSender::External { index: *index }
        }
        _ => ProposalSender::NewMember,
    }
}

pub(crate) const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion::MLS_10;

pub(crate) fn is_x509(credential: &MlsCredential) -> bool {
    credential.credential_type() == CredentialType::X509
}
