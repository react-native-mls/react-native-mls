//! Serialization of client and group state to byte blobs.
//!
//! Client blob: `MAGIC || version (u8) || PersistedClient`. It holds the
//! signature key, credential, settings, unused key packages and external
//! pre-shared keys, and either every group (`export_state`) or none
//! (`export_client_state`, for per-group storage).
//!
//! Group blob: `GROUP_MAGIC || version (u8) || PersistedGroupBlob`. One
//! group's state, tagged with the owning client's signature key.
//!
//! Both use the MLS TLS encoding and contain private keys: apps must store
//! them encrypted at rest.

use mls_rs_codec::{MlsDecode, MlsEncode, MlsSize};
use mls_rs_core::key_package::KeyPackageData;
use zeroize::Zeroizing;

use crate::error::MlsError;
use crate::storage::{ReinitRecord, Store, StoredEpoch, StoredGroup};

const MAGIC: &[u8; 5] = b"RNMLS";
const VERSION: u8 = 2;
const GROUP_MAGIC: &[u8; 5] = b"RNMLG";
const GROUP_VERSION: u8 = 2;

#[derive(MlsEncode, MlsDecode, MlsSize)]
pub(crate) struct PersistedClient {
    pub cipher_suite: u16,
    #[mls_codec(with = "mls_rs_codec::byte_vec")]
    pub identity: Vec<u8>,
    #[mls_codec(with = "mls_rs_codec::byte_vec")]
    pub signature_public_key: Vec<u8>,
    #[mls_codec(with = "mls_rs_codec::byte_vec")]
    pub signature_secret_key: Vec<u8>,
    pub max_epoch_retention: u32,
    pub use_ratchet_tree_extension: bool,
    pub key_package_lifetime_seconds: u64,
    pub groups: Vec<PersistedGroup>,
    pub key_packages: Vec<PersistedKeyPackage>,
    // Added in version 2.
    pub certificate_chain: Vec<Bytes>,
    pub extension_types: Vec<u16>,
    pub proposal_types: Vec<u16>,
    pub x509_trust_anchors: Vec<Bytes>,
    pub external_psks: Vec<PersistedPsk>,
}

impl Drop for PersistedClient {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.signature_secret_key);
    }
}

#[derive(Clone, MlsEncode, MlsDecode, MlsSize)]
pub(crate) struct Bytes(#[mls_codec(with = "mls_rs_codec::byte_vec")] pub Vec<u8>);

#[derive(MlsEncode, MlsDecode, MlsSize)]
pub(crate) struct PersistedPsk {
    #[mls_codec(with = "mls_rs_codec::byte_vec")]
    pub id: Vec<u8>,
    #[mls_codec(with = "mls_rs_codec::byte_vec")]
    pub secret: Vec<u8>,
}

impl Drop for PersistedPsk {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.secret);
    }
}

#[derive(MlsEncode, MlsDecode, MlsSize)]
pub(crate) struct PersistedGroup {
    #[mls_codec(with = "mls_rs_codec::byte_vec")]
    pub id: Vec<u8>,
    #[mls_codec(with = "mls_rs_codec::byte_vec")]
    pub state: Vec<u8>,
    pub epochs: Vec<StoredEpoch>,
    pub reinit: Option<ReinitRecord>,
}

impl Drop for PersistedGroup {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.state);
    }
}

/// One group, as exported on its own.
#[derive(MlsEncode, MlsDecode, MlsSize)]
pub(crate) struct PersistedGroupBlob {
    /// Signature public key of the client the group belongs to, so a group
    /// can't be imported into another client by mistake.
    #[mls_codec(with = "mls_rs_codec::byte_vec")]
    pub owner_signature_key: Vec<u8>,
    pub group: PersistedGroup,
}

#[derive(MlsEncode, MlsDecode, MlsSize)]
pub(crate) struct PersistedKeyPackage {
    #[mls_codec(with = "mls_rs_codec::byte_vec")]
    pub id: Vec<u8>,
    pub data: KeyPackageData,
}

/// Settings that survive restore.
#[derive(Clone)]
pub(crate) struct Settings {
    pub max_epoch_retention: u32,
    pub use_ratchet_tree_extension: bool,
    pub key_package_lifetime_seconds: u64,
    /// Custom extension types this client supports (advertised in its
    /// capabilities).
    pub extension_types: Vec<u16>,
    /// Custom proposal types this client supports.
    pub proposal_types: Vec<u16>,
    /// DER root certificates trusted for X.509 credentials.
    pub x509_trust_anchors: Vec<Vec<u8>>,
}

pub(crate) struct ClientSecrets {
    pub cipher_suite: u16,
    pub identity: Vec<u8>,
    pub signature_public_key: Vec<u8>,
    pub signature_secret_key: Zeroizing<Vec<u8>>,
    /// DER certificates, leaf first. Empty for a basic credential.
    pub certificate_chain: Vec<Vec<u8>>,
}

/// A decoded client blob.
pub(crate) struct Decoded {
    pub secrets: ClientSecrets,
    pub settings: Settings,
    pub store: Store,
}

/// Encode the client. With `include_groups` false, the blob holds no groups.
pub(crate) fn encode(
    secrets: &ClientSecrets,
    settings: &Settings,
    store: &Store,
    include_groups: bool,
) -> Result<Zeroizing<Vec<u8>>, MlsError> {
    let persisted = PersistedClient {
        cipher_suite: secrets.cipher_suite,
        identity: secrets.identity.clone(),
        signature_public_key: secrets.signature_public_key.clone(),
        signature_secret_key: secrets.signature_secret_key.to_vec(),
        max_epoch_retention: settings.max_epoch_retention,
        use_ratchet_tree_extension: settings.use_ratchet_tree_extension,
        key_package_lifetime_seconds: settings.key_package_lifetime_seconds,
        groups: if include_groups {
            store
                .groups
                .iter()
                .map(|(id, group)| persisted_group(id, group))
                .collect()
        } else {
            Vec::new()
        },
        key_packages: store
            .key_packages
            .iter()
            .map(|(id, data)| PersistedKeyPackage {
                id: id.clone(),
                data: data.clone(),
            })
            .collect(),
        certificate_chain: secrets
            .certificate_chain
            .iter()
            .cloned()
            .map(Bytes)
            .collect(),
        extension_types: settings.extension_types.clone(),
        proposal_types: settings.proposal_types.clone(),
        x509_trust_anchors: settings
            .x509_trust_anchors
            .iter()
            .cloned()
            .map(Bytes)
            .collect(),
        external_psks: store
            .external_psks
            .iter()
            .map(|(id, secret)| PersistedPsk {
                id: id.clone(),
                secret: secret.to_vec(),
            })
            .collect(),
    };

    let mut out = Zeroizing::new(Vec::with_capacity(
        MAGIC.len() + 1 + persisted.mls_encoded_len(),
    ));
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    persisted.mls_encode(&mut out)?;
    Ok(out)
}

pub(crate) fn decode(bytes: &[u8]) -> Result<Decoded, MlsError> {
    let rest = bytes
        .strip_prefix(MAGIC.as_slice())
        .ok_or_else(|| MlsError::invalid_state("not a react-native-mls client state"))?;
    let (&version, mut rest) = rest
        .split_first()
        .ok_or_else(|| MlsError::invalid_state("truncated client state"))?;

    if version != VERSION {
        return Err(MlsError::invalid_state(format!(
            "unsupported client state version {version}"
        )));
    }
    let persisted = PersistedClient::mls_decode(&mut rest)
        .map_err(|e| MlsError::invalid_state(e.to_string()))?;
    if !rest.is_empty() {
        return Err(MlsError::invalid_state("trailing bytes after client state"));
    }
    Ok(from_persisted(persisted))
}

fn from_persisted(mut p: PersistedClient) -> Decoded {
    let settings = Settings {
        max_epoch_retention: p.max_epoch_retention,
        use_ratchet_tree_extension: p.use_ratchet_tree_extension,
        key_package_lifetime_seconds: p.key_package_lifetime_seconds,
        extension_types: std::mem::take(&mut p.extension_types),
        proposal_types: std::mem::take(&mut p.proposal_types),
        x509_trust_anchors: p.x509_trust_anchors.drain(..).map(|b| b.0).collect(),
    };

    let mut store = Store::new(settings.max_epoch_retention as usize);
    for mut group in p.groups.drain(..) {
        store
            .groups
            .insert(std::mem::take(&mut group.id), stored_group(&mut group));
    }
    for kp in p.key_packages.drain(..) {
        store.key_packages.insert(kp.id, kp.data);
    }
    for mut psk in p.external_psks.drain(..) {
        store.external_psks.insert(
            std::mem::take(&mut psk.id),
            Zeroizing::new(std::mem::take(&mut psk.secret)),
        );
    }

    let secrets = ClientSecrets {
        cipher_suite: p.cipher_suite,
        identity: std::mem::take(&mut p.identity),
        signature_public_key: std::mem::take(&mut p.signature_public_key),
        signature_secret_key: Zeroizing::new(std::mem::take(&mut p.signature_secret_key)),
        certificate_chain: p.certificate_chain.drain(..).map(|b| b.0).collect(),
    };

    Decoded {
        secrets,
        settings,
        store,
    }
}

fn stored_group(group: &mut PersistedGroup) -> StoredGroup {
    StoredGroup {
        state: Zeroizing::new(std::mem::take(&mut group.state)),
        epochs: std::mem::take(&mut group.epochs),
        reinit: group.reinit.take(),
    }
}

fn persisted_group(id: &[u8], group: &StoredGroup) -> PersistedGroup {
    PersistedGroup {
        id: id.to_vec(),
        state: group.state.to_vec(),
        epochs: group.epochs.clone(),
        reinit: group.reinit.clone(),
    }
}

/// Encode one group, as stored after its last operation.
pub(crate) fn encode_group(
    owner_signature_key: &[u8],
    id: &[u8],
    group: &StoredGroup,
) -> Result<Zeroizing<Vec<u8>>, MlsError> {
    let blob = PersistedGroupBlob {
        owner_signature_key: owner_signature_key.to_vec(),
        group: persisted_group(id, group),
    };
    let mut out = Zeroizing::new(Vec::with_capacity(
        GROUP_MAGIC.len() + 1 + blob.mls_encoded_len(),
    ));
    out.extend_from_slice(GROUP_MAGIC);
    out.push(GROUP_VERSION);
    blob.mls_encode(&mut out)?;
    Ok(out)
}

/// Decode a group blob into its owner's signature key, the group id and the
/// stored group.
pub(crate) fn decode_group(bytes: &[u8]) -> Result<(Vec<u8>, Vec<u8>, StoredGroup), MlsError> {
    let rest = bytes
        .strip_prefix(GROUP_MAGIC.as_slice())
        .ok_or_else(|| MlsError::invalid_state("not a react-native-mls group state"))?;
    let (&version, mut rest) = rest
        .split_first()
        .ok_or_else(|| MlsError::invalid_state("truncated group state"))?;
    if version != GROUP_VERSION {
        return Err(MlsError::invalid_state(format!(
            "unsupported group state version {version}"
        )));
    }
    let mut blob = PersistedGroupBlob::mls_decode(&mut rest)
        .map_err(|e| MlsError::invalid_state(e.to_string()))?;
    if !rest.is_empty() {
        return Err(MlsError::invalid_state("trailing bytes after group state"));
    }
    let id = std::mem::take(&mut blob.group.id);
    let group = stored_group(&mut blob.group);
    Ok((std::mem::take(&mut blob.owner_signature_key), id, group))
}
