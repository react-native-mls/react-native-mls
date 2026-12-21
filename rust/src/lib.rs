//! UniFFI surface of `react-native-mls`.
//!
//! A thin, stable wrapper over [mls-rs](https://github.com/awslabs/mls-rs)
//! with the RustCrypto crypto provider. Everything crosses the FFI as
//! bytes (TLS-serialized MLS messages), so the JavaScript side never depends
//! on mls-rs types, and the security of the protocol comes from mls-rs.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, Weak};
use std::time::Duration;

use mls_rs::client_builder::{
    BaseConfig, IntoConfigOutput, WithCryptoProvider, WithGroupStateStorage, WithIdentityProvider,
    WithKeyPackageRepo, WithMlsRules, WithPskStore,
};
use mls_rs::group::{CommitEffect, ExportedTree, ReceivedMessage};
use mls_rs::identity::basic::BasicCredential;
use mls_rs::identity::SigningIdentity;
use mls_rs::mls_rules::{CommitOptions, DefaultMlsRules, ProposalInfo};
use mls_rs::psk::ExternalPskId;
use mls_rs::{CipherSuite, CipherSuiteProvider, CryptoProvider, ExtensionList, MlsMessage};
use mls_rs_codec::{MlsDecode, MlsEncode};
use mls_rs_core::identity::Credential as MlsCredential;
use mls_rs_crypto_rustcrypto::x509::{CertificateRequestWriter, X509Reader};
use mls_rs_identity_x509::{
    CertificateRequestParameters, X509CertificateReader, X509RequestWriter,
};
use zeroize::Zeroizing;

mod error;
mod rules;
mod state;
mod storage;
mod types;

pub use error::MlsError;
pub use rules::{CredentialCheck, MlsCallbacks, ProposalApproval};
pub use types::{
    Credential, CustomProposal, Extension, Member, MemberInfo, Proposal, ProposalSender, ReinitInfo,
};

use rules::{
    check_reinit_group_id, ensure_not_in_callback, AppIdentityProvider, AppRules, Callbacks,
};
use state::{ClientSecrets, Settings};
use storage::{ReinitRecord, ReinitSigner, SharedStore, Store};
use types::{
    certificate_chain_of, credential_identity, extension_list, extensions_from, member_from,
    mls_credential, mls_custom, proposal_from, proposal_sender_from, reinit_info, PROTOCOL_VERSION,
};

uniffi::setup_scaffolding!();

/// The crypto provider.
type Provider = mls_rs_crypto_rustcrypto::RustCryptoProvider;

type Config = IntoConfigOutput<
    WithMlsRules<
        AppRules,
        WithIdentityProvider<
            AppIdentityProvider,
            WithCryptoProvider<
                Provider,
                WithPskStore<
                    SharedStore,
                    WithKeyPackageRepo<SharedStore, WithGroupStateStorage<SharedStore, BaseConfig>>,
                >,
            >,
        >,
    >,
>;

type Group = mls_rs::Group<Config>;

/// Cipher suites supported by this build.
#[uniffi::export]
pub fn supported_cipher_suites() -> Vec<u16> {
    Provider::default()
        .supported_cipher_suites()
        .into_iter()
        .map(u16::from)
        .collect()
}

/// Version of this native library.
#[uniffi::export]
pub fn native_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// Options used when creating a new client. They are stored in the client
/// state and restored with it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ClientOptions {
    /// Number of past epochs to keep, so late messages can still be
    /// decrypted after the group moved on, and resumption pre-shared keys
    /// can refer to them. Default 3.
    #[uniffi(default = 3)]
    pub max_epoch_retention: u32,
    /// Embed the ratchet tree in Welcome and GroupInfo messages. When false,
    /// the ratchet tree returned with each commit must be delivered to new
    /// members out of band. Default true.
    #[uniffi(default = true)]
    pub use_ratchet_tree_extension: bool,
    /// Validity of generated key packages, in seconds. Default 90 days.
    #[uniffi(default = 7776000)]
    pub key_package_lifetime_seconds: u64,
    /// Custom extension types this client supports. Every member must
    /// support a custom type before it can be used in the group context.
    pub extension_types: Vec<u16>,
    /// Custom proposal types this client supports.
    pub proposal_types: Vec<u16>,
    /// DER root certificates that X.509 credentials must chain to. Without
    /// them, members with X.509 credentials are rejected.
    pub x509_trust_anchors: Vec<Vec<u8>>,
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            max_epoch_retention: 3,
            use_ratchet_tree_extension: true,
            key_package_lifetime_seconds: 90 * 24 * 60 * 60,
            extension_types: Vec::new(),
            proposal_types: Vec::new(),
            x509_trust_anchors: Vec::new(),
        }
    }
}

/// Extensions for a new key package.
#[derive(Debug, Clone, Default, uniffi::Record)]
pub struct KeyPackageOptions {
    pub key_package_extensions: Vec<Extension>,
    /// Extensions of the leaf this client will have in groups joined with
    /// this key package.
    pub leaf_node_extensions: Vec<Extension>,
}

/// Extensions for a new group.
#[derive(Debug, Clone, Default, uniffi::Record)]
pub struct GroupOptions {
    pub group_context_extensions: Vec<Extension>,
    pub leaf_node_extensions: Vec<Extension>,
}

/// Options for joining a group by external commit.
#[derive(Debug, Clone, Default, uniffi::Record)]
pub struct ExternalJoinOptions {
    /// Needed when the GroupInfo does not contain the ratchet tree.
    pub ratchet_tree: Option<Vec<u8>>,
    /// Remove this leaf as part of joining, e.g. this user's previous
    /// device state that was lost. It must have the same identity.
    pub remove_index: Option<u32>,
    pub authenticated_data: Option<Vec<u8>>,
    /// External pre-shared keys to inject, by id (see `add_external_psk`).
    pub external_psks: Vec<Vec<u8>>,
}

/// Parameters of a group that replaces the current one.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ReinitParams {
    /// The new group's id; random when absent.
    pub group_id: Option<Vec<u8>>,
    pub cipher_suite: u16,
    pub extensions: Vec<Extension>,
}

/// Everything a commit can contain. Created commits are pending until
/// merged (see `MlsGroup::merge_pending_commit`).
#[derive(Debug, Clone, Default, uniffi::Record)]
pub struct CommitParams {
    /// Key packages of members to add.
    pub add: Vec<Vec<u8>>,
    /// Leaf indexes of members to remove.
    pub remove: Vec<u32>,
    /// Ids of external pre-shared keys to inject.
    pub external_psks: Vec<Vec<u8>>,
    /// Epochs whose resumption secret to inject.
    pub resumption_psk_epochs: Vec<u64>,
    /// Replaces all group context extensions.
    pub group_context_extensions: Option<Vec<Extension>>,
    /// Replaces this member's leaf node extensions.
    pub leaf_node_extensions: Option<Vec<Extension>>,
    pub custom_proposals: Vec<CustomProposal>,
    /// Ends this group in favor of a new one (see `MlsGroup::reinit_commit`).
    pub reinit: Option<ReinitParams>,
    /// Put the client's current credential (see `MlsClient::set_credential`)
    /// in this member's leaf.
    pub update_credential: bool,
    pub authenticated_data: Option<Vec<u8>>,
}

/// A part of an X.509 subject name.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum SubjectComponent {
    CommonName { value: String },
    Surname { value: String },
    SerialNumber { value: String },
    CountryName { value: String },
    Locality { value: String },
    State { value: String },
    StreetAddress { value: String },
    OrganizationName { value: String },
    OrganizationalUnit { value: String },
    Title { value: String },
    GivenName { value: String },
    EmailAddress { value: String },
    UserId { value: String },
    DomainComponent { value: String },
    Initials { value: String },
    GenerationQualifier { value: String },
}

/// An X.509 subject alternative name.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum SubjectAltName {
    Email { value: String },
    Uri { value: String },
    Dns { value: String },
    Ip { value: String },
}

/// The result of a commit created by this client.
#[derive(Debug, Clone, uniffi::Record)]
pub struct CommitBundle {
    /// The commit, to be sent to all current group members.
    pub commit: Vec<u8>,
    /// The Welcome message for added members, if any were added.
    pub welcome: Option<Vec<u8>>,
    /// The ratchet tree, present when the ratchet tree extension is disabled
    /// and new members need it to join.
    pub ratchet_tree: Option<Vec<u8>>,
    /// The group's state after creating the commit (it is pending until
    /// merged). Save it before sending the commit.
    pub group_state: Vec<u8>,
}

/// An encrypted application message and the group state that produced it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct EncryptOutput {
    /// The message to send to the group.
    pub ciphertext: Vec<u8>,
    /// The group's new state. Save it before sending `ciphertext`.
    pub group_state: Vec<u8>,
}

/// A processed incoming message and the group's new state.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ProcessOutput {
    pub message: ProcessedMessage,
    /// The group's new state. Save it together with what you keep from
    /// `message` (e.g. the decrypted text).
    pub group_state: Vec<u8>,
}

/// A proposal and the group's new state.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ProposalOutput {
    /// The proposal, to be sent to the group.
    pub proposal: Vec<u8>,
    pub group_state: Vec<u8>,
}

/// The result of merging this client's pending commit.
#[derive(Debug, Clone, uniffi::Record)]
pub struct MergeOutput {
    /// The group's new epoch.
    pub epoch: u64,
    pub group_state: Vec<u8>,
    /// Set when the commit reinitialized the group.
    pub reinit: Option<ReinitInfo>,
}

/// A new key package and the client's new state (it holds the private part
/// of the key package).
#[derive(Debug, Clone, uniffi::Record)]
pub struct KeyPackageOutput {
    /// The key package, serialized as an MLS message.
    pub key_package: Vec<u8>,
    /// The client's state without groups (see `export_client_state`).
    pub client_state: Vec<u8>,
}

/// New key packages and the client's new state.
#[derive(Debug, Clone, uniffi::Record)]
pub struct KeyPackagesOutput {
    pub key_packages: Vec<Vec<u8>>,
    /// The client's state without groups (see `export_client_state`).
    pub client_state: Vec<u8>,
}

/// A group created from another one (branch or reinit), and the messages
/// for its other members.
#[derive(uniffi::Record)]
pub struct NewGroupOutput {
    pub group: Arc<MlsGroup>,
    /// For the other members of the new group.
    pub welcome: Option<Vec<u8>>,
    /// Present when the ratchet tree extension is disabled.
    pub ratchet_tree: Option<Vec<u8>>,
}

/// A group joined from a Welcome, and the client's new state: joining used
/// up a key package.
#[derive(uniffi::Record)]
pub struct JoinOutput {
    pub group: Arc<MlsGroup>,
    /// The client's state without groups (see `export_client_state`).
    pub client_state: Vec<u8>,
}

/// A group joined by external commit.
#[derive(uniffi::Record)]
pub struct ExternalJoinOutput {
    pub group: Arc<MlsGroup>,
    /// Send to the group's members. The join is already applied locally.
    pub commit: Vec<u8>,
}

/// What a processed incoming message turned out to be.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum ProcessedMessage {
    /// A decrypted application message.
    Application {
        sender: Member,
        data: Vec<u8>,
        authenticated_data: Vec<u8>,
    },
    /// A commit from another member was applied; the group is now at `epoch`.
    Commit {
        committer_index: u32,
        epoch: u64,
        /// True if this commit removed the local member from the group.
        removed_self: bool,
        /// True for an external join (the committer is the new member).
        external: bool,
        /// Set when the commit reinitialized the group: it can't be used
        /// any more, except to create or join its replacement.
        reinit: Option<ReinitInfo>,
    },
    /// A proposal was received and cached; it takes effect with the next
    /// commit.
    Proposal {
        sender: ProposalSender,
        proposal: Proposal,
    },
    /// Any other valid message (Welcome, KeyPackage, GroupInfo) that carries
    /// nothing for this group.
    Other,
}

/// The time credentials and key packages are checked against (X.509
/// validity, key package lifetime) when this client creates something.
fn now() -> mls_rs_core::time::MlsTime {
    mls_rs_core::time::MlsTime::now()
}

fn decode_message(bytes: &[u8]) -> Result<MlsMessage, MlsError> {
    MlsMessage::from_bytes(bytes)
        .map_err(|e| MlsError::invalid_input(format!("not a valid MLS message: {e}")))
}

fn decode_tree(bytes: Option<&[u8]>) -> Result<Option<ExportedTree<'static>>, MlsError> {
    bytes
        .map(ExportedTree::from_bytes)
        .transpose()
        .map_err(|e| MlsError::invalid_input(format!("invalid ratchet tree: {e}")))
}

fn cipher_suite_provider(
    cipher_suite: u16,
) -> Result<<Provider as CryptoProvider>::CipherSuiteProvider, MlsError> {
    Provider::default()
        .cipher_suite_provider(CipherSuite::from(cipher_suite))
        .ok_or(MlsError::UnsupportedCipherSuite { cipher_suite })
}

/// What clients and their groups share.
struct Core {
    client: RwLock<mls_rs::Client<Config>>,
    store: SharedStore,
    secrets: RwLock<ClientSecrets>,
    settings: RwLock<Settings>,
    callbacks: Callbacks,
    /// The group objects currently alive, by group id. Every handle to a
    /// group must share one object: two independent copies would advance
    /// their key ratchets separately and reuse message keys.
    live_groups: Mutex<HashMap<Vec<u8>, Weak<MlsGroup>>>,
}

/// The bytes of an encoded state, without copying them.
fn take(mut bytes: Zeroizing<Vec<u8>>) -> Vec<u8> {
    std::mem::take(&mut *bytes)
}

fn read<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn write<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn signing_identity(secrets: &ClientSecrets) -> Result<SigningIdentity, MlsError> {
    let credential = if secrets.certificate_chain.is_empty() {
        BasicCredential::new(secrets.identity.clone()).into_credential()
    } else {
        certificate_chain_of(&secrets.certificate_chain).into_credential()
    };
    Ok(SigningIdentity::new(
        credential,
        secrets.signature_public_key.clone().into(),
    ))
}

fn build_client(
    secrets: &ClientSecrets,
    settings: &Settings,
    store: &SharedStore,
    callbacks: &Callbacks,
) -> Result<mls_rs::Client<Config>, MlsError> {
    let commit_options = CommitOptions::default()
        .with_ratchet_tree_extension(settings.use_ratchet_tree_extension)
        .with_single_welcome_message(true)
        .with_path_required(true);

    Ok(mls_rs::Client::builder()
        .group_state_storage(store.clone())
        .key_package_repo(store.clone())
        .psk_store(store.clone())
        .crypto_provider(Provider::default())
        .identity_provider(AppIdentityProvider::new(
            &settings.x509_trust_anchors,
            callbacks.clone(),
        )?)
        .mls_rules(AppRules {
            default: DefaultMlsRules::new().with_commit_options(commit_options),
            callbacks: callbacks.clone(),
        })
        .extension_types(
            settings
                .extension_types
                .iter()
                .map(|t| mls_rs::extension::ExtensionType::new(*t)),
        )
        .custom_proposal_types(settings.proposal_types.iter().map(|t| (*t).into()))
        .key_package_lifetime(Duration::from_secs(settings.key_package_lifetime_seconds))
        .signing_identity(
            signing_identity(secrets)?,
            secrets.signature_secret_key.to_vec().into(),
            CipherSuite::from(secrets.cipher_suite),
        )
        .build())
}

impl Core {
    fn client(&self) -> RwLockReadGuard<'_, mls_rs::Client<Config>> {
        read(&self.client)
    }

    fn rebuild(&self) -> Result<(), MlsError> {
        let client = build_client(
            &read(&self.secrets),
            &read(&self.settings),
            &self.store,
            &self.callbacks,
        )?;
        *write(&self.client) = client;
        Ok(())
    }

    fn live_groups(&self) -> MutexGuard<'_, HashMap<Vec<u8>, Weak<MlsGroup>>> {
        self.live_groups
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The live object for a group, if one exists.
    fn live_group(&self, group_id: &[u8]) -> Option<Arc<MlsGroup>> {
        let mut live = self.live_groups();
        let group = live.get(group_id).and_then(Weak::upgrade);
        if group.is_none() {
            live.remove(group_id);
        }
        group
    }

    /// Fails if this client already has a group with this id.
    fn ensure_new_group_id(&self, group_id: &[u8]) -> Result<(), MlsError> {
        if self.store.lock().groups.contains_key(group_id) {
            return Err(MlsError::invalid_state(
                "this client already has a group with this id; delete it first",
            ));
        }
        Ok(())
    }

    /// Wrap a group that was just created or joined. Its id must not be
    /// used by a group this client already has: saving it would overwrite
    /// that group's state.
    fn wrap_new_group(self: &Arc<Self>, group: Group) -> Result<Arc<MlsGroup>, MlsError> {
        self.ensure_new_group_id(group.group_id())?;
        self.wrap_group(group)
    }

    /// Wrap a group loaded from the store.
    fn wrap_group(self: &Arc<Self>, mut group: Group) -> Result<Arc<MlsGroup>, MlsError> {
        let id = group.group_id().to_vec();
        let mut live = self.live_groups();
        if live.get(&id).and_then(Weak::upgrade).is_some() {
            return Err(MlsError::invalid_state(
                "a group with this id is already loaded",
            ));
        }
        group.write_to_storage()?;
        let group = Arc::new(MlsGroup {
            inner: Mutex::new(group),
            id: id.clone(),
            core: self.clone(),
            deleted: AtomicBool::new(false),
        });
        live.insert(id, Arc::downgrade(&group));
        Ok(group)
    }

    fn client_state(&self) -> Result<Vec<u8>, MlsError> {
        let store = self.store.lock();
        state::encode(&read(&self.secrets), &read(&self.settings), &store, false).map(take)
    }

    fn owner(&self) -> Vec<u8> {
        read(&self.secrets).signature_public_key.clone()
    }
}

/// An MLS client: one identity on one device. Creates key packages, creates
/// and joins groups, and holds the state of all of them.
#[derive(uniffi::Object)]
pub struct MlsClient {
    core: Arc<Core>,
}

impl MlsClient {
    fn build(
        secrets: ClientSecrets,
        settings: Settings,
        store: Store,
        callbacks: Callbacks,
    ) -> Result<Self, MlsError> {
        let store = SharedStore::new(store);
        let client = build_client(&secrets, &settings, &store, &callbacks)?;
        Ok(Self {
            core: Arc::new(Core {
                client: RwLock::new(client),
                store,
                secrets: RwLock::new(secrets),
                settings: RwLock::new(settings),
                callbacks,
                live_groups: Mutex::new(HashMap::new()),
            }),
        })
    }
}

#[uniffi::export]
impl MlsClient {
    /// Create a new client with a fresh signature key pair.
    ///
    /// `identity` is placed in the client's basic credential and is what
    /// other members see (a user id, a device id, ...). MLS does not check
    /// it: your app must check that a credential belongs to who it claims,
    /// for example against your server's directory, or use X.509
    /// credentials (see `set_credential`).
    #[uniffi::constructor(default(options = None))]
    pub fn create(
        identity: Vec<u8>,
        cipher_suite: u16,
        options: Option<ClientOptions>,
    ) -> Result<Arc<Self>, MlsError> {
        ensure_not_in_callback()?;
        Self::new_client(identity, cipher_suite, options, None)
    }

    /// [`MlsClient::create`] with app callbacks.
    ///
    /// (Separate from `create` because the JavaScript runtime cannot pass an
    /// optional callback object.)
    #[uniffi::constructor(default(options = None))]
    pub fn create_with_callbacks(
        identity: Vec<u8>,
        cipher_suite: u16,
        options: Option<ClientOptions>,
        callbacks: Arc<dyn MlsCallbacks>,
    ) -> Result<Arc<Self>, MlsError> {
        ensure_not_in_callback()?;
        Self::new_client(identity, cipher_suite, options, Some(callbacks))
    }

    /// Restore a client from bytes returned by [`MlsClient::export_state`]
    /// or [`MlsClient::export_client_state`].
    #[uniffi::constructor]
    pub fn restore(state: Vec<u8>) -> Result<Arc<Self>, MlsError> {
        ensure_not_in_callback()?;
        Self::restore_client(state, None)
    }

    /// [`MlsClient::restore`] with app callbacks.
    #[uniffi::constructor]
    pub fn restore_with_callbacks(
        state: Vec<u8>,
        callbacks: Arc<dyn MlsCallbacks>,
    ) -> Result<Arc<Self>, MlsError> {
        ensure_not_in_callback()?;
        Self::restore_client(state, Some(callbacks))
    }
}

impl MlsClient {
    fn new_client(
        identity: Vec<u8>,
        cipher_suite: u16,
        options: Option<ClientOptions>,
        callbacks: Callbacks,
    ) -> Result<Arc<Self>, MlsError> {
        if identity.is_empty() {
            return Err(MlsError::invalid_input("identity must not be empty"));
        }
        let options = options.unwrap_or_default();

        let (secret_key, public_key) = cipher_suite_provider(cipher_suite)?
            .signature_key_generate()
            .map_err(|e| MlsError::Protocol {
                message: format!("signature key generation failed: {e:?}"),
            })?;

        let secrets = ClientSecrets {
            cipher_suite,
            identity,
            signature_public_key: public_key.to_vec(),
            signature_secret_key: Zeroizing::new(secret_key.to_vec()),
            certificate_chain: Vec::new(),
        };
        let settings = Settings {
            max_epoch_retention: options.max_epoch_retention,
            use_ratchet_tree_extension: options.use_ratchet_tree_extension,
            key_package_lifetime_seconds: options.key_package_lifetime_seconds,
            extension_types: options.extension_types,
            proposal_types: options.proposal_types,
            x509_trust_anchors: options.x509_trust_anchors,
        };
        let store = Store::new(settings.max_epoch_retention as usize);
        Self::build(secrets, settings, store, callbacks).map(Arc::new)
    }

    fn restore_client(state: Vec<u8>, callbacks: Callbacks) -> Result<Arc<Self>, MlsError> {
        let state = Zeroizing::new(state);
        let decoded = state::decode(&state)?;
        cipher_suite_provider(decoded.secrets.cipher_suite)?;
        Self::build(decoded.secrets, decoded.settings, decoded.store, callbacks).map(Arc::new)
    }
}

#[uniffi::export]
impl MlsClient {
    /// Serialize the complete client: signature key, credential, unused key
    /// packages, external pre-shared keys and every group. The bytes contain
    /// private keys: store them encrypted.
    ///
    /// Group operations change this state (even encrypting or decrypting a
    /// message advances key ratchets), so export and save it after each
    /// operation, before acting on its result.
    pub fn export_state(&self) -> Result<Vec<u8>, MlsError> {
        ensure_not_in_callback()?;
        let store = self.core.store.lock();
        state::encode(
            &read(&self.core.secrets),
            &read(&self.core.settings),
            &store,
            true,
        )
        .map(take)
    }

    /// Serialize the client without its groups. For storing each group
    /// separately: save this, and each group's [`MlsGroup::export_state`];
    /// restore with [`MlsClient::restore`] and [`MlsClient::import_group`].
    /// It changes when key packages are generated or used, and when the
    /// credential, trust anchors or pre-shared keys change.
    pub fn export_client_state(&self) -> Result<Vec<u8>, MlsError> {
        ensure_not_in_callback()?;
        self.core.client_state()
    }

    /// Add a group saved with [`MlsGroup::export_state`] to this client and
    /// return it. The group must belong to this client and must not be
    /// loaded already; it replaces any stored state for the same group.
    pub fn import_group(&self, group_state: Vec<u8>) -> Result<Arc<MlsGroup>, MlsError> {
        ensure_not_in_callback()?;
        let group_state = Zeroizing::new(group_state);
        let (owner, id, group) = state::decode_group(&group_state)?;
        if owner != self.core.owner() {
            return Err(MlsError::invalid_state(
                "this group state belongs to another client",
            ));
        }
        if self.core.live_group(&id).is_some() {
            return Err(MlsError::invalid_state(
                "this group is already loaded; import groups before using them",
            ));
        }
        // Keep the stored state until the new one is known to load.
        let previous = self.core.store.lock().groups.insert(id.clone(), group);
        let loaded = self
            .core
            .client()
            .load_group(&id)
            .map_err(MlsError::from)
            .and_then(|group| self.core.wrap_group(group));
        if loaded.is_err() {
            let mut store = self.core.store.lock();
            match previous {
                Some(previous) => store.groups.insert(id, previous),
                None => store.groups.remove(&id),
            };
        }
        loaded
    }

    /// The identity other members see for this client's current credential
    /// (see `Member::identity`).
    pub fn identity(&self) -> Result<Vec<u8>, MlsError> {
        ensure_not_in_callback()?;
        credential_identity(&signing_identity(&read(&self.core.secrets))?.credential)
    }

    /// This client's signature public key.
    pub fn signature_public_key(&self) -> Result<Vec<u8>, MlsError> {
        ensure_not_in_callback()?;
        Ok(self.core.owner())
    }

    /// The cipher suite this client uses.
    pub fn cipher_suite(&self) -> Result<u16, MlsError> {
        ensure_not_in_callback()?;
        Ok(read(&self.core.secrets).cipher_suite)
    }

    /// The credential used for new key packages and groups.
    pub fn credential(&self) -> Result<Credential, MlsError> {
        ensure_not_in_callback()?;
        let secrets = read(&self.core.secrets);
        Ok(if secrets.certificate_chain.is_empty() {
            Credential::Basic {
                identity: secrets.identity.clone(),
            }
        } else {
            Credential::X509 {
                certificate_chain: secrets.certificate_chain.clone(),
            }
        })
    }

    /// Use another credential for new key packages and groups. An X.509
    /// chain must certify this client's signature key, and chain to a trust
    /// anchor when some are configured. Existing groups keep the old
    /// credential until a commit with `update_credential`.
    pub fn set_credential(&self, credential: Credential) -> Result<(), MlsError> {
        ensure_not_in_callback()?;
        let mls = mls_credential(&credential)?;
        let chain = match (&credential, &mls) {
            (Credential::X509 { certificate_chain }, MlsCredential::X509(chain)) => {
                let leaf = chain
                    .leaf()
                    .ok_or_else(|| MlsError::invalid_input("empty certificate chain"))?;
                let key = X509Reader::new().public_key(leaf)?;
                if key.as_ref() != self.core.owner().as_slice() {
                    return Err(MlsError::invalid_input(
                        "the certificate does not certify this client's signature key",
                    ));
                }
                let settings = read(&self.core.settings);
                if !settings.x509_trust_anchors.is_empty() {
                    let identity = SigningIdentity::new(mls.clone(), self.core.owner().into());
                    AppIdentityProvider::new(&settings.x509_trust_anchors, None)?
                        .validate_x509(&identity, Some(mls_rs_core::time::MlsTime::now()))?;
                }
                certificate_chain.clone()
            }
            _ => Vec::new(),
        };
        {
            let mut secrets = write(&self.core.secrets);
            if let Credential::Basic { identity } = &credential {
                secrets.identity = identity.clone();
            }
            secrets.certificate_chain = chain;
        }
        self.core.rebuild()
    }

    /// Replace the root certificates X.509 credentials must chain to. Only
    /// groups loaded afterwards use them: a group that is already loaded
    /// keeps the old ones, and `load_group` returns that same object while
    /// any handle to it is alive. Free every handle to the group, then load
    /// it again.
    pub fn set_x509_trust_anchors(&self, trust_anchors: Vec<Vec<u8>>) -> Result<(), MlsError> {
        ensure_not_in_callback()?;
        // Validate before storing.
        AppIdentityProvider::new(&trust_anchors, None)?;
        write(&self.core.settings).x509_trust_anchors = trust_anchors;
        self.core.rebuild()
    }

    /// A PKCS #10 certificate signing request (DER) for this client's
    /// signature key, signed with it. Have your CA issue a certificate from
    /// it, then pass the chain to `set_credential`.
    pub fn create_certificate_request(
        &self,
        subject: Vec<SubjectComponent>,
        subject_alt_names: Vec<SubjectAltName>,
    ) -> Result<Vec<u8>, MlsError> {
        ensure_not_in_callback()?;
        use mls_rs_identity_x509::{SubjectAltName as San, SubjectComponent as Sc};
        if subject.is_empty() {
            return Err(MlsError::invalid_input("the subject must not be empty"));
        }
        let secrets = read(&self.core.secrets);
        let writer = CertificateRequestWriter::new(
            CipherSuite::from(secrets.cipher_suite),
            secrets.signature_secret_key.to_vec().into(),
        )?;
        let params = CertificateRequestParameters {
            subject: subject
                .into_iter()
                .map(|c| match c {
                    SubjectComponent::CommonName { value } => Sc::CommonName(value),
                    SubjectComponent::Surname { value } => Sc::Surname(value),
                    SubjectComponent::SerialNumber { value } => Sc::SerialNumber(value),
                    SubjectComponent::CountryName { value } => Sc::CountryName(value),
                    SubjectComponent::Locality { value } => Sc::Locality(value),
                    SubjectComponent::State { value } => Sc::State(value),
                    SubjectComponent::StreetAddress { value } => Sc::StreetAddress(value),
                    SubjectComponent::OrganizationName { value } => Sc::OrganizationName(value),
                    SubjectComponent::OrganizationalUnit { value } => Sc::OrganizationalUnit(value),
                    SubjectComponent::Title { value } => Sc::Title(value),
                    SubjectComponent::GivenName { value } => Sc::GivenName(value),
                    SubjectComponent::EmailAddress { value } => Sc::EmailAddress(value),
                    SubjectComponent::UserId { value } => Sc::UserId(value),
                    SubjectComponent::DomainComponent { value } => Sc::DomainComponent(value),
                    SubjectComponent::Initials { value } => Sc::Initials(value),
                    SubjectComponent::GenerationQualifier { value } => {
                        Sc::GenerationQualifier(value)
                    }
                })
                .collect(),
            subject_alt_names: subject_alt_names
                .into_iter()
                .map(|n| match n {
                    SubjectAltName::Email { value } => San::Email(value),
                    SubjectAltName::Uri { value } => San::Uri(value),
                    SubjectAltName::Dns { value } => San::Dns(value),
                    SubjectAltName::Ip { value } => San::Ip(value),
                })
                .collect(),
            is_ca: false,
        };
        Ok(writer.write(params)?.into_vec())
    }

    /// Store an external pre-shared key, to inject into commits and to
    /// process commits and Welcomes that use it. Saved with the client state.
    pub fn add_external_psk(&self, id: Vec<u8>, secret: Vec<u8>) -> Result<(), MlsError> {
        ensure_not_in_callback()?;
        if id.is_empty() || secret.is_empty() {
            return Err(MlsError::invalid_input(
                "pre-shared key id and secret must not be empty",
            ));
        }
        self.core
            .store
            .lock()
            .external_psks
            .insert(id, Zeroizing::new(secret));
        Ok(())
    }

    /// Forget an external pre-shared key. Returns false if unknown.
    pub fn remove_external_psk(&self, id: Vec<u8>) -> Result<bool, MlsError> {
        ensure_not_in_callback()?;
        Ok(self.core.store.lock().external_psks.remove(&id).is_some())
    }

    /// Ids of the stored external pre-shared keys.
    pub fn external_psk_ids(&self) -> Result<Vec<Vec<u8>>, MlsError> {
        ensure_not_in_callback()?;
        Ok(self
            .core
            .store
            .lock()
            .external_psks
            .keys()
            .cloned()
            .collect())
    }

    /// Generate a new key package, serialized as an MLS message. Publish it
    /// (e.g. to your server) so others can add this client to groups. Each
    /// key package should be used once; the private part is kept in the
    /// client state until it is used to join a group.
    #[uniffi::method(default(options = None))]
    pub fn generate_key_package(
        &self,
        options: Option<KeyPackageOptions>,
    ) -> Result<KeyPackageOutput, MlsError> {
        ensure_not_in_callback()?;
        let options = options.unwrap_or_default();
        let message = self.core.client().generate_key_package_message(
            extension_list(options.key_package_extensions)?,
            extension_list(options.leaf_node_extensions)?,
            None,
        )?;
        Ok(KeyPackageOutput {
            key_package: message.to_bytes()?,
            client_state: self.core.client_state()?,
        })
    }

    /// Generate `count` key packages, as `generate_key_package` does, and
    /// return the client's state once.
    #[uniffi::method(default(options = None))]
    pub fn generate_key_packages(
        &self,
        count: u32,
        options: Option<KeyPackageOptions>,
    ) -> Result<KeyPackagesOutput, MlsError> {
        ensure_not_in_callback()?;
        let options = options.unwrap_or_default();
        let key_package_extensions = extension_list(options.key_package_extensions)?;
        let leaf_node_extensions = extension_list(options.leaf_node_extensions)?;
        let client = self.core.client();
        let key_packages = (0..count)
            .map(|_| {
                client
                    .generate_key_package_message(
                        key_package_extensions.clone(),
                        leaf_node_extensions.clone(),
                        None,
                    )?
                    .to_bytes()
                    .map_err(MlsError::from)
            })
            .collect::<Result<Vec<_>, MlsError>>()?;
        drop(client);
        Ok(KeyPackagesOutput {
            key_packages,
            client_state: self.core.client_state()?,
        })
    }

    /// Number of generated key packages that have not been used yet.
    pub fn key_package_count(&self) -> Result<u32, MlsError> {
        ensure_not_in_callback()?;
        Ok(self.core.store.lock().key_packages.len() as u32)
    }

    /// Create a new group with this client as its only member. When
    /// `group_id` is omitted a random 32-byte id is generated.
    #[uniffi::method(default(group_id = None, options = None))]
    pub fn create_group(
        &self,
        group_id: Option<Vec<u8>>,
        options: Option<GroupOptions>,
    ) -> Result<Arc<MlsGroup>, MlsError> {
        ensure_not_in_callback()?;
        let options = options.unwrap_or_default();
        let context = extension_list(options.group_context_extensions)?;
        let leaf = extension_list(options.leaf_node_extensions)?;
        let client = self.core.client();
        let group = match group_id {
            Some(id) if id.is_empty() => {
                return Err(MlsError::invalid_input("group id must not be empty"))
            }
            Some(id) => {
                self.core.ensure_new_group_id(&id)?;
                client.create_group_with_id(id, context, leaf, Some(now()))?
            }
            None => client.create_group(context, leaf, Some(now()))?,
        };
        drop(client);
        self.core.wrap_new_group(group)
    }

    /// Join a group from a Welcome message. `ratchet_tree` is only needed
    /// when the group does not use the ratchet tree extension.
    #[uniffi::method(default(ratchet_tree = None))]
    pub fn join_group(
        &self,
        welcome: Vec<u8>,
        ratchet_tree: Option<Vec<u8>>,
    ) -> Result<Arc<MlsGroup>, MlsError> {
        ensure_not_in_callback()?;
        let welcome = decode_message(&welcome)?;
        let tree = decode_tree(ratchet_tree.as_deref())?;
        let (group, _info) = self.core.client().join_group(tree, &welcome, None)?;
        self.core.wrap_new_group(group)
    }

    /// Join a group without being added, from a GroupInfo a member exported
    /// with `MlsGroup::group_info(true)`. The join is applied at once: send
    /// `commit` to the group's members. Each GroupInfo works for one join.
    #[uniffi::method(default(options = None))]
    pub fn join_group_external(
        &self,
        group_info: Vec<u8>,
        options: Option<ExternalJoinOptions>,
    ) -> Result<ExternalJoinOutput, MlsError> {
        ensure_not_in_callback()?;
        let options = options.unwrap_or_default();
        let group_info = decode_message(&group_info)?;
        let client = self.core.client();
        let mut builder = client.external_commit_builder()?.commit_time(now());
        if let Some(tree) = decode_tree(options.ratchet_tree.as_deref())? {
            builder = builder.with_tree_data(tree);
        }
        if let Some(index) = options.remove_index {
            builder = builder.with_removal(index);
        }
        if let Some(data) = options.authenticated_data {
            builder = builder.with_authenticated_data(data);
        }
        for id in options.external_psks {
            builder = builder.with_external_psk(ExternalPskId::new(id));
        }
        let (group, commit) = builder.build(group_info)?;
        drop(client);
        Ok(ExternalJoinOutput {
            group: self.core.wrap_new_group(group)?,
            commit: commit.to_bytes()?,
        })
    }

    /// Load a group this client is a member of. Returns the same object as
    /// long as one is alive, so every handle shares one state.
    pub fn load_group(&self, group_id: Vec<u8>) -> Result<Arc<MlsGroup>, MlsError> {
        ensure_not_in_callback()?;
        if let Some(group) = self.core.live_group(&group_id) {
            return Ok(group);
        }
        if !self.core.store.lock().groups.contains_key(&group_id) {
            return Err(MlsError::GroupNotFound);
        }
        let group = self.core.client().load_group(&group_id)?;
        self.core.wrap_group(group)
    }

    /// Ids of all groups held by this client.
    pub fn group_ids(&self) -> Result<Vec<Vec<u8>>, MlsError> {
        ensure_not_in_callback()?;
        Ok(self.core.store.lock().groups.keys().cloned().collect())
    }

    /// Delete a group's state, for example after leaving or being removed.
    /// Returns false if the group was not found.
    /// Handles to it fail with `GroupNotFound` afterwards.
    pub fn delete_group(&self, group_id: Vec<u8>) -> Result<bool, MlsError> {
        ensure_not_in_callback()?;
        if let Some(group) = self
            .core
            .live_groups()
            .remove(&group_id)
            .and_then(|w| w.upgrade())
        {
            group.deleted.store(true, Ordering::SeqCst);
        }
        Ok(self.core.store.lock().groups.remove(&group_id).is_some())
    }
}

/// A group this client is a member of. Every operation that changes state
/// writes it back to the client, so `MlsClient::export_state` always
/// reflects the latest state.
#[derive(uniffi::Object)]
pub struct MlsGroup {
    inner: Mutex<Group>,
    id: Vec<u8>,
    core: Arc<Core>,
    /// Set by `MlsClient::delete_group`: the group must not be saved again.
    deleted: AtomicBool,
}

impl MlsGroup {
    /// Fails if the group was deleted, or when called from an app callback.
    fn check(&self) -> Result<(), MlsError> {
        ensure_not_in_callback()?;
        if self.deleted.load(Ordering::SeqCst) {
            return Err(MlsError::GroupNotFound);
        }
        Ok(())
    }

    /// The group, locked. Fails if it was deleted, or when called from an
    /// app callback (which runs while the group is locked).
    fn lock(&self) -> Result<MutexGuard<'_, Group>, MlsError> {
        self.check()?;
        Ok(self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()))
    }

    /// Write the group to the client's store and return its blob. Called
    /// with the group locked, so the blob matches the operation just done.
    fn save(&self, group: &mut Group) -> Result<Vec<u8>, MlsError> {
        group.write_to_storage()?;
        let store = self.core.store.lock();
        let stored = store.groups.get(&self.id).ok_or(MlsError::GroupNotFound)?;
        state::encode_group(&self.core.owner(), &self.id, stored).map(take)
    }

    /// Record a reinitialization applied by the last operation, with a new
    /// signature key when the cipher suite changes.
    fn record_reinit(
        &self,
        group: &Group,
        info: &ProposalInfo<mls_rs::group::proposal::ReInitProposal>,
    ) -> Result<ReinitInfo, MlsError> {
        let reinit = &info.proposal;
        let cipher_suite = u16::from(reinit.new_cipher_suite());
        let signer = if reinit.new_cipher_suite() != group.cipher_suite() {
            match cipher_suite_provider(cipher_suite) {
                Ok(provider) => {
                    let (secret, public) =
                        provider
                            .signature_key_generate()
                            .map_err(|e| MlsError::Protocol {
                                message: format!("signature key generation failed: {e:?}"),
                            })?;
                    Some(ReinitSigner {
                        public_key: public.to_vec(),
                        secret_key: secret.to_vec(),
                    })
                }
                // Recorded anyway; creating or joining the new group fails.
                Err(_) => None,
            }
        } else {
            None
        };
        let record = ReinitRecord {
            group_id: reinit.group_id().to_vec(),
            cipher_suite,
            extensions: reinit.new_group_context_extensions().mls_encode_to_vec()?,
            signer,
        };
        if let Some(stored) = self.core.store.lock().groups.get_mut(&self.id) {
            stored.reinit = Some(record);
        }
        Ok(reinit_info(
            reinit.group_id(),
            cipher_suite,
            reinit.new_group_context_extensions(),
        ))
    }

    /// Fails once a reinit was committed: the group may then only be used
    /// to create or join its replacement (RFC 9420, section 12.1.5).
    fn ensure_active(&self) -> Result<(), MlsError> {
        self.check()?;
        let reinitialized = self
            .core
            .store
            .lock()
            .groups
            .get(&self.id)
            .is_some_and(|g| g.reinit.is_some());
        if reinitialized {
            return Err(MlsError::invalid_state(
                "this group was reinitialized: create or join the new group instead",
            ));
        }
        Ok(())
    }

    fn reinit_record(&self) -> Result<ReinitRecord, MlsError> {
        self.core
            .store
            .lock()
            .groups
            .get(&self.id)
            .and_then(|g| g.reinit.clone())
            .ok_or_else(|| MlsError::invalid_state("this group has not been reinitialized"))
    }

    /// A client for the group that replaces this one after a reinit.
    fn reinit_client(&self) -> Result<mls_rs::group::ReinitClient<Config>, MlsError> {
        let record = self.reinit_record()?;
        let group = self.core.client().load_group(&self.id)?;
        let (signer, identity) = match &record.signer {
            Some(signer) => {
                let current = group.current_member_signing_identity()?.credential.clone();
                if types::is_x509(&current) {
                    return Err(MlsError::invalid_state(
                        "reinitializing to another cipher suite with an X.509 credential is \
                         not supported: the certificate does not certify the new key",
                    ));
                }
                (
                    Some(signer.secret_key.clone().into()),
                    Some(SigningIdentity::new(
                        current,
                        signer.public_key.clone().into(),
                    )),
                )
            }
            None if CipherSuite::from(record.cipher_suite) != group.cipher_suite() => {
                return Err(MlsError::UnsupportedCipherSuite {
                    cipher_suite: record.cipher_suite,
                })
            }
            None => (None, None),
        };
        Ok(group.get_reinit_client(signer, identity)?)
    }

    fn new_group_output(
        &self,
        group: Group,
        welcomes: Vec<MlsMessage>,
    ) -> Result<NewGroupOutput, MlsError> {
        let ratchet_tree = (!read(&self.core.settings).use_ratchet_tree_extension)
            .then(|| group.export_tree().to_bytes())
            .transpose()?;
        let welcome = welcomes.first().map(|w| w.to_bytes()).transpose()?;
        Ok(NewGroupOutput {
            group: self.core.wrap_new_group(group)?,
            welcome,
            ratchet_tree,
        })
    }

    fn commit_bundle(
        output: mls_rs::group::CommitOutput,
        group_state: Vec<u8>,
    ) -> Result<CommitBundle, MlsError> {
        Ok(CommitBundle {
            commit: output.commit_message.to_bytes()?,
            welcome: output
                .welcome_messages
                .first()
                .map(|w| w.to_bytes())
                .transpose()?,
            ratchet_tree: output.ratchet_tree.map(|t| t.to_bytes()).transpose()?,
            group_state,
        })
    }

    fn proposal_output(
        &self,
        group: &mut Group,
        proposal: MlsMessage,
    ) -> Result<ProposalOutput, MlsError> {
        let group_state = self.save(group)?;
        Ok(ProposalOutput {
            proposal: proposal.to_bytes()?,
            group_state,
        })
    }
}

#[uniffi::export]
impl MlsGroup {
    /// The group id.
    pub fn group_id(&self) -> Result<Vec<u8>, MlsError> {
        self.check()?;
        Ok(self.id.clone())
    }

    /// Serialize this group on its own, for storing each group separately
    /// (see [`MlsClient::export_client_state`]). Every operation that changes
    /// the group also returns this blob. It contains private keys: store it
    /// encrypted.
    pub fn export_state(&self) -> Result<Vec<u8>, MlsError> {
        self.check()?;
        let mut group = self.lock()?;
        self.save(&mut group)
    }

    /// The current epoch. It increases by one with every applied commit.
    pub fn epoch(&self) -> Result<u64, MlsError> {
        self.check()?;
        Ok(self.lock()?.current_epoch())
    }

    /// The group's cipher suite.
    pub fn cipher_suite(&self) -> Result<u16, MlsError> {
        self.check()?;
        Ok(self.lock()?.cipher_suite().into())
    }

    /// The local member's leaf index.
    pub fn own_index(&self) -> Result<u32, MlsError> {
        self.check()?;
        Ok(self.lock()?.current_member_index())
    }

    /// All current members.
    pub fn members(&self) -> Result<Vec<Member>, MlsError> {
        self.check()?;
        Ok(self
            .lock()?
            .roster()
            .members()
            .into_iter()
            .map(member_from)
            .collect())
    }

    /// The group context extensions every member agreed on.
    pub fn group_context_extensions(&self) -> Result<Vec<Extension>, MlsError> {
        self.check()?;
        Ok(extensions_from(&self.lock()?.context().extensions))
    }

    /// The group replacing this one, once a reinit was committed.
    pub fn pending_reinit(&self) -> Result<Option<ReinitInfo>, MlsError> {
        self.check()?;
        drop(self.lock()?);
        let Ok(record) = self.reinit_record() else {
            return Ok(None);
        };
        let extensions = ExtensionList::mls_decode(&mut record.extensions.as_slice())?;
        Ok(Some(reinit_info(
            &record.group_id,
            record.cipher_suite,
            &extensions,
        )))
    }

    /// Encrypt an application message for the group.
    #[uniffi::method(default(authenticated_data = None))]
    pub fn encrypt(
        &self,
        plaintext: Vec<u8>,
        authenticated_data: Option<Vec<u8>>,
    ) -> Result<EncryptOutput, MlsError> {
        self.check()?;
        self.ensure_active()?;
        let mut group = self.lock()?;
        let message = group
            .encrypt_application_message(&plaintext, authenticated_data.unwrap_or_default())?;
        let group_state = self.save(&mut group)?;
        Ok(EncryptOutput {
            ciphertext: message.to_bytes()?,
            group_state,
        })
    }

    /// Process an incoming message: decrypt an application message, apply a
    /// commit from another member, or cache a proposal.
    ///
    /// `time_sent` (seconds since the Unix epoch), ideally when your server
    /// received the message, is the time the credentials and key packages in
    /// a commit are checked against (X.509 validity, key package lifetime).
    /// Without it they are not checked for expiry: the committer already
    /// checked them when creating the commit, and a member processing a
    /// commit late must not reject what the others accepted.
    #[uniffi::method(default(time_sent = None))]
    pub fn process_message(
        &self,
        message: Vec<u8>,
        time_sent: Option<u64>,
    ) -> Result<ProcessOutput, MlsError> {
        self.check()?;
        let message = decode_message(&message)?;
        let mut group = self.lock()?;
        let received = match time_sent {
            Some(seconds) => group.process_incoming_message_with_time(
                message,
                mls_rs_core::time::MlsTime::from(seconds),
            )?,
            None => group.process_incoming_message(message)?,
        };

        let mut reinit = None;
        let processed = match received {
            ReceivedMessage::ApplicationMessage(app) => {
                let sender = group
                    .member_at_index(app.sender_index)
                    .map(member_from)
                    .ok_or_else(|| MlsError::Protocol {
                        message: format!("unknown sender {}", app.sender_index),
                    })?;
                ProcessedMessage::Application {
                    sender,
                    data: app.data().to_vec(),
                    authenticated_data: app.authenticated_data,
                }
            }
            ReceivedMessage::Commit(commit) => {
                let (epoch, removed_self) = match &commit.effect {
                    CommitEffect::NewEpoch(new_epoch) => (new_epoch.epoch, false),
                    CommitEffect::Removed { new_epoch, .. } => (new_epoch.epoch, true),
                    CommitEffect::ReInit(info) => {
                        reinit = Some(info.clone());
                        (group.current_epoch(), false)
                    }
                };
                ProcessedMessage::Commit {
                    committer_index: commit.committer,
                    epoch,
                    removed_self,
                    external: commit.is_external,
                    reinit: None,
                }
            }
            ReceivedMessage::Proposal(proposal) => ProcessedMessage::Proposal {
                sender: proposal_sender_from(&proposal.sender),
                proposal: proposal_from(&(&proposal.proposal).into()),
            },
            ReceivedMessage::GroupInfo(_)
            | ReceivedMessage::Welcome
            | ReceivedMessage::KeyPackage(_) => ProcessedMessage::Other,
        };

        let group_state = self.save(&mut group)?;
        let processed = match (processed, reinit) {
            (
                ProcessedMessage::Commit {
                    committer_index,
                    epoch,
                    removed_self,
                    external,
                    ..
                },
                Some(info),
            ) => {
                let info = self.record_reinit(&group, &info)?;
                ProcessedMessage::Commit {
                    committer_index,
                    epoch,
                    removed_self,
                    external,
                    reinit: Some(info),
                }
            }
            (processed, _) => processed,
        };
        // Encode again if a reinit was recorded, so the blob includes it.
        let group_state = if matches!(
            processed,
            ProcessedMessage::Commit {
                reinit: Some(_),
                ..
            }
        ) {
            self.save(&mut group)?
        } else {
            group_state
        };
        Ok(ProcessOutput {
            message: processed,
            group_state,
        })
    }

    /// Create a commit from `params`. Send `commit` to the group and
    /// `welcome` to added members, then call `merge_pending_commit` once
    /// your delivery service accepted the commit (or `clear_pending_commit`
    /// if it was rejected). Proposals received earlier are included.
    pub fn commit_with(&self, params: CommitParams) -> Result<CommitBundle, MlsError> {
        self.check()?;
        self.ensure_active()?;
        let mut group = self.lock()?;
        let mut builder = group.commit_builder().commit_time(now());
        for key_package in params.add {
            builder = builder.add_member(decode_message(&key_package)?)?;
        }
        for index in params.remove {
            builder = builder.remove_member(index)?;
        }
        for id in params.external_psks {
            builder = builder.add_external_psk(ExternalPskId::new(id))?;
        }
        for epoch in params.resumption_psk_epochs {
            builder = builder.add_resumption_psk(epoch)?;
        }
        if let Some(extensions) = params.group_context_extensions {
            builder = builder.set_group_context_ext(extension_list(extensions)?)?;
        }
        if let Some(extensions) = params.leaf_node_extensions {
            builder = builder.set_leaf_node_extensions(extension_list(extensions)?);
        }
        for proposal in params.custom_proposals {
            builder = builder.custom_proposal(mls_custom(proposal));
        }
        if let Some(reinit) = params.reinit {
            if let Some(id) = &reinit.group_id {
                check_reinit_group_id(&self.id, id)?;
            }
            builder = builder.reinit(
                reinit.group_id,
                PROTOCOL_VERSION,
                CipherSuite::from(reinit.cipher_suite),
                extension_list(reinit.extensions)?,
            )?;
        }
        if params.update_credential {
            let secrets = read(&self.core.secrets);
            builder = builder.set_new_signing_identity(
                secrets.signature_secret_key.to_vec().into(),
                signing_identity(&secrets)?,
            );
        }
        if let Some(data) = params.authenticated_data {
            builder = builder.authenticated_data(data);
        }
        let output = builder.build()?;
        let group_state = self.save(&mut group)?;
        Self::commit_bundle(output, group_state)
    }

    /// Commit the addition of members, given their key packages. Merge it
    /// as for `commit_with`.
    pub fn add_members(&self, key_packages: Vec<Vec<u8>>) -> Result<CommitBundle, MlsError> {
        self.check()?;
        if key_packages.is_empty() {
            return Err(MlsError::invalid_input("no key packages given"));
        }
        self.commit_with(CommitParams {
            add: key_packages,
            ..Default::default()
        })
    }

    /// Commit the removal of members by leaf index. Merge it as for
    /// `commit_with`.
    pub fn remove_members(&self, indexes: Vec<u32>) -> Result<CommitBundle, MlsError> {
        self.check()?;
        if indexes.is_empty() {
            return Err(MlsError::invalid_input("no members given"));
        }
        self.commit_with(CommitParams {
            remove: indexes,
            ..Default::default()
        })
    }

    /// Commit any received proposals and refresh this member's keys (an
    /// "update" for post-compromise security). Merge it as for
    /// `commit_with`.
    pub fn commit(&self) -> Result<CommitBundle, MlsError> {
        self.check()?;
        self.commit_with(CommitParams::default())
    }

    /// Propose to leave the group. Another member has to commit it.
    pub fn propose_leave(&self) -> Result<ProposalOutput, MlsError> {
        self.check()?;
        self.ensure_active()?;
        let mut group = self.lock()?;
        let index = group.current_member_index();
        let proposal = group.propose_remove(index, Vec::new())?;
        self.proposal_output(&mut group, proposal)
    }

    /// Propose adding a member from its key package.
    pub fn propose_add(&self, key_package: Vec<u8>) -> Result<ProposalOutput, MlsError> {
        self.check()?;
        self.ensure_active()?;
        let key_package = decode_message(&key_package)?;
        let mut group = self.lock()?;
        let proposal = group.propose_add(key_package, Vec::new())?;
        self.proposal_output(&mut group, proposal)
    }

    /// Propose removing a member by leaf index.
    pub fn propose_remove(&self, index: u32) -> Result<ProposalOutput, MlsError> {
        self.check()?;
        self.ensure_active()?;
        let mut group = self.lock()?;
        let proposal = group.propose_remove(index, Vec::new())?;
        self.proposal_output(&mut group, proposal)
    }

    /// Propose refreshing this member's keys.
    pub fn propose_update(&self) -> Result<ProposalOutput, MlsError> {
        self.check()?;
        self.ensure_active()?;
        let mut group = self.lock()?;
        let proposal = group.propose_update(Vec::new())?;
        self.proposal_output(&mut group, proposal)
    }

    /// Propose injecting an external pre-shared key. Every member needs it
    /// (see `MlsClient::add_external_psk`) to process the commit.
    pub fn propose_external_psk(&self, id: Vec<u8>) -> Result<ProposalOutput, MlsError> {
        self.check()?;
        self.ensure_active()?;
        let mut group = self.lock()?;
        let proposal = group.propose_external_psk(ExternalPskId::new(id), Vec::new())?;
        self.proposal_output(&mut group, proposal)
    }

    /// Propose injecting the resumption secret of an earlier epoch, which
    /// every member must still hold (see `max_epoch_retention`).
    pub fn propose_resumption_psk(&self, epoch: u64) -> Result<ProposalOutput, MlsError> {
        self.check()?;
        self.ensure_active()?;
        let mut group = self.lock()?;
        let proposal = group.propose_resumption_psk(epoch, Vec::new())?;
        self.proposal_output(&mut group, proposal)
    }

    /// Propose replacing all group context extensions.
    pub fn propose_group_context_extensions(
        &self,
        extensions: Vec<Extension>,
    ) -> Result<ProposalOutput, MlsError> {
        self.check()?;
        self.ensure_active()?;
        let extensions = extension_list(extensions)?;
        let mut group = self.lock()?;
        let proposal = group.propose_group_context_extensions(extensions, Vec::new())?;
        self.proposal_output(&mut group, proposal)
    }

    /// Propose a custom proposal. Every member must support its type.
    pub fn propose_custom(&self, proposal: CustomProposal) -> Result<ProposalOutput, MlsError> {
        self.check()?;
        self.ensure_active()?;
        let mut group = self.lock()?;
        let proposal = group.propose_custom(mls_custom(proposal), Vec::new())?;
        self.proposal_output(&mut group, proposal)
    }

    /// Propose replacing this group with a new one (e.g. to change the
    /// cipher suite).
    pub fn propose_reinit(&self, params: ReinitParams) -> Result<ProposalOutput, MlsError> {
        self.check()?;
        self.ensure_active()?;
        if let Some(id) = &params.group_id {
            check_reinit_group_id(&self.id, id)?;
        }
        let extensions = extension_list(params.extensions)?;
        let mut group = self.lock()?;
        let proposal = group.propose_reinit(
            params.group_id,
            PROTOCOL_VERSION,
            CipherSuite::from(params.cipher_suite),
            extensions,
            Vec::new(),
        )?;
        self.proposal_output(&mut group, proposal)
    }

    /// True if a commit created by this client is waiting to be merged.
    pub fn has_pending_commit(&self) -> Result<bool, MlsError> {
        self.check()?;
        Ok(self.lock()?.has_pending_commit())
    }

    /// Apply this client's pending commit, moving the group to the next
    /// epoch.
    pub fn merge_pending_commit(&self) -> Result<MergeOutput, MlsError> {
        self.check()?;
        let mut group = self.lock()?;
        let description = group.apply_pending_commit()?;
        group.write_to_storage()?;
        let reinit = match &description.effect {
            CommitEffect::ReInit(info) => Some(self.record_reinit(&group, info)?),
            _ => None,
        };
        let group_state = self.save(&mut group)?;
        Ok(MergeOutput {
            epoch: group.current_epoch(),
            group_state,
            reinit,
        })
    }

    /// Discard this client's pending commit, e.g. after the delivery service
    /// rejected it because another commit won the race.
    /// Returns the group's new state.
    pub fn clear_pending_commit(&self) -> Result<Vec<u8>, MlsError> {
        self.check()?;
        let mut group = self.lock()?;
        group.clear_pending_commit();
        self.save(&mut group)
    }

    /// A GroupInfo message for this epoch. With `allow_external_commit`, a
    /// client that receives it can join with `join_group_external`; keep it
    /// from anyone who should not be able to join.
    #[uniffi::method(default(allow_external_commit = true))]
    pub fn group_info(&self, allow_external_commit: bool) -> Result<Vec<u8>, MlsError> {
        self.check()?;
        self.ensure_active()?;
        let with_tree = read(&self.core.settings).use_ratchet_tree_extension;
        let group = self.lock()?;
        let message = if allow_external_commit {
            group.group_info_message_allowing_ext_commit(with_tree)?
        } else {
            group.group_info_message(with_tree)?
        };
        Ok(message.to_bytes()?)
    }

    /// Create a new group with some of this group's members (and this
    /// client), linked to this one by a resumption secret. `key_packages`
    /// must be fresh key packages of the other members to include.
    #[uniffi::method(default(group_id = None))]
    pub fn branch(
        &self,
        key_packages: Vec<Vec<u8>>,
        group_id: Option<Vec<u8>>,
    ) -> Result<NewGroupOutput, MlsError> {
        self.check()?;
        self.ensure_active()?;
        let key_packages = key_packages
            .iter()
            .map(|k| decode_message(k))
            .collect::<Result<Vec<_>, _>>()?;
        let group_id = match group_id {
            Some(id) if id.is_empty() => {
                return Err(MlsError::invalid_input("group id must not be empty"))
            }
            Some(id) => {
                self.core.ensure_new_group_id(&id)?;
                id
            }
            None => cipher_suite_provider(self.cipher_suite()?)?
                .random_bytes_vec(32)
                .map_err(|e| MlsError::Protocol {
                    message: format!("random generation failed: {e:?}"),
                })?,
        };
        let (new_group, welcomes) = self.lock()?.branch(group_id, key_packages, Some(now()))?;
        self.new_group_output(new_group, welcomes)
    }

    /// Join a group branched from this one, from its Welcome.
    #[uniffi::method(default(ratchet_tree = None))]
    pub fn join_branch(
        &self,
        welcome: Vec<u8>,
        ratchet_tree: Option<Vec<u8>>,
    ) -> Result<JoinOutput, MlsError> {
        self.check()?;
        let welcome = decode_message(&welcome)?;
        let tree = decode_tree(ratchet_tree.as_deref())?;
        let (new_group, _info) = self.lock()?.join_subgroup(&welcome, tree, None)?;
        Ok(JoinOutput {
            group: self.core.wrap_new_group(new_group)?,
            client_state: self.core.client_state()?,
        })
    }

    /// After a reinit: a key package for the new group, to send to the
    /// member who creates it with `reinit_commit`.
    pub fn reinit_key_package(&self) -> Result<KeyPackageOutput, MlsError> {
        self.check()?;
        let message = self.reinit_client()?.generate_key_package(None)?;
        Ok(KeyPackageOutput {
            key_package: message.to_bytes()?,
            client_state: self.core.client_state()?,
        })
    }

    /// After a reinit: create the new group, from key packages
    /// (`reinit_key_package`) of every other member.
    pub fn reinit_commit(&self, key_packages: Vec<Vec<u8>>) -> Result<NewGroupOutput, MlsError> {
        self.check()?;
        let key_packages = key_packages
            .iter()
            .map(|k| decode_message(k))
            .collect::<Result<Vec<_>, _>>()?;
        let (new_group, welcomes) =
            self.reinit_client()?
                .commit(key_packages, ExtensionList::new(), Some(now()))?;
        self.new_group_output(new_group, welcomes)
    }

    /// After a reinit: join the new group from its Welcome.
    #[uniffi::method(default(ratchet_tree = None))]
    pub fn join_reinit(
        &self,
        welcome: Vec<u8>,
        ratchet_tree: Option<Vec<u8>>,
    ) -> Result<JoinOutput, MlsError> {
        self.check()?;
        let welcome = decode_message(&welcome)?;
        let tree = decode_tree(ratchet_tree.as_deref())?;
        let (new_group, _info) = self.reinit_client()?.join(&welcome, tree, None)?;
        Ok(JoinOutput {
            group: self.core.wrap_new_group(new_group)?,
            client_state: self.core.client_state()?,
        })
    }

    /// Derive a secret from the current epoch (MLS exporter), e.g. to key
    /// media encryption for a call.
    pub fn export_secret(
        &self,
        label: Vec<u8>,
        context: Vec<u8>,
        length: u32,
    ) -> Result<Vec<u8>, MlsError> {
        self.check()?;
        let secret = self
            .lock()?
            .export_secret(&label, &context, length as usize)?;
        Ok(secret.as_bytes().to_vec())
    }

    /// A value that all members share in the current epoch. Compare it out
    /// of band (e.g. as a safety number) to detect a split group.
    pub fn epoch_authenticator(&self) -> Result<Vec<u8>, MlsError> {
        self.check()?;
        Ok(self.lock()?.epoch_authenticator()?.as_bytes().to_vec())
    }

    /// The ratchet tree, for adding members when the ratchet tree extension
    /// is disabled.
    pub fn export_ratchet_tree(&self) -> Result<Vec<u8>, MlsError> {
        self.check()?;
        Ok(self.lock()?.export_tree().to_bytes()?)
    }
}
