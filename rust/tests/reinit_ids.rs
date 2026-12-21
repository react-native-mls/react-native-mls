//! A reinit must name a new, non-empty group id: otherwise the group it
//! replaces stops working and the new group can never be created.

use std::sync::Arc;

use mls_rs::identity::basic::{BasicCredential, BasicIdentityProvider};
use mls_rs::identity::SigningIdentity;
use mls_rs::{CipherSuite, CipherSuiteProvider, CryptoProvider, ExtensionList, MlsMessage};
use mls_rs_crypto_rustcrypto::RustCryptoProvider;
use react_native_mls::{
    CommitParams, MlsClient, MlsError, MlsGroup, ProcessedMessage, ReinitParams,
};

const CS: u16 = 1;

fn client(name: &str) -> Arc<MlsClient> {
    MlsClient::create(name.as_bytes().to_vec(), CS, None).unwrap()
}

fn reinit(group_id: Option<Vec<u8>>) -> ReinitParams {
    ReinitParams {
        group_id,
        cipher_suite: CS,
        extensions: Vec::new(),
    }
}

fn invalid_input<T>(result: Result<T, MlsError>) {
    match result {
        Err(MlsError::InvalidInput { .. }) => {}
        Err(other) => panic!("expected InvalidInput, got {other:?}"),
        Ok(_) => panic!("expected InvalidInput, got Ok"),
    }
}

#[test]
fn own_commits_and_proposals_need_a_new_group_id() {
    let alice = client("alice");
    let group = alice.create_group(Some(b"g".to_vec()), None).unwrap();
    for id in [Vec::new(), b"g".to_vec()] {
        invalid_input(group.commit_with(CommitParams {
            reinit: Some(reinit(Some(id.clone()))),
            ..Default::default()
        }));
        invalid_input(group.propose_reinit(reinit(Some(id))));
    }
    // Nothing happened to the group.
    assert!(!group.has_pending_commit().unwrap());
    assert!(group.pending_reinit().unwrap().is_none());
    group.encrypt(b"still works".to_vec(), None).unwrap();
    // A new id, or none (random), is accepted.
    group.propose_reinit(reinit(Some(b"g2".to_vec()))).unwrap();
    let other = alice.create_group(Some(b"h".to_vec()), None).unwrap();
    other
        .commit_with(CommitParams {
            reinit: Some(reinit(None)),
            ..Default::default()
        })
        .unwrap();
}

/// A member using mls-rs directly, which doesn't check reinit group ids.
fn raw_client(name: &str) -> mls_rs::Client<impl mls_rs::client_builder::MlsConfig> {
    let provider = RustCryptoProvider::default();
    let suite = CipherSuite::from(CS);
    let (secret, public) = provider
        .cipher_suite_provider(suite)
        .unwrap()
        .signature_key_generate()
        .unwrap();
    let identity = SigningIdentity::new(
        BasicCredential::new(name.as_bytes().to_vec()).into_credential(),
        public,
    );
    mls_rs::Client::builder()
        .identity_provider(BasicIdentityProvider::new())
        .crypto_provider(provider)
        .signing_identity(identity, secret, suite)
        .build()
}

/// Alice's group (this library) with Mallory (raw mls-rs) in it.
fn group_with_raw_member() -> (
    Arc<MlsGroup>,
    mls_rs::Group<impl mls_rs::client_builder::MlsConfig>,
) {
    let alice = client("alice");
    let group = alice.create_group(Some(b"g".to_vec()), None).unwrap();
    let mallory = raw_client("mallory");
    let key_package = mallory
        .generate_key_package_message(ExtensionList::new(), ExtensionList::new(), None)
        .unwrap();
    let bundle = group
        .add_members(vec![key_package.to_bytes().unwrap()])
        .unwrap();
    group.merge_pending_commit().unwrap();
    let welcome = MlsMessage::from_bytes(&bundle.welcome.unwrap()).unwrap();
    let (mallory_group, _) = mallory.join_group(None, &welcome, None).unwrap();
    (group, mallory_group)
}

#[test]
fn received_commits_with_a_reused_group_id_are_rejected() {
    for id in [Vec::new(), b"g".to_vec()] {
        let (group, mut mallory) = group_with_raw_member();
        let commit = mallory
            .commit_builder()
            .reinit(
                Some(id),
                mls_rs::ProtocolVersion::MLS_10,
                CipherSuite::from(CS),
                ExtensionList::new(),
            )
            .unwrap()
            .build()
            .unwrap()
            .commit_message
            .to_bytes()
            .unwrap();
        invalid_input(group.process_message(commit, None));
        // Alice's group is untouched and still usable.
        assert!(group.pending_reinit().unwrap().is_none());
        group.encrypt(b"still works".to_vec(), None).unwrap();
    }
}

#[test]
fn received_proposals_with_a_reused_group_id_are_left_out_of_commits() {
    let (group, mut mallory) = group_with_raw_member();
    let proposal = mallory
        .propose_reinit(
            Some(b"g".to_vec()),
            mls_rs::ProtocolVersion::MLS_10,
            CipherSuite::from(CS),
            ExtensionList::new(),
            Vec::new(),
        )
        .unwrap()
        .to_bytes()
        .unwrap();
    assert!(matches!(
        group.process_message(proposal, None).unwrap().message,
        ProcessedMessage::Proposal { .. }
    ));
    // Alice's next commit leaves it out instead of failing.
    let bundle = group.commit().unwrap();
    let merged = group.merge_pending_commit().unwrap();
    assert!(merged.reinit.is_none());
    assert!(group.pending_reinit().unwrap().is_none());
    let commit = MlsMessage::from_bytes(&bundle.commit).unwrap();
    mallory.process_incoming_message(commit).unwrap();
    group.encrypt(b"still works".to_vec(), None).unwrap();
}

#[test]
fn deleted_groups_report_not_found_before_parsing_input() {
    let alice = client("alice");
    let group = alice.create_group(Some(b"g".to_vec()), None).unwrap();
    alice.delete_group(b"g".to_vec()).unwrap();
    for result in [
        group
            .process_message(b"not an mls message".to_vec(), None)
            .err(),
        group.join_branch(b"garbage".to_vec(), None).err(),
        group.add_members(vec![b"garbage".to_vec()]).err(),
        group.branch(vec![b"garbage".to_vec()], None).err(),
        group.propose_reinit(reinit(Some(Vec::new()))).err(),
    ] {
        assert!(
            matches!(result, Some(MlsError::GroupNotFound)),
            "{result:?}"
        );
    }
}
