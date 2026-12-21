use react_native_mls::{
    supported_cipher_suites, ClientOptions, MlsClient, MlsError, ProcessedMessage,
};

const CS: u16 = 1; // MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519

fn client(name: &str) -> std::sync::Arc<MlsClient> {
    MlsClient::create(name.as_bytes().to_vec(), CS, None).unwrap()
}

fn expect_app(msg: ProcessedMessage) -> (Vec<u8>, Vec<u8>) {
    match msg {
        ProcessedMessage::Application { sender, data, .. } => (sender.identity, data),
        other => panic!("expected application message, got {other:?}"),
    }
}

#[test]
fn supports_expected_cipher_suites() {
    let suites = supported_cipher_suites();
    for cs in [1, 2, 3, 7] {
        assert!(
            suites.contains(&cs),
            "missing cipher suite {cs}: {suites:?}"
        );
    }
}

#[test]
fn every_cipher_suite_runs_a_conversation() {
    for cs in supported_cipher_suites() {
        let alice = MlsClient::create(b"alice".to_vec(), cs, None).unwrap();
        let bob = MlsClient::create(b"bob".to_vec(), cs, None).unwrap();

        let group = alice.create_group(None, None).unwrap();
        let bundle = group
            .add_members(vec![bob.generate_key_package(None).unwrap().key_package])
            .unwrap();
        group.merge_pending_commit().unwrap();
        let bob_group = bob.join_group(bundle.welcome.unwrap(), None).unwrap();

        let ct = bob_group
            .encrypt(b"hello".to_vec(), None)
            .unwrap()
            .ciphertext;
        let (sender, data) = expect_app(group.process_message(ct, None).unwrap().message);
        assert_eq!((sender, data), (b"bob".to_vec(), b"hello".to_vec()), "{cs}");

        // The exported state, with its signature key, restores under the same suite.
        let restored = MlsClient::restore(alice.export_state().unwrap()).unwrap();
        let ct = restored
            .load_group(group.group_id().unwrap())
            .unwrap()
            .encrypt(b"again".to_vec(), None)
            .unwrap()
            .ciphertext;
        let (_, data) = expect_app(bob_group.process_message(ct, None).unwrap().message);
        assert_eq!(data, b"again", "{cs}");
    }
}

#[test]
fn create_add_message_remove() {
    let alice = client("alice");
    let bob = client("bob");
    let carol = client("carol");

    let group = alice.create_group(Some(b"chat-1".to_vec()), None).unwrap();
    assert_eq!(group.epoch().unwrap(), 0);

    // Alice adds Bob and Carol in one commit.
    let bundle = group
        .add_members(vec![
            bob.generate_key_package(None).unwrap().key_package,
            carol.generate_key_package(None).unwrap().key_package,
        ])
        .unwrap();
    assert!(group.has_pending_commit().unwrap());
    assert_eq!(group.merge_pending_commit().unwrap().epoch, 1);
    let welcome = bundle.welcome.expect("welcome for added members");
    assert!(bundle.ratchet_tree.is_none(), "tree is in the welcome");

    let bob_group = bob.join_group(welcome.clone(), None).unwrap();
    let carol_group = carol.join_group(welcome, None).unwrap();
    assert_eq!(
        bob.key_package_count().unwrap(),
        0,
        "used key package is deleted"
    );
    assert_eq!(bob_group.group_id().unwrap(), b"chat-1");
    assert_eq!(bob_group.epoch().unwrap(), 1);
    assert_eq!(bob_group.members().unwrap().len(), 3);

    // Everyone shares the same epoch secrets.
    assert_eq!(
        group.epoch_authenticator().unwrap(),
        bob_group.epoch_authenticator().unwrap()
    );
    assert_eq!(
        group.export_secret(b"call".to_vec(), vec![], 32).unwrap(),
        carol_group
            .export_secret(b"call".to_vec(), vec![], 32)
            .unwrap()
    );

    // Application messages in both directions.
    let ct = bob_group
        .encrypt(b"hi all".to_vec(), None)
        .unwrap()
        .ciphertext;
    let (sender, data) = expect_app(group.process_message(ct.clone(), None).unwrap().message);
    assert_eq!(
        (sender.as_slice(), data.as_slice()),
        (&b"bob"[..], &b"hi all"[..])
    );
    let (_, data) = expect_app(carol_group.process_message(ct, None).unwrap().message);
    assert_eq!(data, b"hi all");

    // Alice removes Carol.
    let carol_index = group
        .members()
        .unwrap()
        .into_iter()
        .find(|m| m.identity == b"carol")
        .unwrap()
        .index;
    let bundle = group.remove_members(vec![carol_index]).unwrap();
    group.merge_pending_commit().unwrap();

    match bob_group
        .process_message(bundle.commit.clone(), None)
        .unwrap()
        .message
    {
        ProcessedMessage::Commit {
            epoch,
            removed_self,
            ..
        } => {
            assert_eq!(epoch, 2);
            assert!(!removed_self);
        }
        other => panic!("expected commit, got {other:?}"),
    }
    match carol_group
        .process_message(bundle.commit, None)
        .unwrap()
        .message
    {
        ProcessedMessage::Commit { removed_self, .. } => assert!(removed_self),
        other => panic!("expected commit, got {other:?}"),
    }

    // Carol can no longer read new messages.
    let ct = group
        .encrypt(b"carol is gone".to_vec(), None)
        .unwrap()
        .ciphertext;
    let (_, data) = expect_app(bob_group.process_message(ct.clone(), None).unwrap().message);
    assert_eq!(data, b"carol is gone");
    assert!(carol_group.process_message(ct, None).is_err());
}

#[test]
fn export_and_restore_mid_conversation() {
    let alice = client("alice");
    let bob = client("bob");

    let group = alice.create_group(None, None).unwrap();
    let group_id = group.group_id().unwrap();
    assert_eq!(group_id.len(), 32);
    let bundle = group
        .add_members(vec![bob.generate_key_package(None).unwrap().key_package])
        .unwrap();
    group.merge_pending_commit().unwrap();
    let bob_group = bob.join_group(bundle.welcome.unwrap(), None).unwrap();

    let m1 = group.encrypt(b"one".to_vec(), None).unwrap().ciphertext;
    expect_app(bob_group.process_message(m1, None).unwrap().message);

    // Both sides persist, drop everything, and restore.
    let alice_state = alice.export_state().unwrap();
    let bob_state = bob.export_state().unwrap();
    drop((group, bob_group, alice, bob));

    let alice = MlsClient::restore(alice_state).unwrap();
    let bob = MlsClient::restore(bob_state).unwrap();
    assert_eq!(alice.identity().unwrap(), b"alice");
    assert_eq!(alice.group_ids().unwrap(), vec![group_id.clone()]);

    let group = alice.load_group(group_id.clone()).unwrap();
    let bob_group = bob.load_group(group_id).unwrap();
    assert_eq!(group.epoch().unwrap(), bob_group.epoch().unwrap());

    let m2 = group.encrypt(b"two".to_vec(), None).unwrap().ciphertext;
    let (_, data) = expect_app(bob_group.process_message(m2, None).unwrap().message);
    assert_eq!(data, b"two");

    // Bob refreshes his keys; Alice applies it.
    let bundle = bob_group.commit().unwrap();
    bob_group.merge_pending_commit().unwrap();
    group.process_message(bundle.commit, None).unwrap();
    assert_eq!(
        group.epoch_authenticator().unwrap(),
        bob_group.epoch_authenticator().unwrap()
    );
}

#[test]
fn late_message_from_previous_epoch_is_decrypted() {
    let alice = client("alice");
    let bob = client("bob");
    let group = alice.create_group(None, None).unwrap();
    let bundle = group
        .add_members(vec![bob.generate_key_package(None).unwrap().key_package])
        .unwrap();
    group.merge_pending_commit().unwrap();
    let bob_group = bob.join_group(bundle.welcome.unwrap(), None).unwrap();

    // Bob sends in epoch 1, but Alice moves to epoch 2 before receiving it.
    let late = bob_group
        .encrypt(b"late".to_vec(), None)
        .unwrap()
        .ciphertext;
    let bundle = group.commit().unwrap();
    group.merge_pending_commit().unwrap();

    // Even across a save/restore.
    let alice = MlsClient::restore(alice.export_state().unwrap()).unwrap();
    let group = alice.load_group(group.group_id().unwrap()).unwrap();
    let (_, data) = expect_app(group.process_message(late, None).unwrap().message);
    assert_eq!(data, b"late");

    bob_group.process_message(bundle.commit, None).unwrap();
    assert_eq!(bob_group.epoch().unwrap(), 2);
}

#[test]
fn external_ratchet_tree() {
    let options = ClientOptions {
        use_ratchet_tree_extension: false,
        ..ClientOptions::default()
    };
    let alice = MlsClient::create(b"alice".to_vec(), 3, Some(options)).unwrap();
    let bob = MlsClient::create(b"bob".to_vec(), 3, None).unwrap();

    let group = alice.create_group(None, None).unwrap();
    let bundle = group
        .add_members(vec![bob.generate_key_package(None).unwrap().key_package])
        .unwrap();
    group.merge_pending_commit().unwrap();
    let tree = bundle.ratchet_tree.expect("tree must be returned");
    let welcome = bundle.welcome.unwrap();

    assert!(bob.join_group(welcome.clone(), None).is_err());
    let bob_group = bob.join_group(welcome, Some(tree)).unwrap();
    assert_eq!(bob_group.members().unwrap().len(), 2);
}

#[test]
fn clear_pending_commit_after_lost_race() {
    let alice = client("alice");
    let bob = client("bob");
    let group = alice.create_group(None, None).unwrap();
    let bundle = group
        .add_members(vec![bob.generate_key_package(None).unwrap().key_package])
        .unwrap();
    group.merge_pending_commit().unwrap();
    let bob_group = bob.join_group(bundle.welcome.unwrap(), None).unwrap();

    // Both commit at epoch 1; the server accepts Bob's.
    let _alice_commit = group.commit().unwrap();
    let bob_commit = bob_group.commit().unwrap();
    bob_group.merge_pending_commit().unwrap();

    group.clear_pending_commit().unwrap();
    assert!(!group.has_pending_commit().unwrap());
    group.process_message(bob_commit.commit, None).unwrap();
    assert_eq!(group.epoch().unwrap(), 2);
}

#[test]
fn errors_are_typed() {
    assert!(matches!(
        MlsClient::create(b"x".to_vec(), 0xBEEF, None),
        Err(MlsError::UnsupportedCipherSuite {
            cipher_suite: 0xBEEF
        })
    ));
    assert!(matches!(
        MlsClient::create(vec![], CS, None),
        Err(MlsError::InvalidInput { .. })
    ));
    assert!(matches!(
        MlsClient::restore(b"garbage".to_vec()),
        Err(MlsError::InvalidState { .. })
    ));

    let alice = client("alice");
    assert!(matches!(
        alice.load_group(b"nope".to_vec()),
        Err(MlsError::GroupNotFound)
    ));
    let group = alice.create_group(None, None).unwrap();
    assert!(matches!(
        group.process_message(vec![1, 2, 3], None),
        Err(MlsError::InvalidInput { .. })
    ));
    assert!(matches!(
        group.add_members(vec![vec![0; 8]]),
        Err(MlsError::InvalidInput { .. })
    ));
    assert!(alice.delete_group(group.group_id().unwrap()).unwrap());
    assert!(alice.group_ids().unwrap().is_empty());
}

/// Alice in a group with Bob. Returns (alice, bob, alice's group, bob's group).
fn pair() -> (
    std::sync::Arc<MlsClient>,
    std::sync::Arc<MlsClient>,
    std::sync::Arc<react_native_mls::MlsGroup>,
    std::sync::Arc<react_native_mls::MlsGroup>,
) {
    let alice = client("alice");
    let bob = client("bob");
    let group = alice.create_group(None, None).unwrap();
    let bundle = group
        .add_members(vec![bob.generate_key_package(None).unwrap().key_package])
        .unwrap();
    group.merge_pending_commit().unwrap();
    let bob_group = bob.join_group(bundle.welcome.unwrap(), None).unwrap();
    (alice, bob, group, bob_group)
}

#[test]
fn every_handle_to_a_group_shares_one_state() {
    let (alice, _bob, group, bob_group) = pair();

    // Loading a group that is alive returns the same object, so two handles
    // can't advance separate copies of the key ratchet and reuse a key.
    let h1 = alice.load_group(group.group_id().unwrap()).unwrap();
    let h2 = alice.load_group(group.group_id().unwrap()).unwrap();
    assert!(std::sync::Arc::ptr_eq(&group, &h1));
    assert!(std::sync::Arc::ptr_eq(&h1, &h2));

    let c1 = h1.encrypt(b"first".to_vec(), None).unwrap().ciphertext;
    let c2 = h2.encrypt(b"second".to_vec(), None).unwrap().ciphertext;
    let (_, d1) = expect_app(bob_group.process_message(c1, None).unwrap().message);
    let (_, d2) = expect_app(bob_group.process_message(c2, None).unwrap().message);
    assert_eq!((d1, d2), (b"first".to_vec(), b"second".to_vec()));

    // Once every handle is gone, loading again starts from the stored state.
    let id = group.group_id().unwrap();
    drop((group, h1, h2));
    let again = alice.load_group(id).unwrap();
    let c3 = again.encrypt(b"third".to_vec(), None).unwrap().ciphertext;
    let (_, d3) = expect_app(bob_group.process_message(c3, None).unwrap().message);
    assert_eq!(d3, b"third");
}

#[test]
fn operations_return_the_new_group_state() {
    let (_alice, _bob, group, bob_group) = pair();

    let out = group.encrypt(b"hi".to_vec(), None).unwrap();
    assert_eq!(out.group_state, group.export_state().unwrap());

    let processed = bob_group.process_message(out.ciphertext, None).unwrap();
    assert_eq!(processed.group_state, bob_group.export_state().unwrap());

    let bundle = group.commit().unwrap();
    assert_eq!(bundle.group_state, group.export_state().unwrap());
    let merged = group.merge_pending_commit().unwrap();
    assert_eq!(merged.epoch, 2);
    assert_eq!(merged.group_state, group.export_state().unwrap());
}

#[test]
fn groups_are_saved_and_restored_separately() {
    let alice = client("alice");
    let bob = client("bob");
    let carol = client("carol");

    // Alice saves her client state and each group's state as they change.
    let mut saved_client;
    let mut saved_groups = std::collections::BTreeMap::new();

    let with_bob = alice
        .create_group(Some(b"with-bob".to_vec()), None)
        .unwrap();
    let with_carol = alice
        .create_group(Some(b"with-carol".to_vec()), None)
        .unwrap();
    let mut bob_group = None;
    let mut carol_group = None;
    for (group, peer, slot) in [
        (&with_bob, &bob, &mut bob_group),
        (&with_carol, &carol, &mut carol_group),
    ] {
        let bundle = group
            .add_members(vec![peer.generate_key_package(None).unwrap().key_package])
            .unwrap();
        let merged = group.merge_pending_commit().unwrap();
        saved_groups.insert(group.group_id().unwrap(), merged.group_state);
        *slot = Some(peer.join_group(bundle.welcome.unwrap(), None).unwrap());
    }
    let (bob_group, carol_group) = (bob_group.unwrap(), carol_group.unwrap());
    saved_client = alice.export_client_state().unwrap();

    // A message in one group changes only that group's saved state.
    let out = with_bob.encrypt(b"to bob".to_vec(), None).unwrap();
    let carol_state_before = saved_groups[&with_carol.group_id().unwrap()].clone();
    saved_groups.insert(with_bob.group_id().unwrap(), out.group_state);
    assert_eq!(
        saved_groups[&with_carol.group_id().unwrap()],
        carol_state_before
    );
    expect_app(
        bob_group
            .process_message(out.ciphertext, None)
            .unwrap()
            .message,
    );

    // The client state holds no groups.
    assert!(MlsClient::restore(saved_client.clone())
        .unwrap()
        .group_ids()
        .unwrap()
        .is_empty());

    // Restore from the separate blobs and carry on in both groups.
    drop((with_bob, with_carol, alice));
    let alice = MlsClient::restore(saved_client.clone()).unwrap();
    for state in saved_groups.values() {
        alice.import_group(state.clone()).unwrap();
    }
    assert_eq!(alice.group_ids().unwrap().len(), 2);

    let with_bob = alice.load_group(b"with-bob".to_vec()).unwrap();
    let c = with_bob.encrypt(b"after restore".to_vec(), None).unwrap();
    let (_, data) = expect_app(
        bob_group
            .process_message(c.ciphertext, None)
            .unwrap()
            .message,
    );
    assert_eq!(data, b"after restore");

    let reply = carol_group.encrypt(b"hi alice".to_vec(), None).unwrap();
    let with_carol = alice.load_group(b"with-carol".to_vec()).unwrap();
    let (sender, data) = expect_app(
        with_carol
            .process_message(reply.ciphertext, None)
            .unwrap()
            .message,
    );
    assert_eq!((sender, data), (b"carol".to_vec(), b"hi alice".to_vec()));

    // Generating a key package returns the client's new state.
    let kp = alice.generate_key_package(None).unwrap();
    saved_client = kp.client_state;
    assert_eq!(saved_client, alice.export_client_state().unwrap());
}

#[test]
fn group_import_is_checked() {
    let (alice, bob, group, _bob_group) = pair();
    let state = group.export_state().unwrap();

    // Another client's group is refused.
    assert!(matches!(
        bob.import_group(state.clone()),
        Err(MlsError::InvalidState { .. })
    ));
    // A group that is already loaded is refused, so no second copy exists.
    assert!(matches!(
        alice.import_group(state),
        Err(MlsError::InvalidState { .. })
    ));
    // Garbage is refused.
    assert!(matches!(
        alice.import_group(vec![1, 2, 3]),
        Err(MlsError::InvalidState { .. })
    ));
}
