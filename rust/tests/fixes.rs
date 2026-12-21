//! Regression tests: group ids, imports, deleted groups, calls from
//! callbacks, and batch key packages.

use std::sync::{Arc, Mutex};

use react_native_mls::{
    CredentialCheck, MlsCallbacks, MlsClient, MlsError, MlsGroup, ProposalApproval,
};

const CS: u16 = 1;

fn client(name: &str) -> Arc<MlsClient> {
    MlsClient::create(name.as_bytes().to_vec(), CS, None).unwrap()
}

fn kp(client: &MlsClient) -> Vec<u8> {
    client.generate_key_package(None).unwrap().key_package
}

fn pair() -> (Arc<MlsClient>, Arc<MlsClient>, Arc<MlsGroup>, Arc<MlsGroup>) {
    let alice = client("alice");
    let bob = client("bob");
    let group = alice.create_group(Some(b"g".to_vec()), None).unwrap();
    let bundle = group.add_members(vec![kp(&bob)]).unwrap();
    group.merge_pending_commit().unwrap();
    let bob_group = bob.join_group(bundle.welcome.unwrap(), None).unwrap();
    (alice, bob, group, bob_group)
}

fn invalid_state<T>(result: Result<T, MlsError>) {
    match result {
        Err(MlsError::InvalidState { .. }) => {}
        Err(other) => panic!("expected InvalidState, got {other:?}"),
        Ok(_) => panic!("expected InvalidState, got Ok"),
    }
}

#[test]
fn creating_a_group_never_overwrites_a_stored_one() {
    let (alice, bob, group, _) = pair();
    let epoch = group.epoch().unwrap();
    // Restored, but the group isn't loaded yet.
    let alice = MlsClient::restore(alice.export_state().unwrap()).unwrap();
    invalid_state(alice.create_group(Some(b"g".to_vec()), None));
    let group = alice.load_group(b"g".to_vec()).unwrap();
    assert_eq!(group.epoch().unwrap(), epoch);

    // Nor a branch with that id.
    invalid_state(group.branch(vec![kp(&bob)], Some(b"g".to_vec())));
    assert_eq!(group.epoch().unwrap(), epoch);
}

#[test]
fn joining_a_group_id_this_client_has_is_refused_and_keeps_the_key_package() {
    let (_alice, bob, group, bob_group) = pair();
    let epoch = group.epoch().unwrap();
    // Carol's group happens to use the same id as Bob's existing group.
    let carol = client("carol");
    let other = carol.create_group(Some(b"g".to_vec()), None).unwrap();
    let bob_kp = kp(&bob);
    let count = bob.key_package_count().unwrap();
    let bundle = other.add_members(vec![bob_kp]).unwrap();
    drop(bob_group);
    invalid_state(bob.join_group(bundle.welcome.unwrap(), None));
    // The key package wasn't used up, and Bob's group is intact.
    assert_eq!(bob.key_package_count().unwrap(), count);
    assert_eq!(
        bob.load_group(b"g".to_vec()).unwrap().epoch().unwrap(),
        epoch
    );
}

#[test]
fn failed_import_keeps_the_stored_group() {
    let (alice, _bob, group, _) = pair();
    let good = group.export_state().unwrap();
    let epoch = group.epoch().unwrap();
    let client_state = alice.export_client_state().unwrap();
    drop(group);

    // Find a corruption of the group's inner state that our framing still
    // accepts but mls-rs can't load.
    let mut failed = false;
    for offset in (60..good.len()).step_by(7) {
        let alice = MlsClient::restore(client_state.clone()).unwrap();
        alice
            .import_group(good.clone())
            .unwrap()
            .group_id()
            .unwrap();
        // Drop the handle so the import isn't refused as "already loaded".
        let mut bad = good.clone();
        bad[offset] ^= 0xff;
        if alice.import_group(bad).is_ok() {
            continue;
        }
        failed = true;
        let group = alice.load_group(b"g".to_vec()).unwrap();
        assert_eq!(group.epoch().unwrap(), epoch);
        break;
    }
    assert!(failed, "no corruption made the import fail");
}

#[test]
fn failed_first_import_leaves_nothing_behind() {
    let (alice, _bob, group, _) = pair();
    let mut bad = group.export_state().unwrap();
    let client_state = alice.export_client_state().unwrap();
    for offset in (60..bad.len()).step_by(7) {
        let fresh = MlsClient::restore(client_state.clone()).unwrap();
        let original = bad[offset];
        bad[offset] ^= 0xff;
        if fresh.import_group(bad.clone()).is_err() {
            assert!(fresh.group_ids().unwrap().is_empty());
            return;
        }
        bad[offset] = original;
    }
    panic!("no corruption made the import fail");
}

#[test]
fn deleted_groups_stay_deleted() {
    let (alice, _bob, group, _) = pair();
    assert!(alice.delete_group(b"g".to_vec()).unwrap());
    assert!(matches!(
        group.encrypt(b"x".to_vec(), None),
        Err(MlsError::GroupNotFound)
    ));
    assert!(matches!(group.export_state(), Err(MlsError::GroupNotFound)));
    assert!(matches!(group.epoch(), Err(MlsError::GroupNotFound)));
    assert!(alice.group_ids().unwrap().is_empty());
    let restored = MlsClient::restore(alice.export_state().unwrap()).unwrap();
    assert!(restored.group_ids().unwrap().is_empty());
    // The id can be used again.
    alice.create_group(Some(b"g".to_vec()), None).unwrap();
}

#[test]
fn join_branch_uses_up_the_key_package() {
    let (_alice, bob, group, bob_group) = pair();
    let bob_kp = kp(&bob);
    let count = bob.key_package_count().unwrap();
    let out = group.branch(vec![bob_kp], Some(b"side".to_vec())).unwrap();
    let joined = bob_group.join_branch(out.welcome.unwrap(), None).unwrap();
    assert_eq!(bob.key_package_count().unwrap(), count - 1);
    // The returned state no longer holds the used key package.
    let restored = MlsClient::restore(joined.client_state).unwrap();
    assert_eq!(restored.key_package_count().unwrap(), count - 1);
}

/// Calls the library from inside its callbacks, and records what happened.
#[derive(Default)]
struct Reentrant {
    group: Mutex<Option<Arc<MlsGroup>>>,
    client: Mutex<Option<Arc<MlsClient>>>,
    results: Mutex<Vec<String>>,
    approvals: Mutex<Vec<ProposalApproval>>,
}

impl Reentrant {
    fn try_calls(&self) {
        let mut results = self.results.lock().unwrap();
        if let Some(group) = self.group.lock().unwrap().as_ref() {
            results.push(format!("{:?}", group.members().map(|m| m.len())));
        }
        if let Some(client) = self.client.lock().unwrap().as_ref() {
            results.push(format!("{:?}", client.group_ids().map(|g| g.len())));
            results.push(format!(
                "{:?}",
                client
                    .set_credential(react_native_mls::Credential::Basic {
                        identity: b"other".to_vec()
                    })
                    .map(|_| ())
            ));
        }
    }
}

impl MlsCallbacks for Reentrant {
    fn approve_proposal(&self, approval: ProposalApproval) -> Result<bool, MlsError> {
        self.try_calls();
        self.approvals.lock().unwrap().push(approval);
        Ok(true)
    }

    fn validate_credential(&self, _check: CredentialCheck) -> Result<bool, MlsError> {
        self.try_calls();
        Ok(true)
    }
}

#[test]
fn calls_from_callbacks_fail_instead_of_deadlocking() {
    let callbacks = Arc::new(Reentrant::default());
    let alice =
        MlsClient::create_with_callbacks(b"alice".to_vec(), CS, None, callbacks.clone()).unwrap();
    let bob = client("bob");
    let carol = client("carol");
    let group = alice.create_group(None, None).unwrap();
    *callbacks.group.lock().unwrap() = Some(group.clone());
    *callbacks.client.lock().unwrap() = Some(alice.clone());

    // Both callbacks run while Alice commits; none of the calls hang.
    group.add_members(vec![kp(&bob), kp(&carol)]).unwrap();
    group.merge_pending_commit().unwrap();

    let results = callbacks.results.lock().unwrap();
    assert!(!results.is_empty());
    for result in results.iter() {
        assert!(result.contains("InvalidState"), "{result}");
    }
    // Outside callbacks the calls work, and the credential is unchanged.
    assert_eq!(group.members().unwrap().len(), 3);
    assert_eq!(alice.identity().unwrap(), b"alice");

    // The approval carries what the callback would have asked for.
    let approvals = callbacks.approvals.lock().unwrap();
    let approval = approvals.first().unwrap();
    assert_eq!(approval.members.len(), 1);
    assert_eq!(approval.members[0].identity, b"alice");
    assert!(approval.group_context_extensions.is_empty());
}

#[test]
fn generate_key_packages_in_one_call() {
    let alice = client("alice");
    let out = alice.generate_key_packages(3, None).unwrap();
    assert_eq!(out.key_packages.len(), 3);
    assert_eq!(alice.key_package_count().unwrap(), 3);
    let restored = MlsClient::restore(out.client_state).unwrap();
    assert_eq!(restored.key_package_count().unwrap(), 3);
    assert!(alice
        .generate_key_packages(0, None)
        .unwrap()
        .key_packages
        .is_empty());
}
