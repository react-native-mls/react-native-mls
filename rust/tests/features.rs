//! Extensions, custom proposals, external joins, pre-shared keys, branching,
//! reinitialization, proposal approval and X.509 credentials.

use std::process::Command;
use std::sync::{Arc, Mutex};

use react_native_mls::{
    ClientOptions, CommitParams, Credential, CredentialCheck, CustomProposal, Extension,
    ExternalJoinOptions, GroupOptions, KeyPackageOptions, MlsCallbacks, MlsClient, MlsError,
    MlsGroup, ProcessedMessage, Proposal, ProposalApproval, ReinitParams, SubjectAltName,
    SubjectComponent,
};

const CS: u16 = 1; // MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519
const EXT: u16 = 0xF001;
const PROPOSAL: u16 = 0xF002;

fn options() -> ClientOptions {
    ClientOptions {
        extension_types: vec![EXT],
        proposal_types: vec![PROPOSAL],
        ..Default::default()
    }
}

fn client(name: &str) -> Arc<MlsClient> {
    MlsClient::create(name.as_bytes().to_vec(), CS, Some(options())).unwrap()
}

fn kp(client: &MlsClient) -> Vec<u8> {
    client.generate_key_package(None).unwrap().key_package
}

fn text(msg: ProcessedMessage) -> Vec<u8> {
    match msg {
        ProcessedMessage::Application { data, .. } => data,
        other => panic!("expected application message, got {other:?}"),
    }
}

/// Alice creates a group and adds the others; returns their groups.
fn group_of(alice: &MlsClient, others: &[&MlsClient]) -> (Arc<MlsGroup>, Vec<Arc<MlsGroup>>) {
    let group = alice.create_group(None, None).unwrap();
    let bundle = group
        .add_members(others.iter().map(|c| kp(c)).collect())
        .unwrap();
    group.merge_pending_commit().unwrap();
    let joined = others
        .iter()
        .map(|c| c.join_group(bundle.welcome.clone().unwrap(), None).unwrap())
        .collect();
    (group, joined)
}

fn assert_talk(a: &MlsGroup, b: &MlsGroup) {
    let m = a.encrypt(b"ping".to_vec(), None).unwrap().ciphertext;
    assert_eq!(text(b.process_message(m, None).unwrap().message), b"ping");
    let m = b.encrypt(b"pong".to_vec(), None).unwrap().ciphertext;
    assert_eq!(text(a.process_message(m, None).unwrap().message), b"pong");
}

fn ext(data: &[u8]) -> Extension {
    Extension {
        extension_type: EXT,
        data: data.to_vec(),
    }
}

#[test]
fn group_and_leaf_extensions() {
    let alice = client("alice");
    let bob = client("bob");

    let group = alice
        .create_group(
            None,
            Some(GroupOptions {
                group_context_extensions: vec![ext(b"v1")],
                leaf_node_extensions: vec![ext(b"alice-leaf")],
            }),
        )
        .unwrap();
    let bob_kp = bob
        .generate_key_package(Some(KeyPackageOptions {
            key_package_extensions: Vec::new(),
            leaf_node_extensions: vec![ext(b"bob-leaf")],
        }))
        .unwrap()
        .key_package;
    let bundle = group.add_members(vec![bob_kp]).unwrap();
    group.merge_pending_commit().unwrap();
    let bob_group = bob.join_group(bundle.welcome.unwrap(), None).unwrap();

    assert_eq!(
        bob_group.group_context_extensions().unwrap(),
        vec![ext(b"v1")]
    );
    let members = bob_group.members().unwrap();
    assert_eq!(members[0].extensions, vec![ext(b"alice-leaf")]);
    assert_eq!(members[1].extensions, vec![ext(b"bob-leaf")]);

    // Change the group context and Alice's leaf in one commit.
    let bundle = group
        .commit_with(CommitParams {
            group_context_extensions: Some(vec![ext(b"v2")]),
            leaf_node_extensions: Some(vec![ext(b"alice-leaf-2")]),
            ..Default::default()
        })
        .unwrap();
    group.merge_pending_commit().unwrap();
    bob_group.process_message(bundle.commit, None).unwrap();
    assert_eq!(
        bob_group.group_context_extensions().unwrap(),
        vec![ext(b"v2")]
    );
    assert_eq!(
        bob_group.members().unwrap()[0].extensions,
        vec![ext(b"alice-leaf-2")]
    );

    // By proposal, committed by another member.
    let proposal = bob_group
        .propose_group_context_extensions(vec![ext(b"v3")])
        .unwrap()
        .proposal;
    group.process_message(proposal, None).unwrap();
    let bundle = group.commit().unwrap();
    group.merge_pending_commit().unwrap();
    bob_group.process_message(bundle.commit, None).unwrap();
    assert_eq!(
        bob_group.group_context_extensions().unwrap(),
        vec![ext(b"v3")]
    );
}

#[test]
fn unsupported_extension_type_is_rejected() {
    // Bob does not declare the custom extension type.
    let alice = client("alice");
    let bob = MlsClient::create(b"bob".to_vec(), CS, None).unwrap();
    let group = alice
        .create_group(
            None,
            Some(GroupOptions {
                group_context_extensions: vec![ext(b"v1")],
                leaf_node_extensions: Vec::new(),
            }),
        )
        .unwrap();
    assert!(group.add_members(vec![kp(&bob)]).is_err());
}

#[test]
fn custom_proposals() {
    let alice = client("alice");
    let bob = client("bob");
    let (group, joined) = group_of(&alice, &[&bob]);
    let bob_group = &joined[0];

    let custom = CustomProposal {
        proposal_type: PROPOSAL,
        data: b"pin message 7".to_vec(),
    };
    let proposal = bob_group.propose_custom(custom.clone()).unwrap().proposal;
    match group.process_message(proposal, None).unwrap().message {
        ProcessedMessage::Proposal { proposal, .. } => {
            assert_eq!(
                proposal,
                Proposal::Custom {
                    proposal: custom.clone()
                }
            )
        }
        other => panic!("expected proposal, got {other:?}"),
    }
    let bundle = group
        .commit_with(CommitParams {
            custom_proposals: vec![CustomProposal {
                proposal_type: PROPOSAL,
                data: b"inline".to_vec(),
            }],
            ..Default::default()
        })
        .unwrap();
    group.merge_pending_commit().unwrap();
    bob_group.process_message(bundle.commit, None).unwrap();
    assert_eq!(group.epoch().unwrap(), bob_group.epoch().unwrap());
    assert_talk(&group, bob_group);
}

#[test]
fn external_join_and_rejoin() {
    let alice = client("alice");
    let bob = client("bob");
    let carol = client("carol");
    let (group, joined) = group_of(&alice, &[&bob]);
    let bob_group = &joined[0];

    // Carol joins on her own from a GroupInfo.
    let info = group.group_info(true).unwrap();
    let out = carol.join_group_external(info, None).unwrap();
    let carol_group = out.group;
    for g in [&group, bob_group] {
        match g.process_message(out.commit.clone(), None).unwrap().message {
            ProcessedMessage::Commit {
                external,
                committer_index,
                ..
            } => {
                assert!(external);
                assert_eq!(committer_index, carol_group.own_index().unwrap());
            }
            other => panic!("expected commit, got {other:?}"),
        }
    }
    assert_eq!(group.members().unwrap().len(), 3);
    assert_talk(&group, &carol_group);
    assert_talk(bob_group, &carol_group);

    // Bob loses his state and rejoins as a new client with the same
    // identity, replacing his old leaf.
    let old_index = bob_group.own_index().unwrap();
    let bob2 = client("bob");
    let info = carol_group.group_info(true).unwrap();
    let out = bob2
        .join_group_external(
            info,
            Some(ExternalJoinOptions {
                remove_index: Some(old_index),
                ..Default::default()
            }),
        )
        .unwrap();
    for g in [&group, &carol_group] {
        g.process_message(out.commit.clone(), None).unwrap();
    }
    assert_eq!(group.members().unwrap().len(), 3);
    assert_talk(&group, &out.group);

    // Someone else's leaf can't be replaced.
    let mallory = client("mallory");
    let info = group.group_info(true).unwrap();
    let err = mallory
        .join_group_external(
            info,
            Some(ExternalJoinOptions {
                remove_index: Some(0),
                ..Default::default()
            }),
        )
        .err();
    assert!(err.is_some());
}

#[test]
fn group_info_without_external_commit_cannot_be_joined() {
    let alice = client("alice");
    let carol = client("carol");
    let group = alice.create_group(None, None).unwrap();
    let info = group.group_info(false).unwrap();
    assert!(carol.join_group_external(info, None).is_err());
}

#[test]
fn external_psk() {
    let alice = client("alice");
    let bob = client("bob");
    let (group, joined) = group_of(&alice, &[&bob]);
    let bob_group = &joined[0];

    alice
        .add_external_psk(b"psk-1".to_vec(), vec![7; 32])
        .unwrap();
    assert_eq!(alice.external_psk_ids().unwrap(), vec![b"psk-1".to_vec()]);

    // Bob doesn't have the key yet: he can't process the commit.
    let bundle = group
        .commit_with(CommitParams {
            external_psks: vec![b"psk-1".to_vec()],
            ..Default::default()
        })
        .unwrap();
    assert!(bob_group
        .process_message(bundle.commit.clone(), None)
        .is_err());

    // With the key he can; the PSK survives a restore.
    let bob = MlsClient::restore({
        bob.add_external_psk(b"psk-1".to_vec(), vec![7; 32])
            .unwrap();
        bob.export_state().unwrap()
    })
    .unwrap();
    let bob_group = bob.load_group(group.group_id().unwrap()).unwrap();
    group.merge_pending_commit().unwrap();
    bob_group.process_message(bundle.commit, None).unwrap();
    assert_talk(&group, &bob_group);

    // By proposal.
    let proposal = bob_group
        .propose_external_psk(b"psk-1".to_vec())
        .unwrap()
        .proposal;
    match group.process_message(proposal, None).unwrap().message {
        ProcessedMessage::Proposal { proposal, .. } => assert_eq!(
            proposal,
            Proposal::ExternalPsk {
                id: b"psk-1".to_vec()
            }
        ),
        other => panic!("expected proposal, got {other:?}"),
    }
    let bundle = group.commit().unwrap();
    group.merge_pending_commit().unwrap();
    bob_group.process_message(bundle.commit, None).unwrap();
    assert_talk(&group, &bob_group);

    assert!(alice.remove_external_psk(b"psk-1".to_vec()).unwrap());
    assert!(alice.external_psk_ids().unwrap().is_empty());
}

#[test]
fn resumption_psk() {
    let alice = client("alice");
    let bob = client("bob");
    let (group, joined) = group_of(&alice, &[&bob]);
    let bob_group = &joined[0];

    let bundle = group.commit().unwrap();
    group.merge_pending_commit().unwrap();
    bob_group.process_message(bundle.commit, None).unwrap();

    let earlier = group.epoch().unwrap() - 1;
    let bundle = group
        .commit_with(CommitParams {
            resumption_psk_epochs: vec![earlier],
            ..Default::default()
        })
        .unwrap();
    group.merge_pending_commit().unwrap();
    bob_group.process_message(bundle.commit, None).unwrap();
    assert_talk(&group, bob_group);

    let proposal = bob_group.propose_resumption_psk(earlier).unwrap().proposal;
    match group.process_message(proposal, None).unwrap().message {
        ProcessedMessage::Proposal { proposal, .. } => assert_eq!(
            proposal,
            Proposal::ResumptionPsk {
                group_id: group.group_id().unwrap(),
                epoch: earlier
            }
        ),
        other => panic!("expected proposal, got {other:?}"),
    }
}

#[test]
fn branch() {
    let alice = client("alice");
    let bob = client("bob");
    let carol = client("carol");
    let (group, joined) = group_of(&alice, &[&bob, &carol]);
    let bob_group = &joined[0];

    let out = group
        .branch(vec![kp(&bob)], Some(b"side-chat".to_vec()))
        .unwrap();
    assert_eq!(out.group.group_id().unwrap(), b"side-chat");
    assert_eq!(out.group.members().unwrap().len(), 2);
    let bob_side = bob_group
        .join_branch(out.welcome.unwrap(), None)
        .unwrap()
        .group;
    assert_talk(&out.group, &bob_side);

    // Carol can't join with Bob's Welcome.
    assert_eq!(carol.group_ids().unwrap().len(), 1);
    // The original group keeps working.
    assert_talk(&group, bob_group);

    // Only current members can be branched in.
    let dave = client("dave");
    assert!(group.branch(vec![kp(&dave)], None).is_err());
}

fn reinit_flow(new_suite: u16) {
    let alice = client("alice");
    let bob = client("bob");
    let (group, joined) = group_of(&alice, &[&bob]);
    let bob_group = joined[0].clone();

    let bundle = group
        .commit_with(CommitParams {
            reinit: Some(ReinitParams {
                group_id: Some(b"group-v2".to_vec()),
                cipher_suite: new_suite,
                extensions: Vec::new(),
            }),
            ..Default::default()
        })
        .unwrap();
    let merged = group.merge_pending_commit().unwrap();
    assert_eq!(merged.reinit.unwrap().cipher_suite, new_suite);
    let reinit = match bob_group
        .process_message(bundle.commit, None)
        .unwrap()
        .message
    {
        ProcessedMessage::Commit { reinit, .. } => reinit.unwrap(),
        other => panic!("expected commit, got {other:?}"),
    };
    assert_eq!(reinit.group_id, b"group-v2");
    assert_eq!(bob_group.pending_reinit().unwrap(), Some(reinit));
    // The old group can't be used any more.
    assert!(group.encrypt(b"x".to_vec(), None).is_err());

    // Bob restarts between steps: the reinit and his new key survive.
    let bob_state = bob_group.export_state().unwrap();
    let client_state = bob.export_client_state().unwrap();
    drop(bob_group);
    let bob = MlsClient::restore(client_state).unwrap();
    let bob_group = bob.import_group(bob_state).unwrap();

    let bob_kp = bob_group.reinit_key_package().unwrap();
    let bob = MlsClient::restore({
        let state = bob.export_state().unwrap();
        drop(bob_group);
        state
    })
    .unwrap();
    let bob_group = bob.load_group(group.group_id().unwrap()).unwrap();

    let out = group.reinit_commit(vec![bob_kp.key_package]).unwrap();
    assert_eq!(out.group.cipher_suite().unwrap(), new_suite);
    let bob_new = bob_group
        .join_reinit(out.welcome.unwrap(), None)
        .unwrap()
        .group;
    assert_eq!(bob_new.group_id().unwrap(), b"group-v2");
    assert_eq!(bob_new.cipher_suite().unwrap(), new_suite);
    assert_talk(&out.group, &bob_new);
}

#[test]
fn reinit_same_cipher_suite() {
    reinit_flow(CS);
}

#[test]
fn reinit_new_cipher_suite() {
    // P-256: a different signature scheme, so new signature keys.
    reinit_flow(2);
}

#[test]
fn reinit_by_proposal() {
    let alice = client("alice");
    let bob = client("bob");
    let (group, joined) = group_of(&alice, &[&bob]);
    let bob_group = &joined[0];
    let proposal = bob_group
        .propose_reinit(ReinitParams {
            group_id: None,
            cipher_suite: 3,
            extensions: Vec::new(),
        })
        .unwrap()
        .proposal;
    group.process_message(proposal, None).unwrap();
    let bundle = group.commit().unwrap();
    assert!(group.merge_pending_commit().unwrap().reinit.is_some());
    bob_group.process_message(bundle.commit, None).unwrap();
    assert_eq!(bob_group.pending_reinit().unwrap().unwrap().cipher_suite, 3);
}

/// Callbacks that record what they're asked and reject on request.
#[derive(Default)]
struct Recorder {
    approvals: Mutex<Vec<ProposalApproval>>,
    checks: Mutex<Vec<CredentialCheck>>,
    reject_identity: Option<Vec<u8>>,
    reject_custom: bool,
}

impl MlsCallbacks for Recorder {
    fn approve_proposal(&self, approval: ProposalApproval) -> Result<bool, MlsError> {
        let ok = match &approval.proposal {
            Proposal::Custom { .. } => !self.reject_custom,
            _ => true,
        };
        self.approvals.lock().unwrap().push(approval);
        Ok(ok)
    }

    fn validate_credential(&self, check: CredentialCheck) -> Result<bool, MlsError> {
        let ok = Some(&check.identity) != self.reject_identity.as_ref();
        self.checks.lock().unwrap().push(check);
        Ok(ok)
    }
}

fn client_with(name: &str, callbacks: Arc<Recorder>) -> Arc<MlsClient> {
    MlsClient::create_with_callbacks(name.as_bytes().to_vec(), CS, Some(options()), callbacks)
        .unwrap()
}

#[test]
fn approve_proposal_sees_and_rejects() {
    let bob_rules = Arc::new(Recorder {
        reject_custom: true,
        ..Default::default()
    });
    let alice = client("alice");
    let bob = client_with("bob", bob_rules.clone());
    let carol = client("carol");
    let (group, joined) = group_of(&alice, &[&bob]);
    let bob_group = &joined[0];

    // An add is approved, and Bob is told who it adds.
    let bundle = group.add_members(vec![kp(&carol)]).unwrap();
    group.merge_pending_commit().unwrap();
    bob_group.process_message(bundle.commit, None).unwrap();
    {
        let approvals = bob_rules.approvals.lock().unwrap();
        let last = approvals.last().unwrap();
        assert!(!last.outgoing);
        assert_eq!(last.committer_index, Some(0));
        match &last.proposal {
            Proposal::Add { member } => assert_eq!(member.identity, b"carol"),
            other => panic!("expected add, got {other:?}"),
        }
    }

    // A commit with a custom proposal is rejected by Bob as a whole.
    let bundle = group
        .commit_with(CommitParams {
            custom_proposals: vec![CustomProposal {
                proposal_type: PROPOSAL,
                data: Vec::new(),
            }],
            ..Default::default()
        })
        .unwrap();
    match bob_group.process_message(bundle.commit, None) {
        Err(MlsError::Rejected { .. }) => {}
        other => panic!("expected Rejected, got {other:?}"),
    }
    group.clear_pending_commit().unwrap();

    // When Bob commits, a rejected proposal received earlier is left out.
    let proposal = group
        .propose_custom(CustomProposal {
            proposal_type: PROPOSAL,
            data: b"by reference".to_vec(),
        })
        .unwrap()
        .proposal;
    bob_group.process_message(proposal, None).unwrap();
    let bundle = bob_group.commit().unwrap();
    bob_group.merge_pending_commit().unwrap();
    group.process_message(bundle.commit, None).unwrap();
    assert_eq!(group.epoch().unwrap(), bob_group.epoch().unwrap());

    // Bob's own rejected proposal fails his commit.
    assert!(matches!(
        bob_group.commit_with(CommitParams {
            custom_proposals: vec![CustomProposal {
                proposal_type: PROPOSAL,
                data: Vec::new(),
            }],
            ..Default::default()
        }),
        Err(MlsError::Rejected { .. })
    ));
}

#[test]
fn validate_credential_can_reject_members() {
    let rules = Arc::new(Recorder {
        reject_identity: Some(b"mallory".to_vec()),
        ..Default::default()
    });
    let alice = client_with("alice", rules.clone());
    let bob = client("bob");
    let mallory = client("mallory");
    let group = alice.create_group(None, None).unwrap();
    group.add_members(vec![kp(&bob)]).unwrap();
    group.merge_pending_commit().unwrap();
    assert!(rules
        .checks
        .lock()
        .unwrap()
        .iter()
        .any(|c| c.identity == b"bob"));
    assert!(matches!(
        group.add_members(vec![kp(&mallory)]),
        Err(MlsError::Rejected { .. })
    ));
}

/// A test CA made with the openssl command line tool.
struct Ca {
    dir: std::path::PathBuf,
}

impl Ca {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "rnmls-ca-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ca = Self { dir };
        ca.openssl(&[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
            "-days",
            "2",
            "-subj",
            "/CN=Test CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ]);
        ca.openssl(&["x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der"]);
        ca
    }

    fn openssl(&self, args: &[&str]) {
        let out = Command::new("openssl")
            .args(args)
            .current_dir(&self.dir)
            .output()
            .expect("the openssl command is needed for the X.509 tests");
        assert!(
            out.status.success(),
            "openssl {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn root(&self) -> Vec<u8> {
        std::fs::read(self.dir.join("ca.der")).unwrap()
    }

    /// Issue a certificate for a certificate signing request.
    fn issue(&self, csr: &[u8]) -> Vec<u8> {
        std::fs::write(self.dir.join("req.der"), csr).unwrap();
        self.openssl(&[
            "x509",
            "-req",
            "-inform",
            "DER",
            "-in",
            "req.der",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-days",
            "1",
            "-outform",
            "DER",
            "-out",
            "leaf.der",
        ]);
        std::fs::read(self.dir.join("leaf.der")).unwrap()
    }
}

impl Drop for Ca {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn x509_client(ca: &Ca, name: &str, callbacks: Option<Arc<dyn MlsCallbacks>>) -> Arc<MlsClient> {
    let options = Some(ClientOptions {
        x509_trust_anchors: vec![ca.root()],
        ..Default::default()
    });
    let identity = name.as_bytes().to_vec();
    let client = match callbacks {
        Some(callbacks) => MlsClient::create_with_callbacks(identity, CS, options, callbacks),
        None => MlsClient::create(identity, CS, options),
    }
    .unwrap();
    let csr = client
        .create_certificate_request(
            vec![SubjectComponent::CommonName {
                value: format!("{name}@example.com"),
            }],
            vec![SubjectAltName::Email {
                value: format!("{name}@example.com"),
            }],
        )
        .unwrap();
    let leaf = ca.issue(&csr);
    client
        .set_credential(Credential::X509 {
            certificate_chain: vec![leaf],
        })
        .unwrap();
    client
}

#[test]
fn x509_credentials() {
    let ca = Ca::new("main");
    let rules = Arc::new(Recorder::default());
    let alice = x509_client(&ca, "alice", Some(rules.clone() as Arc<dyn MlsCallbacks>));
    let bob = x509_client(&ca, "bob", None);
    assert!(matches!(
        alice.credential().unwrap(),
        Credential::X509 { .. }
    ));

    let (group, joined) = group_of(&alice, &[&bob]);
    let bob_group = &joined[0];
    let members = bob_group.members().unwrap();
    assert_eq!(members[0].identity, b"alice@example.com");
    assert_eq!(members[1].identity, b"bob@example.com");
    assert!(matches!(members[1].credential, Credential::X509 { .. }));
    assert!(rules
        .checks
        .lock()
        .unwrap()
        .iter()
        .any(|c| c.identity == b"bob@example.com"));
    assert_talk(&group, bob_group);

    // The credential and trust anchors survive a restore.
    let restored = MlsClient::restore(alice.export_state().unwrap()).unwrap();
    assert_eq!(restored.credential().unwrap(), alice.credential().unwrap());

    // A member whose certificate comes from another CA is rejected.
    let other_ca = Ca::new("other");
    let eve = x509_client(&other_ca, "eve", None);
    assert!(group.add_members(vec![kp(&eve)]).is_err());

    // A basic-credential member is still accepted.
    let carol = client("carol");
    group.add_members(vec![kp(&carol)]).unwrap();
}

#[test]
fn x509_requires_trust_anchors_and_matching_key() {
    let ca = Ca::new("anchors");
    let alice = client("alice");
    let bob = x509_client(&ca, "bob", None);
    // Alice has no trust anchors: Bob's X.509 credential is rejected.
    let group = alice.create_group(None, None).unwrap();
    assert!(group.add_members(vec![kp(&bob)]).is_err());
    // After configuring them it is accepted.
    alice.set_x509_trust_anchors(vec![ca.root()]).unwrap();
    let group = alice.create_group(None, None).unwrap();
    group.add_members(vec![kp(&bob)]).unwrap();

    // A certificate for another key is refused.
    let Credential::X509 { certificate_chain } = bob.credential().unwrap() else {
        panic!("expected X.509")
    };
    assert!(alice
        .set_credential(Credential::X509 { certificate_chain })
        .is_err());
}

#[test]
fn update_credential_in_existing_group() {
    let ca = Ca::new("update");
    let alice = MlsClient::create(
        b"alice@example.com".to_vec(),
        CS,
        Some(ClientOptions {
            x509_trust_anchors: vec![ca.root()],
            ..Default::default()
        }),
    )
    .unwrap();
    let bob = MlsClient::create(
        b"bob".to_vec(),
        CS,
        Some(ClientOptions {
            x509_trust_anchors: vec![ca.root()],
            ..Default::default()
        }),
    )
    .unwrap();
    let (group, joined) = group_of(&alice, &[&bob]);
    let bob_group = &joined[0];

    // Alice gets a certificate with the same identity and puts it in her
    // leaf: the identity must stay the same.
    let csr = alice
        .create_certificate_request(
            vec![SubjectComponent::CommonName {
                value: "alice@example.com".into(),
            }],
            Vec::new(),
        )
        .unwrap();
    alice
        .set_credential(Credential::X509 {
            certificate_chain: vec![ca.issue(&csr)],
        })
        .unwrap();
    let bundle = group
        .commit_with(CommitParams {
            update_credential: true,
            ..Default::default()
        })
        .unwrap();
    group.merge_pending_commit().unwrap();
    bob_group.process_message(bundle.commit, None).unwrap();
    assert!(matches!(
        bob_group.members().unwrap()[0].credential,
        Credential::X509 { .. }
    ));
    assert_talk(&group, bob_group);
}

#[test]
fn expiry_is_checked_against_the_given_time() {
    // A key package valid when Alice adds Bob, expired when Carol processes
    // the commit: Carol accepts it unless given a later time. The same time
    // is what X.509 validity is checked against.
    let alice = client("alice");
    let carol = client("carol");
    let bob = MlsClient::create(
        b"bob".to_vec(),
        CS,
        Some(ClientOptions {
            key_package_lifetime_seconds: 1,
            ..options()
        }),
    )
    .unwrap();
    let (group, joined) = group_of(&alice, &[&carol]);
    let carol_group = &joined[0];
    let bundle = group.add_members(vec![kp(&bob)]).unwrap();
    std::thread::sleep(std::time::Duration::from_secs(2));
    let later = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(carol_group
        .process_message(bundle.commit.clone(), Some(later))
        .is_err());
    carol_group.process_message(bundle.commit, None).unwrap();

    // Creating a commit always checks against the current time.
    let expired = {
        let bob = MlsClient::create(
            b"bob2".to_vec(),
            CS,
            Some(ClientOptions {
                key_package_lifetime_seconds: 1,
                ..options()
            }),
        )
        .unwrap();
        kp(&bob)
    };
    std::thread::sleep(std::time::Duration::from_secs(2));
    group.merge_pending_commit().unwrap();
    assert!(group.add_members(vec![expired]).is_err());
}

#[test]
fn client_identity_follows_the_credential() {
    let ca = Ca::new("identity");
    let alice = x509_client(&ca, "alice", None);
    assert_eq!(alice.identity().unwrap(), b"alice@example.com");
    alice
        .set_credential(Credential::Basic {
            identity: b"alice-basic".to_vec(),
        })
        .unwrap();
    assert_eq!(alice.identity().unwrap(), b"alice-basic");
}
