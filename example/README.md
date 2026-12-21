# Example app

An Expo app that runs a short MLS conversation between Alice (this device) and Bob (another device, kept in memory) and prints each step:

- [src/storage.ts](src/storage.ts) saves the client and each group, encrypted, with `expo-secure-store`, `expo-sqlite/kv-store` and `expo-crypto`. You can copy it into your app.
- [src/demo.ts](src/demo.ts) creates a group, adds Bob, exchanges messages, resolves a commit race through a stand-in delivery service, and restores Alice from storage.

Run it from the repository root (it needs a development build, not Expo Go):

```bash
yarn
yarn example ios # or: yarn example android
```

## Commits and your delivery service

MLS needs the server to put commits in order: only one commit per epoch can win. `addMembers`, `removeMembers` and `update` create a **pending** commit:

1. Send `bundle.commit` to your server.
2. If the server accepts it, call `group.mergePendingCommit()`.
3. If the server rejects it because another member's commit got there first, call `group.clearPendingCommit()`, process the winning commit, then try again.

## Saving state

Every operation changes the state, including encrypting and decrypting, because they advance key ratchets and delete used keys. **Save the new state after each operation, before acting on its result.** Every operation that changes state returns it:

| Operation | Returns |
| --- | --- |
| `group.encrypt`, `processMessage`, `commit`, `addMembers`, `removeMembers`, `update`, `mergePendingCommit`, `clearPendingCommit`, every `propose…` | `groupState` |
| `client.createGroup`, `joinGroupExternal`, `group.branch`, `reinitCommit` | `groupState` (of the new group) |
| `client.joinGroup`, `group.joinBranch`, `joinReinit` | `groupState` and `clientState` (joining from a Welcome uses up a key package) |
| `client.generateKeyPackage(s)`, `group.reinitKeyPackage` | `clientState` (it holds the key packages' private parts) |
| `client.setCredential`, `setX509TrustAnchors`, `addExternalPsk`, `removeExternalPsk` | nothing: save `client.exportClientState()` |

Save each group separately, plus the client itself (`client.exportClientState()`: signature key and unused key packages, without groups), and restore them once per app run with `MlsClient.restore(clientState)` and `client.importGroup(groupState)`. `client.exportState()` / `MlsClient.restore()` still save and restore everything as one blob, which is simpler with few groups; saving per group writes only the group that changed.

The order matters if the app crashes in between:

- **Sending:** encrypt → save `groupState` → send. If the state were saved after sending, a crash in between would make the next message reuse a key that was already used on the wire. Ideally write the ciphertext to an outbox in the same transaction as the state, then send from the outbox.
- **Receiving:** `processMessage` → save the decrypted message and `groupState` together → acknowledge to your server. If the state were saved first, a crash before keeping the message would lose it: the new state has deleted its key, and the server can't help.
- **Never** restore an older state, or the same state twice (on two devices, or as two clients in one app): both would reuse message keys. A device whose state is lost rejoins its groups; the server can't recover secrets.

Within one client, every handle to a group shares one state: `client.loadGroup(id)` returns the same group object while one is alive, so loading a group twice is safe.

The saved bytes contain private keys. Store them in the iOS Keychain or Android Keystore, or encrypt them with a key held there, as [src/storage.ts](src/storage.ts) does. Use `expo-crypto` 58.0.9 or later: earlier versions have Android bugs in AES-GCM.

## Freeing native memory

Clients and groups live in native memory and are freed when JavaScript garbage-collects them, which can be much later. `group.dispose()` frees a group handle now (`client.loadGroup(id)` still works afterwards), and `client.dispose()` frees the client.

`client.deleteGroup(id)` forgets a group (and [src/storage.ts](src/storage.ts) has `removeGroup` for its saved copy). Handles to it then throw `GROUP_NOT_FOUND`. A group id can only be used once per client: creating, joining or branching into a group whose id the client already has throws `INVALID_STATE` instead of overwriting it, so delete the old group first.

## Verifying identities

MLS authenticates members by their credential. By default this library uses basic credentials, which hold the identity you pass to `MlsClient.create`. **Your app must check that a member's identity and `signatureKey` belong to the account they claim**, for example against your server's directory or by comparing safety numbers. Without that check, a malicious server could add someone under a fake name. A `validateCredential` callback (see below) is a good place for that check, as it runs for every member being added or joining.

If you run a certificate authority, use [X.509 credentials](#x509-credentials) instead: the library then checks certificates itself.

`group.epochAuthenticator()` returns a value all members share in the current epoch. Users can compare it to detect a split or tampered group.

## Other features

```ts
group.members(); // [{ index, identity, signatureKey, credential, extensions }]
group.removeMembers([index]); // or removeMembersByIdentity(['bob@example.com'])
group.update(); // refresh your keys (post-compromise security)
group.proposeLeave(); // ask another member to remove you
group.exportSecret('call', '', 32); // MLS exporter, e.g. to key media encryption
client.generateKeyPackages(10);
```

## Commits with several changes

`group.commit(options)` puts several changes in one commit, plus the proposals received since the last commit: `add`, `remove`, `externalPsks`, `resumptionPskEpochs`, `groupContextExtensions`, `leafNodeExtensions`, `customProposals`, `reinit`, `updateCredential` and `authenticatedData`. `addMembers`, `removeMembers` and `update` are shortcuts for it. Merge it like any commit.

Each change can also be proposed on its own, for another member to commit: `proposeAdd`, `proposeRemove`, `proposeUpdate`, `proposeExternalPsk`, `proposeResumptionPsk`, `proposeGroupContextExtensions`, `proposeCustom`, `proposeReinit`, `proposeLeave`. `processMessage` returns a received proposal as `{ type: 'proposal', sender, proposal }`.

## External joins

A client can join a group without being added, from a GroupInfo a member shares, for example to add a user's new device, or to rejoin after losing its state.

```ts
// A member exports the GroupInfo (anyone who gets it can join: share it with care).
const groupInfo = group.groupInfo();

// The new client joins at once, and sends the commit to the group.
const { group: joined, commit, groupState } = client.joinGroupExternal(groupInfo);

// Members process it like any commit: { type: 'commit', external: true, ... }
group.processMessage(commit);
```

To rejoin after losing state, pass `{ removeIndex }` with your old leaf index: the old leaf is removed in the same commit. It must have the same identity. Your server should accept only one commit per epoch, as for any commit.

## Extensions and custom proposals

Extensions attach your own data to the group (group context extensions, which every member agrees on, such as a group name or an admin list) or to a member (leaf node extensions, such as a display name). MLS authenticates them, so the server can't change them. Use types from 0xF000 to 0xFFFF, and declare them on every client: a custom type can only be used in a group once all members support it.

```ts
const client = MlsClient.create('alice', { extensionTypes: [0xf001], proposalTypes: [0xf002] });

const { group } = client.createGroup(undefined, {
  groupContextExtensions: [{ type: 0xf001, data: '{"name":"Team"}' }],
  leafNodeExtensions: [{ type: 0xf001, data: 'Alice' }],
});
group.groupContextExtensions(); // [{ type: 0xf001, data }]
group.commit({ groupContextExtensions: [{ type: 0xf001, data: '{"name":"Team 2"}' }] });
group.commit({ leafNodeExtensions: [{ type: 0xf001, data: 'Alice B.' }] });

// Custom proposals carry app-defined changes through the commit flow.
group.proposeCustom(0xf002, 'pin message 42');
group.commit({ customProposals: [{ proposalType: 0xf002, data: '...' }] });
```

`groupContextExtensions` replaces the whole list: include the extensions you want to keep.

## Approving proposals and credentials

Callbacks let your app enforce its own rules on every client, such as "only admins can remove members". Here the admins are listed in a group context extension (see above):

```ts
const ADMINS = 0xf001;
const callbacks: MlsCallbacks = {
  approveProposal({ proposal, committerIndex, members, groupContextExtensions }) {
    if (proposal.type !== 'remove') return true;
    const admins = groupContextExtensions.find((e) => e.type === ADMINS);
    const committer = members.find((m) => m.index === committerIndex);
    return !!admins && !!committer && isListed(admins.data, committer.identity);
  },
  validateCredential({ identity, signatureKey, credential }) {
    return directory.keyMatches(identity, signatureKey);
  },
};
const client = MlsClient.create('alice', { callbacks });
const restored = MlsClient.restore(state, { callbacks }); // callbacks are not saved
```

- `approveProposal` runs for each proposal in a commit. Rejecting one when receiving rejects the commit: `processMessage` throws `REJECTED`. When committing, rejected proposals received earlier are left out, and rejecting one of the commit's own proposals fails it. **Every member must apply the same rules**, or members disagree on the group's state.
- `validateCredential` runs for members being added or joining, and members changing their credential, after the library's own checks.
- Both run synchronously in the middle of a group operation, so they can't call this library: calls from them throw `INVALID_STATE`. `approveProposal` gets the group's `members` and `groupContextExtensions` instead (as they were before the commit). A callback that throws counts as a rejection.

## Pre-shared keys

A pre-shared key (PSK) mixes an extra secret into the group's keys: only members who hold it can process the commit.

```ts
// External PSKs: secrets your users share another way (QR code, in person).
client.addExternalPsk('meeting-2026', secret); // saved with exportClientState()
group.commit({ externalPsks: ['meeting-2026'] });

// Resumption PSKs: the secret of an earlier epoch of this group, still held
// by every member (see maxEpochRetention).
group.commit({ resumptionPskEpochs: [group.epoch - 1] });
```

## Branching and reinitializing

`branch` creates a new group with some of the current members, linked to the current group by a resumption secret, for example a side conversation:

```ts
// Alice, with fresh key packages of the members to include:
const { group: side, welcome } = group.branch([bobKeyPackage], { groupId: 'side' });
// Bob, from the original group:
const { group: bobSide } = bobGroup.joinBranch(welcome!);
```

Reinitializing replaces a group with a new one with the same members, for example to move to another cipher suite. After the reinit commit, the old group can only be used to create or join the new one:

```ts
group.commit({ reinit: { cipherSuite: 2, groupId: 'team-v2' } });
group.mergePendingCommit(); // returns { reinit: { groupId, cipherSuite, extensions } }
// Other members see { type: 'commit', reinit: { ... } } and send a key package:
const { keyPackage } = bobGroup.reinitKeyPackage();
// One member creates the new group with everyone else's key package:
const { group: next, welcome } = group.reinitCommit([keyPackage]);
// The others join it:
const { group: bobNext } = bobGroup.joinReinit(welcome!);
```

`group.pendingReinit()` tells you a group was reinitialized, also after a restart. Changing the cipher suite isn't supported with X.509 credentials, as the certificate certifies the old key.

## X.509 credentials

With X.509 credentials, a certificate from your CA proves who each member is, and the library checks it: the chain must lead to one of your trust anchors, be valid, and certify the member's signature key.

```ts
const client = MlsClient.create('alice', { x509TrustAnchors: [rootCertificateDer] });

// A certificate request for the client's key (the private key stays native).
const csr = client.createCertificateRequest({
  subject: [{ type: 'commonName', value: 'alice@example.com' }],
  subjectAltNames: [{ type: 'email', value: 'alice@example.com' }],
});
const certificate = await myCa.issue(csr); // your server
client.setCredential({ type: 'x509', certificateChain: [certificate /*, intermediates */] });
```

**Trust anchors.** `client.setX509TrustAnchors()` applies to groups loaded afterwards. A group that is already loaded keeps the old ones: `dispose()` every handle to it, then load it again.

**Expiry.** The member who creates a commit checks certificates (and key packages) against the current time. Members processing the commit check them against `processMessage(commit, { timeSent })`, ideally the time your server received it; without `timeSent` they don't check expiry, because a device processing a commit days later must not reject what everyone else accepted.

New key packages and groups then use the certificate. A member's `identity` is its certificate's common name. Members without a trusted certificate are rejected; members with basic credentials are still accepted, so check `member.credential.type` (or use `validateCredential`) if you require certificates. To move an existing group to the new credential, commit with `{ updateCredential: true }`; its identity must stay the same.

## Errors

Failed operations throw `MlsError`, with a `code` of `INVALID_INPUT`, `UNSUPPORTED_CIPHER_SUITE`, `GROUP_NOT_FOUND`, `INVALID_STATE`, `PROTOCOL` or `REJECTED` (an app callback rejected it). Check it with `MlsError.is(e, 'GROUP_NOT_FOUND')`.
