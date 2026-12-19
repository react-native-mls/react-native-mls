# Changelog

## 0.3.0

### Breaking

- **Saved state from 0.2 can't be loaded.** Pre-shared keys, branching and reinit need an mls-rs feature that changes how group state is stored, so client and group states saved by 0.2 are rejected (`INVALID_STATE`, unsupported state version). Create new clients, and re-create or re-join groups. States saved by 0.3 can't be loaded by 0.2.
- **AWS-LC removed.** RustCrypto is the only crypto provider, on every platform, and iOS ships one xcframework. Cipher suite 5 (`MLS_256_DHKEMP521_AES256GCM_SHA512_P521`), which only AWS-LC supported, is gone; other suites are unaffected (both providers produce the same MLS messages).
  - `cryptoProvider()` and the `CryptoProvider` type are removed.
  - The Expo plugin's `cryptoProvider` option is removed. Delete it from your app config, and delete `react-native-mls.cryptoProvider` from `ios/Podfile.properties.json` (a bare app's `REACT_NATIVE_MLS_CRYPTO_PROVIDER` is no longer read either).
- A received proposal's `senderIndex` is replaced by `sender` (`{ type: 'member', index }`, `{ type: 'external', index }` or `{ type: 'newMember' }`).

### New

- **External joins.** `group.groupInfo()` and `client.joinGroupExternal(groupInfo, { removeIndex })`: join without being added, e.g. a new device, or rejoin after losing state.
- **Extensions.** Group context extensions (`createGroup(id, { groupContextExtensions })`, `group.groupContextExtensions()`), leaf node extensions (`generateKeyPackage({ leafNodeExtensions })`, `member.extensions`) and key package extensions. Declare custom types with `extensionTypes`.
- **Custom proposals.** `group.proposeCustom(type, data)` and `commit({ customProposals })`. Declare custom types with `proposalTypes`.
- **Pre-shared keys.** External PSKs (`client.addExternalPsk(id, secret)`, saved with the client) and resumption PSKs, by commit (`externalPsks`, `resumptionPskEpochs`) or proposal (`proposeExternalPsk`, `proposeResumptionPsk`).
- **Branching.** `group.branch(keyPackages)` and `group.joinBranch(welcome)`.
- **Reinit.** `commit({ reinit: { cipherSuite } })` or `proposeReinit()`, then `reinitKeyPackage()`, `reinitCommit()` and `joinReinit()`, also across app restarts. A reinitialized group can't be used for anything else.
- **App callbacks.** `approveProposal` accepts or rejects each proposal in a commit; `validateCredential` accepts or rejects members' credentials. Pass them as `callbacks` to `create()` and `restore()`. Rejections throw the new error code `REJECTED`.
- **X.509 credentials.** `x509TrustAnchors`, `client.createCertificateRequest()` (a CSR signed with the client's key), `client.setCredential({ type: 'x509', certificateChain })`. Chains are validated against the trust anchors and must certify the member's key. A member's `identity` is its certificate's common name.
- `group.commit(options)` puts several changes in one commit. `proposeAdd`, `proposeRemove`, `proposeUpdate` and `proposeGroupContextExtensions` propose them on their own.
- `processMessage(message, { timeSent })` checks the certificates and key packages in a commit against that time.
- Members and received proposals now carry their credential and extensions; processed commits say whether they were external joins or reinits.

## 0.2.1

### Fixes

- **The Expo config plugin is found again.** `package.json` `exports` did not list `app.plugin.js`, so Expo could not resolve it and warned that the package "does not contain a valid config plugin". The plugin now loads when you add `@react-native-mls/react-native-mls` to `plugins`.

## 0.2.0

### Security fix

- **Two handles to the same group no longer reuse message keys.** In 0.1.0, every `client.loadGroup(id)` (and the group returned by `createGroup` / `joinGroup`) was an independent copy of the group. Encrypting through two copies reused a message key and nonce, which can expose the XOR of the two plaintexts to anyone who sees both ciphertexts, and makes the second message undecryptable. A client now keeps one object per group: `loadGroup(id)` returns the same object while one is alive. **Upgrade from 0.1.0.**

### New

- **Per-group state.** `group.exportState()` saves one group; `client.exportClientState()` saves the client without its groups (signature key, settings, unused key packages); `client.importGroup(groupState)` restores a group after `MlsClient.restore(clientState)`. `exportState()` / `restore()` still save and restore everything at once.
- **Every operation that changes state returns the new state**, so it is easy to save before acting on the result.

### Breaking changes

| 0.1.0 | 0.2.0 |
| --- | --- |
| `client.generateKeyPackage(): Uint8Array` | `{ keyPackage, clientState }` |
| `client.generateKeyPackages(n): Uint8Array[]` | `{ keyPackages, clientState }` |
| `client.createGroup(): MlsGroup` | `{ group, groupState }` |
| `client.joinGroup(): MlsGroup` | `{ group, groupState, clientState }` |
| `group.encrypt(): Uint8Array` | `{ ciphertext, groupState }` |
| `group.processMessage(): ProcessedMessage` | the same object plus `groupState` |
| `group.addMembers / removeMembers / update(): CommitBundle` | `CommitBundle` now also has `groupState` |
| `group.proposeLeave(): Uint8Array` | `{ proposal, groupState }` |
| `group.mergePendingCommit(): number` | `{ epoch, groupState }` |
| `group.clearPendingCommit(): void` | `{ groupState }` |

States saved by 0.1.0 with `exportState()` restore unchanged.

## 0.1.0

First release: MLS (RFC 9420) for React Native and Expo over mls-rs, with RustCrypto on every platform and AWS-LC as an option on iOS.
