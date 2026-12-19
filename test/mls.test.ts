import {
  CipherSuite,
  MlsClient,
  MlsError,
  supportedCipherSuites,
  toHex,
  utf8Encode,
  type ProcessedMessage,
} from '../src';

function app(msg: ProcessedMessage) {
  if (msg.type !== 'application') {
    throw new Error(`expected application message, got ${msg.type}`);
  }
  return msg;
}

describe('react-native-mls (against the real Rust library)', () => {
  it('lists the supported cipher suites', () => {
    expect(supportedCipherSuites()).toEqual(
      expect.arrayContaining([1, 2, 3, 7])
    );
  });

  it('runs a full group conversation', () => {
    const alice = MlsClient.create('alice');
    const bob = MlsClient.create('bob');
    const carol = MlsClient.create('carol');

    const { group } = alice.createGroup('team-chat');
    expect(group.epoch).toBe(0);

    const { welcome, commit } = group.addMembers([
      bob.generateKeyPackage().keyPackage,
      carol.generateKeyPackage().keyPackage,
    ]);
    expect(commit).toBeInstanceOf(Uint8Array);
    expect(group.hasPendingCommit).toBe(true);
    expect(group.mergePendingCommit().epoch).toBe(1);

    const { group: bobGroup } = bob.joinGroup(welcome!);
    const { group: carolGroup } = carol.joinGroup(welcome!);
    expect(
      bobGroup.members().map((m) => new TextDecoder().decode(m.identity))
    ).toEqual(['alice', 'bob', 'carol']);
    expect(toHex(bobGroup.groupId)).toBe(toHex(utf8Encode('team-chat')));

    const { ciphertext: ct } = bobGroup.encrypt('héllo 👋', {
      authenticatedData: 'meta',
    });
    const received = app(group.processMessage(ct));
    expect(received.text()).toBe('héllo 👋');
    expect(new TextDecoder().decode(received.sender.identity)).toBe('bob');
    expect(new TextDecoder().decode(received.authenticatedData)).toBe('meta');
    expect(app(carolGroup.processMessage(ct)).text()).toBe('héllo 👋');

    expect(toHex(group.exportSecret('call', '', 32))).toBe(
      toHex(carolGroup.exportSecret('call', '', 32))
    );
    expect(toHex(group.epochAuthenticator())).toBe(
      toHex(bobGroup.epochAuthenticator())
    );

    const removal = group.removeMembersByIdentity(['carol']);
    group.mergePendingCommit();
    expect(bobGroup.processMessage(removal.commit)).toMatchObject({
      type: 'commit',
      committerIndex: 0,
      epoch: 2,
      removedSelf: false,
    });
    expect(carolGroup.processMessage(removal.commit)).toMatchObject({
      type: 'commit',
      removedSelf: true,
    });
    expect(group.members()).toHaveLength(2);
  });

  it('survives export and restore', () => {
    const alice = MlsClient.create('alice', {
      cipherSuite:
        CipherSuite.MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519,
    });
    const bob = MlsClient.create('bob', {
      cipherSuite:
        CipherSuite.MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519,
    });
    bob.generateKeyPackages(2);
    const { group } = alice.createGroup();
    const { welcome } = group.addMembers([bob.generateKeyPackage().keyPackage]);
    group.mergePendingCommit();
    bob.joinGroup(welcome!);
    expect(bob.keyPackageCount).toBe(2);

    const alice2 = MlsClient.restore(alice.exportState());
    const bob2 = MlsClient.restore(bob.exportState());
    expect(bob2.keyPackageCount).toBe(2);
    expect(alice2.cipherSuite).toBe(3);
    expect(toHex(alice2.signaturePublicKey)).toBe(
      toHex(alice.signaturePublicKey)
    );

    const [groupId] = alice2.groupIds();
    const g1 = alice2.loadGroup(groupId!);
    const g2 = bob2.loadGroup(groupId!);
    expect(
      app(g2.processMessage(g1.encrypt('after restore').ciphertext)).text()
    ).toBe('after restore');

    const upd = g2.update();
    g2.mergePendingCommit();
    expect(g1.processMessage(upd.commit)).toMatchObject({
      type: 'commit',
      epoch: 2,
    });
  });

  it('throws typed errors', () => {
    expect(() =>
      MlsClient.create('x', { cipherSuite: 0xbeef as never })
    ).toThrow(expect.objectContaining({ code: 'UNSUPPORTED_CIPHER_SUITE' }));
    expect(() => MlsClient.restore(new Uint8Array([1, 2, 3]))).toThrow(
      MlsError
    );

    const alice = MlsClient.create('alice');
    try {
      alice.loadGroup('missing');
      throw new Error('should have thrown');
    } catch (e) {
      expect(MlsError.is(e, 'GROUP_NOT_FOUND')).toBe(true);
    }
    const { group } = alice.createGroup();
    expect(() => group.processMessage(new Uint8Array([9, 9]))).toThrow(
      expect.objectContaining({ code: 'INVALID_INPUT' })
    );
    expect(() => group.exportSecret('l', '', -1)).toThrow(RangeError);
  });

  it('disposes native objects', () => {
    const alice = MlsClient.create('alice');
    const { group } = alice.createGroup('disposable');
    const groupId = group.groupId;

    group.dispose();
    // Using a disposed object throws instead of touching freed memory.
    expect(() => group.epoch).toThrow();
    // Disposing twice is harmless.
    expect(() => group.dispose()).not.toThrow();

    // Disposing a group handle frees only that handle: the client still
    // holds the group's state and can load it again.
    expect(alice.loadGroup(groupId).epoch).toBe(0);

    alice.dispose();
    expect(() => alice.createGroup()).toThrow();
    expect(() => alice.dispose()).not.toThrow();
  });

  it('supports an out-of-band ratchet tree', () => {
    const alice = MlsClient.create('alice', { useRatchetTreeExtension: false });
    const bob = MlsClient.create('bob');
    const { group } = alice.createGroup();
    const { welcome, ratchetTree } = group.addMembers([
      bob.generateKeyPackage().keyPackage,
    ]);
    group.mergePendingCommit();
    expect(ratchetTree).toBeDefined();
    expect(
      bob.joinGroup(welcome!, { ratchetTree }).group.members()
    ).toHaveLength(2);
  });
  it('shares one state between every handle to a group', () => {
    const { alice, group, bobGroup } = pair();
    const again = alice.loadGroup(group.groupId);
    // Two handles must not reuse a message key: Bob decrypts both.
    const first = group.encrypt('first').ciphertext;
    const second = again.encrypt('second').ciphertext;
    expect(app(bobGroup.processMessage(first)).text()).toBe('first');
    expect(app(bobGroup.processMessage(second)).text()).toBe('second');
  });

  it('returns the new state from every operation', () => {
    const { group, bobGroup } = pair();
    const sent = group.encrypt('hi');
    expect(toHex(sent.groupState)).toBe(toHex(group.exportState()));
    const received = bobGroup.processMessage(sent.ciphertext);
    expect(toHex(received.groupState)).toBe(toHex(bobGroup.exportState()));
    expect(app(received).text()).toBe('hi');
    const update = group.update();
    expect(toHex(update.groupState)).toBe(toHex(group.exportState()));
    const merged = group.mergePendingCommit();
    expect(merged.epoch).toBe(2);
    expect(toHex(merged.groupState)).toBe(toHex(group.exportState()));
  });

  it('saves and restores each group separately', () => {
    const { alice, group, bobGroup } = pair();
    const saved = {
      client: alice.exportClientState(),
      group: group.encrypt('one').groupState,
    };
    expect(MlsClient.restore(saved.client).groupIds()).toHaveLength(0);

    const alice2 = MlsClient.restore(saved.client);
    const restored = alice2.importGroup(saved.group);
    expect(toHex(restored.groupId)).toBe(toHex(group.groupId));
    expect(
      app(bobGroup.processMessage(restored.encrypt('two').ciphertext)).text()
    ).toBe('two');

    // A group can be imported once, and only into its own client.
    expect(() => alice2.importGroup(saved.group)).toThrow(
      expect.objectContaining({ code: 'INVALID_STATE' })
    );
    expect(() => MlsClient.create('eve').importGroup(saved.group)).toThrow(
      expect.objectContaining({ code: 'INVALID_STATE' })
    );
  });

  it('returns the client state with new key packages', () => {
    const bob = MlsClient.create('bob');
    const { keyPackages, clientState } = bob.generateKeyPackages(3);
    expect(keyPackages).toHaveLength(3);
    expect(MlsClient.restore(clientState).keyPackageCount).toBe(3);
  });
});

function pair() {
  const alice = MlsClient.create('alice');
  const bob = MlsClient.create('bob');
  const { group } = alice.createGroup();
  const { welcome } = group.addMembers([bob.generateKeyPackage().keyPackage]);
  group.mergePendingCommit();
  const { group: bobGroup } = bob.joinGroup(welcome!);
  return { alice, bob, group, bobGroup };
}
