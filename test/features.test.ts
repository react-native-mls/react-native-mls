import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  MlsClient,
  MlsError,
  utf8Decode,
  type MlsCallbacks,
  type MlsGroup,
  type ProcessedMessage,
  type ProposalApproval,
} from '../src';

const EXT = 0xf001;
const PROPOSAL = 0xf002;
const custom = { extensionTypes: [EXT], proposalTypes: [PROPOSAL] };

function app(msg: ProcessedMessage) {
  if (msg.type !== 'application') {
    throw new Error(`expected application message, got ${msg.type}`);
  }
  return msg;
}

function commitOf(msg: ProcessedMessage) {
  if (msg.type !== 'commit') {
    throw new Error(`expected commit, got ${msg.type}`);
  }
  return msg;
}

function talk(a: MlsGroup, b: MlsGroup) {
  expect(app(b.processMessage(a.encrypt('ping').ciphertext)).text()).toBe(
    'ping'
  );
  expect(app(a.processMessage(b.encrypt('pong').ciphertext)).text()).toBe(
    'pong'
  );
}

function pair(options = custom) {
  const alice = MlsClient.create('alice', options);
  const bob = MlsClient.create('bob', options);
  const { group } = alice.createGroup();
  const { welcome } = group.addMembers([bob.generateKeyPackage().keyPackage]);
  group.mergePendingCommit();
  const { group: bobGroup } = bob.joinGroup(welcome!);
  return { alice, bob, group, bobGroup };
}

function rejected(fn: () => unknown) {
  try {
    fn();
  } catch (e) {
    expect(MlsError.is(e, 'REJECTED')).toBe(true);
    return;
  }
  throw new Error('expected REJECTED');
}

describe('extensions and custom proposals', () => {
  it('sets, reads and replaces group and leaf extensions', () => {
    const alice = MlsClient.create('alice', custom);
    const bob = MlsClient.create('bob', custom);
    const { group } = alice.createGroup(undefined, {
      groupContextExtensions: [{ type: EXT, data: 'v1' }],
      leafNodeExtensions: [{ type: EXT, data: 'alice' }],
    });
    const { keyPackage } = bob.generateKeyPackage({
      leafNodeExtensions: [{ type: EXT, data: 'bob' }],
    });
    const { welcome } = group.addMembers([keyPackage]);
    group.mergePendingCommit();
    const { group: bobGroup } = bob.joinGroup(welcome!);

    expect(utf8Decode(bobGroup.groupContextExtensions()[0]!.data)).toBe('v1');
    expect(
      bobGroup.members().map((m) => utf8Decode(m.extensions[0]!.data))
    ).toEqual(['alice', 'bob']);

    const { commit } = group.commit({
      groupContextExtensions: [{ type: EXT, data: 'v2' }],
    });
    group.mergePendingCommit();
    bobGroup.processMessage(commit);
    expect(bobGroup.groupContextExtensions()).toEqual([
      { type: EXT, data: new TextEncoder().encode('v2') },
    ]);
  });

  it('sends custom proposals by reference and by value', () => {
    const { group, bobGroup } = pair();
    const { proposal } = bobGroup.proposeCustom(PROPOSAL, 'pin 7');
    const received = group.processMessage(proposal);
    expect(received).toMatchObject({
      type: 'proposal',
      sender: { type: 'member', index: 1 },
      proposal: { type: 'custom', proposalType: PROPOSAL },
    });
    const { commit } = group.commit({
      customProposals: [{ proposalType: PROPOSAL, data: 'inline' }],
    });
    group.mergePendingCommit();
    bobGroup.processMessage(commit);
    talk(group, bobGroup);
  });
});

describe('external joins', () => {
  it('joins from a GroupInfo and rejoins after losing state', () => {
    const { group, bobGroup } = pair();
    const carol = MlsClient.create('carol', custom);
    const joined = carol.joinGroupExternal(group.groupInfo());
    for (const g of [group, bobGroup]) {
      const c = commitOf(g.processMessage(joined.commit));
      expect(c.external).toBe(true);
      expect(c.committerIndex).toBe(joined.group.ownIndex);
    }
    talk(group, joined.group);

    // Bob lost his state: a new client with the same identity replaces
    // his old leaf.
    const bob2 = MlsClient.create('bob', custom);
    const rejoined = bob2.joinGroupExternal(group.groupInfo(), {
      removeIndex: bobGroup.ownIndex,
    });
    group.processMessage(rejoined.commit);
    joined.group.processMessage(rejoined.commit);
    expect(group.members()).toHaveLength(3);
    talk(group, rejoined.group);
  });

  it('refuses a GroupInfo that does not allow it', () => {
    const { group } = pair();
    const carol = MlsClient.create('carol', custom);
    expect(() =>
      carol.joinGroupExternal(group.groupInfo({ allowExternalCommit: false }))
    ).toThrow(MlsError);
  });
});

describe('pre-shared keys', () => {
  it('injects an external PSK that every member must have', () => {
    const { alice, bob, group, bobGroup } = pair();
    alice.addExternalPsk('psk-1', new Uint8Array(32).fill(7));
    const { commit } = group.commit({ externalPsks: ['psk-1'] });
    expect(() => bobGroup.processMessage(commit)).toThrow(MlsError);

    bob.addExternalPsk('psk-1', new Uint8Array(32).fill(7));
    expect(bob.externalPskIds().map(utf8Decode)).toEqual(['psk-1']);
    group.mergePendingCommit();
    bobGroup.processMessage(commit);
    talk(group, bobGroup);

    // Saved with the client.
    const restored = MlsClient.restore(bob.exportClientState());
    expect(restored.externalPskIds().map(utf8Decode)).toEqual(['psk-1']);
    expect(bob.removeExternalPsk('psk-1')).toBe(true);
  });

  it('injects a resumption PSK', () => {
    const { group, bobGroup } = pair();
    const { commit } = group.update();
    group.mergePendingCommit();
    bobGroup.processMessage(commit);
    const earlier = group.epoch - 1;
    const { proposal } = bobGroup.proposeResumptionPsk(earlier);
    expect(group.processMessage(proposal)).toMatchObject({
      type: 'proposal',
      proposal: { type: 'resumptionPsk', epoch: earlier },
    });
    const bundle = group.commit({ resumptionPskEpochs: [earlier] });
    group.mergePendingCommit();
    bobGroup.processMessage(bundle.commit);
    talk(group, bobGroup);
  });
});

describe('branch and reinit', () => {
  it('branches a subgroup', () => {
    const { bob, group, bobGroup } = pair();
    const side = group.branch([bob.generateKeyPackage().keyPackage], {
      groupId: 'side',
    });
    expect(utf8Decode(side.group.groupId)).toBe('side');
    const { group: bobSide } = bobGroup.joinBranch(side.welcome!);
    talk(side.group, bobSide);
    talk(group, bobGroup);
  });

  it('reinitializes to another cipher suite, across a restart', () => {
    const { bob, group, bobGroup } = pair();
    const { commit } = group.commit({
      reinit: { cipherSuite: 2, groupId: 'v2' },
    });
    expect(group.mergePendingCommit().reinit?.cipherSuite).toBe(2);
    const processed = commitOf(bobGroup.processMessage(commit));
    expect(processed.reinit?.cipherSuite).toBe(2);
    expect(() => group.encrypt('old group')).toThrow(MlsError);

    // Bob saves, restarts, then makes his key package for the new group.
    const bob2 = MlsClient.restore(bob.exportState());
    const bobOld = bob2.loadGroup(bobGroup.groupId);
    expect(bobOld.pendingReinit()?.cipherSuite).toBe(2);
    const { keyPackage } = bobOld.reinitKeyPackage();

    const created = group.reinitCommit([keyPackage]);
    expect(created.group.cipherSuite).toBe(2);
    const { group: bobNew } = bobOld.joinReinit(created.welcome!);
    expect(utf8Decode(bobNew.groupId)).toBe('v2');
    talk(created.group, bobNew);
  });
});

describe('time checks', () => {
  it('checks commits against timeSent', async () => {
    const alice = MlsClient.create('alice');
    const carol = MlsClient.create('carol');
    const bob = MlsClient.create('bob', { keyPackageLifetimeSeconds: 1 });
    const { group } = alice.createGroup();
    const added = group.addMembers([carol.generateKeyPackage().keyPackage]);
    group.mergePendingCommit();
    const { group: carolGroup } = carol.joinGroup(added.welcome!);

    const { commit } = group.addMembers([bob.generateKeyPackage().keyPackage]);
    await new Promise((r) => setTimeout(r, 2100));
    // Bob's key package expired before this time.
    expect(() =>
      carolGroup.processMessage(commit, { timeSent: new Date() })
    ).toThrow(MlsError);
    expect(carolGroup.processMessage(commit).type).toBe('commit');
  });
});

describe('callbacks', () => {
  it('lets approveProposal see and reject proposals', () => {
    const seen: ProposalApproval[] = [];
    const callbacks: MlsCallbacks = {
      approveProposal(approval) {
        seen.push(approval);
        return approval.proposal.type !== 'custom';
      },
    };
    const alice = MlsClient.create('alice', custom);
    const bob = MlsClient.create('bob', { ...custom, callbacks });
    const carol = MlsClient.create('carol', custom);
    const { group } = alice.createGroup();
    const added = group.addMembers([bob.generateKeyPackage().keyPackage]);
    group.mergePendingCommit();
    const { group: bobGroup } = bob.joinGroup(added.welcome!);

    const { commit } = group.addMembers([
      carol.generateKeyPackage().keyPackage,
    ]);
    group.mergePendingCommit();
    bobGroup.processMessage(commit);
    const add = seen[seen.length - 1]!;
    expect(add).toMatchObject({ outgoing: false, committerIndex: 0 });
    expect(
      add.proposal.type === 'add' && utf8Decode(add.proposal.member.identity)
    ).toBe('carol');

    const rejectedCommit = group.commit({
      customProposals: [{ proposalType: PROPOSAL, data: '' }],
    });
    rejected(() => bobGroup.processMessage(rejectedCommit.commit));
  });

  it('turns a throwing callback into REJECTED', () => {
    const callbacks: MlsCallbacks = {
      validateCredential(check) {
        if (utf8Decode(check.identity) === 'bob') {
          throw new Error('directory unavailable');
        }
        return true;
      },
    };
    const alice = MlsClient.create('alice', { callbacks });
    const bob = MlsClient.create('bob');
    const { group } = alice.createGroup();
    rejected(() => group.addMembers([bob.generateKeyPackage().keyPackage]));
  });

  it('keeps callbacks only when passed to restore', () => {
    let calls = 0;
    const callbacks: MlsCallbacks = {
      validateCredential() {
        calls++;
        return true;
      },
    };
    const alice = MlsClient.create('alice', { callbacks });
    const restored = MlsClient.restore(alice.exportState(), { callbacks });
    const bob = MlsClient.create('bob');
    restored
      .createGroup()
      .group.addMembers([bob.generateKeyPackage().keyPackage]);
    expect(calls).toBeGreaterThan(0);
  });
});

/** A test CA made with the openssl command line tool. */
class Ca {
  readonly dir = mkdtempSync(join(tmpdir(), 'rnmls-ca-'));

  constructor() {
    this.openssl(
      'req',
      '-x509',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:P-256',
      '-nodes',
      '-keyout',
      'ca.key',
      '-out',
      'ca.pem',
      '-days',
      '2',
      '-subj',
      '/CN=Test CA',
      '-addext',
      'basicConstraints=critical,CA:TRUE',
      '-addext',
      'keyUsage=critical,keyCertSign,cRLSign'
    );
    this.openssl('x509', '-in', 'ca.pem', '-outform', 'DER', '-out', 'ca.der');
  }

  private openssl(...args: string[]) {
    execFileSync('openssl', args, { cwd: this.dir, stdio: 'pipe' });
  }

  get root(): Uint8Array {
    return readFileSync(join(this.dir, 'ca.der'));
  }

  issue(csr: Uint8Array): Uint8Array {
    writeFileSync(join(this.dir, 'req.der'), csr);
    this.openssl(
      'x509',
      '-req',
      '-inform',
      'DER',
      '-in',
      'req.der',
      '-CA',
      'ca.pem',
      '-CAkey',
      'ca.key',
      '-CAcreateserial',
      '-days',
      '1',
      '-outform',
      'DER',
      '-out',
      'leaf.der'
    );
    return readFileSync(join(this.dir, 'leaf.der'));
  }

  dispose() {
    rmSync(this.dir, { recursive: true, force: true });
  }
}

describe('X.509 credentials', () => {
  let ca: Ca;
  beforeAll(() => {
    ca = new Ca();
  });
  afterAll(() => ca.dispose());

  function certified(name: string, callbacks?: MlsCallbacks) {
    const client = MlsClient.create(name, {
      x509TrustAnchors: [ca.root],
      callbacks,
    });
    const csr = client.createCertificateRequest({
      subject: [{ type: 'commonName', value: `${name}@example.com` }],
      subjectAltNames: [{ type: 'email', value: `${name}@example.com` }],
    });
    client.setCredential({ type: 'x509', certificateChain: [ca.issue(csr)] });
    return client;
  }

  it('builds a group of members certified by a CA', () => {
    const identities: string[] = [];
    const alice = certified('alice', {
      validateCredential(check) {
        identities.push(utf8Decode(check.identity));
        return true;
      },
    });
    const bob = certified('bob');
    expect(alice.credential.type).toBe('x509');

    const { group } = alice.createGroup();
    const { welcome } = group.addMembers([bob.generateKeyPackage().keyPackage]);
    group.mergePendingCommit();
    const { group: bobGroup } = bob.joinGroup(welcome!);
    expect(bobGroup.members().map((m) => utf8Decode(m.identity))).toEqual([
      'alice@example.com',
      'bob@example.com',
    ]);
    expect(identities).toContain('bob@example.com');
    talk(group, bobGroup);

    // The credential survives a restore.
    expect(MlsClient.restore(alice.exportState()).credential).toEqual(
      alice.credential
    );
  });

  it('rejects members without a trusted certificate', () => {
    const alice = certified('alice');
    const other = new Ca();
    try {
      const eve = MlsClient.create('eve', { x509TrustAnchors: [other.root] });
      eve.setCredential({
        type: 'x509',
        certificateChain: [
          other.issue(
            eve.createCertificateRequest({
              subject: [{ type: 'commonName', value: 'eve' }],
            })
          ),
        ],
      });
      const { group } = alice.createGroup();
      expect(() =>
        group.addMembers([eve.generateKeyPackage().keyPackage])
      ).toThrow(MlsError);
    } finally {
      other.dispose();
    }
  });

  it('refuses a certificate for another key', () => {
    const bob = certified('bob');
    const carol = MlsClient.create('carol', { x509TrustAnchors: [ca.root] });
    const cred = bob.credential;
    if (cred.type !== 'x509') throw new Error('expected x509');
    expect(() =>
      carol.setCredential({
        type: 'x509',
        certificateChain: cred.certificateChain,
      })
    ).toThrow(MlsError);
  });
});

describe('fixes', () => {
  function expectCode(fn: () => unknown, code: string) {
    try {
      fn();
    } catch (e) {
      expect(MlsError.is(e)).toBe(true);
      expect((e as MlsError).code).toBe(code);
      return;
    }
    throw new Error(`expected ${code}`);
  }

  it('never overwrites a stored group with a new one of the same id', () => {
    const { alice, group } = pair();
    const epoch = group.epoch;
    const restored = MlsClient.restore(alice.exportState());
    expectCode(() => restored.createGroup(group.groupId), 'INVALID_STATE');
    expect(restored.loadGroup(group.groupId).epoch).toBe(epoch);
  });

  it('fails calls on a deleted group instead of bringing it back', () => {
    const { alice, group } = pair();
    expect(alice.deleteGroup(group.groupId)).toBe(true);
    expectCode(() => group.encrypt('x'), 'GROUP_NOT_FOUND');
    expectCode(() => group.epoch, 'GROUP_NOT_FOUND');
    expect(alice.groupIds()).toEqual([]);
  });

  it('returns the client state from joinBranch and joinReinit', () => {
    const { bob, group, bobGroup } = pair();
    const side = group.branch([bob.generateKeyPackage().keyPackage]);
    const count = bob.keyPackageCount;
    const joined = bobGroup.joinBranch(side.welcome!);
    expect(bob.keyPackageCount).toBe(count - 1);
    expect(MlsClient.restore(joined.clientState).keyPackageCount).toBe(
      count - 1
    );
  });

  it('rejects calls from inside callbacks and gives them the group', () => {
    const errors: unknown[] = [];
    let groupRef: MlsGroup | undefined;
    const seen: ProposalApproval[] = [];
    const callbacks: MlsCallbacks = {
      approveProposal(approval) {
        seen.push(approval);
        try {
          groupRef?.members();
        } catch (e) {
          errors.push(e);
        }
        return true;
      },
    };
    const alice = MlsClient.create('alice', { ...custom, callbacks });
    const bob = MlsClient.create('bob', custom);
    const { group } = alice.createGroup(undefined, {
      groupContextExtensions: [{ type: EXT, data: 'admins: alice' }],
    });
    groupRef = group;
    group.addMembers([bob.generateKeyPackage().keyPackage]);
    expect(errors).not.toHaveLength(0);
    for (const e of errors) {
      expect(MlsError.is(e, 'INVALID_STATE')).toBe(true);
    }
    expect(seen[0]!.members.map((m) => utf8Decode(m.identity))).toEqual([
      'alice',
    ]);
    expect(utf8Decode(seen[0]!.groupContextExtensions[0]!.data)).toBe(
      'admins: alice'
    );
    // Outside the callback the group works.
    expect(group.members()).toHaveLength(1);
  });

  it('throws when removing an identity that is not in the group', () => {
    const { group } = pair();
    expectCode(
      () => group.removeMembersByIdentity(['bob', 'nobody']),
      'INVALID_INPUT'
    );
    expect(group.hasPendingCommit).toBe(false);
  });

  it('checks integer ranges before calling native code', () => {
    const { group } = pair();
    expect(() => group.removeMembers([2 ** 32])).toThrow(RangeError);
    expect(() => group.removeMembers([-1])).toThrow(RangeError);
    expect(() => group.exportSecret('label', '', 0)).toThrow(RangeError);
    expect(() => group.proposeResumptionPsk(2 ** 53)).toThrow(RangeError);
    expect(() => MlsClient.create('x', { maxEpochRetention: 1.5 })).toThrow(
      RangeError
    );
  });

  it('generates many key packages in one call', () => {
    const client = MlsClient.create('alice');
    const { keyPackages, clientState } = client.generateKeyPackages(5);
    expect(keyPackages).toHaveLength(5);
    expect(MlsClient.restore(clientState).keyPackageCount).toBe(5);
  });

  it('reports the identity of the current credential', () => {
    const client = MlsClient.create('alice');
    client.setCredential({ type: 'basic', identity: 'alice-2' });
    expect(utf8Decode(client.identity)).toBe('alice-2');
  });
});

describe('reinit group ids', () => {
  it('refuses a reinit to an empty or the current group id', () => {
    const { group } = pair();
    for (const groupId of ['', group.groupId]) {
      expect(() => group.commit({ reinit: { groupId } })).toThrow(MlsError);
      expect(() => group.proposeReinit({ groupId })).toThrow(MlsError);
    }
    expect(group.hasPendingCommit).toBe(false);
    expect(group.pendingReinit()).toBeUndefined();
    group.encrypt('still works');
  });
});
