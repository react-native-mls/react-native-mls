import {
  type BytesLike,
  toArrayBuffer,
  toBytes,
  toHex,
  utf8Decode,
} from './bytes';
import { call, MlsError } from './errors';
import { getBindings, type NativeBindings } from './native';
import type * as Gen from './generated/react_native_mls';

type NativeClient = ReturnType<NativeBindings['MlsClient']['create']>;
type NativeGroup = ReturnType<NativeClient['createGroup']>;

/** MLS cipher suites (RFC 9420, section 17.1) supported by react-native-mls. */
export const CipherSuite = {
  /** X25519, AES-128-GCM, SHA-256, Ed25519. The default. */
  MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519: 1,
  /** P-256, AES-128-GCM, SHA-256, ECDSA P-256. */
  MLS_128_DHKEMP256_AES128GCM_SHA256_P256: 2,
  /** X25519, ChaCha20-Poly1305, SHA-256, Ed25519. */
  MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519: 3,
  /** P-384, AES-256-GCM, SHA-384, ECDSA P-384. */
  MLS_256_DHKEMP384_AES256GCM_SHA384_P384: 7,
} as const;

export type CipherSuiteId = (typeof CipherSuite)[keyof typeof CipherSuite];

export const DEFAULT_CIPHER_SUITE: CipherSuiteId =
  CipherSuite.MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

/**
 * An MLS extension. Use types in the private-use range 0xF000-0xFFFF for
 * your own data, and list them in `CreateClientOptions.extensionTypes`.
 */
export interface Extension {
  type: number;
  data: Uint8Array;
}

/** Input form of {@link Extension}. */
export interface ExtensionInput {
  type: number;
  data: BytesLike;
}

/** A member's credential. */
export type Credential =
  | { type: 'basic'; identity: Uint8Array }
  /** DER certificates, leaf first. */
  | { type: 'x509'; certificateChain: Uint8Array[] }
  /** A credential type this library does not interpret. */
  | { type: 'other'; credentialType: number; data: Uint8Array };

/** Input form of {@link Credential} for `MlsClient.setCredential()`. */
export type CredentialInput =
  | { type: 'basic'; identity: BytesLike }
  | { type: 'x509'; certificateChain: BytesLike[] };

/** A member's identity, keys, credential and leaf extensions. */
export interface MemberInfo {
  /**
   * The identifier of a basic credential, or for X.509 the leaf
   * certificate's common name (UTF-8; the DER subject if it has none).
   */
  identity: Uint8Array;
  signatureKey: Uint8Array;
  credential: Credential;
  /** The member's leaf node extensions. */
  extensions: Extension[];
}

export interface Member extends MemberInfo {
  /** Leaf index; stable while the member stays in the group. */
  index: number;
}

/** The group that replaces a reinitialized one. */
export interface ReinitInfo {
  groupId: Uint8Array;
  cipherSuite: number;
  extensions: Extension[];
}

/** What a proposal does. */
export type Proposal =
  | { type: 'add'; member: MemberInfo }
  /** The sender replaces its own leaf. */
  | { type: 'update'; member: MemberInfo }
  | { type: 'remove'; index: number }
  | { type: 'externalPsk'; id: Uint8Array }
  | { type: 'resumptionPsk'; groupId: Uint8Array; epoch: number }
  | { type: 'reinit'; reinit: ReinitInfo }
  /** Part of an external join. */
  | { type: 'externalInit' }
  /** Replaces all group context extensions. */
  | { type: 'groupContextExtensions'; extensions: Extension[] }
  | { type: 'custom'; proposalType: number; data: Uint8Array };

/** Who sent a proposal. */
export type ProposalSender =
  | { type: 'member'; index: number }
  /** A sender listed in the group's external senders extension. */
  | { type: 'external'; index: number }
  /** A client joining by external commit, or asking to be added. */
  | { type: 'newMember' };

/** A proposal about to be committed, for `approveProposal`. */
export interface ProposalApproval {
  groupId: Uint8Array;
  /** The epoch the commit applies to. */
  epoch: number;
  /** True when this client creates the commit, false when it received it. */
  outgoing: boolean;
  /** Leaf index of the committer; absent for an external join. */
  committerIndex?: number;
  /** The group's members before the commit. */
  members: Member[];
  /** The group context extensions before the commit. */
  groupContextExtensions: Extension[];
  proposal: Proposal;
  sender: ProposalSender;
  /** True if the proposal was sent on its own before the commit. */
  byReference: boolean;
}

/** A credential to check, for `validateCredential`. */
export interface CredentialCheck {
  credential: Credential;
  /** See `MemberInfo.identity`. */
  identity: Uint8Array;
  signatureKey: Uint8Array;
}

/**
 * App callbacks. They run synchronously in the middle of a group operation,
 * so they can't call this library: calls from them throw `INVALID_STATE`.
 * Use the members and extensions they are given instead. A callback that
 * throws rejects what it was asked about (the operation fails with code
 * `REJECTED`).
 */
export interface MlsCallbacks {
  /**
   * Accept or reject a proposal. When receiving a commit, rejecting any of
   * its proposals rejects the commit (`processMessage` throws `REJECTED`).
   * When creating a commit, rejected proposals received earlier are left
   * out, and rejecting one of the commit's own proposals fails it. Every
   * member must apply the same rules, or the group splits. Default: accept.
   */
  approveProposal?(approval: ProposalApproval): boolean;
  /**
   * Accept or reject a member's credential, after the library's own checks
   * (for X.509: chains to a trust anchor, valid at the commit's time,
   * certifies the member's key). Called for members being added or
   * joining, and when a member changes its credential. Default: accept.
   */
  validateCredential?(check: CredentialCheck): boolean;
}

export interface CreateClientOptions {
  /** Defaults to MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519. */
  cipherSuite?: CipherSuiteId;
  /**
   * Past epochs to keep so late messages can still be decrypted and
   * resumption PSKs can refer to them. Default 3.
   */
  maxEpochRetention?: number;
  /**
   * Put the ratchet tree in Welcome and GroupInfo messages (default true).
   * When false, deliver `ratchetTree` to new members yourself.
   */
  useRatchetTreeExtension?: boolean;
  /** Validity of generated key packages in seconds. Default 90 days. */
  keyPackageLifetimeSeconds?: number;
  /**
   * Custom extension types this client supports. A custom type can only
   * be used in the group context once every member supports it.
   */
  extensionTypes?: number[];
  /** Custom proposal types this client supports. */
  proposalTypes?: number[];
  /**
   * DER root certificates X.509 credentials must chain to. Without them,
   * members with X.509 credentials are rejected.
   */
  x509TrustAnchors?: BytesLike[];
  /** Not saved with the state: pass them again to `restore()`. */
  callbacks?: MlsCallbacks;
}

/**
 * The group's state after an operation (see `MlsGroup.exportState()`). It
 * contains private keys: store it encrypted, and save it before acting on
 * the operation's result (e.g. before sending a message you encrypted).
 */
export interface WithGroupState {
  groupState: Uint8Array;
}

export interface CommitBundle extends WithGroupState {
  /** Send to every current member of the group. */
  commit: Uint8Array;
  /** Send to the added members, if any. */
  welcome?: Uint8Array;
  /** Present when the ratchet tree extension is disabled. */
  ratchetTree?: Uint8Array;
}

export interface EncryptResult extends WithGroupState {
  /** Send to the group, after saving `groupState`. */
  ciphertext: Uint8Array;
}

export interface ProposalResult extends WithGroupState {
  /** Send to the group. */
  proposal: Uint8Array;
}

export interface MergeResult extends WithGroupState {
  /** The group's new epoch. */
  epoch: number;
  /** Set when the commit reinitialized the group. */
  reinit?: ReinitInfo;
}

/** A new group and its first state. */
export interface GroupResult extends WithGroupState {
  group: MlsGroup;
}

/** A joined group. Joining uses a key package, which changes the client. */
export interface JoinResult extends GroupResult {
  /** The client's new state, see `MlsClient.exportClientState()`. */
  clientState: Uint8Array;
}

/** A group joined by external commit. */
export interface ExternalJoinResult extends GroupResult {
  /** Send to the group's members. The join is already applied locally. */
  commit: Uint8Array;
}

/** A group created from another (branch or reinit). */
export interface NewGroupResult extends GroupResult {
  /** Send to the other members of the new group. */
  welcome?: Uint8Array;
  /** Present when the ratchet tree extension is disabled. */
  ratchetTree?: Uint8Array;
}

export interface KeyPackageResult {
  /** Upload to your server; it is used once. */
  keyPackage: Uint8Array;
  /** The client's new state (it holds the private part). Save it first. */
  clientState: Uint8Array;
}

export interface KeyPackagesResult {
  /** Upload to your server; each one is used once. */
  keyPackages: Uint8Array[];
  /**
   * The client's new state (it holds the private parts), see
   * `MlsClient.exportClientState()`. Save it before uploading.
   */
  clientState: Uint8Array;
}

export interface KeyPackageOptions {
  keyPackageExtensions?: ExtensionInput[];
  /** Your leaf's extensions in groups joined with this key package. */
  leafNodeExtensions?: ExtensionInput[];
}

export interface GroupOptions {
  groupContextExtensions?: ExtensionInput[];
  leafNodeExtensions?: ExtensionInput[];
}

export interface ExternalJoinOptions {
  /** Needed when the GroupInfo has no ratchet tree. */
  ratchetTree?: BytesLike;
  /**
   * Replace this leaf while joining, e.g. this user's lost previous state.
   * It must have the same identity.
   */
  removeIndex?: number;
  authenticatedData?: BytesLike;
  /** Ids of external PSKs to inject (see `MlsClient.addExternalPsk()`). */
  externalPsks?: BytesLike[];
}

export interface ReinitOptions {
  /** The new group's cipher suite. Default: the current one. */
  cipherSuite?: number;
  /** The new group's id. Default: random. */
  groupId?: BytesLike;
  /** The new group's context extensions. */
  extensions?: ExtensionInput[];
}

/** Everything one commit can contain. */
export interface CommitOptions {
  /** Key packages of members to add. */
  add?: BytesLike[];
  /** Leaf indexes of members to remove. */
  remove?: number[];
  /** Ids of external PSKs to inject; every member needs them. */
  externalPsks?: BytesLike[];
  /** Earlier epochs whose resumption secret to inject. */
  resumptionPskEpochs?: number[];
  /** Replaces all group context extensions. */
  groupContextExtensions?: ExtensionInput[];
  /** Replaces your leaf's extensions. */
  leafNodeExtensions?: ExtensionInput[];
  customProposals?: { proposalType: number; data: BytesLike }[];
  /** End this group in favor of a new one. */
  reinit?: ReinitOptions;
  /** Put the client's current credential (`setCredential()`) in your leaf. */
  updateCredential?: boolean;
  authenticatedData?: BytesLike;
}

/** Fields of an X.509 subject name. */
export type SubjectField =
  | 'commonName'
  | 'surname'
  | 'serialNumber'
  | 'countryName'
  | 'locality'
  | 'state'
  | 'streetAddress'
  | 'organizationName'
  | 'organizationalUnit'
  | 'title'
  | 'givenName'
  | 'emailAddress'
  | 'userId'
  | 'domainComponent'
  | 'initials'
  | 'generationQualifier';

export interface CertificateRequestOptions {
  /** The subject, in order. */
  subject: { type: SubjectField; value: string }[];
  subjectAltNames?: { type: 'email' | 'uri' | 'dns' | 'ip'; value: string }[];
}

export type ProcessedMessage =
  | {
      type: 'application';
      sender: Member;
      data: Uint8Array;
      authenticatedData: Uint8Array;
      /** `data` decoded as UTF-8. */
      text(): string;
    }
  | {
      type: 'commit';
      committerIndex: number;
      /** The group's epoch after applying the commit. */
      epoch: number;
      /** True if this commit removed the local member. */
      removedSelf: boolean;
      /** True for an external join: the committer is the new member. */
      external: boolean;
      /**
       * Set when the commit reinitialized the group: from now on it can only
       * be used to create or join the new group.
       */
      reinit?: ReinitInfo;
    }
  | {
      type: 'proposal';
      sender: ProposalSender;
      proposal: Proposal;
    }
  | { type: 'other' };

/** A processed message and the group's new state. */
export type ProcessResult = ProcessedMessage & WithGroupState;

/** The cipher suites the native library supports. */
export function supportedCipherSuites(): number[] {
  const native = getBindings();
  return native.supportedCipherSuites();
}

/** Version of the native Rust library. */
export function nativeVersion(): string {
  return getBindings().nativeVersion();
}

// --- Conversions between the generated bindings and the public types.

function extension(e: Gen.Extension): Extension {
  return { type: e.extensionType, data: toBytes(e.data) };
}

function extensions(list: Gen.Extension[]): Extension[] {
  return list.map(extension);
}

function toExtensions(list: ExtensionInput[] | undefined): Gen.Extension[] {
  return (list ?? []).map((e) => ({
    extensionType: uint16('extension type', e.type),
    data: toArrayBuffer(e.data),
  }));
}

/** Fails to compile when a switch misses a variant. */
function unreachable(value: never): never {
  throw new Error(`unexpected value ${String(value)}`);
}

function credential(c: Gen.Credential): Credential {
  const T = getBindings().Credential_Tags;
  switch (c.tag) {
    case T.Basic:
      return { type: 'basic', identity: toBytes(c.inner.identity) };
    case T.X509:
      return {
        type: 'x509',
        certificateChain: c.inner.certificateChain.map(toBytes),
      };
    case T.Other:
      return {
        type: 'other',
        credentialType: c.inner.credentialType,
        data: toBytes(c.inner.data),
      };
    default:
      return unreachable(c);
  }
}

function memberInfo(m: Gen.MemberInfo): MemberInfo {
  return {
    identity: toBytes(m.identity),
    signatureKey: toBytes(m.signatureKey),
    credential: credential(m.credential),
    extensions: extensions(m.extensions),
  };
}

function member(m: Gen.Member): Member {
  return { index: m.index, ...memberInfo(m) };
}

function reinitInfo(r: Gen.ReinitInfo): ReinitInfo {
  return {
    groupId: toBytes(r.groupId),
    cipherSuite: r.cipherSuite,
    extensions: extensions(r.extensions),
  };
}

function proposal(p: Gen.Proposal): Proposal {
  const T = getBindings().Proposal_Tags;
  switch (p.tag) {
    case T.Add:
      return { type: 'add', member: memberInfo(p.inner.member) };
    case T.Update:
      return { type: 'update', member: memberInfo(p.inner.member) };
    case T.Remove:
      return { type: 'remove', index: p.inner.index };
    case T.ExternalPsk:
      return { type: 'externalPsk', id: toBytes(p.inner.id) };
    case T.ResumptionPsk:
      return {
        type: 'resumptionPsk',
        groupId: toBytes(p.inner.groupId),
        epoch: Number(p.inner.epoch),
      };
    case T.Reinit:
      return { type: 'reinit', reinit: reinitInfo(p.inner.reinit) };
    case T.ExternalInit:
      return { type: 'externalInit' };
    case T.GroupContextExtensions:
      return {
        type: 'groupContextExtensions',
        extensions: extensions(p.inner.extensions),
      };
    case T.Custom:
      return {
        type: 'custom',
        proposalType: p.inner.proposal.proposalType,
        data: toBytes(p.inner.proposal.data),
      };
    default:
      return unreachable(p);
  }
}

function proposalSender(s: Gen.ProposalSender): ProposalSender {
  const T = getBindings().ProposalSender_Tags;
  switch (s.tag) {
    case T.Member:
      return { type: 'member', index: s.inner.index };
    case T.External:
      return { type: 'external', index: s.inner.index };
    case T.NewMember:
      return { type: 'newMember' };
    default:
      return unreachable(s);
  }
}

function bundle(b: Gen.CommitBundle): CommitBundle {
  const out: CommitBundle = {
    commit: toBytes(b.commit),
    groupState: toBytes(b.groupState),
  };
  if (b.welcome !== undefined) out.welcome = toBytes(b.welcome);
  if (b.ratchetTree !== undefined) out.ratchetTree = toBytes(b.ratchetTree);
  return out;
}

function proposalResult(out: Gen.ProposalOutput): ProposalResult {
  return {
    proposal: toBytes(out.proposal),
    groupState: toBytes(out.groupState),
  };
}

function integer(
  name: string,
  value: number,
  min: number,
  max: number
): number {
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new RangeError(`${name} must be an integer from ${min} to ${max}`);
  }
  return value;
}

/** For Rust `u16` parameters. */
function uint16(name: string, value: number): number {
  return integer(name, value, 0, 0xffff);
}

/** For Rust `u32` parameters. */
function uint32(name: string, value: number, min = 0): number {
  return integer(name, value, min, 0xffffffff);
}

/** For Rust `u64` parameters, within the integers JavaScript represents exactly. */
function uint64(name: string, value: number): bigint {
  return BigInt(integer(name, value, 0, Number.MAX_SAFE_INTEGER));
}

function optionalBuffer(value: BytesLike | undefined): ArrayBuffer | undefined {
  return value === undefined ? undefined : toArrayBuffer(value);
}

function subjectComponent(
  native: NativeBindings,
  field: SubjectField,
  value: string
): Gen.SubjectComponent {
  const C = native.SubjectComponent;
  const inner = { value };
  switch (field) {
    case 'commonName':
      return C.CommonName.new(inner);
    case 'surname':
      return C.Surname.new(inner);
    case 'serialNumber':
      return C.SerialNumber.new(inner);
    case 'countryName':
      return C.CountryName.new(inner);
    case 'locality':
      return C.Locality.new(inner);
    case 'state':
      return C.State.new(inner);
    case 'streetAddress':
      return C.StreetAddress.new(inner);
    case 'organizationName':
      return C.OrganizationName.new(inner);
    case 'organizationalUnit':
      return C.OrganizationalUnit.new(inner);
    case 'title':
      return C.Title.new(inner);
    case 'givenName':
      return C.GivenName.new(inner);
    case 'emailAddress':
      return C.EmailAddress.new(inner);
    case 'userId':
      return C.UserId.new(inner);
    case 'domainComponent':
      return C.DomainComponent.new(inner);
    case 'initials':
      return C.Initials.new(inner);
    case 'generationQualifier':
      return C.GenerationQualifier.new(inner);
    default:
      throw new RangeError(`unknown subject field ${String(field)}`);
  }
}

function subjectAltName(
  native: NativeBindings,
  type: 'email' | 'uri' | 'dns' | 'ip',
  value: string
): Gen.SubjectAltName {
  const N = native.SubjectAltName;
  switch (type) {
    case 'email':
      return N.Email.new({ value });
    case 'uri':
      return N.Uri.new({ value });
    case 'dns':
      return N.Dns.new({ value });
    case 'ip':
      return N.Ip.new({ value });
    default:
      throw new RangeError(`unknown subject alt name type ${String(type)}`);
  }
}

/** Wrap the app's callbacks for the native side. */
function nativeCallbacks(
  callbacks: MlsCallbacks | undefined
): Gen.MlsCallbacks | undefined {
  if (!callbacks) return undefined;
  return {
    approveProposal(a: Gen.ProposalApproval): boolean {
      if (!callbacks.approveProposal) return true;
      const approval: ProposalApproval = {
        groupId: toBytes(a.groupId),
        epoch: Number(a.epoch),
        outgoing: a.outgoing,
        members: a.members.map(member),
        groupContextExtensions: extensions(a.groupContextExtensions),
        proposal: proposal(a.proposal),
        sender: proposalSender(a.sender),
        byReference: a.byReference,
      };
      if (a.committerIndex !== undefined) {
        approval.committerIndex = a.committerIndex;
      }
      return callbacks.approveProposal(approval) === true;
    },
    validateCredential(c: Gen.CredentialCheck): boolean {
      if (!callbacks.validateCredential) return true;
      return (
        callbacks.validateCredential({
          credential: credential(c.credential),
          identity: toBytes(c.identity),
          signatureKey: toBytes(c.signatureKey),
        }) === true
      );
    },
  };
}

/**
 * An MLS client: one identity on one device. It owns its signature key, its
 * credential, its unused key packages, external pre-shared keys and the
 * state of every group it belongs to.
 *
 * Every operation that changes state returns the new state: save it before
 * acting on the result, e.g. before sending a message you just encrypted.
 * Either save each group's `groupState` and the client's `clientState`
 * separately (restore with `restore()` and `importGroup()`), or save
 * `exportState()`, which holds everything.
 *
 * Restore a saved state once per app run: two clients restored from the
 * same state would reuse message keys.
 */
export class MlsClient {
  private constructor(
    private readonly native: NativeBindings,
    private readonly inner: NativeClient
  ) {}

  /** Create a client with a new signature key pair. */
  static create(
    identity: BytesLike,
    options: CreateClientOptions = {}
  ): MlsClient {
    const native = getBindings();
    const settings: Gen.ClientOptions = {
      maxEpochRetention: uint32(
        'maxEpochRetention',
        options.maxEpochRetention ?? 3
      ),
      useRatchetTreeExtension: options.useRatchetTreeExtension ?? true,
      keyPackageLifetimeSeconds: uint64(
        'keyPackageLifetimeSeconds',
        options.keyPackageLifetimeSeconds ?? 90 * 24 * 60 * 60
      ),
      extensionTypes: (options.extensionTypes ?? []).map((t) =>
        uint16('extension type', t)
      ),
      proposalTypes: (options.proposalTypes ?? []).map((t) =>
        uint16('proposal type', t)
      ),
      x509TrustAnchors: (options.x509TrustAnchors ?? []).map(toArrayBuffer),
    };
    const id = toArrayBuffer(identity);
    const suite = options.cipherSuite ?? DEFAULT_CIPHER_SUITE;
    const callbacks = nativeCallbacks(options.callbacks);
    const inner = call(native, () =>
      callbacks
        ? native.MlsClient.createWithCallbacks(id, suite, settings, callbacks)
        : native.MlsClient.create(id, suite, settings)
    );
    return new MlsClient(native, inner);
  }

  /**
   * Restore a client saved with `exportState()` (with its groups) or
   * `exportClientState()` (then add groups with `importGroup()`). Pass the
   * callbacks again: they are not saved.
   */
  static restore(
    state: BytesLike,
    options: { callbacks?: MlsCallbacks } = {}
  ): MlsClient {
    const native = getBindings();
    const bytes = toArrayBuffer(state);
    const callbacks = nativeCallbacks(options.callbacks);
    const inner = call(native, () =>
      callbacks
        ? native.MlsClient.restoreWithCallbacks(bytes, callbacks)
        : native.MlsClient.restore(bytes)
    );
    return new MlsClient(native, inner);
  }

  /**
   * The complete client state. It contains private keys: keep it in
   * encrypted storage (Keychain / Keystore, or encrypt it before writing it
   * to MMKV, SQLite or files).
   */
  exportState(): Uint8Array {
    return toBytes(call(this.native, () => this.inner.exportState()));
  }

  /**
   * The client without its groups: signature key, credential, settings,
   * unused key packages and external PSKs. For saving each group
   * separately; key package operations and `joinGroup` return it as
   * `clientState`.
   */
  exportClientState(): Uint8Array {
    return toBytes(call(this.native, () => this.inner.exportClientState()));
  }

  /**
   * Add a group saved from its `groupState` (or `MlsGroup.exportState()`).
   * Throws `INVALID_STATE` if it belongs to another client or is already
   * loaded.
   */
  importGroup(groupState: BytesLike): MlsGroup {
    return new MlsGroup(
      this.native,
      call(this.native, () => this.inner.importGroup(toArrayBuffer(groupState)))
    );
  }

  get identity(): Uint8Array {
    return toBytes(call(this.native, () => this.inner.identity()));
  }

  get signaturePublicKey(): Uint8Array {
    return toBytes(call(this.native, () => this.inner.signaturePublicKey()));
  }

  get cipherSuite(): number {
    return call(this.native, () => this.inner.cipherSuite());
  }

  /** The credential used for new key packages and groups. */
  get credential(): Credential {
    return credential(call(this.native, () => this.inner.credential()));
  }

  /**
   * Use another credential for new key packages and groups. An X.509 chain
   * (DER, leaf first) must certify `signaturePublicKey` (get one with
   * `createCertificateRequest()`), and chain to a trust anchor when some are
   * configured. Existing groups keep the old credential until a commit with
   * `updateCredential: true`. Save `exportClientState()` afterwards.
   */
  setCredential(input: CredentialInput): void {
    const Credential = this.native.Credential;
    const value =
      input.type === 'x509'
        ? Credential.X509.new({
            certificateChain: input.certificateChain.map(toArrayBuffer),
          })
        : Credential.Basic.new({ identity: toArrayBuffer(input.identity) });
    call(this.native, () => this.inner.setCredential(value));
  }

  /**
   * Replace the DER root certificates X.509 credentials must chain to, and
   * save `exportClientState()` afterwards.
   *
   * Only groups loaded afterwards use them. A group that is already loaded
   * keeps the old ones, and `loadGroup()` returns that same group while any
   * handle to it is alive: `dispose()` every handle to it, then load it
   * again.
   */
  setX509TrustAnchors(trustAnchors: BytesLike[]): void {
    const anchors = trustAnchors.map(toArrayBuffer);
    call(this.native, () => this.inner.setX509TrustAnchors(anchors));
  }

  /**
   * A PKCS #10 certificate signing request (DER) for this client's signature
   * key, signed with it; the private key never leaves the native library.
   * Have your CA issue a certificate from it, then call `setCredential()`.
   */
  createCertificateRequest(options: CertificateRequestOptions): Uint8Array {
    const subject = options.subject.map((c) =>
      subjectComponent(this.native, c.type, c.value)
    );
    const names = (options.subjectAltNames ?? []).map((n) =>
      subjectAltName(this.native, n.type, n.value)
    );
    return toBytes(
      call(this.native, () =>
        this.inner.createCertificateRequest(subject, names)
      )
    );
  }

  /**
   * Store an external pre-shared key (e.g. a secret users exchanged in
   * person). Commits and Welcomes that inject it can only be processed by
   * members who have it. Save `exportClientState()` afterwards.
   */
  addExternalPsk(id: BytesLike, secret: BytesLike): void {
    call(this.native, () =>
      this.inner.addExternalPsk(toArrayBuffer(id), toArrayBuffer(secret))
    );
  }

  /** Forget an external pre-shared key. Returns false if unknown. */
  removeExternalPsk(id: BytesLike): boolean {
    const psk = toArrayBuffer(id);
    return call(this.native, () => this.inner.removeExternalPsk(psk));
  }

  externalPskIds(): Uint8Array[] {
    return call(this.native, () => this.inner.externalPskIds()).map(toBytes);
  }

  /**
   * Create a key package. Upload it to your server so other clients can
   * add this client to groups. Use each key package once.
   */
  generateKeyPackage(options: KeyPackageOptions = {}): KeyPackageResult {
    const out = call(this.native, () =>
      this.inner.generateKeyPackage({
        keyPackageExtensions: toExtensions(options.keyPackageExtensions),
        leafNodeExtensions: toExtensions(options.leafNodeExtensions),
      })
    );
    return {
      keyPackage: toBytes(out.keyPackage),
      clientState: toBytes(out.clientState),
    };
  }

  generateKeyPackages(
    count: number,
    options: KeyPackageOptions = {}
  ): KeyPackagesResult {
    const n = uint32('count', count);
    const out = call(this.native, () =>
      this.inner.generateKeyPackages(n, {
        keyPackageExtensions: toExtensions(options.keyPackageExtensions),
        leafNodeExtensions: toExtensions(options.leafNodeExtensions),
      })
    );
    return {
      keyPackages: out.keyPackages.map(toBytes),
      clientState: toBytes(out.clientState),
    };
  }

  /** Key packages generated but not yet used to join a group. */
  get keyPackageCount(): number {
    return call(this.native, () => this.inner.keyPackageCount());
  }

  /** Create a group with this client as the only member. */
  createGroup(groupId?: BytesLike, options: GroupOptions = {}): GroupResult {
    const id = optionalBuffer(groupId);
    const group = new MlsGroup(
      this.native,
      call(this.native, () =>
        this.inner.createGroup(id, {
          groupContextExtensions: toExtensions(options.groupContextExtensions),
          leafNodeExtensions: toExtensions(options.leafNodeExtensions),
        })
      )
    );
    return { group, groupState: group.exportState() };
  }

  /** Join a group from a Welcome message. */
  joinGroup(
    welcome: BytesLike,
    options: { ratchetTree?: BytesLike } = {}
  ): JoinResult {
    const tree = optionalBuffer(options.ratchetTree);
    const group = new MlsGroup(
      this.native,
      call(this.native, () =>
        this.inner.joinGroup(toArrayBuffer(welcome), tree)
      )
    );
    return {
      group,
      groupState: group.exportState(),
      clientState: this.exportClientState(),
    };
  }

  /**
   * Join a group without being added, from a GroupInfo a member exported
   * with `MlsGroup.groupInfo()`. The join is applied at once: send `commit`
   * to the group (your delivery service should accept only one commit per
   * epoch). Use it for a new device, or to rejoin after losing state (with
   * `removeIndex` set to your old leaf).
   */
  joinGroupExternal(
    groupInfo: BytesLike,
    options: ExternalJoinOptions = {}
  ): ExternalJoinResult {
    const opts: Gen.ExternalJoinOptions = {
      externalPsks: (options.externalPsks ?? []).map(toArrayBuffer),
    };
    if (options.ratchetTree !== undefined) {
      opts.ratchetTree = toArrayBuffer(options.ratchetTree);
    }
    if (options.removeIndex !== undefined) {
      opts.removeIndex = uint32('removeIndex', options.removeIndex);
    }
    if (options.authenticatedData !== undefined) {
      opts.authenticatedData = toArrayBuffer(options.authenticatedData);
    }
    const out = call(this.native, () =>
      this.inner.joinGroupExternal(toArrayBuffer(groupInfo), opts)
    );
    const group = new MlsGroup(this.native, out.group);
    return {
      group,
      commit: toBytes(out.commit),
      groupState: group.exportState(),
    };
  }

  /**
   * Load a group this client belongs to. Every handle to a group shares one
   * state, so loading a group twice is safe. Throws `GROUP_NOT_FOUND`.
   */
  loadGroup(groupId: BytesLike): MlsGroup {
    return new MlsGroup(
      this.native,
      call(this.native, () => this.inner.loadGroup(toArrayBuffer(groupId)))
    );
  }

  groupIds(): Uint8Array[] {
    return call(this.native, () => this.inner.groupIds()).map(toBytes);
  }

  /** Forget a group, e.g. after leaving it. Returns false if unknown. */
  deleteGroup(groupId: BytesLike): boolean {
    const id = toArrayBuffer(groupId);
    return call(this.native, () => this.inner.deleteGroup(id));
  }

  /**
   * Free the native object now instead of waiting for garbage collection.
   * The client must not be used afterwards.
   */
  dispose(): void {
    destroy(this.inner);
  }
}

/**
 * A group the client is a member of.
 *
 * Commits you create (`commit`, `addMembers`, `removeMembers`, `update`) are
 * pending until you call `mergePendingCommit()`, which you should do once
 * your delivery service has accepted the commit. If it rejected it (another
 * member's commit won), call `clearPendingCommit()` and process the winning
 * commit instead.
 */
export class MlsGroup {
  /** @internal */
  constructor(
    private readonly native: NativeBindings,
    private readonly inner: NativeGroup
  ) {}

  get groupId(): Uint8Array {
    return toBytes(call(this.native, () => this.inner.groupId()));
  }

  /**
   * This group's state on its own. Every operation that changes the group
   * returns it as `groupState`; restore it with `MlsClient.importGroup()`.
   * It contains private keys: store it encrypted.
   */
  exportState(): Uint8Array {
    return toBytes(call(this.native, () => this.inner.exportState()));
  }

  /** Increases by one with every applied commit. */
  get epoch(): number {
    return Number(call(this.native, () => this.inner.epoch()));
  }

  get cipherSuite(): number {
    return call(this.native, () => this.inner.cipherSuite());
  }

  /** The local member's leaf index. */
  get ownIndex(): number {
    return call(this.native, () => this.inner.ownIndex());
  }

  members(): Member[] {
    return call(this.native, () => this.inner.members()).map(member);
  }

  /** The group context extensions all members agreed on. */
  groupContextExtensions(): Extension[] {
    return extensions(
      call(this.native, () => this.inner.groupContextExtensions())
    );
  }

  /**
   * The group replacing this one, once a reinit was committed. The group can
   * then only be used for `reinitKeyPackage`, `reinitCommit` and
   * `joinReinit`.
   */
  pendingReinit(): ReinitInfo | undefined {
    const r = call(this.native, () => this.inner.pendingReinit());
    return r === undefined ? undefined : reinitInfo(r);
  }

  /**
   * Encrypt an application message. Strings are UTF-8 encoded. Save
   * `groupState` before sending `ciphertext`.
   */
  encrypt(
    plaintext: BytesLike,
    options: { authenticatedData?: BytesLike } = {}
  ): EncryptResult {
    const aad = optionalBuffer(options.authenticatedData);
    const out = call(this.native, () =>
      this.inner.encrypt(toArrayBuffer(plaintext), aad)
    );
    return {
      ciphertext: toBytes(out.ciphertext),
      groupState: toBytes(out.groupState),
    };
  }

  /**
   * Process a message received for this group: decrypt an application
   * message, apply another member's commit, or store a proposal. Save
   * `groupState` together with what you keep from the message (e.g. the
   * decrypted text): the message keys are gone once the new state is used.
   *
   * `timeSent`, ideally when your server received the message, is the time
   * the certificates and key packages in a commit must be valid at. Without
   * it they are not checked for expiry on receipt: the committer checked
   * them, and a member processing a commit late must not reject what the
   * others accepted.
   */
  processMessage(
    message: BytesLike,
    options: { timeSent?: Date } = {}
  ): ProcessResult {
    const time =
      options.timeSent === undefined
        ? undefined
        : BigInt(Math.max(0, Math.floor(options.timeSent.getTime() / 1000)));
    const out = call(this.native, () =>
      this.inner.processMessage(toArrayBuffer(message), time)
    );
    return {
      ...this.processed(out.message),
      groupState: toBytes(out.groupState),
    };
  }

  private processed(result: Gen.ProcessedMessage): ProcessedMessage {
    const T = this.native.ProcessedMessage_Tags;
    switch (result.tag) {
      case T.Application: {
        const data = toBytes(result.inner.data);
        return {
          type: 'application',
          sender: member(result.inner.sender),
          data,
          authenticatedData: toBytes(result.inner.authenticatedData),
          text: () => utf8Decode(data),
        };
      }
      case T.Commit: {
        const { committerIndex, epoch, removedSelf, external, reinit } =
          result.inner;
        const out: ProcessedMessage = {
          type: 'commit',
          committerIndex,
          epoch: Number(epoch),
          removedSelf,
          external,
        };
        if (reinit !== undefined) out.reinit = reinitInfo(reinit);
        return out;
      }
      case T.Proposal:
        return {
          type: 'proposal',
          sender: proposalSender(result.inner.sender),
          proposal: proposal(result.inner.proposal),
        };
      case T.Other:
        return { type: 'other' };
      default:
        return unreachable(result);
    }
  }

  /**
   * Create a commit with everything in `options`, plus the proposals
   * received since the last commit. Send `commit` to the group and
   * `welcome` to added members; merge it as described on the class.
   */
  commit(options: CommitOptions = {}): CommitBundle {
    const params: Gen.CommitParams = {
      add: (options.add ?? []).map(toArrayBuffer),
      remove: (options.remove ?? []).map((i) => uint32('index', i)),
      externalPsks: (options.externalPsks ?? []).map(toArrayBuffer),
      resumptionPskEpochs: (options.resumptionPskEpochs ?? []).map((e) =>
        uint64('epoch', e)
      ),
      customProposals: (options.customProposals ?? []).map((p) => ({
        proposalType: uint16('proposal type', p.proposalType),
        data: toArrayBuffer(p.data),
      })),
      updateCredential: options.updateCredential ?? false,
    };
    if (options.groupContextExtensions !== undefined) {
      params.groupContextExtensions = toExtensions(
        options.groupContextExtensions
      );
    }
    if (options.leafNodeExtensions !== undefined) {
      params.leafNodeExtensions = toExtensions(options.leafNodeExtensions);
    }
    if (options.reinit !== undefined) {
      params.reinit = this.reinitParams(options.reinit);
    }
    if (options.authenticatedData !== undefined) {
      params.authenticatedData = toArrayBuffer(options.authenticatedData);
    }
    return bundle(call(this.native, () => this.inner.commitWith(params)));
  }

  private reinitParams(options: ReinitOptions): Gen.ReinitParams {
    const params: Gen.ReinitParams = {
      cipherSuite: uint16(
        'cipherSuite',
        options.cipherSuite ?? this.cipherSuite
      ),
      extensions: toExtensions(options.extensions),
    };
    if (options.groupId !== undefined) {
      params.groupId = toArrayBuffer(options.groupId);
    }
    return params;
  }

  /** Add members from their key packages. */
  addMembers(keyPackages: BytesLike[]): CommitBundle {
    const kps = keyPackages.map(toArrayBuffer);
    return bundle(call(this.native, () => this.inner.addMembers(kps)));
  }

  /** Remove members by leaf index (see `members()`). */
  removeMembers(indexes: number[]): CommitBundle {
    indexes.forEach((i) => uint32('index', i));
    return bundle(call(this.native, () => this.inner.removeMembers(indexes)));
  }

  /** Remove the members whose identity matches. */
  removeMembersByIdentity(identities: BytesLike[]): CommitBundle {
    const members = this.members();
    const indexes = identities.map((input) => {
      const identity = toBytes(toArrayBuffer(input));
      const found = members.find((m) => equal(identity, m.identity));
      if (!found) {
        throw new MlsError(
          'INVALID_INPUT',
          `no member with identity ${utf8Decode(identity)} (hex ${toHex(identity)})`
        );
      }
      return found.index;
    });
    return this.removeMembers(indexes);
  }

  /**
   * Commit pending proposals and refresh this member's own keys. Do this
   * regularly for post-compromise security.
   */
  update(): CommitBundle {
    return bundle(call(this.native, () => this.inner.commit()));
  }

  /** Ask to leave. Send the proposal to the group; another member commits it. */
  proposeLeave(): ProposalResult {
    return proposalResult(call(this.native, () => this.inner.proposeLeave()));
  }

  /** Propose adding a member. Any member can then commit it. */
  proposeAdd(keyPackage: BytesLike): ProposalResult {
    const kp = toArrayBuffer(keyPackage);
    return proposalResult(call(this.native, () => this.inner.proposeAdd(kp)));
  }

  /** Propose removing a member by leaf index. */
  proposeRemove(index: number): ProposalResult {
    uint32('index', index);
    return proposalResult(
      call(this.native, () => this.inner.proposeRemove(index))
    );
  }

  /** Propose refreshing your own keys. */
  proposeUpdate(): ProposalResult {
    return proposalResult(call(this.native, () => this.inner.proposeUpdate()));
  }

  /** Propose injecting an external PSK; every member needs it. */
  proposeExternalPsk(id: BytesLike): ProposalResult {
    const psk = toArrayBuffer(id);
    return proposalResult(
      call(this.native, () => this.inner.proposeExternalPsk(psk))
    );
  }

  /**
   * Propose injecting an earlier epoch's resumption secret, which every
   * member must still hold (see `maxEpochRetention`).
   */
  proposeResumptionPsk(epoch: number): ProposalResult {
    const e = uint64('epoch', epoch);
    return proposalResult(
      call(this.native, () => this.inner.proposeResumptionPsk(e))
    );
  }

  /** Propose replacing all group context extensions. */
  proposeGroupContextExtensions(
    extensionList: ExtensionInput[]
  ): ProposalResult {
    const exts = toExtensions(extensionList);
    return proposalResult(
      call(this.native, () => this.inner.proposeGroupContextExtensions(exts))
    );
  }

  /** Propose a custom proposal; every member must support its type. */
  proposeCustom(proposalType: number, data: BytesLike): ProposalResult {
    const custom = {
      proposalType: uint16('proposal type', proposalType),
      data: toArrayBuffer(data),
    };
    return proposalResult(
      call(this.native, () => this.inner.proposeCustom(custom))
    );
  }

  /** Propose replacing this group with a new one (e.g. a new cipher suite). */
  proposeReinit(options: ReinitOptions = {}): ProposalResult {
    const params = this.reinitParams(options);
    return proposalResult(
      call(this.native, () => this.inner.proposeReinit(params))
    );
  }

  get hasPendingCommit(): boolean {
    return call(this.native, () => this.inner.hasPendingCommit());
  }

  /** Apply your own pending commit, moving the group to the next epoch. */
  mergePendingCommit(): MergeResult {
    const out = call(this.native, () => this.inner.mergePendingCommit());
    const result: MergeResult = {
      epoch: Number(out.epoch),
      groupState: toBytes(out.groupState),
    };
    if (out.reinit !== undefined) result.reinit = reinitInfo(out.reinit);
    return result;
  }

  /** Throw away your own pending commit. */
  clearPendingCommit(): WithGroupState {
    return {
      groupState: toBytes(
        call(this.native, () => this.inner.clearPendingCommit())
      ),
    };
  }

  /**
   * A GroupInfo for the current epoch. With `allowExternalCommit` (the
   * default), whoever receives it can join with
   * `MlsClient.joinGroupExternal()`: only give it to clients that may join.
   */
  groupInfo(options: { allowExternalCommit?: boolean } = {}): Uint8Array {
    const allow = options.allowExternalCommit ?? true;
    return toBytes(call(this.native, () => this.inner.groupInfo(allow)));
  }

  /**
   * Create a new group with some of this group's members, linked to it by
   * a resumption secret. `keyPackages` are fresh key packages of the other
   * members to include; send them `welcome`. They join with `joinBranch()`.
   */
  branch(
    keyPackages: BytesLike[],
    options: { groupId?: BytesLike } = {}
  ): NewGroupResult {
    const kps = keyPackages.map(toArrayBuffer);
    const id = optionalBuffer(options.groupId);
    return this.newGroup(call(this.native, () => this.inner.branch(kps, id)));
  }

  /** Join a group branched from this one. */
  joinBranch(
    welcome: BytesLike,
    options: { ratchetTree?: BytesLike } = {}
  ): JoinResult {
    const tree = optionalBuffer(options.ratchetTree);
    return this.joined(
      call(this.native, () =>
        this.inner.joinBranch(toArrayBuffer(welcome), tree)
      )
    );
  }

  /**
   * After a reinit: a key package for the new group. Send it to the member
   * who creates the new group with `reinitCommit()`.
   */
  reinitKeyPackage(): KeyPackageResult {
    const out = call(this.native, () => this.inner.reinitKeyPackage());
    return {
      keyPackage: toBytes(out.keyPackage),
      clientState: toBytes(out.clientState),
    };
  }

  /**
   * After a reinit: create the new group from every other member's
   * `reinitKeyPackage()`. Send them `welcome`; they call `joinReinit()`.
   */
  reinitCommit(keyPackages: BytesLike[]): NewGroupResult {
    const kps = keyPackages.map(toArrayBuffer);
    return this.newGroup(call(this.native, () => this.inner.reinitCommit(kps)));
  }

  /** After a reinit: join the new group. */
  joinReinit(
    welcome: BytesLike,
    options: { ratchetTree?: BytesLike } = {}
  ): JoinResult {
    const tree = optionalBuffer(options.ratchetTree);
    return this.joined(
      call(this.native, () =>
        this.inner.joinReinit(toArrayBuffer(welcome), tree)
      )
    );
  }

  private joined(out: Gen.JoinOutput): JoinResult {
    return {
      ...this.wrap(out.group),
      clientState: toBytes(out.clientState),
    };
  }

  private wrap(inner: NativeGroup): GroupResult {
    const group = new MlsGroup(this.native, inner);
    return { group, groupState: group.exportState() };
  }

  private newGroup(out: Gen.NewGroupOutput): NewGroupResult {
    const result: NewGroupResult = this.wrap(out.group);
    if (out.welcome !== undefined) result.welcome = toBytes(out.welcome);
    if (out.ratchetTree !== undefined) {
      result.ratchetTree = toBytes(out.ratchetTree);
    }
    return result;
  }

  /**
   * Derive a secret from the current epoch (the MLS exporter), e.g. to key
   * call media encryption. All members get the same value.
   */
  exportSecret(
    label: BytesLike,
    context: BytesLike,
    length: number
  ): Uint8Array {
    uint32('length', length, 1);
    return toBytes(
      call(this.native, () =>
        this.inner.exportSecret(
          toArrayBuffer(label),
          toArrayBuffer(context),
          length
        )
      )
    );
  }

  /**
   * A value every member shares in the current epoch. Compare it out of
   * band (as a safety number) to detect a split or tampered group.
   */
  epochAuthenticator(): Uint8Array {
    return toBytes(call(this.native, () => this.inner.epochAuthenticator()));
  }

  exportRatchetTree(): Uint8Array {
    return toBytes(call(this.native, () => this.inner.exportRatchetTree()));
  }

  /** Free the native object now. The group must not be used afterwards. */
  dispose(): void {
    destroy(this.inner);
  }
}

function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function destroy(obj: object): void {
  (obj as { uniffiDestroy?: () => void }).uniffiDestroy?.();
}
