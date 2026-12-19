import type { NativeBindings } from './native';

export type MlsErrorCode =
  | 'INVALID_INPUT'
  | 'UNSUPPORTED_CIPHER_SUITE'
  | 'GROUP_NOT_FOUND'
  | 'INVALID_STATE'
  | 'PROTOCOL'
  /** An app callback rejected the operation, or threw. */
  | 'REJECTED';

const CODES: Record<string, MlsErrorCode> = {
  InvalidInput: 'INVALID_INPUT',
  UnsupportedCipherSuite: 'UNSUPPORTED_CIPHER_SUITE',
  GroupNotFound: 'GROUP_NOT_FOUND',
  InvalidState: 'INVALID_STATE',
  Protocol: 'PROTOCOL',
  Rejected: 'REJECTED',
};

/**
 * Error thrown by every react-native-mls operation that fails in the
 * native library. Branch on `code`, not on `message`.
 */
export class MlsError extends Error {
  readonly code: MlsErrorCode;

  constructor(code: MlsErrorCode, message: string, cause?: unknown) {
    super(message);
    this.name = 'MlsError';
    this.code = code;
    if (cause !== undefined) {
      (this as Error & { cause?: unknown }).cause = cause;
    }
  }

  static is(err: unknown, code?: MlsErrorCode): err is MlsError {
    return err instanceof MlsError && (code === undefined || err.code === code);
  }
}

/** Run a native call, translating generated UniFFI errors into MlsError. */
export function call<T>(native: NativeBindings, fn: () => T): T {
  try {
    return fn();
  } catch (e) {
    throw translate(native, e);
  }
}

function translate(native: NativeBindings, e: unknown): unknown {
  if (e == null || !native.MlsError.instanceOf(e)) return e;
  const tagged = e as { tag: string; inner?: Record<string, unknown> };
  const code = CODES[tagged.tag] ?? 'PROTOCOL';
  const inner = tagged.inner ?? {};
  let message: string;
  if (typeof inner.message === 'string') {
    message = inner.message;
  } else if (code === 'UNSUPPORTED_CIPHER_SUITE') {
    message = `unsupported cipher suite ${String(inner.cipherSuite)}`;
  } else if (code === 'GROUP_NOT_FOUND') {
    message = 'group not found';
  } else {
    message = tagged.tag;
  }
  return new MlsError(code, message, e);
}
