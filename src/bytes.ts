/* eslint-disable no-bitwise -- UTF-8 encoding is bit manipulation */
/** Anything accepted where the library expects bytes. Strings are UTF-8 encoded. */
export type BytesLike = Uint8Array | ArrayBuffer | string;

export function toArrayBuffer(input: BytesLike): ArrayBuffer {
  if (typeof input === 'string') {
    return bufferOf(utf8Encode(input));
  }
  if (input instanceof Uint8Array) {
    return bufferOf(input);
  }
  if (input instanceof ArrayBuffer) {
    return input;
  }
  throw new TypeError('expected a Uint8Array, ArrayBuffer or string');
}

export function toBytes(buffer: ArrayBuffer): Uint8Array {
  return new Uint8Array(buffer);
}

/** The view's bytes as an ArrayBuffer: its own buffer when it spans all of it. */
function bufferOf(view: Uint8Array): ArrayBuffer {
  const { buffer } = view;
  if (
    buffer instanceof ArrayBuffer &&
    view.byteOffset === 0 &&
    view.byteLength === buffer.byteLength
  ) {
    return buffer;
  }
  const out = new ArrayBuffer(view.byteLength);
  new Uint8Array(out).set(view);
  return out;
}

/** The runtime's encoder and decoder, when it has them (recent Hermes, Node). */
const runtime = globalThis as {
  TextEncoder?: new () => { encode(text: string): Uint8Array };
  TextDecoder?: new (
    label: string,
    options: { ignoreBOM: boolean }
  ) => { decode(bytes: Uint8Array): string };
};
const nativeEncoder = runtime.TextEncoder
  ? new runtime.TextEncoder()
  : undefined;
const nativeDecoder = (() => {
  if (!runtime.TextDecoder) return undefined;
  try {
    // ignoreBOM keeps a leading U+FEFF, as utf8DecodeFallback does.
    return new runtime.TextDecoder('utf-8', { ignoreBOM: true });
  } catch {
    return undefined;
  }
})();

/** UTF-8 encode a string, replacing lone surrogates with U+FFFD. */
export function utf8Encode(text: string): Uint8Array {
  return nativeEncoder ? nativeEncoder.encode(text) : utf8EncodeFallback(text);
}

/**
 * UTF-8 decode bytes, replacing invalid sequences with U+FFFD exactly like
 * `TextDecoder`, and keeping a leading byte order mark.
 */
export function utf8Decode(bytes: Uint8Array): string {
  return nativeDecoder
    ? nativeDecoder.decode(bytes)
    : utf8DecodeFallback(bytes);
}

/** @internal `utf8Encode` for runtimes without TextEncoder. */
export function utf8EncodeFallback(text: string): Uint8Array {
  // At most 3 bytes per UTF-16 code unit (4 per surrogate pair).
  const out = new Uint8Array(text.length * 3);
  let n = 0;
  for (let i = 0; i < text.length; i++) {
    let code = text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < text.length) {
      const next = text.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        code = 0x10000 + ((code - 0xd800) << 10) + (next - 0xdc00);
        i++;
      }
    }
    if (code >= 0xd800 && code <= 0xdfff) {
      code = 0xfffd; // lone surrogate
    }
    if (code < 0x80) {
      out[n++] = code;
    } else if (code < 0x800) {
      out[n++] = 0xc0 | (code >> 6);
      out[n++] = 0x80 | (code & 0x3f);
    } else if (code < 0x10000) {
      out[n++] = 0xe0 | (code >> 12);
      out[n++] = 0x80 | ((code >> 6) & 0x3f);
      out[n++] = 0x80 | (code & 0x3f);
    } else {
      out[n++] = 0xf0 | (code >> 18);
      out[n++] = 0x80 | ((code >> 12) & 0x3f);
      out[n++] = 0x80 | ((code >> 6) & 0x3f);
      out[n++] = 0x80 | (code & 0x3f);
    }
  }
  return out.slice(0, n);
}

/**
 * @internal `utf8Decode` for runtimes without TextDecoder: the WHATWG
 * decoder algorithm, replacing invalid sequences with U+FFFD.
 */
export function utf8DecodeFallback(bytes: Uint8Array): string {
  let out = '';
  let codePoint = 0;
  let needed = 0;
  let seen = 0;
  let lower = 0x80;
  let upper = 0xbf;
  for (let i = 0; i < bytes.length; i++) {
    const byte = bytes[i]!;
    if (needed === 0) {
      if (byte <= 0x7f) {
        out += String.fromCharCode(byte);
      } else if (byte >= 0xc2 && byte <= 0xdf) {
        needed = 1;
        codePoint = byte & 0x1f;
      } else if (byte >= 0xe0 && byte <= 0xef) {
        if (byte === 0xe0) lower = 0xa0;
        if (byte === 0xed) upper = 0x9f;
        needed = 2;
        codePoint = byte & 0x0f;
      } else if (byte >= 0xf0 && byte <= 0xf4) {
        if (byte === 0xf0) lower = 0x90;
        if (byte === 0xf4) upper = 0x8f;
        needed = 3;
        codePoint = byte & 0x07;
      } else {
        out += '\ufffd';
      }
      continue;
    }
    if (byte < lower || byte > upper) {
      // Invalid continuation: emit one replacement and reprocess this byte.
      codePoint = needed = seen = 0;
      lower = 0x80;
      upper = 0xbf;
      out += '\ufffd';
      i--;
      continue;
    }
    lower = 0x80;
    upper = 0xbf;
    codePoint = (codePoint << 6) | (byte & 0x3f);
    if (++seen === needed) {
      out += String.fromCodePoint(codePoint);
      codePoint = needed = seen = 0;
    }
  }
  if (needed !== 0) out += '\ufffd';
  return out;
}

/** Lowercase hex encoding, handy for using ids as map keys. */
export function toHex(bytes: Uint8Array): string {
  let out = '';
  for (const b of bytes) out += b.toString(16).padStart(2, '0');
  return out;
}

export function fromHex(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || /[^0-9a-f]/i.test(hex)) {
    throw new TypeError('invalid hex string');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}
