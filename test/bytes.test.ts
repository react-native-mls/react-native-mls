import {
  fromHex,
  toArrayBuffer,
  toHex,
  utf8Decode,
  utf8DecodeFallback,
  utf8Encode,
  utf8EncodeFallback,
} from '../src/bytes';

describe('utf8', () => {
  const samples = [
    '',
    'ascii',
    'héllo',
    '日本語',
    '👋🏽 family 👨‍👩‍👧',
    '\u0000\u007f\u0080߿ࠀ￿',
    '\ufeffstarts with a byte order mark',
    'a\ud800b lone surrogate',
  ];

  // The fallbacks (for runtimes without TextEncoder / TextDecoder) must
  // behave exactly like the native ones used where available.
  describe.each([
    ['native', utf8Encode, utf8Decode],
    ['fallback', utf8EncodeFallback, utf8DecodeFallback],
  ])('%s', (_name, encode, decode) => {
    it.each(samples)('round-trips %j like TextEncoder', (s) => {
      const encoded = encode(s);
      expect(Array.from(encoded)).toEqual(
        Array.from(new TextEncoder().encode(s))
      );
      expect(decode(encoded)).toBe(s.replace('\ud800', '\ufffd'));
    });

    it('replaces invalid sequences like TextDecoder', () => {
      const decoder = new TextDecoder('utf-8', { ignoreBOM: true });
      for (const bad of [
        [0x61, 0xc3, 0x28, 0xed, 0xa0, 0x80, 0xff, 0x62],
        [0xe2, 0x82],
        [0xf0, 0x9f, 0x98],
        [0xef, 0xbb, 0xbf, 0x61],
      ]) {
        const bytes = new Uint8Array(bad);
        expect(decode(bytes)).toBe(decoder.decode(bytes));
      }
    });
  });
});

describe('toArrayBuffer', () => {
  it('copies only the viewed bytes', () => {
    const whole = new Uint8Array([1, 2, 3, 4, 5]);
    const view = whole.subarray(1, 3);
    expect(Array.from(new Uint8Array(toArrayBuffer(view)))).toEqual([2, 3]);
    // A view of a whole buffer is passed as is.
    expect(toArrayBuffer(whole)).toBe(whole.buffer);
    expect(Array.from(new Uint8Array(toArrayBuffer('hé')))).toEqual([
      0x68, 0xc3, 0xa9,
    ]);
  });
});

describe('hex', () => {
  it('round-trips', () => {
    const bytes = new Uint8Array([0, 1, 0xab, 0xff]);
    expect(toHex(bytes)).toBe('0001abff');
    expect(Array.from(fromHex('0001ABff'))).toEqual(Array.from(bytes));
    expect(() => fromHex('abc')).toThrow(TypeError);
  });
});
