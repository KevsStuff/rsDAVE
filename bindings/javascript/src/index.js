// Verification behavior follows the pinned official libdave JavaScript helpers.
import { scryptAsync } from '@noble/hashes/scrypt.js';
import base64 from 'base64-js';

export function generateDisplayableCode(data, desiredLength, groupSize) {
  if (data.byteLength < desiredLength) throw new Error('data.byteLength must be greater than or equal to desiredLength');
  if (desiredLength % groupSize !== 0) throw new Error('desiredLength must be a multiple of groupSize');
  if (groupSize > 8) throw new Error('groupSize must be less than or equal to 8');

  // Preserve libdave's conversion error for invalid group sizes.
  const modulus = Number(BigInt(10 ** groupSize));
  let result = '';
  for (let i = 0; i < desiredLength; i += groupSize) {
    let value = 0;
    for (let j = 0; j < groupSize; j++) {
      const byte = data[i + j];
      if (byte === undefined) throw new Error('Out of bounds access from data array');
      // Each intermediate is below 256 * 10^8 and exactly representable.
      value = (value * 256 + byte) % modulus;
    }
    result += value.toString().padStart(groupSize, '0');
  }
  return result;
}

export async function generateKeyFingerprint(version, key, userId) {
  if (version !== 0) throw new Error('unsupported fingerprint format version');
  if (key.byteLength === 0) throw new Error('zero-length key');
  if (userId.length === 0) throw new Error('zero-length user ID');
  const id = BigInt(userId);
  if (id < 0n || id >= 2n ** 64n) throw new Error('user ID out of range');
  const result = new Uint8Array(10 + key.byteLength);
  result.set(key, 2);
  const view = new DataView(result.buffer);
  view.setUint16(0, version);
  view.setBigUint64(2 + key.byteLength, id);
  return result;
}

export async function generatePairwiseFingerprint(version, keyA, userIdA, keyB, userIdB) {
  const values = await Promise.all([
    generateKeyFingerprint(version, keyA, userIdA),
    generateKeyFingerprint(version, keyB, userIdB),
  ]);
  values.sort((a, b) => {
    for (let i = 0; i < a.length && i < b.length; i++) {
      if (a[i] !== b[i]) return a[i] - b[i];
    }
    return a.length - b.length;
  });
  const input = new Uint8Array(values[0].length + values[1].length);
  input.set(values[0]);
  input.set(values[1], values[0].length);
  const salt = Uint8Array.of(0x24, 0xca, 0xb1, 0x7a, 0x7a, 0xf8, 0xec, 0x2b, 0x82, 0xb4, 0x12, 0xb9, 0x2d, 0xab, 0x19, 0x2e);
  return scryptAsync(input, salt, { N: 16384, r: 8, p: 2, dkLen: 64 });
}

export function serializeKey(data) {
  return base64.fromByteArray(data);
}
