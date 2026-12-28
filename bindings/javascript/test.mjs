import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { generateDisplayableCode, generateKeyFingerprint, generatePairwiseFingerprint, serializeKey } from './src/index.js';

test('verification helpers match the pinned official JavaScript', async () => {
  const requests = [];
  const data = Array.from({ length: 64 }, (_, i) => (i * 71 + 203) & 255);
  for (const group of [1, 2, 3, 4, 5, 6, 7, 8]) {
    for (const length of [0, group, 4 * group]) requests.push({ op: 'display', bytes: data, group, length });
  }
  requests.push(
    { op: 'display', bytes: [1], group: 2, length: 2 },
    { op: 'display', bytes: data, group: 9, length: 9 },
    { op: 'display', bytes: data, group: 0, length: 0 },
    { op: 'display', bytes: data, group: -1, length: 0 },
    { op: 'display', bytes: data, group: 0.5, length: 1 },
    ...['0', '42', '18446744073709551615', '-1', '18446744073709551616', '', 'invalid'].map(user => ({ op: 'key', version: 0, bytes: data.slice(0, 17), user })),
    { op: 'key', version: 1, bytes: [1], user: '2' },
    { op: 'key', version: 0, bytes: [], user: '2' },
    ...[[], [0], [0, 1, 255, 127, 128], data].map(bytes => ({ op: 'serialize', bytes })),
    { op: 'pair', version: 0, bytes: [1, 2, 3], user: '42', peer: [4, 5, 6], peerUser: '123' },
    { op: 'pair', version: 0, bytes: [4, 5, 6], user: '123', peer: [1, 2, 3], peerUser: '42' },
  );
  const reference = new URL('../../tests/interop/harness/verification/reference.mjs', import.meta.url);
  const process = spawnSync(globalThis.process.execPath, [fileURLToPath(reference)], {
    input: requests.map(request => JSON.stringify(request)).join('\n') + '\n', encoding: 'utf8',
  });
  assert.equal(process.status, 0, process.stderr);
  const expected = process.stdout.trim().split('\n').map(line => JSON.parse(line));
  assert.equal(expected.length, requests.length);
  for (let index = 0; index < requests.length; index++) {
    const request = requests[index];
    const bytes = Uint8Array.from(request.bytes);
    let actual;
    try {
      switch (request.op) {
        case 'display': actual = generateDisplayableCode(bytes, request.length, request.group); break;
        case 'key': actual = [...await generateKeyFingerprint(request.version, bytes, request.user)]; break;
        case 'pair': actual = [...await generatePairwiseFingerprint(request.version, bytes, request.user, Uint8Array.from(request.peer), request.peerUser)]; break;
        case 'serialize': actual = serializeKey(bytes); break;
      }
      actual = { ok: true, result: actual };
    } catch (error) {
      actual = { ok: false, error: error.message };
    }
    assert.deepEqual(actual, expected[index], JSON.stringify(request));
  }
});
