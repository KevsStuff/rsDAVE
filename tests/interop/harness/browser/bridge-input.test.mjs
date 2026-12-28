import assert from 'node:assert/strict';
import {mkdir} from 'node:fs/promises';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import test from 'node:test';
import {Bridge} from './bridge.mjs';

const workspace = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../..');
const logs = path.join(workspace, 'target', 'bridge-input-tests', String(process.pid));

for (const name of ['interop_bridge', 'session_bridge']) {
  test(`${name}: reused input rejects invalid bytes and recovers without stale data`, async () => {
    await mkdir(logs, {recursive: true});
    const bridge = new Bridge(path.join(workspace, 'target/release/examples', `${name}.exe`),
      path.join(logs, `${name}.log`), workspace);
    try {
      if (name === 'session_bridge') await bridge.call({op: 'local_pair'});
      // A local serialization failure sends no line and must reserve no response.
      await assert.rejects(bridge.call({op: 'encrypt', bytes: [1n]}), TypeError);
      assert.equal(bridge.waiters.length, 0);
      await assert.rejects(bridge.call(undefined), TypeError);
      assert.equal(bridge.waiters.length, 0);
      const saved = [];
      for (const bytes of [[1, 2, 3], Array(16384).fill(37), [91], []]) {
        for (const invalid of [[9, -1], [9, 256], [9, 1.5], [9, null], [9, '2'], {}, null]) {
          await assert.rejects(bridge.call({op: 'encrypt', codec: 'vp9', bytes: invalid}), /invalid (type|value)/);
        }
        const encrypted = await bridge.call({op: 'encrypt', codec: 'vp9', bytes});
        assert.deepEqual(encrypted.normalized, bytes);
        const plain = await bridge.call({op: 'decrypt', codec: 'vp9', user: 11, video: true, bytes: encrypted.bytes});
        assert.deepEqual(plain.bytes, bytes);
        saved.push({bytes, encrypted, plain});
      }
      for (const {bytes, encrypted, plain} of saved) {
        assert.deepEqual(encrypted.normalized, bytes);
        assert.deepEqual(plain.bytes, bytes);
      }
    } finally { await bridge.close(); }
  });
}
