import assert from 'node:assert/strict';
import {mkdir} from 'node:fs/promises';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import test from 'node:test';
import {Bridge} from './bridge.mjs';

const workspace = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../..');
const logs = path.join(workspace, 'target', 'buffer-reuse-tests', String(process.pid));

for (const name of ['interop_bridge', 'session_bridge']) {
  test(`${name}: queued responses retain ownership across buffer reuse and rejection`, async () => {
    await mkdir(logs, {recursive: true});
    const bridge = new Bridge(path.join(workspace, 'target/release/examples', `${name}.exe`),
      path.join(logs, `${name}.log`), workspace);
    try {
      if (name === 'session_bridge') await bridge.call({op: 'local_pair'});
      const frames = [[1, 2, 3], Array(16384).fill(37), Array(32768).fill(91)];
      const encrypted = await Promise.all(frames.map(bytes => bridge.call({op: 'encrypt', codec: 'vp9', bytes})));
      for (const [index, result] of encrypted.entries()) assert.deepEqual(result.normalized, frames[index]);
      const saved = structuredClone(encrypted);
      const decrypt = bytes => bridge.call({op: 'decrypt', codec: 'vp9', user: 11, video: true, bytes});
      const damaged = encrypted[1].bytes.slice();
      damaged[0] ^= 1;
      assert.equal((await decrypt(damaged)).rejected, 'Authentication');
      const plain = await Promise.all(encrypted.map(result => decrypt(result.bytes)));
      for (const [index, result] of plain.entries()) assert.deepEqual(result.bytes, frames[index]);
      assert.equal((await decrypt(encrypted[1].bytes)).rejected, 'Replay');
      await bridge.call({op: 'encrypt', codec: 'vp9', bytes: Array(65536).fill(19)});
      assert.deepEqual(encrypted, saved);
      for (const [index, result] of plain.entries()) assert.deepEqual(result.bytes, frames[index]);
    } finally { await bridge.close(); }
  });
}
