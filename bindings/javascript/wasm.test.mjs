import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {DaveModuleFactory} from './wasm/libdave.js';

test('media reuses its output slot and preserves it across a nested call', async () => {
  const d = await DaveModuleFactory();
  d.SetLogSeverity(d.LoggingSeverity.LS_NONE);
  const tx = new d.Encryptor();
  tx.SetPassthroughMode(true);
  const audio = d.MediaType.Audio, cap = tx.GetMaxCiphertextByteSize(audio, 3);
  const outer = d._malloc(cap), inner = d._malloc(cap);
  const malloc = d._malloc, free = d._free, encrypt = d._daveEncryptorEncrypt;
  let allocations = 0, frees = 0, reenter = false;
  d._malloc = size => { ++allocations; return malloc(size); };
  d._free = p => { ++frees; free(p); };
  d._daveEncryptorEncrypt = (...args) => {
    const result = encrypt(...args);
    if (reenter) {
      reenter = false;
      assert.equal(tx.Encrypt(audio, 0, inner, 1, cap), 1);
    }
    return result;
  };
  try {
    assert.equal(tx.Encrypt(audio, 0, outer, 3, cap), 3);
    assert.equal(tx.Encrypt(audio, 0, outer, 3, cap), 3);
    assert.deepEqual([allocations, frees], [1, 0]);
    reenter = true;
    assert.equal(tx.Encrypt(audio, 0, outer, 3, cap), 3);
    assert.deepEqual([allocations, frees], [2, 1]);
  } finally {
    d._malloc = malloc;
    d._free = free;
    d._daveEncryptorEncrypt = encrypt;
    free(outer);
    free(inner);
    tx.delete();
  }
});

test('disposing a handle during input conversion defers its native destructor', async () => {
  const d = await DaveModuleFactory();
  d.SetLogSeverity(d.LoggingSeverity.LS_NONE);
  const destroy = d._daveEncryptorDestroy;
  let destroyed = false;
  d._daveEncryptorDestroy = pointer => { destroyed = true; destroy(pointer); };
  const tx = new d.Encryptor();
  tx.SetKeyRatchet({cipherSuite: 2, get baseSecret() {
    tx.delete();
    assert.ok(tx.isDeleted());
    assert.equal(destroyed, false);
    return new Uint8Array(16);
  }});
  assert.equal(destroyed, true);
});

test('nested calls preserve queued notifications and release pins after a throw', async () => {
  const d = await DaveModuleFactory();
  d.SetLogSeverity(d.LoggingSeverity.LS_NONE);
  const tx = new d.Encryptor(), alias = tx.clone();
  const events = [];
  tx.SetProtocolVersionChangedCallback(() => {
    events.push('notify');
    if (events.length === 2) alias.SetPassthroughMode(false);
  });
  try {
    assert.throws(() => tx.SetKeyRatchet({get baseSecret() {
      alias.SetPassthroughMode(true);
      tx.delete();
      events.push('conversion');
      throw new Error('conversion failed');
    }}), /conversion failed/);
    assert.deepEqual(events, ['conversion', 'notify', 'notify']);
    assert.equal(alias.GetProtocolVersion(), 1);
  } finally {
    if (!tx.isDeleted()) tx.delete();
    alias.delete();
  }
});

test('ratchet installation wipes its WASM temporary and preserves caller storage', async () => {
  const d = await DaveModuleFactory();
  d.SetLogSeverity(d.LoggingSeverity.LS_NONE);
  const tx = new d.Encryptor(), p = d._malloc(16);
  const install = d._rsdaveEncryptorSetBaseSecret, free = d._free;
  let temporary, wiped = false;
  d._rsdaveEncryptorSetBaseSecret = (_, ptr) => {
    temporary = ptr;
    throw new Error('install failed');
  };
  d._free = ptr => {
    if (ptr === temporary) wiped = d.HEAPU8.subarray(ptr, ptr + 16).every(b => b === 0);
    free(ptr);
  };
  try {
    const secret = d.HEAPU8.subarray(p, p + 16).fill(7);
    assert.throws(() => tx.SetKeyRatchet({cipherSuite: 2, baseSecret: secret}), /install failed/);
    assert.ok(wiped);
    assert.deepEqual(d.HEAPU8.slice(p, p + 16), new Uint8Array(16).fill(7));
  } finally {
    d._rsdaveEncryptorSetBaseSecret = install;
    d._free = free;
    free(p);
    tx.delete();
  }
});

test('transient keys retain ownership and cannot cross WASM instances', async () => {
  const [first, second] = await Promise.all([DaveModuleFactory(), DaveModuleFactory()]);
  first.SetLogSeverity(first.LoggingSeverity.LS_NONE);
  second.SetLogSeverity(second.LoggingSeverity.LS_NONE);
  const keys = new first.TransientKeys(), key = keys.GetTransientPrivateKey(1);
  const alias = key.clone();
  const s = new second.Session('', '', () => assert.fail('unexpected MLS failure'));
  try {
    keys.Clear();
    assert.ok(key.isAliasOf(alias));
    assert.throws(() => s.Init(1, 123n, '11', alias), TypeError);
    assert.throws(() => s.Init(1, 123n, '11', s), TypeError);
    assert.throws(() => new first.SignaturePrivateKey(), TypeError);
    alias.deleteLater();
    assert.throws(() => alias.deleteLater());
    first.flushPendingDeletes();
    assert.ok(alias.isDeleted());
    assert.equal(first.ccall('daveMaxSupportedProtocolVersion','number',[],[]),1);
    s.Init(1,123n,'11',null);
    assert.ok(s.GetMarshalledKeyPackage().byteLength > 0);
  } finally {
    if (!alias.isDeleted()) first.flushPendingDeletes();
    key.delete();keys.delete();s.delete();
  }
});

test('all seven raw ratchet suites match libdave OpenSSL media', async () => {
  const vectors = JSON.parse(readFileSync(new URL('../../tests/vectors/wasm-raw-ratchets.json', import.meta.url)));
  const d = await DaveModuleFactory();
  d.SetLogSeverity(d.LoggingSeverity.LS_NONE);
  const audio = d.MediaType.Audio;
  for (let i = 0; i < vectors.length;) {
    const {suite, secretSize} = vectors[i];
    const tx = new d.Encryptor(), rx = new d.Decryptor();
    const capacity = tx.GetMaxCiphertextByteSize(audio, 20);
    const p = d._malloc(capacity);
    try {
      const ratchet = {cipherSuite: suite, baseSecret: Uint8Array.from({length: secretSize}, (_, n) => n * 13 + 7)};
      tx.AssignSsrcToCodec(7, d.Codec.Opus);
      tx.SetKeyRatchet(ratchet);
      rx.TransitionToKeyRatchet(ratchet);
      for (let j = 0; j < 2; ++j) {
        const vector = vectors[i++];
        assert.equal(vector.suite, suite);
        const plain = Uint8Array.from({length: 20}, (_, n) => n + vector.frame);
        const wire = Buffer.from(vector.wire, 'hex');
        d.HEAPU8.set(plain, p);
        assert.equal(tx.Encrypt(audio, 7, p, plain.length, capacity), wire.length);
        assert.deepEqual(Buffer.from(d.HEAPU8.slice(p, p + wire.length)), wire);
        d.HEAPU8.set(wire, p);
        assert.equal(rx.Decrypt(audio, p, wire.length, capacity), plain.length);
        assert.deepEqual(d.HEAPU8.slice(p, p + plain.length), plain);
      }
    } finally { d._free(p); tx.delete(); rx.delete(); }
  }
});

test('retired ratchet is reported immediately and fresh keys can recover', async () => {
  const d = await DaveModuleFactory();
  d.SetLogSeverity(d.LoggingSeverity.LS_NONE);
  const tx = new d.Encryptor(), audio = d.MediaType.Audio;
  const key = n => ({cipherSuite: 2, baseSecret: new Uint8Array(16).fill(n)});
  const p = d._malloc(128);
  try {
    for (const n of [1, 2]) {
      tx.SetKeyRatchet(key(n));
      d.HEAPU8.set([1, 2, 3], p);
      assert.equal(tx.Encrypt(audio, 1, p, 3, 128), 15);
    }
    assert.throws(() => tx.SetKeyRatchet(key(1)), /installation rejected/);
    assert.equal(tx.Encrypt(audio, 1, p, 3, 128), 0);
    tx.SetKeyRatchet(key(3));
    assert.equal(tx.Encrypt(audio, 1, p, 3, 128), 15);
  } finally { tx.delete(); d._free(p); }
});

test('scheduler exceptions allow manual deletion and another scheduling attempt', async () => {
  const d = await DaveModuleFactory();
  const tx = new d.Encryptor(), other = tx.clone();
  let attempts = 0;
  d.setDelayFunction(flush => {
    if (++attempts === 1) throw Error('scheduler failed');
    flush();
  });
  assert.throws(() => tx.deleteLater(), /scheduler failed/);
  tx.delete();
  other.deleteLater();
  assert.equal(attempts, 2);
  assert.ok(other.isDeleted());
});

test('all callbacks run and the operation error takes precedence', async () => {
  const d = await DaveModuleFactory();
  d.SetLogSeverity(d.LoggingSeverity.LS_NONE);
  const tx = new d.Encryptor();
  let count = 0;
  tx.SetProtocolVersionChangedCallback(() => { ++count; throw Error('notification'); });
  try {
    assert.throws(() => tx.SetKeyRatchet({get baseSecret() {
      tx.SetPassthroughMode(true);
      tx.SetPassthroughMode(false);
      throw Error('operation');
    }}), /operation/);
    assert.equal(count, 2);
    assert.throws(() => tx.SetPassthroughMode(true), /notification/);
    assert.equal(count, 3);
  } finally { tx.delete(); }
});

test('size estimate caching respects media, length, aliases and deletion', async () => {
  const d = await DaveModuleFactory();
  const tx = new d.Encryptor(), alias = tx.clone();
  const size = d._daveEncryptorGetMaxCiphertextByteSize;
  let calls = 0;
  d._daveEncryptorGetMaxCiphertextByteSize = (...args) => { ++calls; return size(...args); };
  try {
    const first = tx.GetMaxCiphertextByteSize(d.MediaType.Audio, 12);
    assert.equal(alias.GetMaxCiphertextByteSize(d.MediaType.Audio, 12), first);
    assert.equal(calls, 1);
    tx.delete();
    assert.throws(() => tx.GetMaxCiphertextByteSize(d.MediaType.Audio, 12), TypeError);
    alias.GetMaxCiphertextByteSize(d.MediaType.Video, 12);
    alias.GetMaxCiphertextByteSize(d.MediaType.Video, 13);
    assert.equal(calls, 3);
  } finally {
    d._daveEncryptorGetMaxCiphertextByteSize = size;
    if (!tx.isDeleted()) tx.delete();
    alias.delete();
  }
});
