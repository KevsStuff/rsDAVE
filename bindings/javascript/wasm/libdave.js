import createNative from './libdave.mjs';

function enumeration(names) {
  const values = names.map((name, value) => Object.freeze({value}));
  return Object.freeze({...Object.fromEntries(names.map((name, i) => [name, values[i]])), values: Object.freeze(values)});
}

function bytes(value) {
  if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  if (value instanceof ArrayBuffer || Array.isArray(value)) return new Uint8Array(value);
  throw new TypeError('expected an ArrayBuffer, ArrayBufferView or Array of bytes');
}

export async function DaveModuleFactory(options) {
  const m = await createNative(options);
  const MediaType = enumeration(['Audio', 'Video']);
  const Codec = enumeration(['Unknown', 'Opus', 'VP8', 'VP9', 'H264', 'H265', 'AV1']);
  const LoggingSeverity = enumeration(['LS_VERBOSE', 'LS_INFO', 'LS_WARNING', 'LS_ERROR', 'LS_NONE']);
  let severity = LoggingSeverity.LS_INFO;
  // Each invocation owns a suffix of the pin stack. Nested conversions can
  // dispose aliases, so release each reference only when its own call returns.
  const pins = [];
  let depth = 0, events;
  function call(fn) {
    const start = pins.length;
    ++depth;
    let value, failed = false, failure;
    try { value = fn(); }
    catch (error) { failed = true; failure = error; }
    // Drain all references and notifications. Preserve the original operation
    // error, or the first cleanup/callback failure if the operation succeeded.
    while (pins.length > start) {
      try { dropRef(pins.pop()); }
      catch (error) { if (!failed) { failed = true; failure = error; } }
    }
    if (--depth === 0 && events) {
      const batch = events;
      events = undefined;
      for (const deliver of batch) {
        try { deliver(); }
        catch (error) { if (!failed) { failed = true; failure = error; } }
      }
    }
    if (failed) throw failure;
    return value;
  }
  function notify(fn) {
    if (depth) (events ??= []).push(fn);
    else fn();
  }
  const logger = m.addFunction((level, file, line, message) => {
    if (level < severity.value || level >= 4) return;
    const text = '(' + m.UTF8ToString(file).split(/[\\/]/).pop() + ':' + line + ') ' + m.UTF8ToString(message);
    notify(() => console[level === 3 ? 'error' : level === 2 ? 'warn' : 'log'](text));
  }, 'viiii');
  function setLogSeverity(value) {
    if (!LoggingSeverity.values.includes(value)) throw new TypeError('invalid log severity');
    severity = value;
    m._rsdaveSetLogSinkCallbackAtSeverity(value.value === 4 ? 0 : logger, value.value);
  }
  setLogSeverity(severity);

  function temporary(size, fn) {
    const p = m._malloc(size || 1);
    if (!p) throw new RangeError('WASM allocation failed');
    try { return fn(p); } finally { m._free(p); }
  }
  let outputSlot = 0, outputSlotInUse = false;
  function withOutputSlot(fn) {
    // Argument conversion can reenter a native call before it reads its result.
    if (outputSlotInUse) return temporary(8, fn);
    outputSlotInUse = true;
    try {
      if (!outputSlot) outputSlot = m._malloc(8);
      if (!outputSlot) throw new RangeError('WASM allocation failed');
      return fn(outputSlot);
    } finally { outputSlotInUse = false; }
  }
  function string(text, fn) {
    if (typeof text !== 'string') throw new TypeError('expected a string');
    const size = m.lengthBytesUTF8(text) + 1;
    return temporary(size, p => { m.stringToUTF8(text, p, size); return fn(p, size - 1); });
  }
  function input(value, fn, secret = false) {
    const source = bytes(value);
    // Allocation can grow memory and detach the source view.
    const data = source.buffer === m.HEAPU8.buffer ? source.slice() : source;
    try {
      return temporary(data.length, p => {
        m.HEAPU8.set(data, p);
        try { return fn(p, data.length); }
        finally { if (secret) m.HEAPU8.fill(0, p, p + data.length); }
      });
    } finally {
      if (secret && data !== source) data.fill(0);
    }
  }
  function readOutput(invoke, convert) {
    return withOutputSlot(out => {
      m.HEAPU32.fill(0, out / 4, out / 4 + 2);
      invoke(out, out + 4);
      const p = m.HEAPU32[out / 4], n = m.HEAPU32[out / 4 + 1];
      try { return convert(p, n); } finally { m._daveFree(p); }
    });
  }
  function takeBytes(fn) { return readOutput(fn, (p, n) => m.HEAPU8.slice(p, p + n).buffer); }
  function roster(result, kind) {
    const ids = readOutput((p, n) => m['_dave' + kind + 'ResultGetRosterMemberIds'](result, p, n),
      (p, n) => Array.from(new BigUint64Array(m.HEAPU8.buffer, p, n)));
    return Object.fromEntries(ids.map(id => [id.toString(), takeBytes((p, n) =>
      m['_dave' + kind + 'ResultGetRosterMemberSignature'](result, id, p, n))]));
  }
  const token = Symbol();
  const owners = new WeakMap(), pending = new Set();
  let delay;
  function state(instance, type) {
    const owner = owners.get(instance);
    if (!owner || (type && owner.type !== type)) throw new TypeError('invalid or deleted DAVE object');
    return owner;
  }
  function handle(instance, type) {
    const owner = state(instance, type);
    // Argument conversion can invoke arbitrary JavaScript. Keep every native
    // object used by this invocation alive through the actual WASM return.
    if (depth) { pins.push(owner); ++owner.refs; }
    return owner.pointer;
  }
  function dropRef(owner) { if (--owner.refs === 0) owner.destroy(owner.pointer); }
  function release(instance) {
    const owner = state(instance);
    owners.delete(instance);
    dropRef(owner);
  }
  function flushPendingDeletes() {
    for (const obj of pending) {
      pending.delete(obj);
      release(obj);
    }
  }
  class Owned {
    constructor(secret, type, pointer, destroy) {
      if (secret !== token) throw new TypeError('invalid DAVE constructor');
      if (!pointer) throw new Error('DAVE object creation failed');
      owners.set(this, {type, pointer, destroy, refs: 1});
    }
    clone() {
      const owner = state(this);
      const copy = Object.create(Object.getPrototypeOf(this));
      owners.set(copy, owner);
      ++owner.refs;
      return copy;
    }
    isAliasOf(other) { return owners.has(this) && owners.get(this) === owners.get(other); }
    isDeleted() { return !owners.has(this); }
    delete() {
      if (pending.has(this)) throw new Error('DAVE object is scheduled for deletion');
      release(this);
    }
    deleteLater() {
      state(this);
      if (pending.has(this)) throw new Error('DAVE object is scheduled for deletion');
      pending.add(this);
      if (pending.size === 1 && delay) {
        try { delay(flushPendingDeletes); }
        catch (error) {
          pending.delete(this);
          throw error;
        }
      }
      return this;
    }
    [Symbol.dispose]() { this.delete(); }
  }
  class SignaturePrivateKey extends Owned {
    constructor(secret, p) { super(secret, SignaturePrivateKey, p, m._rsdaveTransientKeyDestroy); }
  }
  class TransientKeys extends Owned {
    constructor() {
      const keys = new Map();
      super(token, TransientKeys, keys, map => { for (const key of map.values()) key.delete(); map.clear(); });
    }
    GetTransientPrivateKey(version) {
      const keys = handle(this, TransientKeys);
      if (!keys.has(version)) keys.set(version, new SignaturePrivateKey(token, m._rsdaveTransientKeyCreate()));
      return keys.get(version).clone();
    }
    Clear() { for (const key of handle(this, TransientKeys).values()) key.delete(); handle(this, TransientKeys).clear(); }
  }

  class Session extends Owned {
    constructor(context, authSessionId, onFailure) {
      if (typeof authSessionId !== 'string' || authSessionId.includes('\0')) throw new TypeError('invalid auth session ID');
      const cb = m.addFunction((source, reason) => {
        const s = m.UTF8ToString(source), r = m.UTF8ToString(reason);
        notify(() => onFailure(s, r));
      }, 'viii');
      let p;
      try {
        p = call(() => string(authSessionId, auth => m._daveSessionCreate(0, auth, cb, 0)));
        super(token, Session, p, handle => { m._daveSessionDestroy(handle); m.removeFunction(cb); });
      } catch (error) { m.removeFunction(cb); throw error; }
    }
    Init(version, groupId, userId, key) {
      call(() => string(userId, (id, size) => key == null
        ? m._rsdaveSessionInitCpp(handle(this, Session), version, BigInt(groupId), id, size, 0, 0, 0)
        : m._rsdaveSessionInitWithTransientKey(handle(this, Session), version, BigInt(groupId), id, size, handle(key, SignaturePrivateKey))));
    }
    Reset() { call(() => m._daveSessionReset(handle(this, Session))); }
    SetProtocolVersion(v) { call(() => m._daveSessionSetProtocolVersion(handle(this, Session), v)); }
    GetProtocolVersion() { return m._daveSessionGetProtocolVersion(handle(this, Session)); }
    GetLastEpochAuthenticator() { return call(() => takeBytes((p, n) => m._daveSessionGetLastEpochAuthenticator(handle(this, Session), p, n))); }
    SetExternalSender(value) {
      if (value !== null) call(() => input(value, (p, n) => m._daveSessionSetExternalSender(handle(this, Session), p, n)));
    }
    AddRecognizedUser(id) { if (typeof id !== 'string') throw new TypeError('expected a user ID string'); if (id.includes('\0')) return; string(id, p => m._daveSessionAddRecognizedUser(handle(this, Session), p)); }
    RemoveRecognizedUser(id) { if (typeof id !== 'string') throw new TypeError('expected a user ID string'); if (id.includes('\0')) return; string(id, p => m._daveSessionRemoveRecognizedUser(handle(this, Session), p)); }
    GetMarshalledKeyPackage() { return call(() => takeBytes((p, n) => m._daveSessionGetMarshalledKeyPackage(handle(this, Session), p, n))); }
    ProcessProposals(value) {
      const b = call(() => input(value, (p, n) => takeBytes((out, len) => m._daveSessionProcessProposals(handle(this, Session), p, n, out, len))));
      return b.byteLength ? b : null;
    }
    ProcessCommit(value) {
      return call(() => input(value, (p, n) => {
        const result = m._daveSessionProcessCommit(handle(this, Session), p, n);
        try {
          const failed = !!m._daveCommitResultIsFailed(result), ignored = !!m._daveCommitResultIsIgnored(result);
          return {failed, ignored, rosterUpdate: failed || ignored ? null : roster(result, 'Commit')};
        } finally { m._daveCommitResultDestroy(result); }
      }));
    }
    ProcessWelcome(value) {
      return call(() => input(value, (p, n) => {
        const result = m._daveSessionProcessWelcome(handle(this, Session), p, n);
        try { return result ? roster(result, 'Welcome') : null; }
        finally { m._daveWelcomeResultDestroy(result); }
      }));
    }
    GetKeyRatchet(id) {
      return call(() => string(id, name => {
        const key = m._daveSessionGetKeyRatchet(handle(this, Session), name);
        if (!key) return null;
        try {
          const p = m._rsdaveKeyRatchetSecret(key);
          return {cipherSuite: 2, baseSecret: m.HEAPU8.slice(p, p + 16).buffer};
        } finally { m._daveKeyRatchetDestroy(key); }
      }));
    }
  }
  function withRatchet(value, clear, install) {
    if (value === null) return clear();
    const secret = bytes(value.baseSecret);
    const suite = value.cipherSuite;
    if (!Number.isInteger(suite) || suite < 1 || suite > 7 || !secret.length) throw new TypeError('expected a supported MLS suite (1-7) and a nonempty base secret');
    if (!input(secret, (p, n) => install(p, n, suite), true)) {
      throw new Error('DAVE key ratchet installation rejected');
    }
  }
  function transform(p, len, capacity, minimum, fn) {
    if (!Number.isSafeInteger(p) || !Number.isSafeInteger(len) || !Number.isSafeInteger(capacity) ||
        p < 0 || len < 0 || capacity < len ||
        capacity < minimum || p + capacity > m.HEAPU8.length || (!p && capacity)) return 0;
    return call(() => withOutputSlot(out => fn(out) === 0 ? m.HEAPU32[out / 4] : 0));
  }
  class Encryptor extends Owned {
    constructor() {
      const callbacks = {current: 0};
      super(token, Encryptor, m._daveEncryptorCreate(), h => {
        m._daveEncryptorDestroy(h);
        if (callbacks.current) m.removeFunction(callbacks.current);
      });
      state(this, Encryptor).callbacks = callbacks;
    }
    SetKeyRatchet(r) {
      call(() => {
        const h = handle(this, Encryptor);
        return withRatchet(r, () => m._daveEncryptorSetKeyRatchet(h, 0), (p,n,suite) => m._rsdaveEncryptorSetBaseSecret(h,p,n,suite));
      });
    }
    SetPassthroughMode(enabled) { call(() => m._daveEncryptorSetPassthroughMode(handle(this, Encryptor), enabled)); }
    AssignSsrcToCodec(ssrc, codec) { call(() => m._daveEncryptorAssignSsrcToCodec(handle(this, Encryptor), ssrc, codec.value)); }
    GetProtocolVersion() { return m._daveEncryptorGetProtocolVersion(handle(this, Encryptor)); }
    GetMaxCiphertextByteSize(media, len) {
      const owner = state(this, Encryptor);
      // The estimate depends only on input size and media type. Cache one
      // primitive request per owner, including across cloned handles.
      if (Number.isSafeInteger(len) && MediaType.values.includes(media)) {
        if (owner.lastMedia === media && owner.lastLength === len) return owner.lastSize;
        const size = m._daveEncryptorGetMaxCiphertextByteSize(owner.pointer, media.value, len);
        owner.lastMedia = media;
        owner.lastLength = len;
        owner.lastSize = size;
        return size;
      }
      return call(() => m._daveEncryptorGetMaxCiphertextByteSize(handle(this, Encryptor), media.value, len));
    }
    Encrypt(media, ssrc, p, n, cap) {
      return transform(p, n, cap, this.GetMaxCiphertextByteSize(media, n),
        out => m._daveEncryptorEncrypt(handle(this, Encryptor), media.value, ssrc, p, n, p, cap, out));
    }
    SetProtocolVersionChangedCallback(fn) {
      const h = handle(this, Encryptor), callbacks = state(this, Encryptor).callbacks;
      const next = fn ? m.addFunction(() => notify(fn), 'vi') : 0;
      m._daveEncryptorSetProtocolVersionChangedCallback(h, next, 0);
      if (callbacks.current) m.removeFunction(callbacks.current);
      callbacks.current = next;
    }
  }
  class Decryptor extends Owned {
    constructor() { super(token, Decryptor, m._daveDecryptorCreate(), m._daveDecryptorDestroy); }
    TransitionToKeyRatchet(r) {
      call(() => {
        const h = handle(this, Decryptor);
        return withRatchet(r, () => m._daveDecryptorTransitionToKeyRatchet(h, 0), (p,n,suite) => m._rsdaveDecryptorSetBaseSecret(h,p,n,suite));
      });
    }
    TransitionToPassthroughMode(enabled) { call(() => m._daveDecryptorTransitionToPassthroughMode(handle(this, Decryptor), enabled)); }
    GetMaxPlaintextByteSize(media, len) { return call(() => m._daveDecryptorGetMaxPlaintextByteSize(handle(this, Decryptor), media.value, len)); }
    Decrypt(media, p, n, cap) {
      return transform(p, n, cap, n, out => m._daveDecryptorDecrypt(handle(this, Decryptor), media.value, p, n, p, cap, out));
    }
  }
  return Object.assign(m, {Session, Encryptor, Decryptor, TransientKeys, SignaturePrivateKey, MediaType, Codec, LoggingSeverity,
    flushPendingDeletes, setDelayFunction: fn => {
      const previous = delay;
      delay = fn;
      try { if (fn && pending.size) fn(flushPendingDeletes); }
      catch (error) { delay = previous; throw error; }
    },
    kDisabledVersion: 0, kInitTransitionId: 0, MaxSupportedProtocolVersion: m._daveMaxSupportedProtocolVersion,
    GetLogSeverity: () => severity, SetLogSeverity: setLogSeverity});
}

export default DaveModuleFactory;
