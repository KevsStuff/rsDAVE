import assert from 'node:assert/strict';

const same = (left, right) => assert.deepEqual(left, right);
const hex = bytes => Buffer.from(bytes).toString('hex');

// Drives real mixed groups; native MLS++ signs fresh external proposals.
export class MlsScenario {
  constructor(state) {
    this.state = state;
    this.events = [];
    this.activeEpoch = 0;
    this.senderUser = state.sender === 'rust' ? 11 : 22;
    this.thirdAccepted = 0;
    this.removedRejected = 0;
    this.removedRejectionsByReason = {};
    this.preparedFrames = {add: 0, remove: 0};
  }
  rust(op, extra = {}, slot = 'rust') { return this.state.rust.call({op, slot, ...extra}); }
  native(op, extra = {}) { return this.state.native.call({op, slot: 'cpp', ...extra}); }
  async compare(epoch, users) {
    const rust = await this.rust('auth');
    same(rust.bytes, (await this.native('auth')).bytes);
    same(rust.roster, users);
    const domains = {};
    for (const user of users) {
      const domain = (await this.rust('hashes', {user})).domain;
      same(domain, (await this.native('hashes', {user})).domain);
      if (users.includes(33)) same(domain, (await this.rust('hashes', {user}, 'third')).domain);
      domains[user] = hex(domain);
    }
    if (users.includes(33)) same(rust.bytes, (await this.rust('auth', {}, 'third')).bytes);
    this.events.push({event: 'group-agreement', epoch, roster: users, authenticator: hex(rust.bytes), exporterSha256: domains});
  }
  async prepare(epoch, users) {
    const options = {transition: epoch, sender_user: this.senderUser, known: users, grace: 10};
    await this.rust('media_prepare', options);
    await this.native('media_prepare', options);
    if (users.includes(33)) await this.rust('media_prepare', {...options, sender_user: 33}, 'third');
    if (this.activeEpoch) {
      await assert.rejects(this.rust('media_execute', {transition: epoch + 100}));
      await assert.rejects(this.native('media_execute', {transition: epoch + 100}));
      const rust = await this.rust('encrypt', this.state.lastInput);
      const native = await this.native('encrypt', this.state.lastInput);
      same(rust.bytes, native.bytes);
      this.delayed = {bytes: rust.bytes, plain: rust.normalized, epoch: this.activeEpoch};
    }
    this.events.push({event: 'prepared', epoch, senderStillAtEpoch: this.activeEpoch});
  }
  async execute(epoch, users) {
    await this.rust('media_execute', {transition: epoch});
    await this.native('media_execute', {transition: epoch});
    if (users.includes(33)) await this.rust('media_execute', {transition: epoch}, 'third');
    this.activeEpoch = epoch;
    this.events.push({event: 'activated', epoch});
    if (this.delayed) {
      const options = {bytes: this.delayed.bytes, user: this.senderUser, video: true};
      const bad = [...options.bytes]; bad[0] ^= 0x40;
      const rejected = (await this.rust('decrypt', {...options, bytes: bad})).rejected;
      assert(['Authentication', 'Replay'].includes(rejected));
      await assert.rejects(this.native('decrypt', {...options, bytes: bad}), {message: 'reference decrypt failed'});
      same((await this.rust('decrypt', options)).bytes, this.delayed.plain);
      same((await this.native('decrypt', options)).bytes, this.delayed.plain);
      assert(['Authentication', 'Replay'].includes((await this.rust('decrypt', options)).rejected));
      await assert.rejects(this.native('decrypt', options), {message: 'reference decrypt failed'});
      this.events.push({event: 'delayed-frame-accepted-after-activation', fromEpoch: this.delayed.epoch, activeEpoch: epoch,
        tamperRejectedBeforeAcceptance: true, replayRejectedAfterAcceptance: true});
      delete this.delayed;
    }
  }
  async init() {
    const group = 1234567890;
    const external = (await this.native('authority', {group})).bytes;
    this.external = external;
    await this.rust('init', {group, user: 11, bytes: external});
    await this.native('init', {user: 22});
    const rustPackage = (await this.rust('kp')).bytes;
    const nativePackage = (await this.native('kp')).bytes;
    const creator = this.state.sender;
    const proposal = (await this.native('add', {epoch: 0, bytes: creator === 'rust' ? nativePackage : rustPackage})).bytes;
    const options = {bytes: proposal, known: [11, 22]};
    if (creator === 'rust') {
      const bundle = await this.rust('proposals', options);
      await this.rust('commit', {bytes: bundle.commit, known: options.known});
      await this.native('welcome', {bytes: bundle.welcome, known: options.known});
    } else {
      const bundle = await this.native('proposals', options);
      await this.native('commit', {bytes: bundle.commit});
      await this.rust('welcome', {bytes: bundle.welcome, known: options.known});
    }
    await this.compare(1, [11, 22]);
    await this.prepare(1, [11, 22]);
    await this.execute(1, [11, 22]);
    this.stage = 'initial';
  }
  async apply(proposal, users, winner, damage = false) {
    const options = {bytes: proposal, known: users};
    const rust = await this.rust('proposals', options);
    const native = await this.native('proposals', options);
    const bundle = winner === 'rust' ? rust : native;
    if (damage) {
      const bad = [...bundle.commit]; bad[Math.floor(bad.length / 2)] ^= 0x40;
      const previous = (await this.rust('auth')).bytes;
      await assert.rejects(this.rust('commit', {bytes: bad, known: users}));
      await assert.rejects(this.native('commit', {bytes: bad}));
      same(previous, (await this.rust('auth')).bytes);
      same(previous, (await this.native('auth')).bytes);
      this.events.push({event: 'damaged-commit-rejected-with-state-retained'});
    }
    await this.rust('commit', {bytes: bundle.commit, known: users});
    const result = await this.native('commit', {bytes: bundle.commit});
    const changed = result.changes.map(([user, key]) => [Number(user), key.length !== 0]);
    same(changed, users.includes(33) ? [[33, true]] : [[33, false]]);
    this.events.push({event: 'commit-applied', winner, competingCandidateDiscarded: true, changes: changed});
    return bundle;
  }
  async control(action) {
    if (action === 'add-prepare' && this.stage === 'initial') {
      await this.rust('init', {group: 1234567890, user: 33, bytes: this.external}, 'third');
      const kp = (await this.rust('kp', {}, 'third')).bytes;
      const proposal = (await this.native('add', {epoch: 1, bytes: kp})).bytes;
      const bundle = await this.apply(proposal, [11, 22, 33], this.state.sender === 'rust' ? 'cpp' : 'rust', true);
      await this.rust('welcome', {bytes: bundle.welcome, known: [11, 22, 33]}, 'third');
      await this.compare(2, [11, 22, 33]);
      await this.native('observer', {user: this.senderUser});
      await this.prepare(2, [11, 22, 33]);
      this.stage = 'add-prepared';
    } else if (action === 'add-execute' && this.stage === 'add-prepared') {
      assert(this.preparedFrames.add >= 3, 'old-epoch playback must continue while Add is staged');
      await this.execute(2, [11, 22, 33]); this.stage = 'added';
    } else if (action === 'remove-prepare' && this.stage === 'added') {
      assert(this.thirdAccepted >= 6, 'new member must authenticate actual browser frames');
      const proposal = (await this.native('remove', {epoch: 2, leaf: 2})).bytes;
      await this.apply(proposal, [11, 22], this.state.sender);
      await this.compare(3, [11, 22]);
      assert.notDeepEqual((await this.rust('hashes', {user: this.senderUser})).domain,
        (await this.rust('hashes', {user: this.senderUser}, 'third')).domain);
      await this.prepare(3, [11, 22]); this.stage = 'remove-prepared';
    } else if (action === 'remove-execute' && this.stage === 'remove-prepared') {
      assert(this.preparedFrames.remove >= 3, 'old-epoch playback must continue while Remove is staged');
      await this.execute(3, [11, 22]); this.stage = 'removed';
    } else throw new Error(`Invalid membership action ${action} at ${this.stage}`);
    return {stage: this.stage, epoch: this.activeEpoch};
  }
  async observe(input, plain, epoch) {
    if (this.stage === 'add-prepared' && epoch === 1) this.preparedFrames.add++;
    if (this.stage === 'remove-prepared' && epoch === 2) this.preparedFrames.remove++;
    if (epoch >= 2) {
      const third = await this.rust('decrypt', {bytes: input, user: this.senderUser, video: true}, 'third');
      if (epoch === 2) {
        same(third.bytes, plain);
        same((await this.native('observer_decrypt', {bytes: input, video: true})).bytes, plain);
        this.thirdAccepted++;
      } else {
        assert(['Authentication', 'Replay'].includes(third.rejected), `unexpected stale-key result: ${third.rejected}`);
        await assert.rejects(this.native('observer_decrypt', {bytes: input, video: true}), {message: 'reference decrypt failed'});
        this.removedRejectionsByReason[third.rejected] = (this.removedRejectionsByReason[third.rejected] ?? 0) + 1;
        this.removedRejected++;
      }
    }
  }
  finish() {
    assert.equal(this.stage, 'removed');
    assert(this.thirdAccepted >= 6);
    assert(this.removedRejected >= 6);
    assert(this.removedRejectionsByReason.Authentication > 0, 'exercise stale keys beyond their replay high-water mark');
    return {events: this.events, thirdAccepted: this.thirdAccepted, removedRejected: this.removedRejected,
      removedRejectionsByReason: this.removedRejectionsByReason, preparedFrames: this.preparedFrames};
  }
}
