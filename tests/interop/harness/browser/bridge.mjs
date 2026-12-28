import {spawn} from 'node:child_process';
import {createInterface} from 'node:readline';
import {writeFile} from 'node:fs/promises';

export class Bridge {
  constructor(program, log, cwd, timeout = 15000) {
    this.waiters = [];
    this.process = spawn(program, [], {cwd, windowsHide: true});
    this.log = '';
    this.process.stderr.on('data', data => { this.log += data; });
    const fail = error => {
      this.failure = error;
      for (const pending of this.waiters.splice(0)) { clearTimeout(pending.timer); pending.reject(error); }
    };
    createInterface({input: this.process.stdout}).on('line', line => {
      const pending = this.waiters.shift();
      if (!pending) return fail(new Error('Unsolicited bridge response'));
      clearTimeout(pending.timer);
      try { const result = JSON.parse(line); result.ok ? pending.resolve(result.result) : pending.reject(new Error(result.error)); }
      catch (error) { pending.reject(error); }
    });
    this.process.stdin.on('error', fail);
    this.process.on('error', fail);
    this.process.on('exit', code => fail(new Error(`Bridge exited: ${code}`)));
    this.logPath = log;
    this.timeout = timeout;
  }
  call(request) {
    if (this.failure) return Promise.reject(this.failure);
    return new Promise((resolve, reject) => {
      // Serialization can throw or reenter the bridge through toJSON. Queue
      // only requests that actually reach stdin, in the order written.
      const line = JSON.stringify(request);
      if (line === undefined) throw new TypeError('Expected a JSON bridge request');
      const op = request?.op;
      this.process.stdin.write(line + '\n');
      const timer = setTimeout(() => { this.process.kill(); reject(new Error(`Bridge timeout: ${op}`)); }, this.timeout);
      this.waiters.push({resolve, reject, timer});
    });
  }
  async close() {
    if (this.process.pid && this.process.exitCode === null && this.process.signalCode === null) await new Promise(resolve => {
      this.process.once('exit', resolve); if (!this.process.killed) this.process.kill();
    });
    await writeFile(this.logPath, this.log);
  }
}
