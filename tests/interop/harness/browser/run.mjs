import {chromium} from 'playwright';
import {createServer} from 'node:http';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {mkdir, readFile, writeFile} from 'node:fs/promises';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {Relay} from './relay.mjs';
import {Bridge} from './bridge.mjs';
import {MlsScenario} from './mls.mjs';

const workspace = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../..');
const root = path.join(workspace, 'target/browser-interop', new Date().toISOString().replaceAll(':', '-'));
await mkdir(root, {recursive: true});
await mkdir(path.join(root, 'tmp'));
process.env.TEMP = process.env.TMP = path.join(root, 'tmp');
const report = {status: 'running', cases: []};
const save = () => writeFile(path.join(root, 'report.json'), JSON.stringify(report, null, 2));
const hash = bytes => createHash('sha256').update(Buffer.from(bytes)).digest('hex');
const keys = process.env.RSDAVE_BROWSER_KEYS ?? 'fixed';
if (!['fixed', 'mls'].includes(keys)) throw new Error('Unknown browser key mode');
const backends = process.env.RSDAVE_BROWSER_BACKENDS ?? 'both';
if (!['both', 'rust'].includes(backends)) throw new Error('Unknown browser backend selection');
const rustOnly = backends === 'rust';
if (rustOnly && keys !== 'fixed') throw new Error('Rust-only browser mode currently uses fixed test keys');
report.backends = rustOnly ? ['rsdave'] : ['rsdave', 'libdave'];
report.keys = keys;
report.referenceCommit = execFileSync('git', ['-C', path.join(workspace, 'dependencies/libdave'), 'rev-parse', 'HEAD'], {encoding: 'utf8', windowsHide: true}).trim();
if (report.referenceCommit !== 'b5463c443df74db75a713c775b09a847621e6d62') throw new Error('Unexpected libdave reference revision');
let current;
async function handle(request, response, current) {
  let tracked = false;
  try {
    if (request.url === '/') {
      response.setHeader('content-type', 'text/html');
      return response.end('<!doctype html><p>Source</p><canvas></canvas><p>Decoded WebRTC video</p><video autoplay muted playsinline></video><script src="/client.js"></script>');
    }
    if (request.url === '/client.js') {
      response.setHeader('content-type', 'text/javascript');
      return response.end(await readFile(new URL('client.js', import.meta.url)));
    }
    if (request.url === '/membership' && request.method === 'POST' && current?.mls) {
      const chunks = []; for await (const chunk of request) chunks.push(chunk);
      const {action} = JSON.parse(Buffer.concat(chunks));
      const result = await current.mls.control(action);
      await writeFile(path.join(current.directory, 'membership.json'), JSON.stringify(current.mls.events, null, 2));
      return response.end(JSON.stringify(result));
    }
    if (request.url === '/relay' && request.method === 'POST' && current) {
      const chunks = []; for await (const chunk of request) chunks.push(chunk);
      const {description, side} = JSON.parse(Buffer.concat(chunks));
      const rewritten = await current.relay.rewrite(description, side);
      await writeFile(path.join(current.directory, `${side}-original.sdp`), description.sdp);
      await writeFile(path.join(current.directory, `${side}-relayed.sdp`), rewritten.sdp);
      return response.end(JSON.stringify(rewritten));
    }
    if (request.url !== '/crypt' || request.method !== 'POST' || !current) { response.statusCode = 404; return response.end(); }
    current.pending++; tracked = true;
    const chunks = []; let length = 0;
    for await (const chunk of request) { length += chunk.length; if (length > 8 * 1024 * 1024) throw new Error('Frame request too large'); chunks.push(chunk); }
    const message = JSON.parse(Buffer.concat(chunks));
    const record = {op: message.op, timestamp: message.timestamp, inputHash: hash(message.bytes)};
    const index = current.frames.length; current.frames.push(record);
    await writeFile(path.join(current.directory, `${index}-${message.op}-input.bin`), Buffer.from(message.bytes));
    let bytes;
    if (message.op === 'encrypt') {
      const rust = await current.rust.call(message);
      const native = current.native && await current.native.call({op: 'encrypt', slot: 'cpp', codec: message.codec, bytes: message.bytes});
      if (native && !Buffer.from(rust.bytes).equals(Buffer.from(native.bytes))) throw new Error('Rust/libdave ciphertext mismatch');
      current.plaintexts.add(hash(rust.normalized));
      current.sentTimestamps.set(message.timestamp, message.frameType);
      current.sentFrames.set(message.timestamp, hash(rust.bytes));
      current.lastInput = {codec: message.codec, bytes: message.bytes};
      record.normalizedHash = hash(rust.normalized);
      record.epoch = current.mls?.activeEpoch;
      current.sentEpochs.set(message.timestamp, record.epoch);
      bytes = current.sender === 'rust' ? rust.bytes : native.bytes;
    } else if (message.op === 'decrypt') {
      const user = current.mls?.senderUser ?? 11;
      const rust = await current.rust.call({...message, user, video: true});
      if (rust.rejected) {
        const replay = ['Replay', 'Authentication', 'Generation', 'Expired'].includes(rust.rejected)
          && current.acceptedCiphertexts.has(hash(rust.canonical));
        const network = current.relay.evidence;
        const lost = network.dropped?.timestamp === message.timestamp || network.warmupDrops?.some(drop => drop.timestamp === message.timestamp);
        const damaged = ['Authentication', 'InvalidFrame'].includes(rust.rejected) && lost;
        let rejected = !current.native;
        try { if (current.native) await current.native.call({op: 'decrypt', slot: 'cpp', user, video: true, bytes: rust.canonical}); }
        catch (error) { if (error.message !== 'reference decrypt failed') throw error; rejected = true; }
        record.rejected = rust.rejected;
        if (current.native) record.nativeRejected = rejected;
        await writeFile(path.join(current.directory, `${index}-result.json`), JSON.stringify(record));
        if (!rejected) throw new Error('libdave accepted a frame rejected by Rust');
        if (!replay && !damaged) throw new Error(`${rustOnly ? 'rsdave' : 'Rust and libdave'} rejected new browser frame: ${rust.rejected}`);
        if (replay) current.replays++; else current.damagedFrames++;
        await writeFile(path.join(current.directory, `${index}-result.json`), JSON.stringify(record));
        return response.end(JSON.stringify({drop: true, reason: rust.rejected}));
      }
      const native = current.native && await current.native.call({op: 'decrypt', slot: 'cpp', user, video: true, bytes: rust.canonical});
      if (native && !Buffer.from(rust.bytes).equals(Buffer.from(native.bytes))) throw new Error('Rust/libdave plaintext mismatch');
      if (!current.plaintexts.has(hash(rust.bytes))) throw new Error('Received plaintext was not an encoded sender frame');
      current.acceptedCiphertexts.add(hash(rust.canonical));
      record.epoch = current.sentEpochs.get(message.timestamp);
      if (current.mls) {
        if (!Number.isInteger(record.epoch)) throw new Error('Received frame has no recorded MLS epoch');
        await current.mls.observe(rust.canonical, rust.bytes, record.epoch);
      }
      if (current.relay.evidence.dropped?.timestamp === message.timestamp && hash(rust.canonical) === current.sentFrames.get(message.timestamp))
        current.relay.evidence.recoveredDroppedFrame = true;
      bytes = current.sender === 'rust' && native ? native.bytes : rust.bytes;
    } else throw new Error('Unknown frame operation');
    record.outputHash = hash(bytes);
    await writeFile(path.join(current.directory, `${index}-${message.op}-output.bin`), Buffer.from(bytes));
    await writeFile(path.join(current.directory, `${index}-result.json`), JSON.stringify(record));
    response.setHeader('content-type', 'application/json'); response.end(JSON.stringify({bytes, epoch: record.epoch}));
  } catch (error) {
    if (current) { current.errors.push(error.stack); await writeFile(path.join(current.directory, 'errors.json'), JSON.stringify(current.errors, null, 2)); }
    response.statusCode = 500; response.end(JSON.stringify({error: error.message}));
  } finally { if (tracked) current.pending--; }
}
const server = createServer((request, response) => {
  const state = current;
  if (state && ['/crypt', '/membership'].includes(request.url)) {
    state.queue = state.queue.then(() => handle(request, response, state));
  } else void handle(request, response, state);
});
await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
let browser;
try {
  report.browserArgs = ['--autoplay-policy=no-user-gesture-required', '--disable-background-timer-throttling', '--disable-features=WebRtcHideLocalIpsWithMdns'];
  if (process.env.RSDAVE_BROWSER_RECOVERY === 'fec') report.browserArgs.push('--force-fieldtrials=WebRTC-DisableUlpFecExperiment/Disabled/');
  browser = await chromium.launch({headless: true, args: report.browserArgs});
  report.browser = browser.version();
  const probe = await browser.newPage();
  report.capabilities = await probe.evaluate(() => ({codecs: RTCRtpSender.getCapabilities('video').codecs,
    encodedStreams: typeof RTCRtpSender.prototype.createEncodedStreams === 'function'}));
  await probe.close();
  // Stock Chromium AV1 assembly changes authenticated framing (DAVE Appendix A).
  const codecs = process.env.RSDAVE_BROWSER_CODECS?.split(',') ?? ['vp8', 'vp9', 'h264'];
  const recovery = process.env.RSDAVE_BROWSER_RECOVERY ?? 'rtx';
  if (!['rtx', 'fec'].includes(recovery)) throw new Error('Unknown browser recovery mode');
  report.recovery = recovery;
  for (const codec of codecs) for (const sender of rustOnly ? ['rust'] : ['rust', 'cpp']) {
    const directory = path.join(root, `${codec}-${sender}`); await mkdir(directory);
    current = {directory, sender, queue: Promise.resolve(), plaintexts: new Set(), acceptedCiphertexts: new Set(), sentTimestamps: new Map(), sentFrames: new Map(), sentEpochs: new Map(), frames: [], errors: [], pending: 0, replays: 0, damagedFrames: 0,
      rust: new Bridge(path.join(workspace, keys === 'mls' ? 'target/release/examples/session_bridge.exe' : rustOnly ? 'target/release/examples/interop_bridge.exe' : 'target/debug/examples/interop_bridge.exe'), path.join(directory, 'rust.log'), workspace),
      native: rustOnly ? null : new Bridge(path.join(workspace, 'target/libdave-1.3-bridge/Release/rsdave_reference_bridge.exe'), path.join(directory, 'libdave.log'), workspace)};
    current.relay = new Relay(current.sentTimestamps, recovery);
    const entry = {codec, sender, status: 'running'}; report.cases.push(entry); await save();
    const page = await browser.newPage();
    try {
      if (keys === 'mls') { current.mls = new MlsScenario(current); await current.mls.init(); }
      else if (current.native) {
        await current.native.call({op: 'authority', group: 1234567890});
        await current.native.call({op: 'init', slot: 'cpp', user: 22});
        await current.native.call({op: 'fixed_media', slot: 'cpp', secret: Array.from({length: 16}, (_, i) => i), known: [11, 22]});
      }
      await page.goto(`http://127.0.0.1:${server.address().port}`);
      entry.result = await page.evaluate(options => window.run_rsdave_case(options), {codec, recovery, membership: keys === 'mls'});
      if (current.mls) entry.membership = current.mls.finish();
      if (current.errors.length) throw new Error(current.errors.join('\n'));
      const network = current.relay.evidence;
      if (!network.dropped || !network.recoveredDroppedFrame || network.originalRepeated || network.error)
        throw new Error(`Browser did not prove recovery: ${JSON.stringify(network)}`);
      const outbound = entry.result.senderStats.find(item => item.type === 'outbound-rtp');
      const inbound = entry.result.receiverStats.find(item => item.type === 'inbound-rtp');
      if (recovery === 'rtx' && !(network.rtxAfterDrop > 0 && outbound?.retransmittedPacketsSent > 0 && outbound.nackCount > 0 && inbound?.nackCount > 0))
        throw new Error('Browser statistics did not confirm NACK/RTX activity');
      if (recovery === 'fec' && (/ rtx\/90000/i.test(entry.result.answer) || !/ ulpfec\/90000/i.test(entry.result.answer)))
        throw new Error('FEC case did not isolate ULPFEC from RTX');
      if (recovery === 'fec' && (outbound?.retransmittedPacketsSent || inbound?.nackCount))
        throw new Error('FEC case unexpectedly used retransmission');
      entry.status = 'passed'; await page.screenshot({path: path.join(directory, 'playback.png')});
      console.log(`${codec} ${sender}: ${entry.result.displayed} displayed, ${entry.result.received} authenticated`);
    } catch (error) { entry.status = 'failed'; entry.error = error.stack; }
    finally {
      await page.evaluate(() => window.stop_rsdave_case?.()).catch(() => {});
      await page.close();
      await current.queue;
      const deadline = Date.now() + 10000;
      while (current.pending && Date.now() < deadline) await new Promise(resolve => setTimeout(resolve, 20));
      if (entry.status === 'passed' && current.errors.length) { entry.status = 'failed'; entry.error = current.errors.join('\n'); }
      entry.replayRejections = current.replays;
      entry.damagedFrameRejections = current.damagedFrames;
      entry.network = current.relay.evidence;
      await writeFile(path.join(directory, 'rtp-trace.json'), JSON.stringify(current.relay.trace, null, 2));
      if (current.relay.droppedPacket) await writeFile(path.join(directory, 'dropped-srtp.bin'), current.relay.droppedPacket);
      await writeFile(path.join(directory, 'frames.json'), JSON.stringify(current.frames, null, 2));
      await current.rust.close(); await current.native?.close(); await save();
      await current.relay.close();
    }
  }
  report.status = report.cases.every(entry => entry.status === 'passed') ? 'passed' : 'failed';
} catch (error) { report.status = 'error'; report.error = error.stack; }
finally { await browser?.close(); server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); await save(); }
console.log(`Saved browser report: ${path.join(root, 'report.json')}`);
if (report.status !== 'passed') process.exitCode = 1;
