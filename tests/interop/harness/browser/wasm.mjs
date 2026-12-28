// Chromium uses the packaged WASM module for both MLS sessions and all media.
// The pinned native harness supplies the external sender's signed proposal.
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {mkdir, readFile} from 'node:fs/promises';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {chromium} from 'playwright';
import {Bridge} from './bridge.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../..');
const assets = path.join(root, 'bindings/javascript/wasm');
const dir = path.join(root, 'target/wasm-browser');
await mkdir(dir, {recursive: true});
const oracle = new Bridge(process.env.RSDAVE_REFERENCE_BRIDGE ?? path.join(root, 'target/libdave-1.3-bridge/Release/rsdave_reference_bridge.exe'), path.join(dir, 'oracle.log'), root);
const names = new Set(['/libdave.mjs','/libdave.js','/libdave.wasm']);
const server = createServer(async (req,res) => {
  if (req.url === '/') return res.end('<!doctype html><title>DAVE WASM test</title>');
  if (!names.has(req.url)) { res.writeHead(404); return res.end(); }
  try {
    const data = await readFile(path.join(assets,req.url.slice(1)));
    res.writeHead(200, {'Content-Type': req.url.endsWith('.wasm')?'application/wasm':'text/javascript'});
    res.end(data);
  } catch { res.writeHead(500); res.end(); }
});
let browser;
try {
  await new Promise(resolve => server.listen(0,'127.0.0.1',resolve));
  const external = (await oracle.call({op:'authority',group:123})).bytes;
  browser = await chromium.launch({headless: true});
  const page = await browser.newPage();
  await page.exposeFunction('signedAdd',async bytes => (await oracle.call({op:'add',epoch:0,bytes})).bytes);
  await page.goto('http://127.0.0.1:'+server.address().port);
  // The gateway signer is external. Both call participants run inside Chromium.
  const setup = await page.evaluate(async external => {
    const {DaveModuleFactory}=await import('/libdave.js');
    const d=await DaveModuleFactory(); d.SetLogSeverity(d.LoggingSeverity.LS_NONE);
    const errors=[];
    const a=new d.Session('','',(s,r)=>errors.push([s,r]));
    const b=new d.Session('','',(s,r)=>errors.push([s,r]));
    const keys=new d.TransientKeys(), key=keys.GetTransientPrivateKey(1);
    keys.Clear(); a.Init(1,123n,'11',key); key.delete();keys.delete();
    b.Init(1,123n,'22',null);
    a.SetExternalSender(external);b.SetExternalSender(external);
    a.AddRecognizedUser('22');b.AddRecognizedUser('11');
    const proposal=await window.signedAdd([...new Uint8Array(b.GetMarshalledKeyPackage())]);
    const combined=new Uint8Array(a.ProcessProposals(proposal));
    // Welcome = suite 0x0002, EncryptedGroupSecrets vector, KeyPackageRef.
    // Decode the single public Commit according to the pinned MLS framing.
    let offset=4;
    const skip=()=>{const n=1<<(combined[offset]>>6);let len=combined[offset++]&63;
      for(let i=1;i<n;i++)len=len*256+combined[offset++];offset+=len;
      if(offset>combined.length)throw new Error('truncated MLS vector');};
    skip();offset+=8;const sender=combined[offset++];offset+=4;skip();
    if(combined[offset++]!==3)throw new Error('expected commit');
    skip();
    if(combined[offset++]!==0)throw new Error('unexpected update path for external Add');
    skip();skip();if(sender===1)skip();
    const result=a.ProcessCommit(combined.subarray(0,offset)), roster=b.ProcessWelcome(combined.subarray(offset));
    const equal=(x,y)=>x.length===y.length && x.every((v,i)=>v===y[i]);
    const sameEpoch=equal(new Uint8Array(a.GetLastEpochAuthenticator()),new Uint8Array(b.GetLastEpochAuthenticator()));
    const tx=new d.Encryptor(),rx=new d.Decryptor();
    tx.AssignSsrcToCodec(7,d.Codec.Opus);tx.SetKeyRatchet(a.GetKeyRatchet('11'));rx.TransitionToKeyRatchet(b.GetKeyRatchet('11'));
    const raw=Uint8Array.from({length:160},(_,i)=>i),cap=tx.GetMaxCiphertextByteSize(d.MediaType.Audio,raw.length);
    const p=d._malloc(cap);
    try {
      d.HEAPU8.set(raw,p);const n=tx.Encrypt(d.MediaType.Audio,7,p,raw.length,cap);
      const encrypted=d.HEAPU8.slice(p,p+n),m=rx.Decrypt(d.MediaType.Audio,p,n,cap);
      const matching=m===raw.length && equal(d.HEAPU8.slice(p,p+m),raw);
      d.HEAPU8.set(encrypted,p);
      return {errors,committed:!result.failed&&!result.ignored,users:Object.keys(roster).sort(),sameEpoch,matching,
        encrypted:n>m,replayRejected:rx.Decrypt(d.MediaType.Audio,p,n,cap)===0};
    } finally {d._free(p);tx.delete();rx.delete();a.delete();b.delete();}
  },external);
  assert.deepEqual(setup,{errors:[],committed:true,users:['11','22'],sameEpoch:true,matching:true,encrypted:true,replayRejected:true});
  console.log('Chromium WASM MLS join, authenticator, Opus and replay checks passed');
} finally {
  await browser?.close();server.closeAllConnections();await new Promise(resolve=>server.close(resolve));await oracle.close();
}
