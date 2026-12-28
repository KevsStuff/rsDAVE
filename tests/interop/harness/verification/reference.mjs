// Execute the pinned official JS sources in memory; leave their checkout unchanged.
import {readFileSync} from 'node:fs';
import {createRequire, stripTypeScriptTypes} from 'node:module';
import {pathToFileURL} from 'node:url';
import {createInterface} from 'node:readline';

const require = createRequire(import.meta.url);
function source(name, imports = {}) {
  const path = new URL(`../../../../dependencies/libdave/js/src/${name}.ts`, import.meta.url);
  let code = stripTypeScriptTypes(readFileSync(path, 'utf8'));
  for (const [specifier, replacement] of Object.entries(imports)) {
    code = code.replaceAll(`'${specifier}'`, JSON.stringify(replacement));
  }
  return `data:text/javascript;base64,${Buffer.from(code).toString('base64')}`;
}
const keySource = source('KeyFingerprint');
const {generateKeyFingerprint} = await import(keySource);
const {generateDisplayableCode} = await import(source('DisplayableCode'));
const {generatePairwiseFingerprint} = await import(source('PairwiseFingerprint', {
  './KeyFingerprint': keySource,
  '@noble/hashes/scrypt': pathToFileURL(require.resolve('@noble/hashes/scrypt.js')).href,
}));
const {serializeKey} = await import(source('KeySerialization', {
  'base64-js': pathToFileURL(require.resolve('base64-js')).href,
}));
for await (const line of createInterface({input: process.stdin})) {
  try {
    const request = JSON.parse(line);
    const bytes = Uint8Array.from(request.bytes ?? []);
    let result;
    switch (request.op) {
      case 'display': result = generateDisplayableCode(bytes, request.length, request.group); break;
      case 'key': result = [...await generateKeyFingerprint(request.version, bytes, request.user)]; break;
      case 'pair': result = [...await generatePairwiseFingerprint(request.version, bytes, request.user, Uint8Array.from(request.peer), request.peerUser)]; break;
      case 'serialize': result = serializeKey(bytes); break;
      default: throw new Error('unknown operation');
    }
    console.log(JSON.stringify({ok: true, result}));
  } catch (error) {
    console.log(JSON.stringify({ok: false, error: error.message}));
  }
}
