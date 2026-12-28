import {cp, mkdir, readFile, rm} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import {existsSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import path from 'node:path';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '../..'), out = path.join(here, 'third-party');
if (existsSync(path.join(root, 'THIRD_PARTY.md'))) {
  const inventory = JSON.parse(await readFile(path.join(root, 'licenses/inventory.json'), 'utf8'));
  for (const record of inventory.notices) {
    const relative = record.text.replaceAll('\\', '/');
    if (relative.startsWith('/') || relative.split('/').includes('..')) {
      throw new Error(`Unsafe license inventory path: ${record.text}`);
    }
    const text = await readFile(path.join(root, 'licenses', relative));
    const checksum = createHash('sha256').update(text).digest('hex');
    if (checksum !== record.sha256) throw new Error(`License notice digest mismatch: ${relative}`);
  }
  await rm(out, {recursive: true, force: true});
  await mkdir(out, {recursive: true});
  await cp(path.join(root, 'licenses'), out, {recursive: true});
  await cp(path.join(root, 'THIRD_PARTY.md'), path.join(out, 'THIRD_PARTY.md'));
  await cp(path.join(root, 'LICENSE'), path.join(out, 'rsdave-LICENSE'));
} else if (!existsSync(path.join(out, 'rsdave-LICENSE'))) {
  throw new Error('The rsDAVE license inventory is missing');
}
