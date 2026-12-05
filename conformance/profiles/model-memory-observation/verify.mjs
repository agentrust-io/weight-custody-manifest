// Original Apache-2.0 second-language reader of this restricted ASCII profile.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
const dir = path.dirname(fileURLToPath(import.meta.url));
const read = name => JSON.parse(fs.readFileSync(path.join(dir, name), 'utf8'));
function canonical(value) {
  if (value === null || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'string') {
    if (!/^[\x20-\x7e]*$/.test(value)) throw Error('outside ASCII profile');
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw Error('outside integer profile');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (typeof value === 'object') return '{' + Object.keys(value).sort().map(k => canonical(k)+':'+canonical(value[k])).join(',') + '}';
  throw Error('unsupported value');
}
const sha = value => 'sha256:' + crypto.createHash('sha256').update(value).digest('hex');
const index = read('index.json');
const base = read('baseline.json');
if (canonical(base) !== fs.readFileSync(path.join(dir,'baseline.canonical.json'),'utf8')) throw Error('baseline encoding disagreement');
const observation = read('accept.json');
const {signature_b64url, ...unsigned} = observation;
if (canonical(unsigned) !== fs.readFileSync(path.join(dir,'observation.unsigned.canonical.json'),'utf8')) throw Error('observation encoding disagreement');
function check(c, used) {
  if (used.has(index.challenge_nonce)) return false;
  used.add(index.challenge_nonce);
  const b = read(c.baseline), o = read(c.observation);
  const {signature_b64url: sig, ...payload} = o;
  const raw = Buffer.from(c.observer_public_key_b64url || index.observer_public_key_b64url,'base64url');
  const publicKey = crypto.createPublicKey({key:Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),raw]),format:'der',type:'spki'});
  return o.kind === 'wcm-model-memory-observation-v1' && o.challenge_nonce === index.challenge_nonce && o.transport_public_key === (c.transport_public_key || index.transport_public_key) && o.baseline_hash === sha(canonical(b)) && crypto.verify(null,Buffer.from(canonical(payload)),publicKey,Buffer.from(sig,'base64url')) && canonical(o.buffers) === canonical(b.buffers);
}
const results = index.cases.map(c => ({id:c.id,accepted:check(c,new Set())}));
const used = new Set(); check(index.cases[0],used);
results.push({id:'replay',accepted:check(index.cases[0],used)});
console.log(JSON.stringify(results));
