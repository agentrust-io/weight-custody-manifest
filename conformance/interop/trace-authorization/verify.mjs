// Original independent Apache-2.0 WCM-side reader of the pinned fixture profile.
import fs from 'node:fs'; import path from 'node:path'; import crypto from 'node:crypto';
import {fileURLToPath} from 'node:url';
const dir=path.dirname(fileURLToPath(import.meta.url));
const read=n=>JSON.parse(fs.readFileSync(path.join(dir,n),'utf8'));
function canonical(v,omit=true) {
  if(v===null||typeof v==='boolean')return JSON.stringify(v);
  if(typeof v==='string'){if(!/^[\x20-\x7e]*$/.test(v))throw Error('outside ASCII profile');return JSON.stringify(v);}
  if(typeof v==='number'){if(!Number.isSafeInteger(v))throw Error('outside integer profile');return JSON.stringify(v);}
  if(Array.isArray(v))return '['+v.map(x=>canonical(x,omit)).join(',')+']';
  return '{'+Object.keys(v).filter(k=>!omit||v[k]!==null).sort().map(k=>canonical(k,omit)+':'+canonical(v[k],omit)).join(',')+'}';
}
const hash=v=>'sha256:'+crypto.createHash('sha256').update(canonical(v)).digest('hex');
function signature(payload,sig,pin){const key=crypto.createPublicKey({key:Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),Buffer.from(pin,'base64url')]),format:'der',type:'spki'});return crypto.verify(null,Buffer.from(canonical(payload)),key,Buffer.from(sig,'base64url'));}
const instant=s=>{if(!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(s))throw Error('outside UTC-seconds profile');const t=Date.parse(s);if(!Number.isFinite(t)||new Date(t).toISOString().replace('.000','')!==s)throw Error('invalid time');return t;};
const required=['nonce_fresh','manifest_authorized','channel_binding','cpu_platform_allowed','assurance_tier','serving_image','gpu','memory_fingerprint','attestation_revocation','cpu_quote_verified','gpu_report_verified','key_available'].sort();
const decision=read('decision.json');
if(canonical(decision)!==fs.readFileSync(path.join(dir,'decision.canonical.json'),'utf8')||canonical(decision,false)!==fs.readFileSync(path.join(dir,'decision.null-retained.canonical.json'),'utf8'))throw Error('encoding disagreement');
function replay(c){
 const trust=read('trust.json'),context=read('reference-context.json'),record=read('runtime-record.json');
 const {signature_b64url:rs,...rp}=record;
 const out={runtime_record:record.public_key_b64url===trust.runtime&&signature(rp,rs,trust.runtime)?'verified':'failed',link:'unresolved',authorization_at_event_time:'unestablished',new_release_grant:false};
 const stop=s=>{out.link=s;return out;};
 if(out.runtime_record!=='verified')return stop('runtime-invalid');
 if(!fs.existsSync(path.join(dir,c.decision||'decision.json')))return out;
 const d=read(c.decision||'decision.json'),{signature_b64url:sig,...payload}=d;
 const ref=context.references[0];if(c.reference_from_decision){ref.id=hash(payload);ref.digest=hash(d);}
 if(ref.rel!=='authorized-intent')return stop('wrong-relation');
 if(hash(d)!==(c.reference_digest||ref.digest))return stop('reference-digest-mismatch');
 if(hash(payload)!==(c.reference_id||ref.id))return stop('reference-id-mismatch');
 const pin=c.authorizer||trust.authorizer;
 if(d.public_key_b64url!==pin)return stop('untrusted-issuer');
 if(!signature(payload,sig,pin))return stop('signature-invalid');
 if(d.renewed!==true)return stop('not-a-release');
 if(JSON.stringify([...new Set(d.checks.map(x=>x.name))].sort())!==JSON.stringify(required)||d.checks.some(x=>x.passed!==true))return stop('incomplete-issuer-checks');
 if([c.weights_hash||context.model.weights_digest,record.weights_hash,trust.weights_hash].some(x=>x!==d.weights_hash))return stop('model-digest-mismatch');
 if(record.manifest_hash!==d.manifest_hash||trust.manifest_hash!==d.manifest_hash)return stop('manifest-mismatch');
 if(hash(read('software-evidence.json'))!==d.evidence_hash)return stop('evidence-digest-mismatch');
 out.link='verified';if(!c.time_evidence)return out;
 const {signature_b64url:ts,...w}=read(c.time_evidence);
 if(!signature(w,ts,trust.time_observer)||w.kind!=='wcm-synthetic-event-time-v1'||w.runtime_record_hash!==hash(record)){out.authorization_at_event_time='untrusted-time-evidence';return out;}
 const t=instant(w.event_time);out.authorization_at_event_time=instant(d.issued_at)<=t&&t<instant(d.expires_at)&&(d.evidence_expires_at===null||t<instant(d.evidence_expires_at))?'within-window':'outside-window';return out;
}
console.log(JSON.stringify(read('matrix.json').cases.map(c=>({id:c.id,...replay(c)}))));
