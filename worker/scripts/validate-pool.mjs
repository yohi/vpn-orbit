import {readFileSync,statSync} from 'node:fs';
import {validateSnapshot} from '../src/verified-pool.mjs';

try {
  const path=process.argv[2];
  if(process.argv.length!==3 || !path || statSync(path).size>512*1024)
    throw Error('invalid file');
  const pool=validateSnapshot(readFileSync(path,'utf8'),Date.now(),
    process.env.ALLOW_PUBLIC_CLIENT_KEYS==='true');
  if(!pool) throw Error('invalid snapshot');
  console.log('READY_TO_PUBLISH: '+pool.observations.length+' compatible servers');
} catch {
  console.error('BLOCKED: invalid/expired snapshot or unapproved key distribution');
  process.exitCode=1;
}
