import test from 'node:test';
import assert from 'node:assert/strict';
import {buildConfig} from '../src/catalog.mjs';
import {handlePool,validateSnapshot} from '../src/verified-pool.mjs';

const NOW=1800000000000;
const TOKEN='a'.repeat(64);
function fixture(){
  const servers=[{server:'8.8.8.8',server_port:443,network:'tcp'},
    {server:'1.1.1.1',server_port:443,network:'tcp'}];
  return {version:1,updatedAt:NOW-1000,baseline:'9.9.9.9',
    profile:buildConfig({type:'openvpn-client',tag:'vpn-gate',mode:'tls',
      servers,tls:{certificate:['fixture'],remote_certificate_tls:'server'},
      block_ipv6:true}),
    observations:servers.map(r=>({...r,exit_ip:'8.8.4.4',verified_at:NOW-1000}))};
}
const raw=s=>JSON.stringify(s);
test('valid fresh pool and exact generated profile',()=>{
  assert.ok(validateSnapshot(raw(fixture()),NOW));
});
test('expired or mismatched observations and direct fallback rejected',()=>{
  let s=fixture();
  assert.equal(validateSnapshot(raw(s),NOW+7200000),null);
  s.observations[0].server='9.9.9.9';
  assert.equal(validateSnapshot(raw(s),NOW),null);
  s=fixture();s.profile.outbounds=[{type:'direct',tag:'direct'}];
  assert.equal(validateSnapshot(raw(s),NOW),null);
  s=fixture();s.observations[0].exit_ip=s.baseline;
  assert.equal(validateSnapshot(raw(s),NOW),null);
});
test('unapproved embedded keys rejected',()=>{
  const s=fixture();s.profile.endpoints[0].tls.client_key=['fixture'];
  s.profile.endpoints[0].tls.client_certificate=['fixture'];
  assert.equal(validateSnapshot(raw(s),NOW),null);
  assert.ok(validateSnapshot(raw(s),NOW,true));
});
test('authenticated read only and missing pool fails closed',async()=>{
  const env={PROFILE_ACCESS_TOKEN:TOKEN,VERIFIED_POOL_KV:{get:async()=>raw(fixture())}};
  const request=(p,token)=>new Request('https://example.com'+p,
    token?{headers:{Authorization:'Bearer '+token}}:{});
  assert.equal((await handlePool(request('/profile.json'),env,NOW)).status,401);
  const res=await handlePool(request('/profile.json',TOKEN),env,NOW);
  assert.equal(res.status,200);
  assert.deepEqual(await res.json(),fixture().profile);
  const health=await handlePool(request('/health',TOKEN),env,NOW);
  assert.deepEqual(await health.json(),{status:'ready',ageSeconds:1,servers:2});
  assert.equal((await handlePool(new Request('https://example.com/profile.json',
    {method:'POST'}),env,NOW)).status,405);
  env.VERIFIED_POOL_KV.get=async()=>null;
  assert.equal((await handlePool(request('/profile.json',TOKEN),env,NOW)).status,503);
});
