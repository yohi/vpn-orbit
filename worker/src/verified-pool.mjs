// Separate, read-only distribution path. Only the authorized external verifier
// may write the dedicated KV namespace. KV is the producer trust boundary.
import {buildConfig,isPublicIPv4} from './catalog.mjs';

export const POOL_KEY='verified-tokyo-pool-v1';
const MAX_AGE=2*60*60*1000;
const MAX_BYTES=512*1024;
const validToken=t=>typeof t==='string' && /^[a-fA-F0-9]{64}$/.test(t);
const same=(a,b)=>JSON.stringify(canonical(a))===JSON.stringify(canonical(b));
function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value==='object')
    return Object.fromEntries(Object.keys(value).sort().map(k=>[k,canonical(value[k])]));
  return value;
}
function allowedKeys(obj,keys) {
  return obj && typeof obj==='object' && !Array.isArray(obj) &&
    Object.keys(obj).every(k=>keys.includes(k));
}
function authorized(req,secret) {
  const tokens=new URL(req.url).searchParams.getAll('token');
  const header=req.headers.get('Authorization');
  if (tokens.length>1 || (header && tokens.length)) return false;
  const value=tokens.length?tokens[0]:/^Bearer ([a-fA-F0-9]{64})$/.exec(header||'')?.[1];
  if (!validToken(value)) return false;
  let diff=0;
  for(let i=0;i<64;i++) diff|=value.charCodeAt(i)^secret.charCodeAt(i);
  return diff===0;
}
function response(body,status,json=false) {
  return new Response(body,{status,headers:{
    'Cache-Control':'no-store','X-Content-Type-Options':'nosniff',
    'Referrer-Policy':'no-referrer','X-Robots-Tag':'noindex, nofollow',
    ...(json?{'Content-Type':'application/json; charset=utf-8'}:{})
  }});
}
const fresh=(t,now)=>Number.isSafeInteger(t) && t<=now && now-t<=MAX_AGE;

export function validateSnapshot(raw,now=Date.now(),allowPublicKeys=false) {
  try {
    if(typeof raw!=='string' || new TextEncoder().encode(raw).length>MAX_BYTES) return null;
    const s=JSON.parse(raw), cfg=s?.profile, ep=cfg?.endpoints?.[0];
    if(s?.version!==1 || !fresh(s.updatedAt,now) || !isPublicIPv4(s.baseline) ||
       cfg.endpoints.length!==1 || ep?.type!=='openvpn-client' ||
       ep.tag!=='vpn-gate' || ep.mode!=='tls' || ep.block_ipv6!==true ||
       !allowedKeys(ep,['type','tag','mode','servers','tls','data_ciphers',
         'data_ciphers_fallback','auth','block_ipv6','ping_interval','ping_restart',
         'username','password']) ||
       !Array.isArray(ep.servers) || ep.servers.length<2 || ep.servers.length>5 ||
       !Array.isArray(s.observations) || s.observations.length!==ep.servers.length) return null;
    const tls=ep.tls;
    if(!allowedKeys(tls,['certificate','remote_certificate_tls','remote_certificate_eku',
       'client_certificate','client_key','server_name','server_name_type','control_wrap']) ||
       !Array.isArray(tls.certificate) || !tls.certificate.length ||
       (tls.remote_certificate_tls!=='server' &&
         !(typeof tls.remote_certificate_eku==='string' && tls.remote_certificate_eku.length)) ||
       Boolean(tls.client_certificate?.length)!==Boolean(tls.client_key?.length) ||
       ((tls.client_key?.length || tls.control_wrap) && !allowPublicKeys) ||
       (tls.control_wrap && !allowedKeys(tls.control_wrap,['type','key','direction'])) ||
       (ep.username!==undefined && ep.username!=='vpn') ||
       (ep.password!==undefined && ep.password!=='vpn')) return null;
    const ips=new Set();
    for(let i=0;i<ep.servers.length;i++){
      const r=ep.servers[i], o=s.observations[i];
      if(!allowedKeys(r,['server','server_port','network']) || !isPublicIPv4(r.server) ||
         ips.has(r.server) || !Number.isInteger(r.server_port) ||
         r.server_port<1 || r.server_port>65535 || !['tcp','udp'].includes(r.network) ||
         o?.server!==r.server || o.server_port!==r.server_port || o.network!==r.network ||
         !isPublicIPv4(o.exit_ip) || o.exit_ip===s.baseline || !fresh(o.verified_at,now)) return null;
      ips.add(r.server);
    }
    if(s.updatedAt!==Math.min(...s.observations.map(o=>o.verified_at))) return null;
    // Enforce the known iOS shape: no arbitrary route, inbound, DNS or outbound.
    if(!same(cfg,buildConfig(ep))) return null;
    return s;
  } catch {return null;}
}

export async function handlePool(request,env,now=Date.now()) {
  const path=new URL(request.url).pathname;
  if(request.method!=='GET') return response('Method Not Allowed',405);
  if(path!=='/profile.json' && path!=='/health') return response('Not Found',404);
  if(!env?.VERIFIED_POOL_KV?.get || !validToken(env.PROFILE_ACCESS_TOKEN))
    return response('Not configured',503);
  if(!authorized(request,env.PROFILE_ACCESS_TOKEN)) return response('Unauthorized',401);
  let snapshot;
  try {
    snapshot=validateSnapshot(await env.VERIFIED_POOL_KV.get(POOL_KEY),now,
      env.ALLOW_PUBLIC_CLIENT_KEYS==='true');
  } catch {return response('No current verified pool',503);}
  if(!snapshot) return response('No current verified pool',503);
  if(path==='/health') return response(JSON.stringify({status:'ready',
    ageSeconds:Math.floor((now-snapshot.updatedAt)/1000),
    servers:snapshot.observations.length}),200,true);
  return response(JSON.stringify(snapshot.profile),200,true);
}

export default {fetch(request,env){return handlePool(request,env);}};
