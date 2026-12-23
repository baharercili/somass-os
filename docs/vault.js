'use strict';
const enc=new TextEncoder(),dec=new TextDecoder(), subtle=globalThis.crypto?.subtle;
const from64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const to64=b=>{let s='';for(let i=0;i<b.length;i+=16384)s+=String.fromCharCode(...b.subarray(i,i+16384));return btoa(s)};
const hex=b=>Array.from(new Uint8Array(b),c=>c.toString(16).padStart(2,'0')).join('');
const parseCode=s=>s.toUpperCase().replace(/[-\s]/g,'');
async function authenticate(input,roster){
 const code=parseCode(input);
 if(!/^[A-HJ-NP-Z2-9]{28}$/.test(code))throw Error('code');
 const pass=await subtle.importKey('raw',enc.encode(code),'PBKDF2',false,['deriveKey']);
 for(const row of roster.accounts){
  try{
   const derived=await subtle.deriveKey({name:'PBKDF2',salt:from64(row.salt),iterations:600000,hash:'SHA-256'},pass,{name:'AES-GCM',length:256},false,['decrypt']);
   const account=JSON.parse(dec.decode(await subtle.decrypt({name:'AES-GCM',iv:from64(row.iv),additionalData:enc.encode('sm-v1/'+row.id)},derived,from64(row.box))));
   if(account.id!==row.id)continue;
   const key=await subtle.importKey('pkcs8',from64(account.key),{name:'RSA-OAEP',hash:'SHA-256'},false,['decrypt']);
   const local=await subtle.importKey('raw',from64(account.local),'AES-GCM',false,['encrypt','decrypt']);
   return {key,local,id:row.id,name:account.name,role:account.role};
  }catch{}
 }
 throw Error('code');
}
async function openReport(account,manifest,readPart){
 if(manifest.version!==1 || !manifest.keys[account.id])throw Error('access');
 const label=enc.encode('somass/brand-os/v1/'+manifest.v);
 const aes=await subtle.decrypt({name:'RSA-OAEP',label},account.key,from64(manifest.keys[account.id]));
 const key=await subtle.importKey('raw',aes,'AES-GCM',false,['decrypt']);
 const parts=await Promise.all(manifest.parts.map(async (hash,index)=>{
  const bytes=await readPart(index,manifest.v);
  if(hex(await subtle.digest('SHA-256',bytes))!==hash)throw Error('parts');
  return bytes;
 }));
 const sealed=await new Blob(parts).arrayBuffer();
 const compressed=await subtle.decrypt({name:'AES-GCM',iv:from64(manifest.iv),additionalData:label},key,sealed);
 const stream=new Blob([compressed]).stream().pipeThrough(new DecompressionStream('gzip'));
 const html=await new Response(stream).text();
 if(!html.startsWith('<!doctype html>')||!html.includes('id="os-feed"'))throw Error('format');
 return html;
}
async function sealNotes(account,plain){
 const iv=crypto.getRandomValues(new Uint8Array(12));
 const bytes=await subtle.encrypt({name:'AES-GCM',iv,additionalData:enc.encode(account.id)},account.local,enc.encode(plain));
 return JSON.stringify([to64(iv),to64(new Uint8Array(bytes))]);
}
async function openNotes(account,value){
 const [iv,bytes]=JSON.parse(value);
 return JSON.parse(dec.decode(await subtle.decrypt({name:'AES-GCM',iv:from64(iv),additionalData:enc.encode(account.id)},account.local,from64(bytes))));
}
