/* Seals one verified private report for the pinned list of public recipients.
   Run with node seal.mjs /absolute/path/to/verified-report.html SHA256_OF_ACCESS_JSON
   Write only public/edition.json and public/part-*.bin to Pages. */
import fs from 'node:fs';
import {gzipSync,gunzipSync} from 'node:zlib';
import {randomBytes,createHash,createCipheriv,createDecipheriv,publicEncrypt,createPublicKey,constants} from 'node:crypto';
import assert from 'node:assert/strict';
const hash=b=>createHash('sha256').update(b).digest('hex'),b64=b=>b.toString('base64');
const [source,expected]=process.argv.slice(2), login='https://baharercili.github.io/somass-os/';
const access=fs.readFileSync('public/access.json');
assert.equal(hash(access),expected,'Recipients changed. Stop and verify membership.');
const registry=JSON.parse(access); assert(registry.v===1 && registry.accounts.length);
const raw=fs.readFileSync(source,'utf8');
assert(raw.startsWith('<!doctype html>') && raw.includes('<title>Somass Brand OS</title>'));
const extract=(html,k)=>html.split('id="'+k+'">')[1].split('</script>')[0];
const feed=JSON.parse(extract(raw,'os-feed'));
assert(feed.shop.sales.rows.length && feed.ads && feed.shop && feed.updated);
let html=raw;
function change(a,b){assert(a && html.split(a).length===2,'Template changed'); html=html.replace(a,()=>b)}
const qr=fs.readFileSync('login-qr.svg','utf8').trim();
assert(/^<svg [^>]+><path [^>]+\/><path [^>]+\/><\/svg>$/.test(qr));
const tag='<div class="sm-qr">';
change(tag+raw.split(tag)[1].split('</div>')[0]+'</div>',tag+qr+'<p>Telefonunun kamerasıyla okut. Açılan ekrana kişisel giriş kodunu yaz.</p></div>');
change(raw.match(/https:\/\/chatgpt\.com\/library[^"]+/)[0],login);
change('Özel pano bağlantısı</a>', 'Somass panelini aç</a>');
change('Özel pano bağlantısını Safari’de aç.', 'Somass panelini Safari’de aç.');
change('Kendi notların tarayıcıya kaydedilir.', 'Kendi notların bu tarayıcıya şifreli kaydedilir. Dışa aktardığın yedekler şifresizdir.');
change('document.body.append(setup);',`document.body.append(setup);
 const a=setup.querySelector('.sm-help-url a'),copy=document.createElement('button');
 copy.type='button';copy.className='ib';copy.textContent='Bağlantıyı kopyala';copy.style.cssText='display:block;margin-top:10px;min-height:44px';a.after(copy);
 copy.onclick=async()=>{try{await navigator.clipboard.writeText(a.href);copy.textContent='Kopyalandı';setTimeout(()=>copy.textContent='Bağlantıyı kopyala',1900)}catch{a.textContent=a.href;a.style.overflowWrap='anywhere'}};`);
change(html.match(/function store\(k, v\)\{[\s\S]*?\n\}/)[0],`function store(k, v){return window.parent.somassNotes(k,v)}`);
assert.equal(html.split('location.reload();').length,3);
html=html.replaceAll('location.reload();','window.parent.somassReload();');
assert(!/chatgpt\.com\/library|libfile_|localStorage|BEGIN (RSA )?PRIVATE KEY|ghp_[a-zA-Z0-9]{30,}|github_pat_[a-zA-Z0-9_]{45,}/.test(html));
for(const k of ['content','os-feed','state'])assert.equal(extract(html,k),extract(raw,k));
const packed=gzipSync(Buffer.from(html),{level:9}), aes=randomBytes(32),iv=randomBytes(12);
const v=randomBytes(16).toString('hex'), aad=Buffer.from('somass/brand-os/v1/'+v);
const cipher=createCipheriv('aes-256-gcm',aes,iv);cipher.setAAD(aad);
const encrypted=Buffer.concat([cipher.update(packed),cipher.final(),cipher.getAuthTag()]);
const check=createDecipheriv('aes-256-gcm',aes,iv);check.setAAD(aad);check.setAuthTag(encrypted.subarray(-16));
assert.equal(gunzipSync(Buffer.concat([check.update(encrypted.subarray(0,-16)),check.final()])).toString(),html);
const keys={};
for(const a of registry.accounts){
 const bytes=Buffer.from(a.publicKey,'base64'); assert.equal(a.id,hash(bytes));
 const key=createPublicKey({key:bytes,type:'spki',format:'der'});assert.equal(key.asymmetricKeyType,'rsa');assert(key.asymmetricKeyDetails.modulusLength>=3072);
 keys[a.id]=b64(publicEncrypt({key,padding:constants.RSA_PKCS1_OAEP_PADDING,oaepHash:'sha256',oaepLabel:aad},aes));
}
const parts=[];
const size=240000;
for(let at=0;at<encrypted.length;at+=size){
 const portion=encrypted.subarray(at,at+size);
 fs.writeFileSync('public/part-'+parts.length+'.bin',portion);
 parts.push(hash(portion));
}
fs.writeFileSync('public/edition.json',JSON.stringify({version:1,v,iv:b64(iv),keys,parts})+'\n');
console.log('Sealed',parts.length,'parts for',Object.keys(keys).length,'recipient(s). Size',encrypted.length,'bytes. Edition',v)
