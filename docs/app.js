'use strict';
const el=id=>document.getElementById(id);
const gate=el('gate'),desk=el('desk'),statusLine=el('message'),codeInput=el('code'),form=el('login');
let auth=null, board=null, preview='', hiddenAt=0, busy=false, cache={}, pending=Promise.resolve(), locking=false, success=true, modified=false;
const keyFor=a=>'somass:brand-os:1:'+a.id;
const setStatus=t=>statusLine.textContent=t;
const update=t=>el('feedback').textContent=t;
const request=async(file,revision=Date.now())=>{
 const response=await fetch('./'+file+'?v='+revision,{cache:'no-store',referrerPolicy:'no-referrer',credentials:'omit',redirect:'error'});
 if(!response.ok)throw Error('fetch');
 return response;
};
function persist(){
 const a=auth;
 const text=JSON.stringify(cache);
 pending=pending.then(async()=>{
  try{
   const encrypted=await sealNotes(a,text);
   localStorage.setItem(keyFor(a),encrypted);success=true;update('');
  }catch{success=false;update('Kayıt başarısız. Yedek al.')}
 });
}
window.somassNotes=function(k,v){
 if(!auth||!k.startsWith('somass-23-private-'))return null;
 if(v===undefined)return Object.hasOwn(cache,k)?structuredClone(cache[k]):null;
 if(locking)return null;
 if(v===null){if(!Object.hasOwn(cache,k))return null;delete cache[k]}else cache[k]=structuredClone(v);
 modified=true;persist();return null;
};
function openFrame(){
 if(board)board.remove();
 const frame=document.createElement('iframe');frame.title='Somass Brand OS';frame.referrerPolicy='no-referrer';
 frame.setAttribute('allow','clipboard-write');
 frame.srcdoc=preview;
 board=frame;desk.append(frame);
}
window.somassReload=()=>{if(auth&&!locking)openFrame()};
async function logout(auto=false){
 if(!auth||locking)return;
 locking=true;await pending;
 if(!success&&!auto&&!confirm('Bazı yerel değişiklikler kaydedilemedi. Yedek almadan çıkmak istiyor musun?')){locking=false;return}
 if(board)board.remove();
 board=null;preview='';auth=null;cache={};hiddenAt=0;modified=false;locking=false;
 el('identity').textContent='';desk.hidden=true;gate.hidden=false;setStatus(success?'Panel kilitlendi.':'Kayıt tamamlanamadı.');update('');
}
function resetInput(){
 codeInput.value='';codeInput.type='password';el('file').value='';
 el('reveal').setAttribute('aria-pressed','false');el('reveal').setAttribute('aria-label','Kodu göster');
}
async function enter(input){
 if(busy||auth)return;
 busy=true;success=true;modified=false;resetInput();
 for(const btn of form.querySelectorAll('button,input'))btn.disabled=true;
 try{
  if(!subtle||!window.DecompressionStream)throw Error('browser');
  setStatus('Giriş kodu kontrol ediliyor…');
  const a=await authenticate(input,await (await request('access.json')).json());
  input='';
  setStatus('Panel açılıyor…');
  const report=await openReport(a,await (await request('edition.json')).json(),async(i,v)=>(await request('part-'+i+'.bin',v)).arrayBuffer());
  let previous;
  try{previous=localStorage.getItem(keyFor(a))}catch{throw Error('storage')}
  if(previous){try{cache=await openNotes(a,previous)}catch{throw Error('storage')}}
  auth=a;preview=report;
  el('identity').textContent=a.name+'  ·  '+a.role;
  desk.hidden=false;gate.hidden=true;setStatus('');openFrame();
 }catch(e){
  const msgs={browser:'Güncel Safari veya Chrome ile açmayı dene.',code:'Kod eşleşmedi. Kişisel giriş kodunu kontrol et.',access:'Bu sürüm için erişim tanımlı değil.',storage:'Yerel kayıtlara erişilemiyor. Normal tarayıcı sekmesinde tekrar dene.',parts:'Pano güncelleniyor. Biraz sonra tekrar dene.'};
  setStatus(msgs[e.message]||'Panel yüklenemedi. Bağlantını kontrol edip yeniden dene.');
 }finally{busy=false;for(const btn of form.querySelectorAll('button,input'))btn.disabled=false}
}
form.onsubmit=e=>{e.preventDefault();enter(codeInput.value)};
el('file').onchange=async e=>{
 const f=e.target.files[0];e.target.value='';if(!f)return;
 const match=f.size<=2048 && (await f.text()).match(/^([A-HJ-NP-Z2-9]{4}-){6}[A-HJ-NP-Z2-9]{4}\s*$/m);
 if(!match){setStatus('Somass-Giris.txt dosyanı seç.');return}
 enter(match[0].trim())
};
el('reveal').onclick=()=>{const visible=codeInput.type==='password';codeInput.type=visible?'text':'password';el('reveal').setAttribute('aria-pressed',String(visible));el('reveal').setAttribute('aria-label',visible?'Kodu gizle':'Kodu göster')};
el('choose').onclick=()=>el('file').click();
el('exit').onclick=()=>logout();
el('install').onclick=()=>el('help').showModal();
el('close').onclick=()=>el('help').close();
document.addEventListener('visibilitychange',()=>{
 if(!auth)return;
 if(document.hidden){hiddenAt=Date.now();if(board)board.style.visibility='hidden'}
 else if(hiddenAt&&Date.now()-hiddenAt>=600000){logout(true)}
 else if(board)board.style.visibility='visible'
});
window.addEventListener('pagehide',()=>{resetInput();if(board)board.style.visibility='hidden'});
window.addEventListener('pageshow',e=>{if(e.persisted)logout(true)});
window.addEventListener('beforeunload',e=>{if(auth&&!success&&modified){e.preventDefault();e.returnValue=''}});
