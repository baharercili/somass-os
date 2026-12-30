'use strict';
const el=id=>document.getElementById(id);
const gate=el('gate'),desk=el('desk'),statusLine=el('message'),codeInput=el('code'),form=el('login');
let auth=null, board=null, preview='', hiddenAt=0, busy=false, cache={}, pending=Promise.resolve(), locking=false, success=true, modified=false;
const keyFor=a=>'somass:brand-os:1:'+a.id;
const setStatus=t=>statusLine.textContent=t;
// The code form stays hidden until we know a manual login is needed.
function showGate(view){
 gate.dataset.view=view;
 form.hidden=view!=='login';
 el('restoreActions').hidden=view!=='retry';
}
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
/* Only non-exportable CryptoKeys are persisted. No access codes, report or user names in clear. */
const SESSION_DB='somass.brand-os.device.v1', TICKET=SESSION_DB+':active';
const LIFETIME=30*24*60*60*1000;
function ticket(){
 try{return localStorage.getItem(TICKET)||''}catch{return ''}
}
function sessionOp(mode,action){
 return new Promise((resolve,reject)=>{
  let finished=false,db,tx;
  const finish=(error,result)=>{
   if(finished)return;
   finished=true;clearTimeout(timer);
   if(db)db.close();
   if(error)reject(error);else resolve(result);
  };
  const abort=()=>{try{tx?.abort()}catch{}finish(Error('device'))};
  const timer=setTimeout(abort,5000);
  try{
   const req=indexedDB.open(SESSION_DB,1);
   req.onupgradeneeded=()=>req.result.createObjectStore('sessions');
   req.onerror=req.onblocked=abort;
   req.onsuccess=()=>{
    db=req.result;
    if(finished){db.close();return}
    try{
     tx=db.transaction('sessions',mode);
     const task=action(tx.objectStore('sessions'));
     tx.oncomplete=()=>finish(null,task?.result);
     tx.onabort=tx.onerror=abort;
    }catch{abort()}
   };
  }catch{abort()}
 });
}
const loadDevice=()=>sessionOp('readonly',s=>s.get('active'));
const rowStamp=async row=>hex(await subtle.digest('SHA-256',enc.encode(JSON.stringify(row))));
function usable(rec,now=Date.now()){
 return Boolean(rec&&rec.token&&rec.token===ticket()&&rec.start<=now&&now<rec.until&&rec.until-rec.start===LIFETIME&&
  rec.key?.type==='private'&&rec.key.extractable===false&&rec.key.algorithm?.name==='RSA-OAEP'&&
  rec.local?.type==='secret'&&rec.local.extractable===false&&rec.local.algorithm?.name==='AES-GCM');
}
async function forgetDevice(token=ticket()){
 if(token&&ticket()!==token)return false;
 let removed=false;
 try{localStorage.removeItem(TICKET);removed=true}catch{}
 try{
  await sessionOp('readwrite',s=>{
   const current=s.get('active');
   current.onsuccess=()=>{if(!token||current.result?.token===token)s.delete('active')};
  });return true;
 }catch{return removed}
}
async function saveDevice(a){
 const start=Date.now(),token=hex(crypto.getRandomValues(new Uint8Array(16)));
 const detail=await sealNotes(a,JSON.stringify({name:a.name,role:a.role}));
 const rec={start,until:start+LIFETIME,token,id:a.id,key:a.key,local:a.local,detail,stamp:a.stamp};
 if(!a.stamp||a.key.extractable!==false||a.local.extractable!==false)throw Error('device');
 await sessionOp('readwrite',s=>s.put(rec,'active'));
 try{
  const copy=await loadDevice();
  if(copy?.token!==token||(await openNotes(copy,copy.detail)).role!==a.role)throw Error('device');
  localStorage.setItem(TICKET,token);
  if(!usable(copy))throw Error('device');
  return {token,until:rec.until};
 }catch(e){if(!ticket()||ticket()===token)await forgetDevice();throw e}
}
async function restoredAccount(rec,roster){
 if(!usable(rec))throw Error('expired');
 const row=roster.accounts.find(v=>v.id===rec.id);
 if(!row||rec.stamp!==await rowStamp(row))throw Error('expired');
 let detail;
 try{detail=await openNotes(rec,rec.detail)}catch{throw Error('expired')}
 return {key:rec.key,local:rec.local,id:rec.id,stamp:rec.stamp,name:detail.name,role:detail.role};
}
const remember=el('remember'),settings=el('accountSettings');
let kept=null, expiryTimer=0, deviceBusy=false, checkSerial=0;
function keepState(value){
 kept=value;clearTimeout(expiryTimer);
 if(!kept)return;
 const expire=()=>{
  if(!kept)return;
  const remaining=kept.until-Date.now();
  if(remaining<=0){logout(true,true,'Hatırlama süren doldu. Tekrar giriş yap.');return}
  expiryTimer=setTimeout(expire,Math.min(remaining,86400000));
 };
 expire();
}
function describeDevice(){
 el('currentUser').textContent=el('identity').textContent;
 el('accessState').textContent=kept
  ?'Otomatik giriş '+new Date(kept.until).toLocaleDateString('tr-TR',{day:'numeric',month:'long',year:'numeric'})+' tarihine kadar açık.'
  :'Otomatik giriş kapalı. Açarsan bu tarayıcı seni 30 gün boyunca hatırlar.';
 el('changeRemember').textContent=kept?'Bu cihazı unut ve kilitle':'Beni 30 gün hatırla';
}
el('account').onclick=()=>{describeDevice();settings.showModal()};
el('closeSettings').onclick=()=>settings.close();
el('changeRemember').onclick=async()=>{
 if(deviceBusy||locking||!auth)return;
 if(kept){settings.close();return logout()}
 const a=auth;deviceBusy=true;el('changeRemember').disabled=true;el('exit').disabled=true;
 try{
  const record=await saveDevice(a);
  if(a!==auth||locking){await forgetDevice(record.token);return}
  keepState(record);describeDevice();
 }catch{el('accessState').textContent='Tarayıcı otomatik girişi kaydedemedi. Normal bir sekmede tekrar dene.'}
 finally{deviceBusy=false;el('changeRemember').disabled=false;el('exit').disabled=false}
};
async function logout(auto=false,remove=true,message='Panel kilitlendi.'){
 if(!auth||locking)return;
 locking=true;
 if(board)board.style.visibility='hidden';
 await pending;
 if(!success&&!auto&&!confirm('Bazı yerel değişiklikler kaydedilemedi. Yedek almadan çıkmak istiyor musun?')){
  locking=false;if(board)board.style.visibility='visible';return;
 }
 ++checkSerial;
 const token=kept?.token||ticket();
 keepState(null);
 if(settings.open)settings.close();
 if(board)board.remove();
 board=null;preview='';auth=null;cache={};hiddenAt=0;modified=false;
 el('identity').textContent='';el('currentUser').textContent='';el('accessState').textContent='';
 desk.hidden=true;resetInput();remember.checked=false;update('');
 showGate(!remove&&token&&ticket()===token?'retry':'login');
 gate.hidden=false;
 const clearing=remove&&token;
 if(clearing){setStatus('Panel kilitleniyor…');setBusy(true)}
 const done=!clearing||await forgetDevice(token);
 setStatus(!done?'Otomatik giriş kaldırılamadı. Tarayıcının site verilerini kontrol et.':!success?'Kayıt tamamlanamadı.':message);
 setBusy(false);locking=false;
}
function resetInput(){
 codeInput.value='';codeInput.type='password';el('file').value='';
 el('reveal').setAttribute('aria-pressed','false');el('reveal').setAttribute('aria-label','Kodu göster');
}
function setBusy(flag){
 busy=flag;
 for(const button of form.querySelectorAll('button,input'))button.disabled=flag;
}
async function enter(input,automatic=false){
 if(busy||auth||locking)return;
 const wanted=!automatic&&remember.checked, serial=++checkSerial;
 showGate(automatic?'checking':'login');
 setBusy(true);success=true;modified=false;resetInput();
 let existing=null, record=null,warning='';
 try{
  if(!subtle||!window.DecompressionStream)throw Error('browser');
  if(automatic){
   setStatus('Oturumun kontrol ediliyor…');
   try{existing=await loadDevice()}catch{throw Error('device')}
   if(!usable(existing))throw Error('expired');
  }else setStatus('Giriş kodu kontrol ediliyor…');
  const roster=await (await request('access.json')).json();
  let a;
  if(automatic){
   a=await restoredAccount(existing,roster);
   record={token:existing.token,until:existing.until};
  }else{
   a=await authenticate(input,roster);input='';
   a.stamp=await rowStamp(roster.accounts.find(row=>row.id===a.id));
  }
  setStatus('Panel açılıyor…');
  const report=await openReport(a,await (await request('edition.json')).json(),async(i,v)=>(await request('part-'+i+'.bin',v)).arrayBuffer());
  let previous,values={};
  try{previous=localStorage.getItem(keyFor(a))}catch{throw Error('storage')}
  if(previous){try{values=await openNotes(a,previous)}catch{throw Error('storage')}}
  if(automatic&&!usable(existing))throw Error('expired');
  if(wanted){
   try{record=await saveDevice(a)}catch{warning='Bu cihaz hatırlanamadı.'}
  }else if(!automatic&&ticket()){await forgetDevice()}
  if(serial!==checkSerial){if(wanted&&record)await forgetDevice(record.token);return}
  auth=a;cache=values;preview=report;keepState(record);
  el('identity').textContent=a.name+'  ·  '+a.role;
  desk.hidden=false;gate.hidden=true;remember.checked=false;setStatus('');openFrame();
  if(warning){describeDevice();el('accessState').textContent=warning+' Bu oturum açık. Tarayıcı ayarlarını kontrol ettikten sonra yeniden deneyebilirsin.';settings.showModal()}
 }catch(e){
  const invalid=['expired','access'].includes(e.message);
  if(automatic&&invalid&&ticket()&&(!existing||existing.token===ticket()))await forgetDevice();
  const retry=automatic&&!invalid&&e.message!=='browser'&&Boolean(ticket());
  showGate(retry?'retry':'login');
  const msgs={browser:'Güncel Safari veya Chrome ile açmayı dene.',code:'Kod eşleşmedi. Kişisel giriş kodunu kontrol et.',access:'Bu sürüm için erişim tanımlı değil.',storage:'Yerel kayıtlara erişilemiyor. Normal tarayıcı sekmesinde tekrar dene.',parts:'Pano güncelleniyor. Biraz sonra tekrar dene.',expired:'Kayıtlı oturum sona erdi. Kodunla tekrar giriş yap.',device:'Otomatik giriş kullanılamıyor. Kodunla giriş yapabilirsin.'};
  if(retry&&e.message==='device')setStatus('Kayıtlı oturum şu anda okunamadı. Yeniden deneyebilirsin.');
  else setStatus(msgs[e.message]||'Panel yüklenemedi. Bağlantını kontrol edip yeniden dene.');
 }finally{setBusy(false)}
}
el('retryRestore').onclick=()=>{
 if(busy||locking||auth)return;
 if(ticket())return enter('',true);
 showGate('login');setStatus('Oturum sona erdi. Kodunla tekrar giriş yap.');
};
el('useCode').onclick=()=>{
 if(busy||locking||auth)return;
 showGate('login');setStatus('');codeInput.focus();
};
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
async function resume(){
 if(!auth||locking)return;
 const idle=hiddenAt?Date.now()-hiddenAt:0;
 hiddenAt=0;
 if(kept&&(kept.token!==ticket()||Date.now()>=kept.until)){
  return logout(true,kept.token===ticket(),'Kayıtlı oturum sona erdi. Tekrar giriş yap.');
 }
 if(idle>=600000){
  if(!kept)return logout(true,false);
  const a=auth;
  try{
   const roster=await (await request('access.json')).json();
   if(a!==auth||locking)return;
   const row=roster.accounts.find(r=>r.id===a.id);
   if(!row||await rowStamp(row)!==a.stamp)return logout(true,true,'Erişim değişti. Yeniden giriş yap.');
  }catch{return logout(true,false,'Oturum doğrulanamadı. Yeniden bağlandığında sayfayı yenile.')}
 }
 if(board&&!document.hidden&&!locking)board.style.visibility='visible';
}
document.addEventListener('visibilitychange',()=>{
 if(!auth)return;
 if(document.hidden){hiddenAt=Date.now();if(board)board.style.visibility='hidden'}
 else resume();
});
window.addEventListener('storage',e=>{
 if((e.key===TICKET||e.key===null)&&kept&&kept.token!==ticket())logout(true,false);
});
window.addEventListener('pagehide',()=>{resetInput();if(board)board.style.visibility='hidden'});
window.addEventListener('pageshow',e=>{
 if(!e.persisted)return;
 if(auth&&kept)resume();
 else if(auth)logout(true,false);
 else if(ticket())enter('',true);
});
window.addEventListener('beforeunload',e=>{if(auth&&!success&&modified){e.preventDefault();e.returnValue=''}});
remember.checked=false;
if(ticket())enter('',true);
else showGate('login');
