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
const SESSION_DB='somass.brand-os.device.v1', TICKET=SESSION_DB+':active', SIGNAL=SESSION_DB+':change';
const LEGACY_DURATION=30*24*60*60*1000;
function localFlag(key){
 try{return localStorage.getItem(key)||''}catch{throw Error('device')}
}
function tellTabs(value){
 try{localStorage.setItem(SIGNAL,value);return true}catch{return false}
}
async function requestRetention(){
 // Only request durable storage after a successful sign-in on a personal device.
 try{
  const storage=navigator.storage;
  if(storage?.persist&&!(await storage.persisted?.()))await storage.persist();
 }catch{}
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
const standalone=()=>navigator.standalone===true||window.matchMedia?.('(display-mode: standalone)').matches===true;
function validateDevice(rec){
 if(!rec)throw Error('absent');
 if(!rec.token||!rec.stamp||!rec.id||rec.key?.type!=='private'||rec.key.extractable!==false||
    rec.key.algorithm?.name!=='RSA-OAEP'||rec.local?.type!=='secret'||rec.local.extractable!==false||
    rec.local.algorithm?.name!=='AES-GCM')throw Error('device');
 if(localFlag(SIGNAL)==='locked:'+rec.token)throw Error('locked');
 if(rec.v===2&&rec.remembered===true)return;
 // Only a currently valid, explicitly remembered legacy session may migrate.
 if(rec.v!==undefined||rec.token!==localFlag(TICKET))throw Error('absent');
 if(!Number.isFinite(rec.start)||rec.until-rec.start!==LEGACY_DURATION||Date.now()>=rec.until)throw Error('expired');
 if(rec.start>Date.now())throw Error('device');
}
async function forgetDevice(token){
 let found=false,who=token;
 try{
  await sessionOp('readwrite',s=>{
   const current=s.get('active');
   current.onsuccess=()=>{
    const r=current.result;
    if(!r||token&&r.token!==token)return;
    who=r.token;found=true;s.delete('active');
   };
  });
  if(found){
   tellTabs('locked:'+who);
   try{if(localFlag(TICKET)===who)localStorage.removeItem(TICKET)}catch{}
  }
  return true;
 }catch{
  if(who){
   tellTabs('locked:'+who);
   try{if(localFlag(TICKET)===who)localStorage.removeItem(TICKET)}catch{}
  }
  return false;
 }
}
async function saveDevice(a,prior=null){
 const token=prior?.token||hex(crypto.getRandomValues(new Uint8Array(16)));
 const detail=await sealNotes(a,JSON.stringify({name:a.name,role:a.role}));
 const rec={v:2,remembered:true,start:prior?.start||Date.now(),token,id:a.id,key:a.key,local:a.local,detail,stamp:a.stamp};
 validateDevice(rec);
 if(prior){
  // Compare and update in one transaction. A late restore must not undo a lock.
  let failure=null;
  await sessionOp('readwrite',s=>{
   const current=s.get('active');
   current.onsuccess=()=>{
    try{
     const old=current.result;
     if(!old||old.token!==prior.token||old.stamp!==prior.stamp||old.id!==a.id)throw Error('changed');
     validateDevice(old);
     if(old.v!==2)s.put(rec,'active');
    }catch(e){failure=e}
   };
  });
  if(failure)throw failure;
 }else await sessionOp('readwrite',s=>s.put(rec,'active'));
 try{
  const copy=await loadDevice();
  if(copy?.token!==token)throw Error('changed');
  validateDevice(copy);
  if(copy.v!==2||copy.stamp!==a.stamp||(await openNotes(copy,copy.detail)).role!==a.role)throw Error('device');
  if(prior&&localFlag(TICKET)===token)localStorage.removeItem(TICKET);
  tellTabs('saved:'+token);
  if(!prior)void requestRetention();
  return {token};
 }catch(e){
  if(!prior)await forgetDevice(token);
  throw e;
 }
}
async function restoredAccount(rec,roster){
 validateDevice(rec);
 if(!Array.isArray(roster?.accounts))throw Error('fetch');
 const row=roster.accounts.find(v=>v.id===rec.id);
 if(!row||rec.stamp!==await rowStamp(row))throw Error('access');
 let detail;
 try{detail=await openNotes(rec,rec.detail)}catch{throw Error('device')}
 return {key:rec.key,local:rec.local,id:rec.id,stamp:rec.stamp,name:detail.name,role:detail.role};
}
const remember=el('remember'),settings=el('accountSettings');
let kept=null,deviceBusy=false,checkSerial=0,manualEntry=false,lastChecked=0;
function keepState(value){
 kept=value;
 lastChecked=Date.now();
 el('lockText').textContent=kept?'Kilitle ve unut':'Kilitle';
}
function describeDevice(){
 el('currentUser').textContent=el('identity').textContent;
 el('accessState').textContent=kept
  ?'Otomatik giriş açık. Bu '+(standalone()?'ana ekran uygulamasında':'tarayıcıda')+' kilitleyene veya erişim kaldırılana kadar açık kalır.'
  :'Otomatik giriş kapalı. Bu oturum cihazda saklanmıyor.';
 el('changeRemember').textContent=kept?'Bu cihazı unut ve kilitle':'Bu cihazda oturumumu açık tut';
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
async function logout(auto=false,remove=true,message='Panel kilitlendi.',retry=false){
 if(!auth||locking)return;
 locking=true;
 if(board)board.style.visibility='hidden';
 await pending;
 if(!success&&!auto&&!confirm('Bazı yerel değişiklikler kaydedilemedi. Yedek almadan çıkmak istiyor musun?')){
  locking=false;if(board)board.style.visibility='visible';return;
 }
 ++checkSerial;
 const token=kept?.token;manualEntry=false;
 keepState(null);
 if(settings.open)settings.close();
 if(board)board.remove();
 board=null;preview='';auth=null;cache={};hiddenAt=0;modified=false;
 el('identity').textContent='';el('currentUser').textContent='';el('accessState').textContent='';
 desk.hidden=true;resetInput();remember.checked=true;update('');
 showGate(retry?'retry':'login');
 gate.hidden=false;
 const clearing=remove;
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
async function enter(input,automatic=false,attempt=0){
 if(busy||auth||locking)return;
 const wanted=!automatic&&remember.checked,serial=++checkSerial;
 showGate(automatic?'checking':'login');
 setBusy(true);success=true;modified=false;resetInput();
 let existing=null,record=null,warning='',again=false;
 try{
  if(!subtle||!window.DecompressionStream)throw Error('browser');
  if(automatic){
   setStatus('Oturumun kontrol ediliyor…');
   existing=await loadDevice();
   validateDevice(existing);
  }else setStatus('Giriş kodu kontrol ediliyor…');
  const roster=await (await request('access.json')).json();
  let a;
  if(automatic){
   a=await restoredAccount(existing,roster);
   record={token:existing.token};
  }else{
   a=await authenticate(input,roster);input='';
   a.stamp=await rowStamp(roster.accounts.find(row=>row.id===a.id));
  }
  setStatus('Panel açılıyor…');
  const report=await openReport(a,await (await request('edition.json')).json(),async(i,v)=>(await request('part-'+i+'.bin',v)).arrayBuffer());
  let previous,values={};
  try{previous=localStorage.getItem(keyFor(a))}catch{throw Error('storage')}
  if(previous){try{values=await openNotes(a,previous)}catch{throw Error('storage')}}
  if(automatic){
   const current=await loadDevice();
   if(!current||current.token!==existing.token||current.id!==a.id||current.stamp!==a.stamp)throw Error('changed');
   validateDevice(current);
   if(current.v!==2)record=await saveDevice(a,current);
  }else if(wanted){
   try{record=await saveDevice(a)}catch{warning='Bu cihaz hatırlanamadı.'}
  }else if(!(await forgetDevice()))warning='Önceki oturum silinemedi.';
  if(serial!==checkSerial){if(wanted&&record)await forgetDevice(record.token);return}
  auth=a;cache=values;preview=report;manualEntry=false;keepState(record);
  el('identity').textContent=a.name+'  ·  '+a.role;
  desk.hidden=false;gate.hidden=true;remember.checked=true;setStatus('');openFrame();
  if(warning){describeDevice();el('accessState').textContent=warning+' Bu oturum açık. Tarayıcı ayarlarını kontrol ettikten sonra yeniden deneyebilirsin.';settings.showModal()}
 }catch(e){
  const invalid=['expired','access'].includes(e.message);
  if(automatic&&invalid&&existing?.token)await forgetDevice(existing.token);
  if(automatic&&attempt===0&&['device','changed','storage'].includes(e.message)){
   again=true;
  }else{
   const noSession=['absent','changed','locked'].includes(e.message);
   const retry=automatic&&!invalid&&!noSession&&e.message!=='browser';
   manualEntry=!automatic;
   showGate(retry?'retry':'login');
   const msgs={browser:'Güncel Safari veya Chrome ile açmayı dene.',code:'Kod eşleşmedi. Kişisel giriş kodunu kontrol et.',access:'Erişim değişti. Giriş bilgilerini kontrol et.',storage:'Yerel kayıtlara şu anda erişilemiyor. Bağlantıyı ve tarayıcı ayarlarını kontrol et.',parts:'Pano güncelleniyor. Biraz sonra tekrar dene.',expired:'Önceki hatırlama süresi dolmuş. Bu cihaz için bir kez giriş yap.',device:'Kayıtlı oturum şu anda okunamıyor. Yeniden deneyebilirsin.',locked:'Panel kilitli. Açmak için kodunu gir.',changed:'Oturum değişti. Yeniden giriş yap.',absent:standalone()?'Bu ana ekran uygulamasında kayıtlı oturum bulunamadı. İlk girişi buradan yap.':''};
   setStatus(msgs[e.message]??'Panel yüklenemedi. Bağlantını kontrol edip yeniden dene.');
  }
 }finally{setBusy(false)}
 if(again&&serial===checkSerial)return enter('',true,attempt+1);
}
function checkSaved(){
 if(!auth&&!busy&&!locking&&!manualEntry&&!codeInput.value&&!document.hidden)return enter('',true);
}
el('retryRestore').onclick=()=>{
 if(busy||locking||auth)return;
 manualEntry=false;
 return enter('',true);
};
el('useCode').onclick=()=>{
 if(busy||locking||auth)return;
 manualEntry=true;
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
let resuming=false;
async function resume(){
 if(locking||resuming)return;
 if(!auth)return checkSaved();
 const idle=hiddenAt?Date.now()-hiddenAt:0;
 hiddenAt=0;
 const a=auth,was=kept;
 resuming=true;
 try{
  if(was){
   const current=await loadDevice();
   if(a!==auth||was!==kept||locking)return;
   if(!current||current.token!==was.token||current.id!==a.id||current.stamp!==a.stamp){
    await logout(true,false,'Oturum bu cihazda değişti.');
    if(current)await checkSaved();
    return;
   }
   validateDevice(current);
  }
  if(!was&&idle>=600000)return logout(true,false);
  if(was&&(idle>=600000||Date.now()-lastChecked>=60000)){
   const roster=await (await request('access.json')).json();
   const row=roster.accounts.find(r=>r.id===a.id);
   const valid=row&&await rowStamp(row)===a.stamp;
   if(a!==auth||was!==kept||locking)return;
   if(!valid)return logout(true,true,'Erişim değişti. Yeniden giriş yap.');
   lastChecked=Date.now();
  }
  if(board&&!document.hidden&&!locking&&auth===a)board.style.visibility='visible';
 }catch{
  if(auth===a&&was===kept&&!locking){
   await logout(true,false,'Oturum doğrulanamadı. Bağlantı geri geldiğinde yeniden dene.',true);
  }
 }finally{resuming=false}
}
document.addEventListener('visibilitychange',()=>{
 if(document.hidden){hiddenAt=Date.now();if(board)board.style.visibility='hidden'}
 else void resume();
});
window.addEventListener('storage',e=>{
 if(e.key!==SIGNAL&&e.key!==TICKET&&e.key!==null)return;
 if(kept&&e.key===SIGNAL&&e.newValue==='locked:'+kept.token){
  void logout(true,false);return;
 }
 if(kept||!auth)void resume();
});
window.addEventListener('pagehide',()=>{hiddenAt=Date.now();resetInput();if(board)board.style.visibility='hidden'});
window.addEventListener('pageshow',e=>{
 if(e.persisted){
  if(auth&&!kept)void logout(true,false);
  else void resume();
 }
});
window.addEventListener('online',()=>{if(!auth&&gate.dataset.view==='retry')void checkSaved()});
// Check revocation even on an uninterrupted foreground session.
setInterval(()=>{
 if(auth&&kept&&!document.hidden&&!locking&&!resuming&&Date.now()-lastChecked>=60000)void resume();
},60000);
window.addEventListener('focus',()=>{if(!auth&&gate.dataset.view==='login')void checkSaved()});
window.addEventListener('beforeunload',e=>{if(auth&&!success&&modified){e.preventDefault();e.returnValue=''}});
remember.checked=true;
enter('',true);
