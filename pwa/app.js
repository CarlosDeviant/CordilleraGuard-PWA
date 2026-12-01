// Cola offline en IndexedDB (RNF-01). Cada escaneo lleva un UUID para sincronización idempotente.
const DB='cg-offline', STORE='escaneos';
function idb(){return new Promise((ok,err)=>{const r=indexedDB.open(DB,1);
  r.onupgradeneeded=()=>r.result.createObjectStore(STORE,{keyPath:'uuid'});r.onsuccess=()=>ok(r.result);r.onerror=err;});}
async function encolar(esc){const db=await idb();db.transaction(STORE,'readwrite').objectStore(STORE).put(esc);}
async function pendientes(){const db=await idb();return new Promise(ok=>{const q=db.transaction(STORE).objectStore(STORE).getAll();q.onsuccess=()=>ok(q.result);});}
async function limpiar(){const db=await idb();db.transaction(STORE,'readwrite').objectStore(STORE).clear();}
async function sincronizar(){
  const lote=await pendientes(); if(!lote.length||!navigator.onLine) return;
  const r=await fetch('/api/rondas/sync',{method:'POST',headers:{'Content-Type':'application/json',
    'Authorization':'Bearer '+sessionStorage.getItem('token')},body:JSON.stringify({escaneos:lote})});
  if(r.ok){await limpiar();document.getElementById('estado').textContent='Sincronizado ('+lote.length+')';}
}
async function registrarEscaneo(codigo,metodo){
  const pos=await new Promise(ok=>navigator.geolocation.getCurrentPosition(p=>ok(p.coords),()=>ok({})));
  await encolar({uuid:crypto.randomUUID(),codigo,metodo,ts:new Date().toISOString(),lat:pos.latitude,lon:pos.longitude});
  document.getElementById('estado').textContent='Punto '+codigo+' registrado'+(navigator.onLine?'':' (sin señal)');
  sincronizar();
}
document.getElementById('btnScan').onclick=async()=>{
  if('NDEFReader' in window){const n=new NDEFReader();await n.scan();
    n.onreading=e=>registrarEscaneo(new TextDecoder().decode(e.message.records[0].data),'NFC');}
  else{const c=prompt('Código QR leído');if(c)registrarEscaneo(c,'QR');}
};
window.addEventListener('online',sincronizar);
if('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js');
