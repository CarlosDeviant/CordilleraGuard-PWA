// Service Worker: precache del shell de la app (cache-first) y red primero para la API.
const CACHE='cg-shell-v1', SHELL=['/index.html','/app.js','/manifest.webmanifest'];
self.addEventListener('install',e=>e.waitUntil(caches.open(CACHE).then(c=>c.addAll(SHELL))));
self.addEventListener('fetch',e=>{
  if(e.request.url.includes('/api/')) return;           // la API nunca se cachea (datos sensibles)
  e.respondWith(caches.match(e.request).then(r=>r||fetch(e.request)));
});
