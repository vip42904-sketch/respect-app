const CACHE='respect-app-shared-v3';
self.addEventListener('install',event=>event.waitUntil((async()=>{const cache=await caches.open(CACHE);await cache.addAll(['./','./index.html','./manifest.json']);await self.skipWaiting()})()));
self.addEventListener('activate',event=>event.waitUntil((async()=>{const keys=await caches.keys();await Promise.all(keys.filter(key=>key.startsWith('respect-app-')&&key!==CACHE).map(key=>caches.delete(key)));await self.clients.claim()})()));
self.addEventListener('fetch',event=>{
 const request=event.request,url=new URL(request.url);
 if(request.method!=='GET'||url.origin!==self.location.origin||url.pathname.startsWith('/api/'))return;
 if(request.mode==='navigate'||url.pathname.endsWith('.html')){
  event.respondWith((async()=>{try{const fresh=await fetch(request,{cache:'no-store'});if(fresh.ok){const cache=await caches.open(CACHE);cache.put(request,fresh.clone())}return fresh}catch(_){return (await caches.match(request))||caches.match('./index.html')}})());
 }else{
  event.respondWith((async()=>{const cached=await caches.match(request);if(cached)return cached;const fresh=await fetch(request);if(fresh.ok){const cache=await caches.open(CACHE);cache.put(request,fresh.clone())}return fresh})());
 }
});
