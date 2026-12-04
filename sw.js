const C = 'siap-gr-v1-4';
const ASSETS = [
  './', './index.html', './auth.js', './cloud.js', './vendor/supabase.js',
  './manifest.json', './icon.png', './arena.jpg', './crest.jpg'
];

self.addEventListener('install', e => {
  e.waitUntil(caches.open(C).then(c => c.addAll(ASSETS)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', e => {
  e.waitUntil(
    caches.keys()
      .then(ks => Promise.all(ks.filter(k => k.startsWith('siap-gr-') && k !== C).map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

// Rede primeiro (para receber atualizações), cache como reserva offline.
self.addEventListener('fetch', e => {
  const req = e.request;
  if (req.method !== 'GET' || new URL(req.url).origin !== self.location.origin) return;
  e.respondWith(
    fetch(req)
      .then(r => {
        const copy = r.clone();
        caches.open(C).then(c => c.put(req, copy)).catch(() => {});
        return r;
      })
      .catch(() => caches.match(req).then(r => r || caches.match('./index.html')))
  );
});
