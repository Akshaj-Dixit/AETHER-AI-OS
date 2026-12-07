// public/sw.js — A.E.T.H.E.R. v2.0 Network-First Service Worker
const CACHE_NAME = 'aether-os-v2.0';
const CORE_ASSETS = [
  '/',
  '/index.html',
  '/styles.css',
  '/app.js',
  '/jarvis.js',
  '/studios.js',
  '/manifest.json',
  '/logo.png'
];

self.addEventListener('install', (event) => {
  self.skipWaiting();
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(CORE_ASSETS).catch(() => {}))
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.map((k) => (k !== CACHE_NAME ? caches.delete(k) : null)))
    )
  );
  self.clients.claim();
});

// Network-First for UI files, NEVER cache /api/ requests
self.addEventListener('fetch', (event) => {
  if (event.request.method !== 'GET') return;
  if (event.request.url.includes('/api/')) return;

  event.respondWith(
    fetch(event.request)
      .then((res) => {
        if (res && res.status === 200) {
          const clone = res.clone();
          caches.open(CACHE_NAME).then((cache) => cache.put(event.request, clone));
        }
        return res;
      })
      .catch(() => caches.match(event.request))
  );
});

self.addEventListener('sync', (event) => {
  if (event.tag === 'aether-sync') event.waitUntil(Promise.resolve());
});

self.addEventListener('periodicsync', (event) => {
  if (event.tag === 'aether-periodic') event.waitUntil(Promise.resolve());
});

self.addEventListener('push', (event) => {
  const body = event.data ? event.data.text() : 'A.E.T.H.E.R. AI OS Active';
  event.waitUntil(
    self.registration.showNotification('A.E.T.H.E.R. AI OS', { body, icon: '/logo.png' })
  );
});
