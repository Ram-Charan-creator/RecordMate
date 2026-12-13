// RecordMate Service Worker (PWA shell + Web Push Notifications)
const CACHE_NAME = 'recordmate-static-v1';
const STATIC_ASSETS = [
  '/manifest.json',
  '/assets/logo-mark.png',
  '/assets/icon-192.png',
  '/assets/icon-512.png',
  '/assets/theme.css',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(STATIC_ASSETS)).catch(() => {})
  );
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith('/api/')) return;

  if (STATIC_ASSETS.includes(url.pathname)) {
    event.respondWith(
      caches.match(req).then((cached) => cached || fetch(req))
    );
  }
});

self.addEventListener('push', (event) => {
  let data = { title: 'RecordMate', body: 'You have a new update.', url: '/dashboard.html' };
  if (event.data) {
    try {
      data = { ...data, ...event.data.json() };
    } catch {
      try {
        data.body = event.data.text();
      } catch {}
    }
  }
  event.waitUntil(
    Promise.all([
      self.registration.showNotification(data.title || 'RecordMate', {
        body: data.body || '',
        icon: '/assets/icon-192.png',
        badge: '/assets/icon-192.png',
        data: { url: data.url || '/dashboard.html' },
      }),
      (async () => {
        try {
          if (self.navigator && self.navigator.setAppBadge) {
            await self.navigator.setAppBadge(1);
          } else if (self.registration && self.registration.setAppBadge) {
            await self.registration.setAppBadge(1);
          }
        } catch {}
      })(),
    ])
  );
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const targetUrl = (event.notification.data && event.notification.data.url) || '/dashboard.html';
  event.waitUntil(
    Promise.all([
      (async () => {
        try {
          if (self.navigator && self.navigator.clearAppBadge) {
            await self.navigator.clearAppBadge();
          }
        } catch {}
      })(),
      self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((clients) => {
        for (const client of clients) {
          if ('focus' in client) {
            client.navigate(targetUrl).catch(() => {});
            return client.focus();
          }
        }
        if (self.clients.openWindow) {
          return self.clients.openWindow(targetUrl);
        }
      }),
    ])
  );
});
