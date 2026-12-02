// オフラインでも開けるようにするための Service Worker
// ページを更新したら VERSION の数字を上げると、古いキャッシュが入れ替わります
const VERSION = 'v25';
const SHELL = ['/', '/index.html', '/terms', '/privacy', '/manifest.webmanifest', '/icon.svg', '/icon-192.png', '/icon-512.png'];

self.addEventListener('install', e => {
  e.waitUntil(caches.open(VERSION).then(c => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', e => {
  e.waitUntil(
    caches.keys().then(keys => Promise.all(keys.filter(k => k !== VERSION && k !== 'fonts').map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', e => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  // 共有データは常にサーバーから（キャッシュしない）
  if (url.pathname.startsWith('/api/')) return;
  // ページ本体：まずネットから、つながらなければキャッシュ
  if (req.mode === 'navigate') {
    e.respondWith(
      fetch(req).then(res => { const copy = res.clone(); caches.open(VERSION).then(c => c.put(url.pathname === '/' ? '/index.html' : url.pathname, copy)); return res; })
        .catch(async () => (await caches.match(url.pathname === '/' ? '/index.html' : url.pathname)) || caches.match('/index.html'))
    );
    return;
  }
  // フォント：キャッシュを使いつつ裏で更新
  if (url.hostname === 'fonts.googleapis.com' || url.hostname === 'fonts.gstatic.com') {
    e.respondWith(caches.open('fonts').then(async c => {
      const hit = await c.match(req);
      const net = fetch(req).then(res => { c.put(req, res.clone()); return res; }).catch(() => hit);
      return hit || net;
    }));
    return;
  }
  // そのほか同じサイトのファイル：キャッシュ優先
  if (url.origin === location.origin) {
    e.respondWith(caches.match(req).then(hit => hit || fetch(req)));
  }
});
