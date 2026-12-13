// RecordMate shared frontend client (Vanilla JS). No framework, no websockets.
const API_BASE = (window.API_BASE_URL || window.__API_BASE__ || '').replace(/\/$/, '') || window.location.origin;

async function api(path, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  let body = null;
  if (opts.body !== undefined && !(opts.body instanceof FormData) && typeof opts.body === 'object') {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(opts.body);
  } else {
    body = opts.body;
  }
  const res = await fetch(`${API_BASE}${path}`, {
    ...opts,
    headers,
    credentials: 'include',
    body,
  });
  const ct = res.headers.get('content-type') || '';
  const data = ct.includes('application/json') ? await res.json() : await res.text();
  if (res.status === 401 && !opts.skipAuthRedirect) {
    const p = window.location.pathname;
    if (p !== '/' && p !== '/index.html') {
      window.location.href = '/';
    }
  }
  return { ok: res.ok, status: res.status, data, headers: res.headers };
}

// ---------- Auth ----------
async function firebaseLogin(idToken, displayName, termsAccepted = false) {
  return api('/api/auth/firebase', {
    method: 'POST',
    body: { id_token: idToken, display_name: displayName || '', terms_accepted: Boolean(termsAccepted) },
    skipAuthRedirect: true,
  });
}
async function requestOtp(email) {
  return api('/api/auth/request-otp', { method: 'POST', body: { email }, skipAuthRedirect: true });
}
async function verifyOtp(email, otp, termsAccepted = false) {
  return api('/api/auth/verify-otp', {
    method: 'POST',
    body: { email, otp, terms_accepted: Boolean(termsAccepted) },
    skipAuthRedirect: true,
  });
}
async function requestPhoneOtp(phone) {
  return api('/api/auth/request-phone-otp', { method: 'POST', body: { phone }, skipAuthRedirect: true });
}
async function verifyPhoneOtp(phone, otp, termsAccepted = false) {
  return api('/api/auth/verify-phone-otp', {
    method: 'POST',
    body: { phone, otp, terms_accepted: Boolean(termsAccepted) },
    skipAuthRedirect: true,
  });
}
async function verifyPhoneFirebase(idToken) {
  return api('/api/profile/verify-phone-firebase', { method: 'POST', body: { id_token: idToken } });
}
async function getVerificationChallenge() {
  return api('/api/verification/challenge', { method: 'POST' });
}
async function submitVerificationPhoto(file) {
  const blob = await compressImage(file);
  if (!blob) return { ok: false, error: 'Image compression failed' };
  const arrayBuffer = await blob.arrayBuffer();
  return api('/api/verification/submit', {
    method: 'POST',
    body: {
      file_name: file.name || 'selfie.webp',
      content_type: blob.type,
      data: arrayBufferToBase64(arrayBuffer),
    },
  });
}
async function getAdminVerifications() {
  return api('/api/admin/verifications');
}
async function decideVerification(userId, decision, gender, note = '') {
  return api(`/api/admin/verifications/${encodeURIComponent(userId)}/decide`, {
    method: 'POST',
    body: { decision, gender, note },
  });
}
async function fetchAdminVerificationImageUrl(userId) {
  const res = await fetch(`${API_BASE}/api/admin/verifications/${encodeURIComponent(userId)}/image`, {
    credentials: 'include',
  });
  if (!res.ok) throw new Error('Unable to load verification photo');
  const blob = await res.blob();
  return URL.createObjectURL(blob);
}
async function logout() {
  const r = await api('/api/auth/logout', { method: 'POST', skipAuthRedirect: true });
  window.location.href = '/';
  return r;
}
async function me() {
  const r = await api('/api/auth/me', { skipAuthRedirect: true });
  return r && r.ok && r.data ? r.data.user : null;
}

// ---------- Profile & Wallet ----------
async function updateProfile(profile) {
  return api('/api/profile', { method: 'POST', body: profile });
}
async function getWallet() {
  const r = await api('/api/wallet');
  return r && r.ok && r.data ? r.data : null;
}

// ---------- Orders ----------
async function listOrders(scope) {
  const r = await api(`/api/orders${scope === 'mine' ? '?scope=mine' : ''}`);
  return r && r.ok && r.data ? (r.data.orders || []) : [];
}
async function createOrder(order) {
  return api('/api/orders', { method: 'POST', body: order });
}
async function getOrder(id) {
  return api(`/api/orders/${encodeURIComponent(id)}`);
}
async function acceptOrder(id) {
  return api(`/api/orders/${encodeURIComponent(id)}/accept`, { method: 'POST' });
}
async function createPayment(id) {
  return api(`/api/orders/${encodeURIComponent(id)}/create-payment`, { method: 'POST' });
}
async function payOrder(id) {
  return createPayment(id);
}
async function verifyPayment(id) {
  return api(`/api/orders/${encodeURIComponent(id)}/verify-payment`, { method: 'POST' });
}
async function verifyBooking(id) {
  return verifyPayment(id);
}
async function approveOrder(id) {
  return api(`/api/orders/${encodeURIComponent(id)}/approve`, { method: 'POST' });
}
async function retryPayout(id) {
  return api(`/api/admin/retry-payout/${encodeURIComponent(id)}`, { method: 'POST' });
}
async function handoverReady(id, imageKey) {
  return api(`/api/orders/${encodeURIComponent(id)}/handover-ready`, {
    method: 'POST',
    body: { image_key: imageKey },
  });
}
async function confirmHandover(id, otp) {
  return api(`/api/orders/${encodeURIComponent(id)}/confirm-handover`, {
    method: 'POST',
    body: { otp },
  });
}
async function cancelOrder(id) {
  return api(`/api/orders/${encodeURIComponent(id)}/cancel`, { method: 'POST' });
}
async function switchWorker(id) {
  return api(`/api/orders/${encodeURIComponent(id)}/switch-worker`, { method: 'POST' });
}
async function reopenOverdueOrder(id) {
  return api(`/api/orders/${encodeURIComponent(id)}/reopen-overdue`, { method: 'POST' });
}
async function disputeOrder(id, reason, utrImageKey) {
  return api(`/api/orders/${encodeURIComponent(id)}/dispute`, {
    method: 'POST',
    body: { reason: reason || '', utr_image_key: utrImageKey || null },
  });
}

// ---------- Messages (polling) ----------
async function fetchMessages(orderId, after) {
  const qs = after ? `?after=${encodeURIComponent(after)}` : '';
  const r = await api(`/api/orders/${encodeURIComponent(orderId)}/messages${qs}`);
  return r && r.ok && r.data ? (r.data.messages || []) : [];
}
async function postMessage(orderId, body, imageKey) {
  return api(`/api/orders/${encodeURIComponent(orderId)}/messages`, {
    method: 'POST',
    body: { body: body || '', image_key: imageKey || null },
  });
}

// ---------- Images (Private R2 via Worker Proxy) ----------
function arrayBufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  const chunkSize = 0x8000;
  let binary = '';
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

// Compress on canvas (<=1200px, WebP/JPEG <500KB), strips EXIF GPS metadata.
async function compressImage(file, { maxWidth = 1200, maxKB = 500 } = {}) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    const url = URL.createObjectURL(file);
    img.onload = () => {
      URL.revokeObjectURL(url);
      let w = img.width;
      let h = img.height;
      if (w > maxWidth) {
        h = Math.round((h * maxWidth) / w);
        w = maxWidth;
      }
      const canvas = document.createElement('canvas');
      canvas.width = w;
      canvas.height = h;
      const ctx = canvas.getContext('2d');
      ctx.drawImage(img, 0, 0, w, h);
      const attempt = (q) => {
        canvas.toBlob(
          (blob) => {
            if (!blob) {
              canvas.toBlob((jb) => resolve(jb), 'image/jpeg', q);
              return;
            }
            if (blob.size <= maxKB * 1024 || q <= 0.2) resolve(blob);
            else attempt(q - 0.15);
          },
          'image/webp',
          q
        );
      };
      attempt(0.85);
    };
    img.onerror = () => {
      URL.revokeObjectURL(url);
      reject(new Error('Could not decode image'));
    };
    img.src = url;
  });
}

async function uploadImage(file, orderId) {
  const blob = await compressImage(file);
  if (!blob) return { ok: false, error: 'Image compression failed' };
  const arrayBuffer = await blob.arrayBuffer();
  const r = await api('/api/images/upload', {
    method: 'POST',
    body: {
      order_id: orderId,
      file_name: file.name,
      content_type: blob.type,
      data: arrayBufferToBase64(arrayBuffer),
    },
  });
  if (r && r.ok && r.data) {
    return { ok: true, ...r.data };
  }
  return { ok: false, error: (r && r.data && r.data.error) || 'Upload failed' };
}

function imageUrl(key) {
  return `${API_BASE}/api/images/${encodeURIComponent(key)}`;
}

const _blobCache = new Map();
async function fetchProtectedImageUrl(key) {
  if (_blobCache.has(key)) return _blobCache.get(key);
  const res = await fetch(imageUrl(key), { credentials: 'include' });
  if (!res.ok) throw new Error('Failed to load protected image');
  const blob = await res.blob();
  const objUrl = URL.createObjectURL(blob);
  _blobCache.set(key, objUrl);
  return objUrl;
}

async function renderProtectedImage(imgEl, key) {
  try {
    const objUrl = await fetchProtectedImageUrl(key);
    imgEl.src = objUrl;
    imgEl.onclick = () => window.open(objUrl, '_blank');
  } catch {
    imgEl.alt = 'Unable to load image';
  }
}

// ---------- UI helpers ----------
function escapeHtml(s) {
  return String(s || '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  }[c]));
}
function spotLabel(s) {
  return String(s || '').replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
}
function catLabel(s) {
  const v = String(s || '');
  return v ? v.charAt(0) + v.slice(1).toLowerCase().replace(/_/g, ' ') : '';
}
function money(inr) {
  return '₹' + Number(inr || 0).toLocaleString('en-IN');
}
function statusBadge(status) {
  const map = {
    CREATED: 'bg-orange-100 text-orange-800',
    OPEN: 'bg-orange-100 text-orange-800',
    PAID_ESCROW: 'bg-indigo-100 text-indigo-800',
    ACCEPTED: 'bg-blue-100 text-blue-800',
    HANDOVER_SUBMITTED: 'bg-purple-100 text-purple-800',
    HANDOVER_READY: 'bg-purple-100 text-purple-800',
    COMPLETED_APPROVED: 'bg-teal-100 text-teal-800',
    PAYOUT_QUEUED: 'bg-yellow-100 text-yellow-800',
    PAID_OUT: 'bg-green-100 text-green-800',
    COMPLETED: 'bg-green-100 text-green-800',
    CANCELLED: 'bg-red-100 text-red-800',
    DISPUTED: 'bg-gray-100 text-gray-800',
  };
  return map[status] || 'bg-gray-100 text-gray-800';
}
function relativeTime(ts) {
  if (!ts) return '';
  const d = new Date(Number(ts));
  return d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

// ---------- Theme (Light / Dark) ----------
function getTheme() {
  try {
    return localStorage.getItem('rm_theme') === 'dark' ? 'dark' : 'light';
  } catch {
    return 'light';
  }
}
function applyTheme(theme) {
  const isDark = theme === 'dark';
  document.documentElement.classList.toggle('dark', isDark);
  try {
    localStorage.setItem('rm_theme', isDark ? 'dark' : 'light');
  } catch {}
  return isDark ? 'dark' : 'light';
}
function toggleTheme() {
  return applyTheme(getTheme() === 'dark' ? 'light' : 'dark');
}
applyTheme(getTheme());

// ---------- PWA Service Worker + Install + Web Push ----------
let _swRegistration = null;
let _deferredInstallPrompt = null;

function isStandaloneMode() {
  return (
    window.matchMedia('(display-mode: standalone)').matches ||
    Boolean(window.navigator.standalone)
  );
}

function isIosSafari() {
  const ua = navigator.userAgent || '';
  const iOS = /iPhone|iPad|iPod/i.test(ua);
  const webkit = /WebKit/i.test(ua) && !/CriOS|FxiOS/i.test(ua);
  return iOS && webkit;
}

if ('serviceWorker' in navigator) {
  window.addEventListener('load', () => {
    navigator.serviceWorker
      .register('/sw.js')
      .then((reg) => {
        _swRegistration = reg;
      })
      .catch(() => {});
  });
}

function initPwaInstall(btnId, tipId) {
  const btn = document.getElementById(btnId);
  const tip = tipId ? document.getElementById(tipId) : null;
  if (!btn || isStandaloneMode()) return;

  if (isIosSafari()) {
    btn.classList.remove('hidden');
    btn.onclick = () => {
      if (tip) tip.classList.toggle('hidden');
      else alert('On iPhone/iPad: tap the Share button at the bottom of Safari, then tap "Add to Home Screen".');
    };
  }

  window.addEventListener('beforeinstallprompt', (e) => {
    e.preventDefault();
    _deferredInstallPrompt = e;
    btn.classList.remove('hidden');
    btn.onclick = async () => {
      if (!_deferredInstallPrompt) return;
      _deferredInstallPrompt.prompt();
      try {
        await _deferredInstallPrompt.userChoice;
      } catch {}
      _deferredInstallPrompt = null;
      btn.classList.add('hidden');
    };
  });

  window.addEventListener('appinstalled', () => {
    btn.classList.add('hidden');
    if (tip) tip.classList.add('hidden');
  });
}

function urlBase64ToUint8Array(base64String) {
  const padding = '='.repeat((4 - (base64String.length % 4)) % 4);
  const base64 = (base64String + padding).replace(/-/g, '+').replace(/_/g, '/');
  const rawData = atob(base64);
  const outputArray = new Uint8Array(rawData.length);
  for (let i = 0; i < rawData.length; i++) {
    outputArray[i] = rawData.charCodeAt(i);
  }
  return outputArray;
}

async function enableWebPushAlerts() {
  if (!('Notification' in window) || !('serviceWorker' in navigator) || !('PushManager' in window)) {
    return { ok: false, error: 'Push notifications are not supported on this browser.' };
  }
  const perm = await Notification.requestPermission();
  if (perm !== 'granted') {
    return { ok: false, error: 'Notification permission was denied.' };
  }
  const reg = _swRegistration || (await navigator.serviceWorker.ready);
  let pubKey = window.VAPID_PUBLIC_KEY || '';
  if (!pubKey) {
    const r = await api('/api/push/vapid-public-key', { skipAuthRedirect: true });
    pubKey = (r && r.data && r.data.publicKey) || '';
  }
  if (!pubKey) return { ok: false, error: 'Push key missing on server.' };
  let sub = await reg.pushManager.getSubscription();
  if (!sub) {
    sub = await reg.pushManager.subscribe({
      userVisibleOnly: true,
      applicationServerKey: urlBase64ToUint8Array(pubKey),
    });
  }
  const res = await api('/api/push/subscribe', { method: 'POST', body: sub.toJSON() });
  return res && res.ok ? { ok: true } : { ok: false, error: 'Could not save push subscription.' };
}

// ---------- Instagram-style Notification Bell + Real-time Toast + App Badge ----------
async function getNotifications(after) {
  const qs = after ? `?after=${encodeURIComponent(after)}` : '';
  const r = await api(`/api/notifications${qs}`, { skipAuthRedirect: true });
  return r && r.ok && r.data ? r.data : { notifications: [], unread_count: 0 };
}

async function markNotificationsRead() {
  return api('/api/notifications/mark-read', { method: 'POST', skipAuthRedirect: true });
}

function syncAppIconBadge(count) {
  try {
    const n = Number(count || 0);
    if (n > 0 && navigator.setAppBadge) {
      navigator.setAppBadge(n).catch(() => {});
    } else if (n === 0 && navigator.clearAppBadge) {
      navigator.clearAppBadge().catch(() => {});
    }
  } catch {}
}

function initNotificationBell({ mountId = 'notifBellMount', onNewNotification } = {}) {
  const mount = document.getElementById(mountId);
  if (!mount) return null;

  mount.className = 'relative';
  mount.innerHTML = `
    <button id="rmBellBtn" type="button" aria-label="Notifications" class="relative p-2 rounded-lg border border-gray-200 bg-white hover:border-orange-400 text-gray-700 flex items-center justify-center">
      <svg class="w-5 h-5" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24">
        <path stroke-linecap="round" stroke-linejoin="round" d="M15 17h5l-1.4-1.4A2 2 0 0 1 18 14.2V11a6 6 0 1 0-12 0v3.2a2 2 0 0 1-.6 1.4L4 17h5m6 0v1a3 3 0 1 1-6 0v-1m6 0H9"/>
      </svg>
      <span id="rmNotifBadge" class="hidden absolute -top-1.5 -right-1.5 bg-red-600 text-white text-[10px] font-bold min-w-[18px] h-[18px] rounded-full flex items-center justify-center px-1 shadow-sm">0</span>
    </button>
    <div id="rmNotifDrawer" class="hidden fixed sm:absolute right-3 sm:right-0 top-14 sm:top-11 w-[calc(100vw-1.5rem)] sm:w-80 bg-white border border-gray-200 rounded-xl shadow-xl z-50 overflow-hidden">
      <div class="px-3.5 py-2.5 border-b border-gray-100 flex items-center justify-between bg-gray-50">
        <span class="font-bold text-xs text-gray-900">Notifications</span>
        <span class="text-[10px] font-semibold text-orange-600">Live</span>
      </div>
      <div id="rmNotifList" class="max-h-96 overflow-y-auto divide-y divide-gray-100">
        <div class="p-4 text-center text-xs text-gray-500">No notifications yet.</div>
      </div>
    </div>
  `;

  let toastEl = document.getElementById('rmNotifToast');
  if (!toastEl) {
    toastEl = document.createElement('div');
    toastEl.id = 'rmNotifToast';
    toastEl.className =
      'hidden fixed top-16 right-4 z-50 bg-white border-2 border-orange-500 shadow-xl rounded-xl p-3 max-w-xs w-[calc(100vw-2rem)] cursor-pointer';
    document.body.appendChild(toastEl);
  }

  const bellBtn = document.getElementById('rmBellBtn');
  const badgeEl = document.getElementById('rmNotifBadge');
  const drawerEl = document.getElementById('rmNotifDrawer');
  const listEl = document.getElementById('rmNotifList');

  let items = [];
  let unreadCount = 0;
  let initialized = false;
  const knownIds = new Set();
  const freshlySeenIds = new Set();
  let toastTimer = null;

  function renderBadge(count) {
    const n = Number(count || 0);
    syncAppIconBadge(n);
    if (n > 0) {
      badgeEl.textContent = n > 99 ? '99+' : String(n);
      badgeEl.classList.remove('hidden');
    } else {
      badgeEl.classList.add('hidden');
    }
  }

  function renderList() {
    if (!items.length) {
      listEl.innerHTML = '<div class="p-4 text-center text-xs text-gray-500">No notifications yet.</div>';
      return;
    }
    listEl.innerHTML = '';
    for (const n of items) {
      const a = document.createElement('a');
      a.href = n.url || '/dashboard.html';
      const isFresh = Number(n.is_read) === 0 || freshlySeenIds.has(n.id);
      a.className =
        'block px-3.5 py-2.5 hover:bg-orange-50 transition-colors ' +
        (isFresh ? 'bg-orange-50/70' : 'bg-white');
      a.innerHTML = `
        <div class="flex items-start gap-2">
          ${isFresh ? '<span class="mt-1.5 w-2 h-2 rounded-full bg-orange-500 shrink-0"></span>' : '<span class="mt-1.5 w-2 h-2 rounded-full bg-transparent shrink-0"></span>'}
          <div class="min-w-0 flex-1">
            <div class="text-xs font-semibold text-gray-900 truncate">${escapeHtml(n.title)}</div>
            <div class="text-xs text-gray-600 mt-0.5 leading-snug">${escapeHtml(n.body)}</div>
            <div class="text-[10px] text-gray-400 mt-1">${relativeTime(n.created_at)}</div>
          </div>
        </div>
      `;
      listEl.appendChild(a);
    }
  }

  function showToast(n) {
    toastEl.innerHTML = `
      <div class="flex items-start gap-2.5">
        <span class="w-2.5 h-2.5 mt-1 rounded-full bg-red-600 shrink-0"></span>
        <div class="min-w-0 flex-1">
          <div class="text-xs font-bold text-gray-900 truncate">${escapeHtml(n.title)}</div>
          <div class="text-xs text-gray-600 mt-0.5 line-clamp-2">${escapeHtml(n.body)}</div>
          <div class="text-[10px] text-orange-600 font-semibold mt-1">Tap to view &rarr;</div>
        </div>
      </div>
    `;
    toastEl.classList.remove('hidden');
    toastEl.onclick = async () => {
      toastEl.classList.add('hidden');
      await markNotificationsRead();
      renderBadge(0);
      window.location.href = n.url || '/dashboard.html';
    };
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toastEl.classList.add('hidden'), 5500);
  }

  async function poll() {
    if (document.visibilityState === 'hidden') return;
    const data = await getNotifications();
    const fetched = data.notifications || [];
    const newUnread = [];
    for (const n of fetched) {
      if (!knownIds.has(n.id)) {
        knownIds.add(n.id);
        if (initialized && Number(n.is_read) === 0) {
          newUnread.push(n);
        }
      }
    }
    items = fetched;
    unreadCount = Number(data.unread_count || 0);

    const drawerOpen = !drawerEl.classList.contains('hidden');
    if (drawerOpen && unreadCount > 0) {
      for (const n of items) {
        if (Number(n.is_read) === 0) freshlySeenIds.add(n.id);
      }
      unreadCount = 0;
      renderBadge(0);
      markNotificationsRead();
    } else {
      renderBadge(unreadCount);
    }

    renderList();

    if (newUnread.length) {
      if (!drawerOpen) showToast(newUnread[0]);
      if (typeof onNewNotification === 'function') onNewNotification(newUnread);
    }
    initialized = true;
  }

  bellBtn.onclick = async (e) => {
    e.stopPropagation();
    const willOpen = drawerEl.classList.contains('hidden');
    drawerEl.classList.toggle('hidden', !willOpen);
    if (willOpen) {
      if (unreadCount > 0) {
        for (const n of items) {
          if (Number(n.is_read) === 0) freshlySeenIds.add(n.id);
        }
        unreadCount = 0;
        renderBadge(0);
        renderList();
        await markNotificationsRead();
      } else {
        renderList();
      }
    }
  };

  document.addEventListener('click', (e) => {
    if (!mount.contains(e.target)) {
      drawerEl.classList.add('hidden');
    }
  });

  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') poll();
  });

  poll();
  const timer = setInterval(poll, 5000);
  return { poll, stop: () => clearInterval(timer) };
}
