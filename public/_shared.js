// RecordMate shared frontend client (Vanilla JS). No framework, no websockets.
const API_BASE = (window.__API_BASE__ || '').replace(/\/$/, '') || window.location.origin;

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
  if (res.status === 401) {
    if (window.location.pathname !== '/') window.location.href = '/';
    return null;
  }
  return { ok: res.ok, status: res.status, data };
}

// ---------- Auth ----------
async function requestOtp(email) {
  return api('/api/auth/request-otp', { method: 'POST', body: { email } });
}
async function verifyOtp(email, otp) {
  return api('/api/auth/verify-otp', { method: 'POST', body: { email, otp } });
}
async function logout() {
  const r = await api('/api/auth/logout', { method: 'POST' });
  window.location.href = '/';
  return r;
}
async function me() {
  const r = await api('/api/auth/me');
  return r && r.ok ? r.data : null;
}

// ---------- Orders ----------
async function listOrders(scope) {
  const r = await api(`/api/orders${scope === 'mine' ? '?scope=mine' : ''}`);
  return r && r.ok ? r.data : [];
}
async function createOrder(order) {
  return api('/api/orders', { method: 'POST', body: order });
}
async function getOrder(id) {
  const r = await api(`/api/orders/${id}`);
  return r && r.ok ? r.data : null;
}
async function acceptOrder(id) {
  return api(`/api/orders/${id}/accept`, { method: 'POST' });
}
async function payOrder(id) {
  return api(`/api/orders/${id}/pay`, { method: 'POST' });
}
async function handoverReady(id, imageKey) {
  return api(`/api/orders/${id}/handover-ready`, { method: 'POST', body: { image_key: imageKey } });
}
async function confirmHandover(id, otp) {
  return api(`/api/orders/${id}/confirm-handover`, { method: 'POST', body: { otp } });
}
async function cancelOrder(id) {
  return api(`/api/orders/${id}/cancel`, { method: 'POST' });
}
async function disputeOrder(id) {
  return api(`/api/orders/${id}/dispute`, { method: 'POST' });
}

// ---------- Messages (polling) ----------
async function fetchMessages(orderId, after) {
  const r = await api(`/api/orders/${orderId}/messages${after ? `?after=${after}` : ''}`);
  return r && r.ok ? (r.data || []) : [];
}
async function postMessage(orderId, body, imageKey) {
  return api(`/api/orders/${orderId}/messages`, { method: 'POST', body: { body, image_key: imageKey || null } });
}

// ---------- Images ----------
// Compress on canvas (<=1200px, WebP <500KB), strips EXIF GPS metadata.
async function compressImage(file, { maxWidth = 1200, maxKB = 500 } = {}) {
  return new Promise((resolve) => {
    const img = new Image();
    const url = URL.createObjectURL(file);
    img.onload = () => {
      URL.revokeObjectURL(url);
      let w = img.width, h = img.height;
      if (w > maxWidth) { h = Math.round((h * maxWidth) / w); w = maxWidth; }
      const canvas = document.createElement('canvas');
      canvas.width = w; canvas.height = h;
      const ctx = canvas.getContext('2d');
      ctx.drawImage(img, 0, 0, w, h);
      const attempt = (q) => {
        canvas.toBlob((blob) => {
          if (!blob || blob.size <= maxKB * 1024 || q <= 0.1) resolve(blob);
          else attempt(q - 0.1);
        }, 'image/webp', q);
      };
      attempt(0.85);
    };
    img.src = url;
  });
}

async function uploadImage(file, orderId) {
  const blob = await compressImage(file);
  const arrayBuffer = await blob.arrayBuffer();
  const r = await api('/api/images/upload', {
    method: 'POST',
    body: { order_id: orderId, file_name: file.name, content_type: blob.type, data: btoa(String.fromCharCode(...new Uint8Array(arrayBuffer))) },
  });
  return r && r.ok ? r.data : null;
}

function imageUrl(key) {
  return `${API_BASE}/api/images/${encodeURIComponent(key)}`;
}

// ---------- UI helpers ----------
function money(inr) {
  return '₹' + Number(inr || 0).toLocaleString('en-IN');
}
function statusBadge(status) {
  const map = {
    OPEN: 'bg-orange-100 text-orange-800',
    ACCEPTED: 'bg-blue-100 text-blue-800',
    PAID_LOCKED: 'bg-indigo-100 text-indigo-800',
    HANDOVER_READY: 'bg-purple-100 text-purple-800',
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
