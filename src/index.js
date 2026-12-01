import {
  b64urlEncode,
  b64urlDecode,
  signJwt,
  verifyJwt,
  generateOtp,
  hashOtp,
  otpMatches,
  setSessionCookie,
  clearSessionCookie,
  sendOtpEmail,
  CATEGORIES,
  HANDOVER_SPOTS,
  isOrderParticipant,
  isCustomer,
  isWorker,
  maskChatBody,
  hasOffPlatformContact,
  computePlatformFee,
} from './lib/auth.js';
import { rateLimit, clientIp } from './lib/rateLimit.js';
import { validateImage, uploadImage, getImage, orderIdFromKey } from './lib/images.js';
import {
  verifyRazorpaySignature,
  createRazorpayOrder,
  releaseHoldToWorker,
  triggerRefund,
} from './lib/payments.js';

const ENC = new TextEncoder();

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json', ...extraHeaders },
  });
}

function corsHeaders(request) {
  const origin = request.headers.get('Origin') || '*';
  return {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Credentials': 'true',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
  };
}

function err(message, status, headers = {}) {
  return json({ error: message }, status, headers);
}

function now() {
  return Date.now();
}

function uuid() {
  return crypto.randomUUID();
}

async function getRequestUser(request, env) {
  const cookie = request.headers.get('cookie') || '';
  const m = cookie.match(/(?:^|;\s*)rm_sess=([^;]+)/);
  if (!m) return { user: null };
  const secret = env.JWT_SECRET || crypto.randomUUID();
  const payload = await verifyJwt(m[1], secret);
  if (!payload) return { user: null };
  const user = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(payload.sub).first();
  if (!user) return { user: null };
  return { user };
}

function requireAuth(handler) {
  return async (request, env, url, user) => {
    if (!user) return err('Authentication required', 401);
    return handler(request, env, url, user);
  };
}

function requireRole(role) {
  return (handler) =>
    requireAuth(async (request, env, url, user) => {
      if (user.role !== role) return err('Forbidden', 403);
      return handler(request, env, url, user);
    });
}

async function readJson(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

async function getOrder(env, id) {
  return env.DB.prepare('SELECT * FROM orders WHERE id = ?').bind(id).first();
}

async function getUserById(env, id) {
  return env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(id).first();
}

async function getUserByEmail(env, email) {
  return env.DB.prepare('SELECT * FROM users WHERE email = ?').bind(email).first();
}

async function upsertUser(env, email, displayName, role = 'USER') {
  let user = await getUserByEmail(env, email);
  if (!user) {
    const id = uuid();
    await env.DB.prepare(
      'INSERT INTO users (id, email, display_name, role, is_blocked, created_at) VALUES (?, ?, ?, ?, 0, ?)'
    ).bind(id, email, displayName || email.split('@')[0], role, now()).run();
    user = await getUserByEmail(env, email);
  }
  return user;
}

function authRateLimit(request) {
  return rateLimit(`auth:${clientIp(request)}`, 5, 60000);
}
function orderRateLimit(user) {
  return rateLimit(`orders:user:${user.id}`, 20, 60000);
}
function imageRateLimit(user) {
  return rateLimit(`images:user:${user.id}`, 20, 60000);
}
// ---------- Auth route handlers ----------

async function handleRequestOtp(request, env) {
  const rl = authRateLimit(request);
  if (!rl.allowed) return err('Too many requests', 429, { 'Retry-After': '60' });
  const body = await readJson(request);
  const email = String(body && body.email || '').trim().toLowerCase();
  if (!email || !email.includes('@')) return err('Valid college email required', 400);
  const domain = env.COLLEGE_EMAIL_DOMAIN;
  if (domain && !email.endsWith(`@${domain}`)) return err(`Only ${domain} emails are permitted`, 403);

  const otp = generateOtp();
  const otpHash = await hashOtp(otp);
  const expiresAt = now() + 10 * 60 * 1000;
  await env.DB.prepare(
    'INSERT INTO auth_otps (email, otp_hash, expires_at, attempts) VALUES (?, ?, ?, 0) ' +
    'ON CONFLICT(email) DO UPDATE SET otp_hash=excluded.otp_hash, expires_at=excluded.expires_at, attempts=0'
  ).bind(email, otpHash, expiresAt).run();

  const sent = await sendOtpEmail({ to: email, otp, env });
  const headers = { ...corsHeaders(request) };
  if (sent.devOtp) headers['X-Dev-OTP'] = sent.devOtp;
  return json({ accepted: true, message: 'OTP sent' }, 200, headers);
}

async function handleVerifyOtp(request, env) {
  const rl = authRateLimit(request);
  if (!rl.allowed) return err('Too many requests', 429, { 'Retry-After': '60' });
  const body = await readJson(request);
  const email = String(body && body.email || '').trim().toLowerCase();
  const otp = String(body && body.otp || '');
  if (!email || !otp) return err('Email and OTP required', 400);

  const row = await env.DB.prepare('SELECT * FROM auth_otps WHERE email = ?').bind(email).first();
  if (!row) return err('No OTP found for this email', 400);
  const attempts = Number(row.attempts || 0) + 1;
  if (attempts > 5) {
    await env.DB.prepare('DELETE FROM auth_otps WHERE email = ?').bind(email).run();
    return err('Too many failed attempts. Request a new OTP', 400);
  }
  if (now() > Number(row.expires_at)) {
    await env.DB.prepare('DELETE FROM auth_otps WHERE email = ?').bind(email).run();
    return err('OTP expired. Request a new one', 400);
  }
  const ok = await otpMatches(otp, row.otp_hash);
  if (!ok) {
    await env.DB.prepare('UPDATE auth_otps SET attempts = ? WHERE email = ?').bind(attempts, email).run();
    return err('Invalid OTP', 400);
  }

  const displayName = email.split('@')[0];
  const user = await upsertUser(env, email, displayName, 'USER');
  await env.DB.prepare('DELETE FROM auth_otps WHERE email = ?').bind(email).run();

  const secret = env.JWT_SECRET || crypto.randomUUID();
  const token = await signJwt(
    { sub: user.id, role: user.role, exp: Math.floor(now() / 1000) + 7 * 24 * 60 * 60 },
    secret
  );
  const secure = (env.COOKIE_SECURE || 'false') === 'true';
  return json(
    { ok: true, user: { id: user.id, email: user.email, display_name: user.display_name, role: user.role } },
    200,
    { ...corsHeaders(request), 'Set-Cookie': setSessionCookie(token, secure) }
  );
}

async function handleLogout(request, env, url, user) {
  return json({ ok: true }, 200, { ...corsHeaders(request), 'Set-Cookie': clearSessionCookie() });
}

async function handleMe(request, env, url, user) {
  return json(
    { user: { id: user.id, email: user.email, display_name: user.display_name, role: user.role } },
    200,
    corsHeaders(request)
  );
}
// ---------- Order route handlers ----------

async function handleListOrders(request, env, url, user) {
  const rl = orderRateLimit(user);
  if (!rl.allowed) return err('Too many requests', 429, { 'Retry-After': '60' });
  const scope = url.searchParams.get('scope');
  let orders;
  if (scope === 'mine') {
    orders = await env.DB.prepare(
      'SELECT * FROM orders WHERE customer_id = ? OR worker_id = ? ORDER BY created_at DESC LIMIT 100'
    ).bind(user.id, user.id).all();
  } else {
    orders = await env.DB.prepare(
      'SELECT * FROM orders WHERE status = ? AND customer_id != ? ORDER BY created_at DESC LIMIT 100'
    ).bind('OPEN', user.id).all();
  }
  return json({ orders: orders.results || [] }, 200, corsHeaders(request));
}

async function handleCreateOrder(request, env, url, user) {
  const rl = orderRateLimit(user);
  if (!rl.allowed) return err('Too many requests', 429, { 'Retry-After': '60' });
  const body = await readJson(request);
  if (!body) return err('Invalid body', 400);
  const { title, category, description, amount_inr, handover_spot, deadline_at } = body;
  if (!title || !CATEGORIES.includes(category)) return err('Valid category required', 400);
  if (!description || description.length < 5) return err('Description too short', 400);
  const amount = Number(amount_inr);
  if (!amount || amount <= 0) return err('Amount must be positive', 400);
  if (!HANDOVER_SPOTS.includes(handover_spot)) return err('Invalid handover spot', 400);
  const deadline = Number(deadline_at);
  if (!deadline || deadline <= now()) return err('Deadline must be in the future', 400);

  const platformFee = computePlatformFee(amount);
  const id = uuid();
  const created = now();
  await env.DB.prepare(
    'INSERT INTO orders (id, customer_id, worker_id, title, category, description, amount_inr, platform_fee_inr, handover_spot, handover_otp_hash, status, gateway_order_id, gateway_payment_id, proof_image_key, deadline_at, created_at, updated_at) ' +
    'VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?, NULL, ?, NULL, NULL, NULL, ?, ?, ?)'
  ).bind(id, user.id, title, category, description, amount, platformFee, handover_spot, 'OPEN', deadline, created, created).run();

  const order = await getOrder(env, id);
  return json({ order }, 201, corsHeaders(request));
}

async function handleGetOrder(request, env, url, user) {
  const id = orderIdFromPath(url.pathname);
  const order = await getOrder(env, id);
  if (!order) return err('Order not found', 404);
  if (!isOrderParticipant(user, order)) return err('Forbidden', 403);

  const customer = await getUserById(env, order.customer_id);
  const worker = order.worker_id ? await getUserById(env, order.worker_id) : null;

  let handoverOtp = null;
  if (order.handover_otp_hash && isCustomer(user, order)) {
    handoverOtp = order.handover_otp_hash;
  }

  return json(
    {
      order: { ...order, customer_name: customer ? customer.display_name : null, worker_name: worker ? worker.display_name : null, handover_otp: handoverOtp },
    },
    200,
    corsHeaders(request)
  );
}
async function handleAcceptOrder(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err('Order not found', 404);
  if (order.status !== 'OPEN') return err('Order is no longer open', 409);
  if (order.customer_id === user.id) return err('You cannot accept your own request', 403);
  if (user.role === 'ADMIN') return err('Admins cannot accept orders', 403);

  const rl = orderRateLimit(user);
  if (!rl.allowed) return err('Too many requests', 429, { 'Retry-After': '60' });

  const res = await env.DB.prepare(
    "UPDATE orders SET worker_id = ?, status = 'ACCEPTED', updated_at = ? WHERE id = ? AND status = 'OPEN' AND customer_id != ?"
  ).bind(user.id, now(), id, user.id).run();

  if (res.changes !== 1) return err('Order was accepted by someone else', 409);
  const updated = await getOrder(env, id);
  return json({ order: updated }, 200, corsHeaders(request));
}

async function handlePayOrder(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err('Order not found', 404);
  if (order.customer_id !== user.id) return err('Only the customer can pay', 403);
  if (order.status !== 'ACCEPTED') return err('Order must be ACCEPTED before payment', 409);

  const mode = (env.PAYMENTS_MODE || 'PILOT_OFFLINE').toUpperCase();
  if (mode === 'PILOT_OFFLINE' || !env.RAZORPAY_KEY_ID) {
    const otp = generateOtp();
    const otpHash = await hashOtp(otp);
    const gatewayPaymentId = `offline_${uuid()}`;
    await env.DB.prepare(
      "UPDATE orders SET status = 'PAID_LOCKED', handover_otp_hash = ?, gateway_payment_id = ?, updated_at = ? WHERE id = ? AND status = 'ACCEPTED'"
    ).bind(otpHash, gatewayPaymentId, now(), id).run();
    const updated = await getOrder(env, id);
    return json({ order: updated, offline: true, paymentId: gatewayPaymentId }, 200, corsHeaders(request));
  }

  try {
    const rzOrder = await createRazorpayOrder(env, {
      amountInr: order.amount_inr,
      receipt: `rm_${id}`,
      notes: { recordmate_order_id: id, customer_id: order.customer_id },
    });
    await env.DB.prepare(
      'UPDATE orders SET gateway_order_id = ?, updated_at = ? WHERE id = ? AND status = ?'
    ).bind(rzOrder.id, now(), id, 'ACCEPTED').run();
    return json(
      {
        razorpay_order_id: rzOrder.id,
        amount: order.amount_inr,
        currency: 'INR',
        key: env.RAZORPAY_KEY_ID,
        name: 'RecordMate',
        description: order.title,
        prefill: { email: user.email, name: user.display_name },
        order_id: id,
      },
      200,
      corsHeaders(request)
    );
  } catch (e) {
    console.error('Razorpay order creation failed', e);
    return err('Payment order creation failed', 502);
  }
}
// POST /api/webhooks/razorpay
async function handleRazorpayWebhook(request, env) {
  const signature = request.headers.get('X-Razorpay-Signature') || '';
  const body = await request.text();
  const valid = await verifyRazorpaySignature(env, body, signature);
  if (!valid) return err('Invalid signature', 401);
  let payload;
  try {
    payload = JSON.parse(body);
  } catch {
    return err('Invalid payload', 400);
  }
  const payment = payload.payload && payload.payload.payment && payload.payload.payment.entity;
  if (!payment) return json({ ok: true }, 200);

  const paymentId = payment.id;
  const existing = await env.DB.prepare('SELECT id FROM orders WHERE gateway_payment_id = ?').bind(paymentId).first();
  if (existing) return json({ ok: true }, 200);

  const rzOrderId = payment.order_id;
  const order = await env.DB.prepare('SELECT * FROM orders WHERE gateway_order_id = ?').bind(rzOrderId).first();
  if (!order) return json({ ok: true }, 200);

  if (eventName(payload) === 'payment.captured' || eventName(payload) === 'payment.authorized') {
    const otp = generateOtp();
    const otpHash = await hashOtp(otp);
    await env.DB.prepare(
      "UPDATE orders SET status = 'PAID_LOCKED', gateway_payment_id = ?, handover_otp_hash = ?, updated_at = ? WHERE id = ? AND gateway_order_id = ? AND status = 'ACCEPTED'"
    ).bind(paymentId, otpHash, now(), order.id, rzOrderId).run();
  }
  return json({ ok: true }, 200);
}

function eventName(payload) {
  return payload && payload.event ? String(payload.event) : '';
}

// POST /api/orders/:id/handover-ready   (worker only)
async function handleHandoverReady(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err('Order not found', 404);
  if (order.worker_id !== user.id) return err('Only the assigned worker can do this', 403);
  if (order.status !== 'PAID_LOCKED') return err('Order must be PAID_LOCKED', 409);

  const body = await readJson(request);
  const imageKey = body && body.image_key;
  if (!imageKey) return err('Proof image key required', 400);
  if (orderIdFromKey(imageKey) !== id) return err('Image does not belong to this order', 400);

  await env.DB.prepare(
    "UPDATE orders SET proof_image_key = ?, status = 'HANDOVER_READY', updated_at = ? WHERE id = ? AND status = 'PAID_LOCKED'"
  ).bind(imageKey, now(), id).run();
  const updated = await getOrder(env, id);
  return json({ order: updated }, 200, corsHeaders(request));
}

// POST /api/orders/:id/confirm-handover   (worker only)
async function handleConfirmHandover(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err('Order not found', 404);
  if (order.worker_id !== user.id) return err('Only the assigned worker can do this', 403);
  if (order.status !== 'HANDOVER_READY') return err('Order must be HANDOVER_READY', 409);

  const body = await readJson(request);
  const otp = String(body && body.otp || '');
  if (!otp) return err('OTP required', 400);
  if (!order.handover_otp_hash || !(await otpMatches(otp, order.handover_otp_hash))) {
    return err('Invalid handover OTP', 400);
  }

  const mode = (env.PAYMENTS_MODE || 'PILOT_OFFLINE').toUpperCase();
  await env.DB.prepare(
    "UPDATE orders SET status = 'COMPLETED', updated_at = ? WHERE id = ? AND status = 'HANDOVER_READY'"
  ).bind(now(), id).run();

  if (mode !== 'PILOT_OFFLINE' && env.RAZORPAY_KEY_ID && order.gateway_payment_id) {
    const worker = await getUserById(env, order.worker_id);
    try {
      await releaseHoldToWorker(env, worker && worker.gateway_account_id, order.amount_inr - order.platform_fee_inr, id);
    } catch (e) {
      console.error('Route transfer failed', e);
    }
  }
  const updated = await getOrder(env, id);
  return json({ order: updated }, 200, corsHeaders(request));
}
// POST /api/orders/:id/cancel
async function handleCancelOrder(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err('Order not found', 404);
  if (!isOrderParticipant(user, order)) return err('Forbidden', 403);
  if (order.status === 'COMPLETED' || order.status === 'CANCELLED') return err('Order cannot be cancelled', 409);

  if (order.status === 'OPEN' || order.status === 'ACCEPTED') {
    await env.DB.prepare(
      "UPDATE orders SET status = 'CANCELLED', updated_at = ? WHERE id = ? AND status IN ('OPEN', 'ACCEPTED')"
    ).bind(now(), id).run();
    const updated = await getOrder(env, id);
    return json({ order: updated }, 200, corsHeaders(request));
  }

  await env.DB.prepare("UPDATE orders SET status = 'DISPUTED', updated_at = ? WHERE id = ?").bind(now(), id).run();
  await env.DB.prepare(
    'INSERT INTO reports (id, order_id, reporter_id, reason, status, created_at) VALUES (?, ?, ?, ?, ?, ?)'
  ).bind(uuid(), id, user.id, 'Cancellation requested after payment - refund/dispute review', 'OPEN', now()).run();
  const updated = await getOrder(env, id);
  return json({ order: updated, routedToDispute: true }, 200, corsHeaders(request));
}

// POST /api/orders/:id/dispute
async function handleDispute(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err('Order not found', 404);
  if (!isOrderParticipant(user, order)) return err('Forbidden', 403);
  if (order.status === 'DISPUTED') return err('Already disputed', 409);

  await env.DB.prepare("UPDATE orders SET status = 'DISPUTED', updated_at = ? WHERE id = ?").bind(now(), id).run();
  await env.DB.prepare(
    'INSERT INTO reports (id, order_id, reporter_id, reason, status, created_at) VALUES (?, ?, ?, ?, ?, ?)'
  ).bind(uuid(), id, user.id, 'Dispute raised by order participant', 'OPEN', now()).run();
  const updated = await getOrder(env, id);
  return json({ order: updated }, 200, corsHeaders(request));
}

// GET /api/orders/:id/messages
async function handleGetMessages(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err('Order not found', 404);
  if (!isOrderParticipant(user, order)) return err('Forbidden', 403);

  const after = url.searchParams.get('after');
  const limit = Math.min(Number(url.searchParams.get('limit') || 50), 100);
  let q = 'SELECT * FROM messages WHERE order_id = ?';
  const params = [id];
  if (after) {
    q += ' AND created_at > ?';
    params.push(after);
  }
  q += ' ORDER BY created_at ASC LIMIT ?';
  params.push(limit);

  const res = await env.DB.prepare(q).bind(...params).all();
  const messages = (res.results || []).map((m) => ({
    id: m.id,
    sender_id: m.sender_id,
    body: m.body,
    image_key: m.image_key,
    created_at: m.created_at,
  }));
  return json({ messages }, 200, corsHeaders(request));
}

// POST /api/orders/:id/messages
async function handlePostMessage(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err('Order not found', 404);
  if (!isOrderParticipant(user, order)) return err('Forbidden', 403);
  if (!['PAID_LOCKED', 'HANDOVER_READY'].includes(order.status)) {
    return err('Chat only available after payment is locked', 403);
  }

  const body = await readJson(request);
  let text = String(body && body.body || '');
  if (!text && !(body && body.image_key)) return err('Message or image required', 400);

  if (hasOffPlatformContact(text)) {
    text = maskChatBody(text);
  }

  const msgId = uuid();
  const imageKey = body && body.image_key ? String(body.image_key) : null;
  if (imageKey && orderIdFromKey(imageKey) !== id) return err('Image does not belong to this order', 400);

  await env.DB.prepare(
    'INSERT INTO messages (id, order_id, sender_id, body, image_key, created_at) VALUES (?, ?, ?, ?, ?, ?)'
  ).bind(msgId, id, user.id, text, imageKey, now()).run();

  const sender = await getUserById(env, user.id);
  return json(
    {
      id: msgId,
      sender_id: user.id,
      sender_name: sender ? sender.display_name : 'You',
      body: text,
      image_key: imageKey,
      created_at: now(),
    },
    201,
    corsHeaders(request)
  );
}
// POST /api/images/upload
async function handleUploadImage(request, env, url, user) {
  const rl = imageRateLimit(user);
  if (!rl.allowed) return err('Too many requests', 429, { 'Retry-After': '60' });
  const body = await readJson(request);
  if (!body || !body.order_id || !body.data) return err('order_id and data required', 400);
  const order = await getOrder(env, body.order_id);
  if (!order) return err('Order not found', 404);
  if (!isOrderParticipant(user, order)) return err('Forbidden', 403);

  let bytes;
  try {
    bytes = Uint8Array.from(atob(body.data), (c) => c.charCodeAt(0));
  } catch {
    return err('Invalid image data', 400);
  }

  const result = await uploadImage(env, order.id, bytes, body.file_name || 'image');
  return json({ key: result.key, content_type: result.contentType, size: result.size }, 200, corsHeaders(request));
}

// GET /api/images/:key
async function handleGetImage(request, env, url, user, key) {
  const orderId = orderIdFromKey(key);
  if (!orderId) return err('Invalid image key', 400);
  const order = await getOrder(env, orderId);
  if (!order) return err('Image not found', 404);
  if (!isOrderParticipant(user, order)) return err('Forbidden', 403);

  const obj = await getImage(env, key);
  if (!obj) return err('Image not found in storage', 404);
  return new Response(obj.body, {
    status: 200,
    headers: {
      'Content-Type': obj.httpMetadata?.contentType || 'application/octet-stream',
      'Cache-Control': 'private, max-age=300',
      ...corsHeaders(request),
    },
  });
}

// GET /api/admin/disputes
async function handleAdminDisputes(request, env, url, user) {
  const orders = await env.DB.prepare(
    "SELECT * FROM orders WHERE status = 'DISPUTED' ORDER BY updated_at DESC LIMIT 100"
  ).all();
  const reports = await env.DB.prepare(
    "SELECT * FROM reports WHERE status = 'OPEN' ORDER BY created_at DESC LIMIT 100"
  ).all();
  return json({ disputes: orders.results || [], reports: reports.results || [] }, 200, corsHeaders(request));
}

// POST /api/admin/orders/:id/resolve
async function handleAdminResolve(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err('Order not found', 404);
  if (order.status !== 'DISPUTED') return err('Order is not disputed', 409);

  const body = await readJson(request);
  const action = body && body.action;
  const note = String(body && body.note || '');

  if (action === 'release') {
    await env.DB.prepare("UPDATE orders SET status = 'COMPLETED', updated_at = ? WHERE id = ?").bind(now(), id).run();
    const mode = (env.PAYMENTS_MODE || 'PILOT_OFFLINE').toUpperCase();
    if (mode !== 'PILOT_OFFLINE' && env.RAZORPAY_KEY_ID) {
      const worker = await getUserById(env, order.worker_id);
      try {
        await releaseHoldToWorker(env, worker && worker.gateway_account_id, order.amount_inr - order.platform_fee_inr, id);
      } catch {}
    }
  } else if (action === 'refund') {
    await env.DB.prepare("UPDATE orders SET status = 'CANCELLED', updated_at = ? WHERE id = ?").bind(now(), id).run();
    const mode = (env.PAYMENTS_MODE || 'PILOT_OFFLINE').toUpperCase();
    if (mode !== 'PILOT_OFFLINE' && env.RAZORPAY_KEY_ID && order.gateway_payment_id) {
      try {
        await triggerRefund(env, order.gateway_payment_id, order.amount_inr);
      } catch {}
    }
  } else {
    return err('Invalid action', 400);
  }

  await env.DB.prepare('UPDATE reports SET status = ?, admin_note = ? WHERE order_id = ? AND status = ?').bind('RESOLVED', note, id, 'OPEN').run();
  const updated = await getOrder(env, id);
  return json({ order: updated }, 200, corsHeaders(request));
}
// ---------------------------------------------------------------------------
// API dispatcher
// ---------------------------------------------------------------------------
// Order id from paths like /api/orders/:id or /api/orders/:id/:action
function orderIdFromPath(pathname) {
  const m = pathname.match(/^\/api\/orders\/([^/]+)(\/.*)?$/);
  return m ? m[1] : null;
}

async function handleApi(request, env, url, user) {
  const path = url.pathname;
  const method = request.method;
  const seg = path.slice(5).split('/').filter(Boolean);
  const resource = seg[0];

  // ---- public routes (no session) ----
  if (resource === 'auth') {
    const action = seg[1];
    if (action === 'request-otp' && method === 'POST') return handleRequestOtp(request, env);
    if (action === 'verify-otp' && method === 'POST') return handleVerifyOtp(request, env);
  }
  if (resource === 'webhooks' && seg[1] === 'razorpay' && method === 'POST') {
    return handleRazorpayWebhook(request, env);
  }

  if (!user) return err('Authentication required', 401);

  // ---- auth routes (session required) ----
  if (resource === 'auth') {
    const action = seg[1];
    if (action === 'logout' && method === 'POST') return handleLogout(request, env, url, user);
    if (action === 'me' && method === 'GET') return handleMe(request, env, url, user);
    return err('Not found', 404);
  }

  // ---- orders ----
  if (resource === 'orders') {
    if (seg.length === 1) {
      if (method === 'GET') return handleListOrders(request, env, url, user);
      if (method === 'POST') return handleCreateOrder(request, env, url, user);
    }
    if (seg.length === 2 && method === 'GET') return handleGetOrder(request, env, url, user);
    if (seg.length === 3 && method === 'POST') {
      const id = orderIdFromPath(path);
      const action = seg[2];
      if (action === 'accept') return handleAcceptOrder(request, env, url, user, id);
      if (action === 'pay') return handlePayOrder(request, env, url, user, id);
      if (action === 'handover-ready') return handleHandoverReady(request, env, url, user, id);
      if (action === 'confirm-handover') return handleConfirmHandover(request, env, url, user, id);
      if (action === 'cancel') return handleCancelOrder(request, env, url, user, id);
      if (action === 'dispute') return handleDispute(request, env, url, user, id);
      if (action === 'messages') {
        if (seg.length === 3) {
          // /api/orders/:id/messages
          const id2 = orderIdFromPath(path);
          if (method === 'GET') return handleGetMessages(request, env, url, user, id2);
          if (method === 'POST') return handlePostMessage(request, env, url, user, id2);
        }
      }
    }
    return err('Not found', 404);
  }

  // ---- images ----
  if (resource === 'images') {
    if (seg.length === 2 && seg[1] === 'upload' && method === 'POST') return handleUploadImage(request, env, url, user);
    if (seg.length === 2 && seg[1] !== 'upload' && method === 'GET') {
      return handleGetImage(request, env, url, user, seg[1]);
    }
    return err('Not found', 404);
  }

  // ---- admin ----
  if (resource === 'admin') {
    if (seg.length === 2 && seg[1] === 'disputes' && method === 'GET') {
      return requireRole('ADMIN')(handleAdminDisputes)(request, env, url, user);
    }
    if (seg.length === 4 && seg[1] === 'orders' && seg[3] === 'resolve' && method === 'POST') {
      return requireRole('ADMIN')(handleAdminResolve)(request, env, url, user, seg[2]);
    }
    return err('Not found', 404);
  }

  return err('Not found', 404);
}

// ---------------------------------------------------------------------------
// Static frontend (served same-origin so HttpOnly cookies work in dev & prod)
// ---------------------------------------------------------------------------
// Worker entry (API-only; frontend served on Cloudflare Pages)
// ---------------------------------------------------------------------------
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const method = request.method;

    if (method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders(request) });
    }

    if (url.pathname.startsWith('/api/')) {
      if (url.pathname === '/api/webhooks/razorpay') {
        return handleApi(request, env, url, null);
      }
      const { user } = await getRequestUser(request, env);
      return handleApi(request, env, url, user);
    }

    return new Response('Not found', { status: 404 });
  },
};