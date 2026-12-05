import {
  signJwt,
  verifyJwt,
  generateOtp,
  hashOtp,
  otpMatches,
  cookieOptions,
  setSessionCookie,
  clearSessionCookie,
  sendOtpEmail,
  CATEGORIES,
  HANDOVER_SPOTS,
  isValidUpiId,
  isValidIfsc,
  isValidBankAccount,
  computeSplitAmounts,
  isOrderParticipant,
  isCustomer,
  maskChatBody,
  hasOffPlatformContact,
} from './lib/auth.js';
import { rateLimit, clientIp } from './lib/rateLimit.js';
import { uploadImage, getImage, orderIdFromKey } from './lib/images.js';
import {
  verifyCashfreeWebhookSignature,
  createCashfreeOrder,
  getCashfreeOrder,
  getCashfreeOrderPayments,
  triggerCashfreeRefund,
  initiateCashfreePayoutTransfer,
  getPgCredentials,
  getPayoutCredentials,
} from './lib/payments.js';
import { verifyFirebaseIdToken } from './lib/firebase.js';

function now() {
  return Date.now();
}

function uuid() {
  return crypto.randomUUID();
}

function shortOrderId() {
  return crypto.randomUUID().replace(/-/g, '').slice(0, 24);
}

const PAID_STATES = ['PAID_ESCROW', 'BOOKING_PAID', 'PAID_LOCKED'];
const APPROVABLE_STATES = ['ACCEPTED', 'HANDOVER_SUBMITTED', 'HANDOVER_READY'];
const ACTIVE_CHAT_STATES = ['PAID_ESCROW', 'ACCEPTED', 'HANDOVER_SUBMITTED', 'HANDOVER_READY', 'BOOKING_PAID', 'PAID_LOCKED'];
const COMPLETED_STATES = ['COMPLETED_APPROVED', 'PAYOUT_QUEUED', 'PAID_OUT', 'COMPLETED'];

function resolveAllowedOrigins(env) {
  const raw = env.ALLOWED_ORIGIN || env.APP_ORIGIN || 'https://recordmate.proveit.co.in';
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function corsHeaders(request, env, extra = {}) {
  const allowed = resolveAllowedOrigins(env);
  const reqOrigin = request.headers.get('Origin') || '';
  const allowOrigin = allowed.includes(reqOrigin) ? reqOrigin : allowed[0];
  return {
    'Access-Control-Allow-Origin': allowOrigin,
    'Access-Control-Allow-Credentials': 'true',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Access-Control-Expose-Headers': 'X-Dev-OTP',
    Vary: 'Origin',
    ...extra,
  };
}

function withCors(response, request, env) {
  const headers = new Headers(response.headers);
  const cors = corsHeaders(request, env);
  for (const [k, v] of Object.entries(cors)) {
    headers.set(k, v);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json', ...extraHeaders },
  });
}

function err(message, status = 400, extraHeaders = {}, extraBody = {}) {
  return json({ error: message, ...extraBody }, status, extraHeaders);
}

function sanitizeOrder(order, user = null) {
  if (!order) return null;
  const { handover_otp_hash, handover_otp_plain, ...safe } = order;
  safe.total_amount = Number(order.total_amount || order.amount_inr || 0);
  safe.platform_fee = Number(order.platform_fee || order.platform_fee_inr || 0);
  safe.worker_payout = Number(order.worker_payout || Math.max(0, safe.total_amount - safe.platform_fee));
  safe.cf_order_id = order.cf_order_id || order.gateway_order_id || null;
  safe.cf_transfer_id = order.cf_transfer_id || null;
  if (
    user &&
    isCustomer(user, order) &&
    handover_otp_plain &&
    [...PAID_STATES, ...APPROVABLE_STATES, ...COMPLETED_STATES].includes(order.status)
  ) {
    safe.handover_otp = handover_otp_plain;
  }
  return safe;
}

function hasWorkerPayoutDetails(worker) {
  if (!worker) return false;
  const upi = worker.payout_upi_id || worker.payout_upi || '';
  const bankAcc = worker.payout_bank_account || '';
  const ifsc = worker.payout_ifsc || '';
  return isValidUpiId(upi) || (isValidBankAccount(bankAcc) && isValidIfsc(ifsc));
}

async function getRequestUser(request, env) {
  const cookie = request.headers.get('cookie') || '';
  const m = cookie.match(/(?:^|;\s*)rm_sess=([^;]+)/);
  if (!m) return { user: null };
  const secret = env.JWT_SECRET;
  if (!secret) return { user: null };
  const payload = await verifyJwt(m[1], secret);
  if (!payload || !payload.sub) return { user: null };
  const user = await env.DB.prepare('SELECT * FROM users WHERE id = ?').bind(payload.sub).first();
  if (!user || user.is_blocked) return { user: null };
  return { user };
}

function requireRole(role) {
  return (handler) => async (request, env, url, user, ...args) => {
    if (!user) return err('Authentication required', 401);
    if (user.role !== role) return err('Forbidden', 403);
    return handler(request, env, url, user, ...args);
  };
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
    )
      .bind(id, email, displayName || email.split('@')[0], role, now())
      .run();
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

// ---------- Health route ----------

async function handleHealth(env) {
  let dbOk = false;
  let r2Ok = false;
  try {
    const row = await env.DB.prepare('SELECT 1 AS ok').first();
    dbOk = Boolean(row && row.ok === 1);
  } catch {
    dbOk = false;
  }
  try {
    await env.BUCKET.list({ limit: 1 });
    r2Ok = true;
  } catch {
    r2Ok = false;
  }
  const ok = dbOk && r2Ok;
  const pgCreds = getPgCredentials(env);
  const payoutCreds = getPayoutCredentials(env);
  return json(
    {
      ok,
      db: dbOk,
      r2: r2Ok,
      payments_mode: (env.PAYMENTS_MODE || 'CASHFREE').toUpperCase(),
      cashfree_env: String(env.CASHFREE_ENV || 'sandbox').toLowerCase(),
      cashfree_configured: Boolean(pgCreds.appId && pgCreds.secretKey),
      payouts_configured: Boolean(payoutCreds.clientId && payoutCreds.clientSecret),
      commission_percent: Number(env.PLATFORM_COMMISSION_PERCENT || 12),
    },
    ok ? 200 : 503
  );
}

// ---------- Auth route handlers ----------

function userProfilePayload(user) {
  return {
    id: user.id,
    display_name: user.display_name,
    role: user.role,
    campus_name: user.campus_name || '',
    payout_name: user.payout_name || '',
    payout_upi_id: user.payout_upi_id || user.payout_upi || '',
    payout_upi: user.payout_upi_id || user.payout_upi || '',
    payout_bank_account: user.payout_bank_account || '',
    payout_ifsc: user.payout_ifsc || '',
  };
}

async function issueSessionResponse(request, env, user) {
  if (!env.JWT_SECRET) {
    return err('Server JWT secret not configured', 500);
  }
  const token = await signJwt(
    { sub: user.id, role: user.role, exp: Math.floor(now() / 1000) + 30 * 24 * 60 * 60 },
    env.JWT_SECRET
  );
  return json(
    {
      ok: true,
      user: userProfilePayload(user),
    },
    200,
    { 'Set-Cookie': setSessionCookie(token, cookieOptions(request, env)) }
  );
}

async function handleFirebaseAuth(request, env) {
  const rl = rateLimit(`fb:${clientIp(request)}`, 20, 60000);
  if (!rl.allowed) return err('Too many requests', 429, { 'Retry-After': '60' });

  const body = await readJson(request);
  const idToken = body && body.id_token ? String(body.id_token).trim() : '';
  if (!idToken) return err('Firebase id_token required', 400);

  const projectId = env.FIREBASE_PROJECT_ID;
  if (!projectId) return err('Firebase project not configured', 500);

  let verified;
  try {
    verified = await verifyFirebaseIdToken(idToken, projectId, {
      jwks: env.__FIREBASE_JWKS || null,
    });
  } catch (e) {
    console.error('Firebase verification error:', e);
    return err('Unable to verify Firebase sign-in', 502);
  }
  if (!verified) return err('Invalid or expired Firebase sign-in token', 401);

  const customName = body && body.display_name ? String(body.display_name).trim().slice(0, 50) : '';
  const displayName = verified.name || customName || verified.email.split('@')[0];
  const user = await upsertUser(env, verified.email, displayName, 'USER');
  if (user.is_blocked) return err('Account is blocked', 403);

  return issueSessionResponse(request, env, user);
}

async function handleRequestOtp(request, env) {
  const rl = authRateLimit(request);
  if (!rl.allowed) return err('Too many requests', 429, { 'Retry-After': '60' });
  const body = await readJson(request);
  const email = String((body && body.email) || '').trim().toLowerCase();
  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return err('Valid email required', 400);
  }
  const domain = env.COLLEGE_EMAIL_DOMAIN;
  if (domain && !email.endsWith(`@${domain}`)) {
    return err(`Only @${domain} emails are permitted`, 403);
  }

  const otp = generateOtp();
  const otpHash = await hashOtp(otp);
  const expiresAt = now() + 10 * 60 * 1000;
  await env.DB.prepare(
    'INSERT INTO auth_otps (email, otp_hash, expires_at, attempts) VALUES (?, ?, ?, 0) ' +
      'ON CONFLICT(email) DO UPDATE SET otp_hash=excluded.otp_hash, expires_at=excluded.expires_at, attempts=0'
  )
    .bind(email, otpHash, expiresAt)
    .run();

  const sent = await sendOtpEmail({ to: email, otp, env });
  if (!sent.accepted) {
    return err('Failed to dispatch OTP email', 502);
  }
  const headers = {};
  if (sent.devOtp) headers['X-Dev-OTP'] = sent.devOtp;
  return json({ accepted: true, message: 'OTP sent' }, 200, headers);
}

async function handleVerifyOtp(request, env) {
  const rl = authRateLimit(request);
  if (!rl.allowed) return err('Too many requests', 429, { 'Retry-After': '60' });
  const body = await readJson(request);
  const email = String((body && body.email) || '').trim().toLowerCase();
  const otp = String((body && body.otp) || '').trim();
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
  if (user.is_blocked) {
    return err('Account is blocked', 403);
  }
  await env.DB.prepare('DELETE FROM auth_otps WHERE email = ?').bind(email).run();

  return issueSessionResponse(request, env, user);
}

async function handleLogout(request, env) {
  return json({ ok: true }, 200, {
    'Set-Cookie': clearSessionCookie(cookieOptions(request, env)),
  });
}

async function handleMe(request, env, url, user) {
  return json({
    user: userProfilePayload(user),
    commission_percent: Number(env.PLATFORM_COMMISSION_PERCENT || 12),
  });
}

async function handleUpdateProfile(request, env, url, user) {
  const body = await readJson(request);
  if (!body) return err('Invalid body', 400);

  const displayName = String(body.display_name || user.display_name || '').trim();
  const campusName = String(body.campus_name || '').trim();
  const payoutName = String(body.payout_name !== undefined ? body.payout_name : (user.payout_name || '')).trim();
  const payoutUpiId = String(
    body.payout_upi_id !== undefined
      ? body.payout_upi_id
      : body.payout_upi !== undefined
      ? body.payout_upi
      : body.upi_id !== undefined
      ? body.upi_id
      : (user.payout_upi_id || user.payout_upi || '')
  ).trim();
  const payoutBankAccount = String(
    body.payout_bank_account !== undefined ? body.payout_bank_account : (user.payout_bank_account || '')
  ).trim();
  const payoutIfsc = String(
    body.payout_ifsc !== undefined ? body.payout_ifsc : (user.payout_ifsc || '')
  )
    .trim()
    .toUpperCase();

  if (displayName.length < 2 || displayName.length > 50) {
    return err('Display name must be 2–50 characters', 400);
  }
  if (campusName.length > 80) {
    return err('Campus name must be under 80 characters', 400);
  }
  if (payoutName.length > 80) {
    return err('Payout account holder name must be under 80 characters', 400);
  }
  if (payoutUpiId && !isValidUpiId(payoutUpiId)) {
    return err('Enter a valid UPI ID (e.g. name@oksbi) or leave blank', 400);
  }
  if (payoutBankAccount && !isValidBankAccount(payoutBankAccount)) {
    return err('Bank account number must be 9–18 digits', 400);
  }
  if (payoutIfsc && !isValidIfsc(payoutIfsc)) {
    return err('IFSC must be 11 characters (e.g. HDFC0000001)', 400);
  }
  if ((payoutBankAccount && !payoutIfsc) || (!payoutBankAccount && payoutIfsc)) {
    return err('Provide both Bank Account Number and IFSC together', 400);
  }

  await env.DB.prepare(
    'UPDATE users SET display_name = ?, campus_name = ?, payout_name = ?, payout_upi = ?, payout_upi_id = ?, payout_bank_account = ?, payout_ifsc = ?, updated_at = ? WHERE id = ?'
  )
    .bind(
      displayName,
      campusName || null,
      payoutName || null,
      payoutUpiId || null,
      payoutUpiId || null,
      payoutBankAccount || null,
      payoutIfsc || null,
      now(),
      user.id
    )
    .run();

  const updated = await getUserById(env, user.id);
  return json({ user: userProfilePayload(updated) });
}

async function handleWallet(request, env, url, user) {
  const res = await env.DB.prepare(
    'SELECT id, title, category, customer_id, worker_id, total_amount, platform_fee, worker_payout, amount_inr, platform_fee_inr, status, cf_transfer_id, updated_at ' +
      'FROM orders WHERE customer_id = ? OR worker_id = ? ORDER BY updated_at DESC LIMIT 100'
  )
    .bind(user.id, user.id)
    .all();

  const rows = res.results || [];
  let inEscrowPayoutInr = 0;
  let queuedPayoutInr = 0;
  let paidOutInr = 0;
  let totalSpentInr = 0;
  const transactions = [];

  for (const o of rows) {
    const totalAmt = Number(o.total_amount || o.amount_inr || 0);
    const feeAmt = Number(o.platform_fee || o.platform_fee_inr || 0);
    const workerNet = Number(o.worker_payout || Math.max(0, totalAmt - feeAmt));
    const isCust = o.customer_id === user.id;
    const isWork = o.worker_id === user.id;

    if (isWork) {
      if (['ACCEPTED', 'HANDOVER_SUBMITTED', 'HANDOVER_READY'].includes(o.status)) {
        inEscrowPayoutInr += workerNet;
      } else if (['COMPLETED_APPROVED', 'PAYOUT_QUEUED'].includes(o.status)) {
        queuedPayoutInr += workerNet;
      } else if (['PAID_OUT', 'COMPLETED'].includes(o.status)) {
        paidOutInr += workerNet;
      }
    }
    if (isCust && ['PAID_ESCROW', 'ACCEPTED', 'HANDOVER_SUBMITTED', 'HANDOVER_READY', 'COMPLETED_APPROVED', 'PAYOUT_QUEUED', 'PAID_OUT', 'COMPLETED'].includes(o.status)) {
      totalSpentInr += totalAmt;
    }

    if (o.status !== 'CREATED' && o.status !== 'OPEN') {
      transactions.push({
        id: o.id,
        title: o.title,
        category: o.category,
        direction: isWork ? 'IN' : 'OUT',
        total_amount: totalAmt,
        platform_fee: feeAmt,
        net_inr: isWork ? workerNet : totalAmt,
        status: o.status,
        cf_transfer_id: o.cf_transfer_id || null,
        updated_at: o.updated_at,
      });
    }
  }

  return json({
    summary: {
      pending_payout_inr: inEscrowPayoutInr + queuedPayoutInr,
      queued_payout_inr: queuedPayoutInr,
      total_earned_inr: paidOutInr,
      total_spent_inr: totalSpentInr,
      payout_upi_id: user.payout_upi_id || user.payout_upi || '',
      payout_bank_account: user.payout_bank_account || '',
      commission_percent: Number(env.PLATFORM_COMMISSION_PERCENT || 12),
    },
    transactions: transactions.slice(0, 50),
  });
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
    )
      .bind(user.id, user.id)
      .all();
  } else {
    orders = await env.DB.prepare(
      "SELECT * FROM orders WHERE status IN ('PAID_ESCROW', 'OPEN') AND customer_id != ? ORDER BY created_at DESC LIMIT 100"
    )
      .bind(user.id)
      .all();
  }
  const safeOrders = (orders.results || []).map((o) => sanitizeOrder(o, user));
  return json({ orders: safeOrders });
}

async function handleCreateOrder(request, env, url, user) {
  const rl = orderRateLimit(user);
  if (!rl.allowed) return err('Too many requests', 429, { 'Retry-After': '60' });
  const body = await readJson(request);
  if (!body) return err('Invalid body', 400);

  const title = String(body.title || '').trim();
  const category = String(body.category || '').trim();
  const description = String(body.description || '').trim();
  const pageCount = Math.round(Number(body.page_count));
  const diagramCount = Math.round(Number(body.diagram_count !== undefined ? body.diagram_count : 0));
  const rawAmount = Number(body.total_amount !== undefined ? body.total_amount : body.amount_inr);
  const amount = Math.round(rawAmount);
  const handoverSpot = String(body.handover_spot || '').trim();
  const deadline = Number(body.deadline_at);

  if (title.length < 3 || title.length > 120) return err('Title must be 3–120 characters', 400);
  if (!CATEGORIES.includes(category)) return err('Valid category required', 400);
  if (description.length < 5 || description.length > 2000) {
    return err('Description must be 5–2000 characters', 400);
  }
  if (!Number.isFinite(pageCount) || pageCount < 5 || pageCount > 1000) {
    return err('Page count must be between 5 and 1000', 400);
  }
  if (!Number.isFinite(diagramCount) || diagramCount < 0 || diagramCount > 500) {
    return err('Diagram count must be 0 or more', 400);
  }
  const minFairAmount = pageCount * 3 + diagramCount * 10;
  if (!Number.isFinite(amount) || amount < minFairAmount) {
    return err(`Minimum fair price is ₹${minFairAmount} (₹3/page + ₹10/diagram)`, 400);
  }
  if (!HANDOVER_SPOTS.includes(handoverSpot)) return err('Invalid handover spot', 400);
  if (!Number.isFinite(deadline) || deadline <= now()) {
    return err('Deadline must be in the future', 400);
  }

  const { totalAmount, platformFee, workerPayout } = computeSplitAmounts(amount, env);
  const id = shortOrderId();
  const created = now();
  await env.DB.prepare(
    'INSERT INTO orders (id, customer_id, worker_id, title, category, description, page_count, diagram_count, total_amount, platform_fee, worker_payout, amount_inr, platform_fee_inr, handover_spot, handover_otp_hash, handover_otp_plain, otp_attempts, booking_paid, worker_switches, accepted_at, status, cf_order_id, cf_transfer_id, gateway_order_id, gateway_payment_id, proof_image_key, deadline_at, created_at, updated_at) ' +
      'VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, 0, 0, 0, NULL, ?, NULL, NULL, NULL, NULL, NULL, ?, ?, ?)'
  )
    .bind(
      id,
      user.id,
      title,
      category,
      description,
      pageCount,
      diagramCount,
      totalAmount,
      platformFee,
      workerPayout,
      totalAmount,
      platformFee,
      handoverSpot,
      'CREATED',
      deadline,
      created,
      created
    )
    .run();

  const order = await getOrder(env, id);
  return json({ order: sanitizeOrder(order, user) }, 201);
}

async function handleGetOrder(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err('Order not found', 404);
  if (!isOrderParticipant(user, order)) return err('Forbidden', 403);

  const customer = await getUserById(env, order.customer_id);
  const worker = order.worker_id ? await getUserById(env, order.worker_id) : null;
  const safe = sanitizeOrder(order, user);
  const isOverdue = Boolean(order.status === 'ACCEPTED' && now() > Number(order.deadline_at));

  const reportsRes = await env.DB.prepare(
    'SELECT r.id, r.reason, r.utr_image_key, r.status, r.admin_note, r.created_at, u.display_name AS reporter_name ' +
      'FROM reports r LEFT JOIN users u ON r.reporter_id = u.id WHERE r.order_id = ? ORDER BY r.created_at DESC LIMIT 10'
  )
    .bind(id)
    .all();

  return json({
    order: {
      ...safe,
      customer_name: customer ? customer.display_name : null,
      worker_name: worker ? worker.display_name : null,
      is_overdue: isOverdue,
      reports: reportsRes.results || [],
    },
  });
}

// ---------- Money In: Cashfree PG ----------

async function transitionOrderToPaidEscrow(env, orderId, cfOrderId, paymentId) {
  const otp = generateOtp();
  const otpHash = await hashOtp(otp);
  const res = await env.DB.prepare(
    "UPDATE orders SET status = 'PAID_ESCROW', booking_paid = 1, cf_order_id = COALESCE(cf_order_id, ?), gateway_order_id = COALESCE(gateway_order_id, ?), gateway_payment_id = ?, handover_otp_hash = ?, handover_otp_plain = ?, otp_attempts = 0, updated_at = ? WHERE id = ? AND status IN ('CREATED', 'OPEN')"
  )
    .bind(cfOrderId || null, cfOrderId || null, paymentId, otpHash, otp, now(), orderId)
    .run();
  return res && res.meta ? res.meta.changes === 1 : false;
}

// POST /api/orders/:id/create-payment (and /pay alias)
async function handleCreatePayment(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err('Order not found', 404);
  if (order.customer_id !== user.id) return err('Only the customer can pay', 403);
  if (!['CREATED', 'OPEN'].includes(order.status)) {
    return err('Order is already paid or cannot be paid in current state', 409);
  }

  const totalAmount = Number(order.total_amount || order.amount_inr);
  const mode = (env.PAYMENTS_MODE || 'CASHFREE').toUpperCase();

  if (mode === 'PILOT_OFFLINE') {
    const paymentId = `offline_${uuid()}`;
    const locked = await transitionOrderToPaidEscrow(env, id, null, paymentId);
    if (!locked) return err('Order payment already processed', 409);
    const updated = await getOrder(env, id);
    return json({
      order: sanitizeOrder(updated, user),
      offline: true,
      total_amount: totalAmount,
      paymentId,
    });
  }

  try {
    const cfOrderId = `cf_${id.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 24)}_${now()}`;
    const originHeader = request.headers.get('Origin') || resolveAllowedOrigins(env)[0];
    const returnUrl = `${originHeader}/order.html?id=${encodeURIComponent(id)}&cf_order_id={order_id}`;
    const notifyUrl = `${url.origin}/api/webhooks/cashfree-pg`;

    const cfOrder = await createCashfreeOrder(env, {
      cfOrderId,
      amountInr: totalAmount,
      customerId: user.id,
      customerEmail: user.email,
      customerName: user.display_name,
      returnUrl,
      notifyUrl,
    });

    await env.DB.prepare(
      'UPDATE orders SET cf_order_id = ?, gateway_order_id = ?, updated_at = ? WHERE id = ? AND status IN (\'CREATED\', \'OPEN\')'
    )
      .bind(cfOrderId, cfOrderId, now(), id)
      .run();

    return json({
      cashfree: true,
      payment_session_id: cfOrder.payment_session_id,
      cf_order_id: cfOrderId,
      total_amount: totalAmount,
      cashfree_env: String(env.CASHFREE_ENV || 'sandbox').toLowerCase(),
    });
  } catch (e) {
    console.error('Cashfree PG create-payment failed:', e.message);
    return err('Unable to initiate Cashfree payment order', 502);
  }
}

// POST /api/orders/:id/verify-payment (server-to-server fallback check)
async function handleVerifyPayment(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err('Order not found', 404);
  if (!isOrderParticipant(user, order)) return err('Forbidden', 403);
  if (order.status !== 'CREATED' && order.status !== 'OPEN') {
    return json({ paid: true, alreadyPaid: true, order: sanitizeOrder(order, user) });
  }
  const cfOrderId = order.cf_order_id || order.gateway_order_id;
  if (!cfOrderId) {
    return err('No pending Cashfree order found', 409);
  }

  let cfOrder;
  let cfPayments;
  try {
    cfOrder = await getCashfreeOrder(env, cfOrderId);
    cfPayments = await getCashfreeOrderPayments(env, cfOrderId);
  } catch (e) {
    console.error('Cashfree PG verify-payment failed:', e.message);
    return err('Unable to verify payment with Cashfree', 502);
  }

  const expectedAmount = Number(order.total_amount || order.amount_inr);
  if (!cfOrder || cfOrder.order_status !== 'PAID' || Number(cfOrder.order_amount) !== expectedAmount) {
    return json({ paid: false, status: cfOrder ? cfOrder.order_status : 'UNKNOWN' });
  }

  const paidPayment = Array.isArray(cfPayments)
    ? cfPayments.find((p) => p.payment_status === 'SUCCESS')
    : null;
  const paymentId = paidPayment && paidPayment.cf_payment_id ? String(paidPayment.cf_payment_id) : `cf_${cfOrderId}`;

  const existing = await env.DB.prepare('SELECT id FROM orders WHERE gateway_payment_id = ?')
    .bind(paymentId)
    .first();
  if (!existing) {
    await transitionOrderToPaidEscrow(env, order.id, cfOrderId, paymentId);
  }

  const updated = await getOrder(env, id);
  return json({ paid: true, order: sanitizeOrder(updated, user) });
}

// POST /api/webhooks/cashfree-pg (and /api/webhooks/cashfree alias)
async function handleCashfreePgWebhook(request, env) {
  const timestamp = request.headers.get('x-webhook-timestamp') || '';
  const signature = request.headers.get('x-webhook-signature') || '';
  const body = await request.text();

  const valid = await verifyCashfreeWebhookSignature(env, timestamp, body, signature);
  if (!valid) return err('Invalid webhook signature', 401);

  let payload;
  try {
    payload = JSON.parse(body);
  } catch {
    return err('Invalid payload', 400);
  }

  const eventType = String((payload && payload.type) || '');
  const data = (payload && payload.data) || {};
  const cfOrder = data.order || {};
  const cfPayment = data.payment || {};
  const cfOrderId = cfOrder.order_id ? String(cfOrder.order_id) : '';
  const paymentId = cfPayment.cf_payment_id ? String(cfPayment.cf_payment_id) : '';
  const paymentStatus = String(cfPayment.payment_status || '');
  const orderStatus = String(cfOrder.order_status || '');
  const orderAmount = Number(cfOrder.order_amount || cfPayment.payment_amount || 0);

  if (!cfOrderId || !paymentId) return json({ ok: true });
  const isPaidEvent =
    eventType === 'PAYMENT_SUCCESS_WEBHOOK'
      ? paymentStatus === 'SUCCESS' || orderStatus === 'PAID' || (!paymentStatus && !orderStatus)
      : paymentStatus === 'SUCCESS' || orderStatus === 'PAID';
  if (!isPaidEvent) return json({ ok: true });

  // Idempotency check (UNIQUE gateway_payment_id)
  const existing = await env.DB.prepare('SELECT id FROM orders WHERE gateway_payment_id = ?')
    .bind(paymentId)
    .first();
  if (existing) return json({ ok: true });

  const order = await env.DB.prepare('SELECT * FROM orders WHERE cf_order_id = ? OR gateway_order_id = ?')
    .bind(cfOrderId, cfOrderId)
    .first();
  if (!order || !['CREATED', 'OPEN'].includes(order.status)) return json({ ok: true });

  const expectedAmount = Number(order.total_amount || order.amount_inr);
  if (orderAmount !== expectedAmount) {
    console.warn('Cashfree webhook amount mismatch:', orderAmount, 'expected:', expectedAmount);
    return json({ ok: true });
  }

  await transitionOrderToPaidEscrow(env, order.id, cfOrderId, paymentId);
  return json({ ok: true });
}

// ---------- Worker Claim & Proof ----------

async function handleAcceptOrder(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err('Order not found', 404);
  if (!['PAID_ESCROW', 'OPEN'].includes(order.status)) {
    return err('Order is not available to accept', 409);
  }
  if (order.customer_id === user.id) return err('You cannot accept your own request', 403);
  if (user.role === 'ADMIN') return err('Admins cannot accept orders', 403);

  const rl = orderRateLimit(user);
  if (!rl.allowed) return err('Too many requests', 429, { 'Retry-After': '60' });

  const ts = now();
  const res = await env.DB.prepare(
    "UPDATE orders SET worker_id = ?, accepted_at = ?, status = 'ACCEPTED', updated_at = ? WHERE id = ? AND status IN ('PAID_ESCROW', 'OPEN') AND customer_id != ?"
  )
    .bind(user.id, ts, ts, id, user.id)
    .run();

  const changes = res && res.meta ? res.meta.changes : 0;
  if (changes !== 1) return err('Order was accepted by someone else', 409);

  const updated = await getOrder(env, id);
  return json({ order: sanitizeOrder(updated, user) });
}

// POST /api/orders/:id/handover-ready   (worker submits completion proof photo)
async function handleHandoverReady(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err('Order not found', 404);
  if (order.worker_id !== user.id) return err('Only the assigned worker can do this', 403);
  if (!['ACCEPTED', 'BOOKING_PAID', 'PAID_LOCKED'].includes(order.status)) {
    return err('Order must be ACCEPTED before submitting completion proof', 409);
  }

  const worker = await getUserById(env, user.id);
  if (!hasWorkerPayoutDetails(worker)) {
    return err('Please save your Payout UPI ID or Bank Account + IFSC in Profile first', 400);
  }

  const body = await readJson(request);
  const imageKey = body && body.image_key ? String(body.image_key) : '';
  if (!imageKey) return err('Proof image key required', 400);
  if (orderIdFromKey(imageKey) !== id) return err('Image does not belong to this order', 400);

  const obj = await env.BUCKET.head(imageKey);
  if (!obj) return err('Proof image not found in storage', 400);

  const res = await env.DB.prepare(
    "UPDATE orders SET proof_image_key = ?, status = 'HANDOVER_SUBMITTED', updated_at = ? WHERE id = ? AND status IN ('ACCEPTED', 'BOOKING_PAID', 'PAID_LOCKED')"
  )
    .bind(imageKey, now(), id)
    .run();
  const changes = res && res.meta ? res.meta.changes : 0;
  if (changes !== 1) return err('Order state changed', 409);

  const updated = await getOrder(env, id);
  return json({ order: sanitizeOrder(updated, user) });
}

// ---------- Money Out: Customer Approval & Cashfree Payouts V2 ----------

async function executePayoutForOrder(env, order, worker) {
  const { platformFee, workerPayout } = computeSplitAmounts(order.total_amount || order.amount_inr, env);
  const transferId = `rm_payout_${order.id}`;

  const transferResult = await initiateCashfreePayoutTransfer(env, {
    transferId,
    amountInr: workerPayout,
    worker,
  });

  if (transferResult.ok) {
    await env.DB.prepare(
      "UPDATE orders SET status = 'PAID_OUT', cf_transfer_id = ?, platform_fee = ?, platform_fee_inr = ?, worker_payout = ?, updated_at = ? WHERE id = ?"
    )
      .bind(transferResult.cf_transfer_id, platformFee, platformFee, workerPayout, now(), order.id)
      .run();
    const updated = await getOrder(env, order.id);
    return {
      ok: true,
      status: 'PAID_OUT',
      transfer_id: transferId,
      cf_transfer_id: transferResult.cf_transfer_id,
      message: 'Work approved and worker payout initiated!',
      order: updated,
    };
  }

  if (transferResult.insufficientBalance) {
    await env.DB.prepare(
      "UPDATE orders SET status = 'PAYOUT_QUEUED', cf_transfer_id = ?, platform_fee = ?, platform_fee_inr = ?, worker_payout = ?, updated_at = ? WHERE id = ?"
    )
      .bind(transferId, platformFee, platformFee, workerPayout, now(), order.id)
      .run();
    const updated = await getOrder(env, order.id);
    return {
      ok: true,
      status: 'PAYOUT_QUEUED',
      transfer_id: transferId,
      message: 'Work Approved! Payment will be credited within 24–48 hours.',
      order: updated,
    };
  }

  console.error('Cashfree Payouts V2 transfer error:', transferResult.code, transferResult.message);
  await env.DB.prepare(
    "UPDATE orders SET status = 'PAYOUT_QUEUED', cf_transfer_id = ?, platform_fee = ?, platform_fee_inr = ?, worker_payout = ?, updated_at = ? WHERE id = ?"
  )
    .bind(transferId, platformFee, platformFee, workerPayout, now(), order.id)
    .run();
  const updated = await getOrder(env, order.id);
  return {
    ok: false,
    status: 'PAYOUT_QUEUED',
    transfer_id: transferId,
    code: transferResult.code,
    message: 'Work Approved! Payment is queued and will be credited within 24–48 hours.',
    order: updated,
  };
}

// POST /api/orders/:id/approve  (Customer approves work & triggers Cashfree Payouts V2)
async function handleApproveOrder(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err('Order not found', 404);
  if (order.customer_id !== user.id) return err('Only the customer can approve and release payout', 403);
  if (COMPLETED_STATES.includes(order.status)) {
    return err('Order is already approved or paid out', 409);
  }
  if (!APPROVABLE_STATES.includes(order.status)) {
    return err('Order must be ACCEPTED or HANDOVER_SUBMITTED before approval', 409);
  }

  const worker = order.worker_id ? await getUserById(env, order.worker_id) : null;
  if (!hasWorkerPayoutDetails(worker)) {
    return err('Worker must save a valid Payout UPI ID or Bank Account + IFSC in Profile before payout', 400);
  }

  const { platformFee, workerPayout } = computeSplitAmounts(order.total_amount || order.amount_inr, env);

  // Atomic transition to COMPLETED_APPROVED BEFORE external API call (prevents race/double payout)
  const lockRes = await env.DB.prepare(
    "UPDATE orders SET status = 'COMPLETED_APPROVED', platform_fee = ?, platform_fee_inr = ?, worker_payout = ?, updated_at = ? " +
      "WHERE id = ? AND status IN ('ACCEPTED', 'HANDOVER_SUBMITTED', 'HANDOVER_READY')"
  )
    .bind(platformFee, platformFee, workerPayout, now(), id)
    .run();

  const changes = lockRes && lockRes.meta ? lockRes.meta.changes : 0;
  if (changes !== 1) {
    return err('Order already approved or state changed', 409);
  }

  const approvedOrder = await getOrder(env, id);
  const payoutRes = await executePayoutForOrder(env, approvedOrder, worker);
  return json({
    ok: true,
    status: payoutRes.status,
    transfer_id: payoutRes.transfer_id,
    cf_transfer_id: payoutRes.cf_transfer_id || null,
    message: payoutRes.message,
    order: sanitizeOrder(payoutRes.order, user),
  });
}

// POST /api/admin/retry-payout/:id  (Admin retries PAYOUT_QUEUED or COMPLETED_APPROVED order)
async function handleAdminRetryPayout(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err('Order not found', 404);
  if (order.status === 'PAID_OUT') {
    return err('Order is already paid out', 409);
  }
  if (!['PAYOUT_QUEUED', 'COMPLETED_APPROVED'].includes(order.status)) {
    return err('Order must be PAYOUT_QUEUED or COMPLETED_APPROVED to retry payout', 409);
  }

  const worker = order.worker_id ? await getUserById(env, order.worker_id) : null;
  if (!hasWorkerPayoutDetails(worker)) {
    return err('Worker payout UPI ID or Bank Account + IFSC is missing', 400);
  }

  const payoutRes = await executePayoutForOrder(env, order, worker);
  return json({
    ok: payoutRes.status === 'PAID_OUT',
    status: payoutRes.status,
    transfer_id: payoutRes.transfer_id,
    cf_transfer_id: payoutRes.cf_transfer_id || null,
    message: payoutRes.message,
    order: sanitizeOrder(payoutRes.order, user),
  });
}

// POST /api/orders/:id/confirm-handover (Worker enters 6-digit OTP; triggers same Cashfree Payouts V2 release!)
async function handleConfirmHandover(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err('Order not found', 404);
  if (order.worker_id !== user.id) return err('Only the assigned worker can do this', 403);
  if (!['HANDOVER_SUBMITTED', 'HANDOVER_READY'].includes(order.status)) {
    return err('Order must have completion proof submitted first', 409);
  }

  const currentAttempts = Number(order.otp_attempts || 0);
  if (currentAttempts >= 5) {
    return err('OTP locked after 5 failed attempts. Order flagged for Admin review.', 423, {}, { locked: true });
  }

  const body = await readJson(request);
  const otp = String((body && body.otp) || '').trim();
  if (!otp || !/^\d{6}$/.test(otp)) return err('6-digit OTP required', 400);

  if (!order.handover_otp_hash || !(await otpMatches(otp, order.handover_otp_hash))) {
    const nextAttempts = currentAttempts + 1;
    if (nextAttempts >= 5) {
      await env.DB.prepare("UPDATE orders SET otp_attempts = ?, status = 'DISPUTED', updated_at = ? WHERE id = ?")
        .bind(nextAttempts, now(), id)
        .run();
      await env.DB.prepare(
        'INSERT INTO reports (id, order_id, reporter_id, reason, utr_image_key, status, created_at) VALUES (?, ?, ?, ?, NULL, ?, ?)'
      )
        .bind(uuid(), id, user.id, 'OTP locked after 5 failed handover attempts — requires Admin review', 'OPEN', now())
        .run();
      return err(
        'Too many failed OTP attempts. OTP is now locked and order is flagged for Admin review.',
        423,
        {},
        { locked: true, attempts_remaining: 0 }
      );
    }

    await env.DB.prepare('UPDATE orders SET otp_attempts = ?, updated_at = ? WHERE id = ?')
      .bind(nextAttempts, now(), id)
      .run();
    return err(`Invalid handover OTP (${5 - nextAttempts} attempts left)`, 400, {}, {
      attempts_remaining: 5 - nextAttempts,
    });
  }

  const { platformFee, workerPayout } = computeSplitAmounts(order.total_amount || order.amount_inr, env);
  const res = await env.DB.prepare(
    "UPDATE orders SET status = 'COMPLETED_APPROVED', platform_fee = ?, platform_fee_inr = ?, worker_payout = ?, updated_at = ? WHERE id = ? AND status IN ('HANDOVER_SUBMITTED', 'HANDOVER_READY')"
  )
    .bind(platformFee, platformFee, workerPayout, now(), id)
    .run();
  const changes = res && res.meta ? res.meta.changes : 0;
  if (changes !== 1) return err('Order state changed', 409);

  const worker = await getUserById(env, order.worker_id);
  const approvedOrder = await getOrder(env, id);
  const payoutRes = await executePayoutForOrder(env, approvedOrder, worker);
  return json({
    ok: true,
    status: payoutRes.status,
    transfer_id: payoutRes.transfer_id,
    cf_transfer_id: payoutRes.cf_transfer_id || null,
    message: payoutRes.message,
    order: sanitizeOrder(payoutRes.order, user),
  });
}

// POST /api/orders/:id/switch-worker (1 free switch while ACCEPTED before HANDOVER_SUBMITTED)
async function handleSwitchWorker(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err('Order not found', 404);
  if (order.customer_id !== user.id) return err('Only the customer can switch worker', 403);
  if (order.status !== 'ACCEPTED') {
    return err('Worker can only be switched while order is ACCEPTED and before handover proof', 409);
  }
  if (Number(order.worker_switches || 0) >= 1) {
    return err('You have already used your 1 free worker switch on this order', 409);
  }

  const res = await env.DB.prepare(
    "UPDATE orders SET worker_id = NULL, accepted_at = NULL, status = 'PAID_ESCROW', worker_switches = worker_switches + 1, updated_at = ? " +
      "WHERE id = ? AND customer_id = ? AND worker_switches = 0 AND status = 'ACCEPTED'"
  )
    .bind(now(), id, user.id)
    .run();
  const changes = res && res.meta ? res.meta.changes : 0;
  if (changes !== 1) return err('Could not switch worker (order state changed)', 409);

  const updated = await getOrder(env, id);
  return json({ order: sanitizeOrder(updated, user) });
}

// POST /api/orders/:id/reopen-overdue (ACCEPTED past deadline_at without proof/approval)
async function handleReopenOverdue(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err('Order not found', 404);
  if (order.customer_id !== user.id) return err('Only the customer can reopen an overdue order', 403);
  if (order.status !== 'ACCEPTED') {
    return err('Only ACCEPTED orders past deadline can be reopened', 409);
  }
  if (now() <= Number(order.deadline_at)) {
    return err('Deadline has not passed yet', 409);
  }

  const res = await env.DB.prepare(
    "UPDATE orders SET worker_id = NULL, accepted_at = NULL, status = 'PAID_ESCROW', updated_at = ? " +
      "WHERE id = ? AND customer_id = ? AND status = 'ACCEPTED'"
  )
    .bind(now(), id, user.id)
    .run();
  const changes = res && res.meta ? res.meta.changes : 0;
  if (changes !== 1) return err('Order state changed', 409);

  const updated = await getOrder(env, id);
  return json({ order: sanitizeOrder(updated, user) });
}

// POST /api/orders/:id/cancel
async function handleCancelOrder(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err('Order not found', 404);
  if (!isOrderParticipant(user, order)) return err('Forbidden', 403);
  if ([...COMPLETED_STATES, 'CANCELLED', 'DISPUTED'].includes(order.status)) {
    return err('Order cannot be cancelled', 409);
  }

  if (['CREATED', 'OPEN'].includes(order.status)) {
    if (!isCustomer(user, order) && user.role !== 'ADMIN') {
      return err('Only the customer can cancel before payment', 403);
    }
    await env.DB.prepare(
      "UPDATE orders SET status = 'CANCELLED', updated_at = ? WHERE id = ? AND status IN ('CREATED', 'OPEN')"
    )
      .bind(now(), id)
      .run();
    const updated = await getOrder(env, id);
    return json({ order: sanitizeOrder(updated, user) });
  }

  await env.DB.prepare("UPDATE orders SET status = 'DISPUTED', updated_at = ? WHERE id = ?")
    .bind(now(), id)
    .run();
  await env.DB.prepare(
    'INSERT INTO reports (id, order_id, reporter_id, reason, utr_image_key, status, created_at) VALUES (?, ?, ?, ?, NULL, ?, ?)'
  )
    .bind(uuid(), id, user.id, 'Cancellation requested after escrow payment - admin review', 'OPEN', now())
    .run();
  const updated = await getOrder(env, id);
  return json({ order: sanitizeOrder(updated, user), routedToDispute: true });
}

// POST /api/orders/:id/dispute
async function handleDispute(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err('Order not found', 404);
  if (!isOrderParticipant(user, order)) return err('Forbidden', 403);
  if (order.status === 'DISPUTED') return err('Already disputed', 409);
  if (!ACTIVE_CHAT_STATES.includes(order.status)) {
    return err('Disputes can only be raised on active paid orders', 409);
  }

  const body = await readJson(request);
  const reason = String((body && body.reason) || '').trim() || 'Dispute raised by order participant';
  const utrImageKey = body && body.utr_image_key ? String(body.utr_image_key).trim() : null;

  if (utrImageKey) {
    if (orderIdFromKey(utrImageKey) !== id) {
      return err('UTR screenshot does not belong to this order', 400);
    }
    const obj = await env.BUCKET.head(utrImageKey);
    if (!obj) return err('UTR screenshot not found in storage', 400);
  }

  await env.DB.prepare("UPDATE orders SET status = 'DISPUTED', updated_at = ? WHERE id = ?")
    .bind(now(), id)
    .run();
  await env.DB.prepare(
    'INSERT INTO reports (id, order_id, reporter_id, reason, utr_image_key, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
  )
    .bind(uuid(), id, user.id, reason.slice(0, 500), utrImageKey, 'OPEN', now())
    .run();
  const updated = await getOrder(env, id);
  return json({ order: sanitizeOrder(updated, user) });
}

// GET /api/orders/:id/messages
async function handleGetMessages(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err('Order not found', 404);
  if (!isOrderParticipant(user, order)) return err('Forbidden', 403);

  const afterRaw = url.searchParams.get('after');
  const after = afterRaw !== null ? Number(afterRaw) : null;
  const limit = Math.min(Math.max(1, Number(url.searchParams.get('limit') || 50)), 100);

  let q =
    'SELECT m.id, m.order_id, m.sender_id, m.body, m.image_key, m.created_at, u.display_name AS sender_name ' +
    'FROM messages m LEFT JOIN users u ON m.sender_id = u.id WHERE m.order_id = ?';
  const params = [id];
  if (after !== null && Number.isFinite(after) && after > 0) {
    q += ' AND m.created_at > ?';
    params.push(after);
  }
  q += ' ORDER BY m.created_at ASC LIMIT ?';
  params.push(limit);

  const res = await env.DB.prepare(q).bind(...params).all();
  const messages = (res.results || []).map((m) => ({
    id: m.id,
    sender_id: m.sender_id,
    sender_name: m.sender_name || 'Student',
    body: m.body,
    image_key: m.image_key,
    created_at: m.created_at,
  }));
  return json({ messages });
}

// POST /api/orders/:id/messages
async function handlePostMessage(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err('Order not found', 404);
  if (!isOrderParticipant(user, order)) return err('Forbidden', 403);
  if (!ACTIVE_CHAT_STATES.includes(order.status)) {
    return err('Chat is only active after payment is in escrow and before completion', 403);
  }

  const body = await readJson(request);
  let text = String((body && body.body) || '').trim();
  const imageKey = body && body.image_key ? String(body.image_key).trim() : null;
  if (!text && !imageKey) return err('Message or image required', 400);

  if (text && hasOffPlatformContact(text)) {
    text = maskChatBody(text);
  }
  if (imageKey && orderIdFromKey(imageKey) !== id) {
    return err('Image does not belong to this order', 400);
  }

  const msgId = uuid();
  const createdAt = now();
  await env.DB.prepare(
    'INSERT INTO messages (id, order_id, sender_id, body, image_key, created_at) VALUES (?, ?, ?, ?, ?, ?)'
  )
    .bind(msgId, id, user.id, text || null, imageKey, createdAt)
    .run();

  return json(
    {
      id: msgId,
      sender_id: user.id,
      sender_name: user.display_name || 'You',
      body: text || null,
      image_key: imageKey,
      created_at: createdAt,
    },
    201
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
    const bin = atob(String(body.data));
    bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  } catch {
    return err('Invalid base64 image data', 400);
  }

  try {
    const result = await uploadImage(env, order.id, bytes, body.file_name || 'image');
    return json({ key: result.key, content_type: result.contentType, size: result.size });
  } catch (e) {
    return err(e.message || 'Invalid image', e.status || 400);
  }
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
      'Content-Type': (obj.httpMetadata && obj.httpMetadata.contentType) || 'application/octet-stream',
      'Cache-Control': 'private, max-age=300',
    },
  });
}

// GET /api/admin/disputes (also returns PAYOUT_QUEUED orders so Admin can retry payouts!)
async function handleAdminDisputes(request, env) {
  const orders = await env.DB.prepare(
    "SELECT o.*, c.display_name AS customer_name, w.display_name AS worker_name " +
      "FROM orders o " +
      "LEFT JOIN users c ON o.customer_id = c.id " +
      "LEFT JOIN users w ON o.worker_id = w.id " +
      "WHERE o.status = 'DISPUTED' ORDER BY o.updated_at DESC LIMIT 100"
  ).all();
  const queued = await env.DB.prepare(
    "SELECT o.*, c.display_name AS customer_name, w.display_name AS worker_name " +
      "FROM orders o " +
      "LEFT JOIN users c ON o.customer_id = c.id " +
      "LEFT JOIN users w ON o.worker_id = w.id " +
      "WHERE o.status IN ('PAYOUT_QUEUED', 'COMPLETED_APPROVED') ORDER BY o.updated_at DESC LIMIT 100"
  ).all();
  const reports = await env.DB.prepare(
    "SELECT r.*, u.display_name AS reporter_name FROM reports r LEFT JOIN users u ON r.reporter_id = u.id WHERE r.status = 'OPEN' ORDER BY r.created_at DESC LIMIT 100"
  ).all();
  const safeDisputes = (orders.results || []).map((o) => sanitizeOrder(o, null));
  const safeQueued = (queued.results || []).map((o) => sanitizeOrder(o, null));
  return json({ disputes: safeDisputes, queued_payouts: safeQueued, reports: reports.results || [] });
}

// POST /api/admin/orders/:id/resolve
async function handleAdminResolve(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err('Order not found', 404);
  if (order.status !== 'DISPUTED') return err('Order is not disputed', 409);

  const body = await readJson(request);
  const action = body && body.action;
  const note = String((body && body.note) || '').trim();
  const mode = (env.PAYMENTS_MODE || 'CASHFREE').toUpperCase();

  let updatedOrder;
  if (action === 'release') {
    const worker = order.worker_id ? await getUserById(env, order.worker_id) : null;
    if (hasWorkerPayoutDetails(worker)) {
      const payoutRes = await executePayoutForOrder(env, order, worker);
      updatedOrder = payoutRes.order;
    } else {
      await env.DB.prepare("UPDATE orders SET status = 'PAYOUT_QUEUED', updated_at = ? WHERE id = ?")
        .bind(now(), id)
        .run();
      updatedOrder = await getOrder(env, id);
    }
  } else if (action === 'refund') {
    await env.DB.prepare("UPDATE orders SET status = 'CANCELLED', updated_at = ? WHERE id = ?")
      .bind(now(), id)
      .run();
    const cfOrderId = order.cf_order_id || order.gateway_order_id;
    if (mode === 'CASHFREE' && cfOrderId) {
      try {
        await triggerCashfreeRefund(
          env,
          cfOrderId,
          Number(order.total_amount || order.amount_inr),
          `ref_${id.slice(0, 20)}_${now().toString(36)}`
        );
      } catch (e) {
        console.error('Cashfree PG refund failed:', e.message);
      }
    }
    updatedOrder = await getOrder(env, id);
  } else {
    return err('Invalid action (expected release or refund)', 400);
  }

  await env.DB.prepare('UPDATE reports SET status = ?, admin_note = ? WHERE order_id = ? AND status = ?')
    .bind('RESOLVED', note, id, 'OPEN')
    .run();
  return json({ order: sanitizeOrder(updatedOrder, user) });
}

// ---------------------------------------------------------------------------
// API dispatcher
// ---------------------------------------------------------------------------

async function handleApi(request, env, url, user) {
  const path = url.pathname;
  const method = request.method;
  const seg = path.slice(5).split('/').filter(Boolean);
  const resource = seg[0];

  // ---- public routes (no session) ----
  if (resource === 'health' && seg.length === 1 && method === 'GET') {
    return handleHealth(env);
  }
  if (resource === 'auth' && seg.length === 2) {
    if (seg[1] === 'firebase' && method === 'POST') return handleFirebaseAuth(request, env);
    if (seg[1] === 'request-otp' && method === 'POST') return handleRequestOtp(request, env);
    if (seg[1] === 'verify-otp' && method === 'POST') return handleVerifyOtp(request, env);
  }
  if (resource === 'webhooks' && seg.length === 2 && method === 'POST') {
    if (seg[1] === 'cashfree-pg' || seg[1] === 'cashfree') {
      return handleCashfreePgWebhook(request, env);
    }
  }

  if (!user) return err('Authentication required', 401);

  // ---- auth routes (session required) ----
  if (resource === 'auth' && seg.length === 2) {
    if (seg[1] === 'logout' && method === 'POST') return handleLogout(request, env);
    if (seg[1] === 'me' && method === 'GET') return handleMe(request, env, url, user);
    return err('Not found', 404);
  }

  // ---- profile & wallet ----
  if (resource === 'profile' && seg.length === 1 && method === 'POST') {
    return handleUpdateProfile(request, env, url, user);
  }
  if (resource === 'wallet' && seg.length === 1 && method === 'GET') {
    return handleWallet(request, env, url, user);
  }

  // ---- orders ----
  if (resource === 'orders') {
    if (seg.length === 1) {
      if (method === 'GET') return handleListOrders(request, env, url, user);
      if (method === 'POST') return handleCreateOrder(request, env, url, user);
      return err('Method not allowed', 405);
    }
    if (seg.length === 2 && method === 'GET') {
      return handleGetOrder(request, env, url, user, seg[1]);
    }
    if (seg.length === 3) {
      const id = seg[1];
      const action = seg[2];
      if (action === 'messages') {
        if (method === 'GET') return handleGetMessages(request, env, url, user, id);
        if (method === 'POST') return handlePostMessage(request, env, url, user, id);
        return err('Method not allowed', 405);
      }
      if (method === 'POST') {
        if (action === 'create-payment' || action === 'pay') return handleCreatePayment(request, env, url, user, id);
        if (action === 'verify-payment' || action === 'verify-booking') return handleVerifyPayment(request, env, url, user, id);
        if (action === 'accept') return handleAcceptOrder(request, env, url, user, id);
        if (action === 'handover-ready') return handleHandoverReady(request, env, url, user, id);
        if (action === 'approve') return handleApproveOrder(request, env, url, user, id);
        if (action === 'confirm-handover') return handleConfirmHandover(request, env, url, user, id);
        if (action === 'cancel') return handleCancelOrder(request, env, url, user, id);
        if (action === 'switch-worker') return handleSwitchWorker(request, env, url, user, id);
        if (action === 'reopen-overdue') return handleReopenOverdue(request, env, url, user, id);
        if (action === 'dispute') return handleDispute(request, env, url, user, id);
      }
    }
    return err('Not found', 404);
  }

  // ---- images ----
  if (resource === 'images') {
    if (seg.length === 2 && seg[1] === 'upload' && method === 'POST') {
      return handleUploadImage(request, env, url, user);
    }
    if (seg.length >= 2 && seg[1] !== 'upload' && method === 'GET') {
      const rawKey = seg.slice(1).join('/');
      let key;
      try {
        key = decodeURIComponent(rawKey);
      } catch {
        return err('Invalid image key', 400);
      }
      return handleGetImage(request, env, url, user, key);
    }
    return err('Not found', 404);
  }

  // ---- admin ----
  if (resource === 'admin') {
    if (seg.length === 2 && seg[1] === 'disputes' && method === 'GET') {
      return requireRole('ADMIN')(handleAdminDisputes)(request, env, url, user);
    }
    if (seg.length === 3 && seg[1] === 'retry-payout' && method === 'POST') {
      return requireRole('ADMIN')(handleAdminRetryPayout)(request, env, url, user, seg[2]);
    }
    if (seg.length === 4 && seg[1] === 'orders' && seg[3] === 'resolve' && method === 'POST') {
      return requireRole('ADMIN')(handleAdminResolve)(request, env, url, user, seg[2]);
    }
    return err('Not found', 404);
  }

  return err('Not found', 404);
}

// ---------------------------------------------------------------------------
// Worker entry (API-only; frontend served statically on Vercel)
// ---------------------------------------------------------------------------
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const method = request.method;

    if (method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders(request, env) });
    }

    if (url.pathname.startsWith('/api/')) {
      try {
        const isPublic =
          url.pathname === '/api/health' ||
          url.pathname === '/api/auth/firebase' ||
          url.pathname === '/api/auth/request-otp' ||
          url.pathname === '/api/auth/verify-otp' ||
          url.pathname === '/api/webhooks/cashfree-pg' ||
          url.pathname === '/api/webhooks/cashfree';
        const { user } = isPublic ? { user: null } : await getRequestUser(request, env);
        const resp = await handleApi(request, env, url, user);
        return withCors(resp, request, env);
      } catch (e) {
        console.error('Unhandled Worker error:', e);
        return withCors(err('Internal server error', 500), request, env);
      }
    }

    return new Response('Not found', { status: 404 });
  },
};
