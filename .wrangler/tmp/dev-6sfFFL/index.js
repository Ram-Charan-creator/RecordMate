var __defProp = Object.defineProperty;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });

// src/lib/auth.js
var ENC = new TextEncoder();
var DEC = new TextDecoder();
function b64urlEncode(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
__name(b64urlEncode, "b64urlEncode");
function b64urlDecode(str) {
  let s = str.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const binary = atob(s);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}
__name(b64urlDecode, "b64urlDecode");
async function importHmacKey(secret) {
  return crypto.subtle.importKey(
    "jwk",
    { kty: "oct", k: b64urlEncode(ENC.encode(secret)), alg: "HS256", ext: true },
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );
}
__name(importHmacKey, "importHmacKey");
async function signJwt(payload, secret) {
  const header = b64urlEncode(ENC.encode(JSON.stringify({ alg: "HS256", typ: "JWT" })));
  const body = b64urlEncode(ENC.encode(JSON.stringify(payload)));
  const signingInput = ENC.encode(`${header}.${body}`);
  const key = await importHmacKey(secret);
  const sig = await crypto.subtle.sign("HMAC", key, signingInput);
  return `${header}.${body}.${b64urlEncode(new Uint8Array(sig))}`;
}
__name(signJwt, "signJwt");
async function verifyJwt(token, secret) {
  try {
    const parts = String(token).split(".");
    if (parts.length !== 3) return null;
    const [header, body, sig] = parts;
    const signingInput = ENC.encode(`${header}.${body}`);
    const key = await importHmacKey(secret);
    const sigBytes = b64urlDecode(sig);
    const ok = await crypto.subtle.verify("HMAC", key, sigBytes, signingInput);
    if (!ok) return null;
    const payload = JSON.parse(DEC.decode(b64urlDecode(body)));
    if (payload.exp && payload.exp < Math.floor(Date.now() / 1e3)) return null;
    return payload;
  } catch {
    return null;
  }
}
__name(verifyJwt, "verifyJwt");
function generateOtp() {
  const arr = new Uint32Array(1);
  crypto.getRandomValues(arr);
  return String(1e5 + arr[0] % 9e5);
}
__name(generateOtp, "generateOtp");
async function hashOtp(otp) {
  const hash = await crypto.subtle.digest("SHA-256", ENC.encode(String(otp)));
  return b64urlEncode(new Uint8Array(hash));
}
__name(hashOtp, "hashOtp");
async function otpMatches(otp, storedHash) {
  try {
    const computed = await hashOtp(otp);
    const a = b64urlDecode(computed);
    const b = b64urlDecode(storedHash);
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
    return diff === 0;
  } catch {
    return false;
  }
}
__name(otpMatches, "otpMatches");
function cookieOptions(request, env) {
  const url = new URL(request.url);
  const isHttps = url.protocol === "https:" || env.COOKIE_SECURE === "true";
  const domain = env.COOKIE_DOMAIN ? String(env.COOKIE_DOMAIN).trim() : "";
  return { isHttps, domain };
}
__name(cookieOptions, "cookieOptions");
function setSessionCookie(token, opts = {}) {
  const { isHttps = true, domain = "" } = typeof opts === "boolean" ? { isHttps: opts } : opts;
  const parts = [`rm_sess=${token}`, "HttpOnly", "Path=/", "Max-Age=604800"];
  if (domain) {
    parts.push(`Domain=${domain}`);
    parts.push("SameSite=Lax");
    if (isHttps) parts.push("Secure");
  } else if (isHttps) {
    parts.push("SameSite=None");
    parts.push("Secure");
  } else {
    parts.push("SameSite=Lax");
  }
  return parts.join("; ");
}
__name(setSessionCookie, "setSessionCookie");
function clearSessionCookie(opts = {}) {
  const { isHttps = true, domain = "" } = typeof opts === "boolean" ? { isHttps: opts } : opts;
  const parts = ["rm_sess=", "HttpOnly", "Path=/", "Max-Age=0"];
  if (domain) {
    parts.push(`Domain=${domain}`);
    parts.push("SameSite=Lax");
    if (isHttps) parts.push("Secure");
  } else if (isHttps) {
    parts.push("SameSite=None");
    parts.push("Secure");
  } else {
    parts.push("SameSite=Lax");
  }
  return parts.join("; ");
}
__name(clearSessionCookie, "clearSessionCookie");
async function sendOtpEmail({ to, otp, env }) {
  const provider = (env.EMAIL_PROVIDER || "log").toLowerCase();
  const isDev = String(env.DEV_MODE || "").toLowerCase() === "true";
  if (provider === "resend" && env.RESEND_API_KEY) {
    const res = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${env.RESEND_API_KEY}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        from: env.EMAIL_FROM || "RecordMate <noreply@recordmate.proveit.co.in>",
        to,
        subject: "Your RecordMate login OTP",
        html: `<p>Your 6-digit OTP is <b>${otp}</b>. It expires in 10 minutes.</p><p>If you did not request this, ignore this email.</p>`
      })
    });
    return { accepted: res.ok, devOtp: isDev ? otp : void 0 };
  }
  if (provider === "brevo" && env.BREVO_API_KEY) {
    const res = await fetch("https://api.brevo.com/v3/smtp/email", {
      method: "POST",
      headers: {
        "api-key": env.BREVO_API_KEY,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        sender: { name: "RecordMate", email: env.EMAIL_FROM_ADDR || "noreply@recordmate.proveit.co.in" },
        to: [{ email: to }],
        subject: "Your RecordMate login OTP",
        htmlContent: `<p>Your 6-digit OTP is <b>${otp}</b>. It expires in 10 minutes.</p>`
      })
    });
    return { accepted: res.ok, devOtp: isDev ? otp : void 0 };
  }
  if (provider === "log" || isDev) {
    console.log(`[DEV OTP] To: ${to} | OTP: ${otp} | expires in 10 min`);
    return { accepted: true, devOtp: otp };
  }
  return { accepted: false };
}
__name(sendOtpEmail, "sendOtpEmail");
var CATEGORIES = ["FORMATTING", "DIAGRAMS", "TRANSCRIPTION", "NOTES"];
var HANDOVER_SPOTS = ["MAIN_GATE", "LIBRARY", "CANTEEN", "DEPT_LOBBY"];
function computePlatformFee(amountInr) {
  return Math.max(1, Math.round(amountInr * 0.12));
}
__name(computePlatformFee, "computePlatformFee");
function isOrderParticipant(user, order) {
  return Boolean(
    user && order && (user.id === order.customer_id || user.id === order.worker_id || user.role === "ADMIN")
  );
}
__name(isOrderParticipant, "isOrderParticipant");
function isCustomer(user, order) {
  return Boolean(user && order && user.id === order.customer_id);
}
__name(isCustomer, "isCustomer");
function maskChatBody(body) {
  if (!body) return body;
  return body.replace(/[6-9]\d{9}/g, "[REDACTED]").replace(/[a-zA-Z0-9._-]*@(ok|ybl|paytm|upi|ibl|axl)[a-zA-Z0-9]*/gi, "[REDACTED]").replace(/https?:\/\/\S+/gi, "[REDACTED]");
}
__name(maskChatBody, "maskChatBody");
function hasOffPlatformContact(body) {
  if (!body) return false;
  return /[6-9]\d{9}/.test(body) || /@(ok|ybl|paytm|upi|ibl|axl)/i.test(body) || /https?:\/\/\S+/i.test(body);
}
__name(hasOffPlatformContact, "hasOffPlatformContact");

// src/lib/rateLimit.js
var buckets = /* @__PURE__ */ new Map();
function rateLimit(key, limit, windowMs = 6e4) {
  const now2 = Date.now();
  if (buckets.size > 1e3) {
    for (const [k, v] of buckets.entries()) {
      if (now2 > v.resetAt) buckets.delete(k);
    }
  }
  let rec = buckets.get(key);
  if (!rec || now2 > rec.resetAt) {
    rec = { count: 0, resetAt: now2 + windowMs };
    buckets.set(key, rec);
  }
  rec.count += 1;
  return { allowed: rec.count <= limit, remaining: Math.max(0, limit - rec.count) };
}
__name(rateLimit, "rateLimit");
function clientIp(request) {
  const cfIp = request.headers.get("CF-Connecting-IP");
  if (cfIp) return cfIp;
  const xff = request.headers.get("X-Forwarded-For");
  if (xff) return xff.split(",")[0].trim();
  const cf = request.cf || {};
  return cf.clientIp || "unknown";
}
__name(clientIp, "clientIp");

// src/lib/images.js
var MAX_BYTES = 1 * 1024 * 1024;
function validateImage(data) {
  if (!data || data.byteLength < 12) {
    return { ok: false, error: "Empty or invalid image file" };
  }
  if (data.byteLength > MAX_BYTES) {
    return { ok: false, error: "Image too large (max 1 MB)" };
  }
  const b = new Uint8Array(data.slice(0, 12));
  let kind = null;
  if (b[0] === 255 && b[1] === 216 && b[2] === 255) {
    kind = "image/jpeg";
  } else if (b[0] === 137 && b[1] === 80 && b[2] === 78 && b[3] === 71) {
    kind = "image/png";
  } else if (b[0] === 82 && b[1] === 73 && b[2] === 70 && b[3] === 70 && b[8] === 87 && b[9] === 69 && b[10] === 66 && b[11] === 80) {
    kind = "image/webp";
  }
  if (!kind) {
    return { ok: false, error: "Only JPEG, PNG and WebP images are allowed" };
  }
  return {
    ok: true,
    kind,
    ext: kind === "image/jpeg" ? "jpg" : kind === "image/png" ? "png" : "webp"
  };
}
__name(validateImage, "validateImage");
function imageKeyFor(orderId) {
  const rand = crypto.randomUUID().replace(/-/g, "").slice(0, 12);
  return `images/${orderId}/${rand}`;
}
__name(imageKeyFor, "imageKeyFor");
async function uploadImage(env, orderId, data, fileName) {
  const check = validateImage(data, fileName);
  if (!check.ok) {
    const err2 = new Error(check.error);
    err2.status = 400;
    throw err2;
  }
  const key = `${imageKeyFor(orderId)}.${check.ext}`;
  await env.BUCKET.put(key, data, {
    httpMetadata: { contentType: check.kind },
    customMetadata: { orderId, uploadedAt: String(Date.now()) }
  });
  return { key, contentType: check.kind, size: data.byteLength };
}
__name(uploadImage, "uploadImage");
async function getImage(env, key) {
  const obj = await env.BUCKET.get(key);
  if (!obj) return null;
  return obj;
}
__name(getImage, "getImage");
function orderIdFromKey(key) {
  if (typeof key !== "string" || key.includes("..")) return null;
  const parts = key.split("/");
  if (parts.length !== 3 || parts[0] !== "images" || !parts[1] || !parts[2]) return null;
  return parts[1];
}
__name(orderIdFromKey, "orderIdFromKey");

// src/lib/payments.js
var BASE = "https://api.razorpay.com/v1";
function razorpayAuth(keyId, keySecret) {
  const token = btoa(`${keyId}:${keySecret}`);
  return { Authorization: `Basic ${token}`, "Content-Type": "application/json" };
}
__name(razorpayAuth, "razorpayAuth");
async function razorpayRequest(env, method, path, body) {
  if (!env.RAZORPAY_KEY_ID || !env.RAZORPAY_KEY_SECRET) {
    throw new Error("Razorpay credentials not configured");
  }
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers: razorpayAuth(env.RAZORPAY_KEY_ID, env.RAZORPAY_KEY_SECRET),
    body: body ? JSON.stringify(body) : void 0
  });
  const text = await res.text();
  let data = null;
  try {
    data = JSON.parse(text);
  } catch {
    data = { raw: text };
  }
  if (!res.ok) {
    const err2 = new Error(`Razorpay API error (${res.status}): ${JSON.stringify(data)}`);
    err2.status = res.status;
    err2.data = data;
    throw err2;
  }
  return data;
}
__name(razorpayRequest, "razorpayRequest");
async function verifyRazorpaySignature(env, body, signature) {
  const secret = env.RAZORPAY_WEBHOOK_SECRET || "";
  if (!secret || !signature || !/^[0-9a-f]+$/i.test(signature) || signature.length % 2 !== 0) {
    return false;
  }
  try {
    const keyData = new TextEncoder().encode(secret);
    const msgData = new TextEncoder().encode(body);
    const sigBytes = new Uint8Array(signature.length / 2);
    for (let i = 0; i < sigBytes.length; i++) {
      sigBytes[i] = parseInt(signature.slice(i * 2, i * 2 + 2), 16);
    }
    const key = await crypto.subtle.importKey(
      "jwk",
      { kty: "oct", k: b64urlEncode(keyData), alg: "HS256", ext: true },
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"]
    );
    return await crypto.subtle.verify("HMAC", key, sigBytes, msgData);
  } catch {
    return false;
  }
}
__name(verifyRazorpaySignature, "verifyRazorpaySignature");
async function createRazorpayOrder(env, { amountInr, platformFeeInr, workerGatewayAccountId, receipt, notes }) {
  const payload = {
    amount: Math.round(amountInr * 100),
    currency: "INR",
    receipt,
    notes
  };
  if (workerGatewayAccountId) {
    const workerPayout = Math.max(1, amountInr - (platformFeeInr || 0));
    payload.transfers = [
      {
        account: workerGatewayAccountId,
        amount: Math.round(workerPayout * 100),
        currency: "INR",
        notes,
        on_hold: true
      }
    ];
  }
  return razorpayRequest(env, "POST", "/orders", payload);
}
__name(createRazorpayOrder, "createRazorpayOrder");
async function releaseHoldToWorker(env, workerGatewayAccountId, amountInr, orderId, paymentId) {
  if (!workerGatewayAccountId) return { skipped: true, reason: "no gateway account" };
  if (paymentId) {
    try {
      const transfersRes = await razorpayRequest(env, "GET", `/payments/${paymentId}/transfers`);
      const items = transfersRes && transfersRes.items || [];
      const held = items.find((t) => t.recipient === workerGatewayAccountId || t.on_hold);
      if (held && held.id) {
        return razorpayRequest(env, "PATCH", `/transfers/${held.id}`, { on_hold: false });
      }
    } catch {
    }
  }
  return razorpayRequest(env, "POST", "/transfers", {
    account: workerGatewayAccountId,
    amount: Math.round(amountInr * 100),
    currency: "INR",
    notes: { recordmate_order_id: orderId }
  });
}
__name(releaseHoldToWorker, "releaseHoldToWorker");
async function triggerRefund(env, paymentId, amountInr) {
  return razorpayRequest(env, "POST", `/payments/${paymentId}/refund`, {
    amount: Math.round(amountInr * 100)
  });
}
__name(triggerRefund, "triggerRefund");

// src/index.js
function now() {
  return Date.now();
}
__name(now, "now");
function uuid() {
  return crypto.randomUUID();
}
__name(uuid, "uuid");
function resolveAllowedOrigins(env) {
  const raw = env.ALLOWED_ORIGIN || env.APP_ORIGIN || "https://recordmate.proveit.co.in";
  return raw.split(",").map((s) => s.trim()).filter(Boolean);
}
__name(resolveAllowedOrigins, "resolveAllowedOrigins");
function corsHeaders(request, env, extra = {}) {
  const allowed = resolveAllowedOrigins(env);
  const reqOrigin = request.headers.get("Origin") || "";
  const allowOrigin = allowed.includes(reqOrigin) ? reqOrigin : allowed[0];
  return {
    "Access-Control-Allow-Origin": allowOrigin,
    "Access-Control-Allow-Credentials": "true",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Expose-Headers": "X-Dev-OTP",
    Vary: "Origin",
    ...extra
  };
}
__name(corsHeaders, "corsHeaders");
function withCors(response, request, env) {
  const headers = new Headers(response.headers);
  const cors = corsHeaders(request, env);
  for (const [k, v] of Object.entries(cors)) {
    headers.set(k, v);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers
  });
}
__name(withCors, "withCors");
function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json", ...extraHeaders }
  });
}
__name(json, "json");
function err(message, status = 400, extraHeaders = {}) {
  return json({ error: message }, status, extraHeaders);
}
__name(err, "err");
function sanitizeOrder(order, user = null) {
  if (!order) return null;
  const { handover_otp_hash, handover_otp_plain, ...safe } = order;
  if (user && isCustomer(user, order) && handover_otp_plain && ["PAID_LOCKED", "HANDOVER_READY", "COMPLETED"].includes(order.status)) {
    safe.handover_otp = handover_otp_plain;
  }
  return safe;
}
__name(sanitizeOrder, "sanitizeOrder");
async function getRequestUser(request, env) {
  const cookie = request.headers.get("cookie") || "";
  const m = cookie.match(/(?:^|;\s*)rm_sess=([^;]+)/);
  if (!m) return { user: null };
  const secret = env.JWT_SECRET;
  if (!secret) return { user: null };
  const payload = await verifyJwt(m[1], secret);
  if (!payload || !payload.sub) return { user: null };
  const user = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(payload.sub).first();
  if (!user || user.is_blocked) return { user: null };
  return { user };
}
__name(getRequestUser, "getRequestUser");
function requireRole(role) {
  return (handler) => async (request, env, url, user, ...args) => {
    if (!user) return err("Authentication required", 401);
    if (user.role !== role) return err("Forbidden", 403);
    return handler(request, env, url, user, ...args);
  };
}
__name(requireRole, "requireRole");
async function readJson(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}
__name(readJson, "readJson");
async function getOrder(env, id) {
  return env.DB.prepare("SELECT * FROM orders WHERE id = ?").bind(id).first();
}
__name(getOrder, "getOrder");
async function getUserById(env, id) {
  return env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(id).first();
}
__name(getUserById, "getUserById");
async function getUserByEmail(env, email) {
  return env.DB.prepare("SELECT * FROM users WHERE email = ?").bind(email).first();
}
__name(getUserByEmail, "getUserByEmail");
async function upsertUser(env, email, displayName, role = "USER") {
  let user = await getUserByEmail(env, email);
  if (!user) {
    const id = uuid();
    await env.DB.prepare(
      "INSERT INTO users (id, email, display_name, role, is_blocked, created_at) VALUES (?, ?, ?, ?, 0, ?)"
    ).bind(id, email, displayName || email.split("@")[0], role, now()).run();
    user = await getUserByEmail(env, email);
  }
  return user;
}
__name(upsertUser, "upsertUser");
function authRateLimit(request) {
  return rateLimit(`auth:${clientIp(request)}`, 5, 6e4);
}
__name(authRateLimit, "authRateLimit");
function orderRateLimit(user) {
  return rateLimit(`orders:user:${user.id}`, 20, 6e4);
}
__name(orderRateLimit, "orderRateLimit");
function imageRateLimit(user) {
  return rateLimit(`images:user:${user.id}`, 20, 6e4);
}
__name(imageRateLimit, "imageRateLimit");
async function handleHealth(env) {
  let dbOk = false;
  let r2Ok = false;
  try {
    const row = await env.DB.prepare("SELECT 1 AS ok").first();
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
  return json({ ok, db: dbOk, r2: r2Ok }, ok ? 200 : 503);
}
__name(handleHealth, "handleHealth");
async function handleRequestOtp(request, env) {
  const rl = authRateLimit(request);
  if (!rl.allowed) return err("Too many requests", 429, { "Retry-After": "60" });
  const body = await readJson(request);
  const email = String(body && body.email || "").trim().toLowerCase();
  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return err("Valid college email required", 400);
  }
  const domain = env.COLLEGE_EMAIL_DOMAIN;
  if (domain && !email.endsWith(`@${domain}`)) {
    return err(`Only @${domain} emails are permitted`, 403);
  }
  const otp = generateOtp();
  const otpHash = await hashOtp(otp);
  const expiresAt = now() + 10 * 60 * 1e3;
  await env.DB.prepare(
    "INSERT INTO auth_otps (email, otp_hash, expires_at, attempts) VALUES (?, ?, ?, 0) ON CONFLICT(email) DO UPDATE SET otp_hash=excluded.otp_hash, expires_at=excluded.expires_at, attempts=0"
  ).bind(email, otpHash, expiresAt).run();
  const sent = await sendOtpEmail({ to: email, otp, env });
  if (!sent.accepted) {
    return err("Failed to dispatch OTP email", 502);
  }
  const headers = {};
  if (sent.devOtp) headers["X-Dev-OTP"] = sent.devOtp;
  return json({ accepted: true, message: "OTP sent" }, 200, headers);
}
__name(handleRequestOtp, "handleRequestOtp");
async function handleVerifyOtp(request, env) {
  const rl = authRateLimit(request);
  if (!rl.allowed) return err("Too many requests", 429, { "Retry-After": "60" });
  const body = await readJson(request);
  const email = String(body && body.email || "").trim().toLowerCase();
  const otp = String(body && body.otp || "").trim();
  if (!email || !otp) return err("Email and OTP required", 400);
  const row = await env.DB.prepare("SELECT * FROM auth_otps WHERE email = ?").bind(email).first();
  if (!row) return err("No OTP found for this email", 400);
  const attempts = Number(row.attempts || 0) + 1;
  if (attempts > 5) {
    await env.DB.prepare("DELETE FROM auth_otps WHERE email = ?").bind(email).run();
    return err("Too many failed attempts. Request a new OTP", 400);
  }
  if (now() > Number(row.expires_at)) {
    await env.DB.prepare("DELETE FROM auth_otps WHERE email = ?").bind(email).run();
    return err("OTP expired. Request a new one", 400);
  }
  const ok = await otpMatches(otp, row.otp_hash);
  if (!ok) {
    await env.DB.prepare("UPDATE auth_otps SET attempts = ? WHERE email = ?").bind(attempts, email).run();
    return err("Invalid OTP", 400);
  }
  const displayName = email.split("@")[0];
  const user = await upsertUser(env, email, displayName, "USER");
  if (user.is_blocked) {
    return err("Account is blocked", 403);
  }
  await env.DB.prepare("DELETE FROM auth_otps WHERE email = ?").bind(email).run();
  if (!env.JWT_SECRET) {
    return err("Server JWT secret not configured", 500);
  }
  const token = await signJwt(
    { sub: user.id, role: user.role, exp: Math.floor(now() / 1e3) + 7 * 24 * 60 * 60 },
    env.JWT_SECRET
  );
  return json(
    {
      ok: true,
      user: { id: user.id, display_name: user.display_name, role: user.role }
    },
    200,
    { "Set-Cookie": setSessionCookie(token, cookieOptions(request, env)) }
  );
}
__name(handleVerifyOtp, "handleVerifyOtp");
async function handleLogout(request, env) {
  return json({ ok: true }, 200, {
    "Set-Cookie": clearSessionCookie(cookieOptions(request, env))
  });
}
__name(handleLogout, "handleLogout");
async function handleMe(request, env, url, user) {
  return json({
    user: { id: user.id, display_name: user.display_name, role: user.role }
  });
}
__name(handleMe, "handleMe");
async function handleListOrders(request, env, url, user) {
  const rl = orderRateLimit(user);
  if (!rl.allowed) return err("Too many requests", 429, { "Retry-After": "60" });
  const scope = url.searchParams.get("scope");
  let orders;
  if (scope === "mine") {
    orders = await env.DB.prepare(
      "SELECT * FROM orders WHERE customer_id = ? OR worker_id = ? ORDER BY created_at DESC LIMIT 100"
    ).bind(user.id, user.id).all();
  } else {
    orders = await env.DB.prepare(
      "SELECT * FROM orders WHERE status = ? AND customer_id != ? ORDER BY created_at DESC LIMIT 100"
    ).bind("OPEN", user.id).all();
  }
  const safeOrders = (orders.results || []).map((o) => sanitizeOrder(o, user));
  return json({ orders: safeOrders });
}
__name(handleListOrders, "handleListOrders");
async function handleCreateOrder(request, env, url, user) {
  const rl = orderRateLimit(user);
  if (!rl.allowed) return err("Too many requests", 429, { "Retry-After": "60" });
  const body = await readJson(request);
  if (!body) return err("Invalid body", 400);
  const title = String(body.title || "").trim();
  const category = String(body.category || "").trim();
  const description = String(body.description || "").trim();
  const amount = Math.round(Number(body.amount_inr));
  const handoverSpot = String(body.handover_spot || "").trim();
  const deadline = Number(body.deadline_at);
  if (title.length < 3 || title.length > 120) return err("Title must be 3\u2013120 characters", 400);
  if (!CATEGORIES.includes(category)) return err("Valid category required", 400);
  if (description.length < 5 || description.length > 2e3) {
    return err("Description must be 5\u20132000 characters", 400);
  }
  if (!Number.isFinite(amount) || amount < 10) return err("Amount must be at least \u20B910", 400);
  if (!HANDOVER_SPOTS.includes(handoverSpot)) return err("Invalid handover spot", 400);
  if (!Number.isFinite(deadline) || deadline <= now()) {
    return err("Deadline must be in the future", 400);
  }
  const platformFee = computePlatformFee(amount);
  const id = uuid();
  const created = now();
  await env.DB.prepare(
    "INSERT INTO orders (id, customer_id, worker_id, title, category, description, amount_inr, platform_fee_inr, handover_spot, handover_otp_hash, handover_otp_plain, status, gateway_order_id, gateway_payment_id, proof_image_key, deadline_at, created_at, updated_at) VALUES (?, ?, NULL, ?, ?, ?, ?, ?, ?, NULL, NULL, ?, NULL, NULL, NULL, ?, ?, ?)"
  ).bind(
    id,
    user.id,
    title,
    category,
    description,
    amount,
    platformFee,
    handoverSpot,
    "OPEN",
    deadline,
    created,
    created
  ).run();
  const order = await getOrder(env, id);
  return json({ order: sanitizeOrder(order, user) }, 201);
}
__name(handleCreateOrder, "handleCreateOrder");
async function handleGetOrder(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err("Order not found", 404);
  if (!isOrderParticipant(user, order)) return err("Forbidden", 403);
  const customer = await getUserById(env, order.customer_id);
  const worker = order.worker_id ? await getUserById(env, order.worker_id) : null;
  const safe = sanitizeOrder(order, user);
  return json({
    order: {
      ...safe,
      customer_name: customer ? customer.display_name : null,
      worker_name: worker ? worker.display_name : null
    }
  });
}
__name(handleGetOrder, "handleGetOrder");
async function handleAcceptOrder(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err("Order not found", 404);
  if (order.status !== "OPEN") return err("Order is no longer open", 409);
  if (order.customer_id === user.id) return err("You cannot accept your own request", 403);
  if (user.role === "ADMIN") return err("Admins cannot accept orders", 403);
  const rl = orderRateLimit(user);
  if (!rl.allowed) return err("Too many requests", 429, { "Retry-After": "60" });
  const res = await env.DB.prepare(
    "UPDATE orders SET worker_id = ?, status = 'ACCEPTED', updated_at = ? WHERE id = ? AND status = 'OPEN' AND customer_id != ?"
  ).bind(user.id, now(), id, user.id).run();
  const changes = res && res.meta ? res.meta.changes : 0;
  if (changes !== 1) return err("Order was accepted by someone else", 409);
  const updated = await getOrder(env, id);
  return json({ order: sanitizeOrder(updated, user) });
}
__name(handleAcceptOrder, "handleAcceptOrder");
async function handlePayOrder(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err("Order not found", 404);
  if (order.customer_id !== user.id) return err("Only the customer can pay", 403);
  if (order.status !== "ACCEPTED") return err("Order must be ACCEPTED before payment", 409);
  const mode = (env.PAYMENTS_MODE || "PILOT_OFFLINE").toUpperCase();
  if (mode === "PILOT_OFFLINE") {
    const otp = generateOtp();
    const otpHash = await hashOtp(otp);
    const gatewayPaymentId = `offline_${uuid()}`;
    const res = await env.DB.prepare(
      "UPDATE orders SET status = 'PAID_LOCKED', handover_otp_hash = ?, handover_otp_plain = ?, gateway_payment_id = ?, updated_at = ? WHERE id = ? AND status = 'ACCEPTED'"
    ).bind(otpHash, otp, gatewayPaymentId, now(), id).run();
    const changes = res && res.meta ? res.meta.changes : 0;
    if (changes !== 1) return err("Order payment already processed or state changed", 409);
    const updated = await getOrder(env, id);
    return json({
      order: sanitizeOrder(updated, user),
      offline: true,
      paymentId: gatewayPaymentId
    });
  }
  try {
    const worker = order.worker_id ? await getUserById(env, order.worker_id) : null;
    const rzOrder = await createRazorpayOrder(env, {
      amountInr: order.amount_inr,
      platformFeeInr: order.platform_fee_inr,
      workerGatewayAccountId: worker ? worker.gateway_account_id : null,
      receipt: `rm_${id.slice(0, 36)}`,
      notes: { recordmate_order_id: id, customer_id: order.customer_id }
    });
    await env.DB.prepare("UPDATE orders SET gateway_order_id = ?, updated_at = ? WHERE id = ? AND status = ?").bind(rzOrder.id, now(), id, "ACCEPTED").run();
    return json({
      razorpay_order_id: rzOrder.id,
      amount: order.amount_inr,
      currency: "INR",
      key: env.RAZORPAY_KEY_ID,
      name: "RecordMate",
      description: order.title,
      prefill: { email: user.email, name: user.display_name },
      order_id: id
    });
  } catch (e) {
    console.error("Razorpay order creation failed", e);
    return err("Payment order creation failed", 502);
  }
}
__name(handlePayOrder, "handlePayOrder");
async function handleRazorpayWebhook(request, env) {
  const signature = request.headers.get("X-Razorpay-Signature") || "";
  const body = await request.text();
  const valid = await verifyRazorpaySignature(env, body, signature);
  if (!valid) return err("Invalid signature", 401);
  let payload;
  try {
    payload = JSON.parse(body);
  } catch {
    return err("Invalid payload", 400);
  }
  const payment = payload && payload.payload && payload.payload.payment && payload.payload.payment.entity;
  if (!payment) return json({ ok: true });
  const paymentId = payment.id;
  const existing = await env.DB.prepare("SELECT id FROM orders WHERE gateway_payment_id = ?").bind(paymentId).first();
  if (existing) return json({ ok: true });
  const rzOrderId = payment.order_id;
  const order = await env.DB.prepare("SELECT * FROM orders WHERE gateway_order_id = ?").bind(rzOrderId).first();
  if (!order) return json({ ok: true });
  const ev = payload && payload.event ? String(payload.event) : "";
  if (ev === "payment.captured" || ev === "payment.authorized") {
    const otp = generateOtp();
    const otpHash = await hashOtp(otp);
    await env.DB.prepare(
      "UPDATE orders SET status = 'PAID_LOCKED', gateway_payment_id = ?, handover_otp_hash = ?, handover_otp_plain = ?, updated_at = ? WHERE id = ? AND gateway_order_id = ? AND status = 'ACCEPTED'"
    ).bind(paymentId, otpHash, otp, now(), order.id, rzOrderId).run();
  }
  return json({ ok: true });
}
__name(handleRazorpayWebhook, "handleRazorpayWebhook");
async function handleHandoverReady(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err("Order not found", 404);
  if (order.worker_id !== user.id) return err("Only the assigned worker can do this", 403);
  if (order.status !== "PAID_LOCKED") return err("Order must be PAID_LOCKED", 409);
  const body = await readJson(request);
  const imageKey = body && body.image_key ? String(body.image_key) : "";
  if (!imageKey) return err("Proof image key required", 400);
  if (orderIdFromKey(imageKey) !== id) return err("Image does not belong to this order", 400);
  const obj = await env.BUCKET.head(imageKey);
  if (!obj) return err("Proof image not found in storage", 400);
  const res = await env.DB.prepare(
    "UPDATE orders SET proof_image_key = ?, status = 'HANDOVER_READY', updated_at = ? WHERE id = ? AND status = 'PAID_LOCKED'"
  ).bind(imageKey, now(), id).run();
  const changes = res && res.meta ? res.meta.changes : 0;
  if (changes !== 1) return err("Order state changed", 409);
  const updated = await getOrder(env, id);
  return json({ order: sanitizeOrder(updated, user) });
}
__name(handleHandoverReady, "handleHandoverReady");
async function handleConfirmHandover(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err("Order not found", 404);
  if (order.worker_id !== user.id) return err("Only the assigned worker can do this", 403);
  if (order.status !== "HANDOVER_READY") return err("Order must be HANDOVER_READY", 409);
  const body = await readJson(request);
  const otp = String(body && body.otp || "").trim();
  if (!otp) return err("OTP required", 400);
  if (!order.handover_otp_hash || !await otpMatches(otp, order.handover_otp_hash)) {
    return err("Invalid handover OTP", 400);
  }
  const res = await env.DB.prepare(
    "UPDATE orders SET status = 'COMPLETED', updated_at = ? WHERE id = ? AND status = 'HANDOVER_READY'"
  ).bind(now(), id).run();
  const changes = res && res.meta ? res.meta.changes : 0;
  if (changes !== 1) return err("Order state changed", 409);
  const mode = (env.PAYMENTS_MODE || "PILOT_OFFLINE").toUpperCase();
  if (mode !== "PILOT_OFFLINE" && env.RAZORPAY_KEY_ID && order.gateway_payment_id) {
    const worker = await getUserById(env, order.worker_id);
    try {
      await releaseHoldToWorker(
        env,
        worker && worker.gateway_account_id,
        order.amount_inr - order.platform_fee_inr,
        id,
        order.gateway_payment_id
      );
    } catch (e) {
      console.error("Route transfer release failed", e);
    }
  }
  const updated = await getOrder(env, id);
  return json({ order: sanitizeOrder(updated, user) });
}
__name(handleConfirmHandover, "handleConfirmHandover");
async function handleCancelOrder(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err("Order not found", 404);
  if (!isOrderParticipant(user, order)) return err("Forbidden", 403);
  if (order.status === "COMPLETED" || order.status === "CANCELLED" || order.status === "DISPUTED") {
    return err("Order cannot be cancelled", 409);
  }
  if (order.status === "OPEN" || order.status === "ACCEPTED") {
    if (!isCustomer(user, order) && user.role !== "ADMIN") {
      return err("Only the customer can cancel before payment", 403);
    }
    await env.DB.prepare(
      "UPDATE orders SET status = 'CANCELLED', updated_at = ? WHERE id = ? AND status IN ('OPEN', 'ACCEPTED')"
    ).bind(now(), id).run();
    const updated2 = await getOrder(env, id);
    return json({ order: sanitizeOrder(updated2, user) });
  }
  await env.DB.prepare("UPDATE orders SET status = 'DISPUTED', updated_at = ? WHERE id = ?").bind(now(), id).run();
  await env.DB.prepare(
    "INSERT INTO reports (id, order_id, reporter_id, reason, status, created_at) VALUES (?, ?, ?, ?, ?, ?)"
  ).bind(uuid(), id, user.id, "Cancellation requested after payment - refund/dispute review", "OPEN", now()).run();
  const updated = await getOrder(env, id);
  return json({ order: sanitizeOrder(updated, user), routedToDispute: true });
}
__name(handleCancelOrder, "handleCancelOrder");
async function handleDispute(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err("Order not found", 404);
  if (!isOrderParticipant(user, order)) return err("Forbidden", 403);
  if (order.status === "DISPUTED") return err("Already disputed", 409);
  if (!["PAID_LOCKED", "HANDOVER_READY"].includes(order.status)) {
    return err("Disputes can only be raised on active paid orders", 409);
  }
  const body = await readJson(request);
  const reason = String(body && body.reason || "").trim() || "Dispute raised by order participant";
  await env.DB.prepare("UPDATE orders SET status = 'DISPUTED', updated_at = ? WHERE id = ?").bind(now(), id).run();
  await env.DB.prepare(
    "INSERT INTO reports (id, order_id, reporter_id, reason, status, created_at) VALUES (?, ?, ?, ?, ?, ?)"
  ).bind(uuid(), id, user.id, reason.slice(0, 500), "OPEN", now()).run();
  const updated = await getOrder(env, id);
  return json({ order: sanitizeOrder(updated, user) });
}
__name(handleDispute, "handleDispute");
async function handleGetMessages(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err("Order not found", 404);
  if (!isOrderParticipant(user, order)) return err("Forbidden", 403);
  const afterRaw = url.searchParams.get("after");
  const after = afterRaw !== null ? Number(afterRaw) : null;
  const limit = Math.min(Math.max(1, Number(url.searchParams.get("limit") || 50)), 100);
  let q = "SELECT m.id, m.order_id, m.sender_id, m.body, m.image_key, m.created_at, u.display_name AS sender_name FROM messages m LEFT JOIN users u ON m.sender_id = u.id WHERE m.order_id = ?";
  const params = [id];
  if (after !== null && Number.isFinite(after) && after > 0) {
    q += " AND m.created_at > ?";
    params.push(after);
  }
  q += " ORDER BY m.created_at ASC LIMIT ?";
  params.push(limit);
  const res = await env.DB.prepare(q).bind(...params).all();
  const messages = (res.results || []).map((m) => ({
    id: m.id,
    sender_id: m.sender_id,
    sender_name: m.sender_name || "Student",
    body: m.body,
    image_key: m.image_key,
    created_at: m.created_at
  }));
  return json({ messages });
}
__name(handleGetMessages, "handleGetMessages");
async function handlePostMessage(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err("Order not found", 404);
  if (!isOrderParticipant(user, order)) return err("Forbidden", 403);
  if (!["PAID_LOCKED", "HANDOVER_READY"].includes(order.status)) {
    return err("Chat is only active after payment is locked and before completion", 403);
  }
  const body = await readJson(request);
  let text = String(body && body.body || "").trim();
  const imageKey = body && body.image_key ? String(body.image_key).trim() : null;
  if (!text && !imageKey) return err("Message or image required", 400);
  if (text && hasOffPlatformContact(text)) {
    text = maskChatBody(text);
  }
  if (imageKey && orderIdFromKey(imageKey) !== id) {
    return err("Image does not belong to this order", 400);
  }
  const msgId = uuid();
  const createdAt = now();
  await env.DB.prepare(
    "INSERT INTO messages (id, order_id, sender_id, body, image_key, created_at) VALUES (?, ?, ?, ?, ?, ?)"
  ).bind(msgId, id, user.id, text || null, imageKey, createdAt).run();
  return json(
    {
      id: msgId,
      sender_id: user.id,
      sender_name: user.display_name || "You",
      body: text || null,
      image_key: imageKey,
      created_at: createdAt
    },
    201
  );
}
__name(handlePostMessage, "handlePostMessage");
async function handleUploadImage(request, env, url, user) {
  const rl = imageRateLimit(user);
  if (!rl.allowed) return err("Too many requests", 429, { "Retry-After": "60" });
  const body = await readJson(request);
  if (!body || !body.order_id || !body.data) return err("order_id and data required", 400);
  const order = await getOrder(env, body.order_id);
  if (!order) return err("Order not found", 404);
  if (!isOrderParticipant(user, order)) return err("Forbidden", 403);
  let bytes;
  try {
    const bin = atob(String(body.data));
    bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  } catch {
    return err("Invalid base64 image data", 400);
  }
  try {
    const result = await uploadImage(env, order.id, bytes, body.file_name || "image");
    return json({ key: result.key, content_type: result.contentType, size: result.size });
  } catch (e) {
    return err(e.message || "Invalid image", e.status || 400);
  }
}
__name(handleUploadImage, "handleUploadImage");
async function handleGetImage(request, env, url, user, key) {
  const orderId = orderIdFromKey(key);
  if (!orderId) return err("Invalid image key", 400);
  const order = await getOrder(env, orderId);
  if (!order) return err("Image not found", 404);
  if (!isOrderParticipant(user, order)) return err("Forbidden", 403);
  const obj = await getImage(env, key);
  if (!obj) return err("Image not found in storage", 404);
  return new Response(obj.body, {
    status: 200,
    headers: {
      "Content-Type": obj.httpMetadata && obj.httpMetadata.contentType || "application/octet-stream",
      "Cache-Control": "private, max-age=300"
    }
  });
}
__name(handleGetImage, "handleGetImage");
async function handleAdminDisputes(request, env) {
  const orders = await env.DB.prepare(
    "SELECT o.*, c.display_name AS customer_name, w.display_name AS worker_name FROM orders o LEFT JOIN users c ON o.customer_id = c.id LEFT JOIN users w ON o.worker_id = w.id WHERE o.status = 'DISPUTED' ORDER BY o.updated_at DESC LIMIT 100"
  ).all();
  const reports = await env.DB.prepare(
    "SELECT r.*, u.display_name AS reporter_name FROM reports r LEFT JOIN users u ON r.reporter_id = u.id WHERE r.status = 'OPEN' ORDER BY r.created_at DESC LIMIT 100"
  ).all();
  const safeDisputes = (orders.results || []).map((o) => sanitizeOrder(o, null));
  return json({ disputes: safeDisputes, reports: reports.results || [] });
}
__name(handleAdminDisputes, "handleAdminDisputes");
async function handleAdminResolve(request, env, url, user, id) {
  const order = await getOrder(env, id);
  if (!order) return err("Order not found", 404);
  if (order.status !== "DISPUTED") return err("Order is not disputed", 409);
  const body = await readJson(request);
  const action = body && body.action;
  const note = String(body && body.note || "").trim();
  const mode = (env.PAYMENTS_MODE || "PILOT_OFFLINE").toUpperCase();
  if (action === "release") {
    await env.DB.prepare("UPDATE orders SET status = 'COMPLETED', updated_at = ? WHERE id = ?").bind(now(), id).run();
    if (mode !== "PILOT_OFFLINE" && env.RAZORPAY_KEY_ID) {
      const worker = order.worker_id ? await getUserById(env, order.worker_id) : null;
      try {
        await releaseHoldToWorker(
          env,
          worker && worker.gateway_account_id,
          order.amount_inr - order.platform_fee_inr,
          id,
          order.gateway_payment_id
        );
      } catch (e) {
        console.error("Admin release failed", e);
      }
    }
  } else if (action === "refund") {
    await env.DB.prepare("UPDATE orders SET status = 'CANCELLED', updated_at = ? WHERE id = ?").bind(now(), id).run();
    if (mode !== "PILOT_OFFLINE" && env.RAZORPAY_KEY_ID && order.gateway_payment_id) {
      try {
        await triggerRefund(env, order.gateway_payment_id, order.amount_inr);
      } catch (e) {
        console.error("Admin refund failed", e);
      }
    }
  } else {
    return err("Invalid action (expected release or refund)", 400);
  }
  await env.DB.prepare("UPDATE reports SET status = ?, admin_note = ? WHERE order_id = ? AND status = ?").bind("RESOLVED", note, id, "OPEN").run();
  const updated = await getOrder(env, id);
  return json({ order: sanitizeOrder(updated, user) });
}
__name(handleAdminResolve, "handleAdminResolve");
async function handleApi(request, env, url, user) {
  const path = url.pathname;
  const method = request.method;
  const seg = path.slice(5).split("/").filter(Boolean);
  const resource = seg[0];
  if (resource === "health" && seg.length === 1 && method === "GET") {
    return handleHealth(env);
  }
  if (resource === "auth" && seg.length === 2) {
    if (seg[1] === "request-otp" && method === "POST") return handleRequestOtp(request, env);
    if (seg[1] === "verify-otp" && method === "POST") return handleVerifyOtp(request, env);
  }
  if (resource === "webhooks" && seg[1] === "razorpay" && seg.length === 2 && method === "POST") {
    return handleRazorpayWebhook(request, env);
  }
  if (!user) return err("Authentication required", 401);
  if (resource === "auth" && seg.length === 2) {
    if (seg[1] === "logout" && method === "POST") return handleLogout(request, env);
    if (seg[1] === "me" && method === "GET") return handleMe(request, env, url, user);
    return err("Not found", 404);
  }
  if (resource === "orders") {
    if (seg.length === 1) {
      if (method === "GET") return handleListOrders(request, env, url, user);
      if (method === "POST") return handleCreateOrder(request, env, url, user);
      return err("Method not allowed", 405);
    }
    if (seg.length === 2 && method === "GET") {
      return handleGetOrder(request, env, url, user, seg[1]);
    }
    if (seg.length === 3) {
      const id = seg[1];
      const action = seg[2];
      if (action === "messages") {
        if (method === "GET") return handleGetMessages(request, env, url, user, id);
        if (method === "POST") return handlePostMessage(request, env, url, user, id);
        return err("Method not allowed", 405);
      }
      if (method === "POST") {
        if (action === "accept") return handleAcceptOrder(request, env, url, user, id);
        if (action === "pay") return handlePayOrder(request, env, url, user, id);
        if (action === "handover-ready") return handleHandoverReady(request, env, url, user, id);
        if (action === "confirm-handover") return handleConfirmHandover(request, env, url, user, id);
        if (action === "cancel") return handleCancelOrder(request, env, url, user, id);
        if (action === "dispute") return handleDispute(request, env, url, user, id);
      }
    }
    return err("Not found", 404);
  }
  if (resource === "images") {
    if (seg.length === 2 && seg[1] === "upload" && method === "POST") {
      return handleUploadImage(request, env, url, user);
    }
    if (seg.length >= 2 && seg[1] !== "upload" && method === "GET") {
      const rawKey = seg.slice(1).join("/");
      let key;
      try {
        key = decodeURIComponent(rawKey);
      } catch {
        return err("Invalid image key", 400);
      }
      return handleGetImage(request, env, url, user, key);
    }
    return err("Not found", 404);
  }
  if (resource === "admin") {
    if (seg.length === 2 && seg[1] === "disputes" && method === "GET") {
      return requireRole("ADMIN")(handleAdminDisputes)(request, env, url, user);
    }
    if (seg.length === 4 && seg[1] === "orders" && seg[3] === "resolve" && method === "POST") {
      return requireRole("ADMIN")(handleAdminResolve)(request, env, url, user, seg[2]);
    }
    return err("Not found", 404);
  }
  return err("Not found", 404);
}
__name(handleApi, "handleApi");
var src_default = {
  async fetch(request, env) {
    const url = new URL(request.url);
    const method = request.method;
    if (method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(request, env) });
    }
    if (url.pathname.startsWith("/api/")) {
      try {
        const isPublic = url.pathname === "/api/health" || url.pathname === "/api/auth/request-otp" || url.pathname === "/api/auth/verify-otp" || url.pathname === "/api/webhooks/razorpay";
        const { user } = isPublic ? { user: null } : await getRequestUser(request, env);
        const resp = await handleApi(request, env, url, user);
        return withCors(resp, request, env);
      } catch (e) {
        console.error("Unhandled Worker error:", e);
        return withCors(err("Internal server error", 500), request, env);
      }
    }
    return new Response("Not found", { status: 404 });
  }
};

// ../../AppData/Roaming/npm/node_modules/wrangler/templates/middleware/middleware-ensure-req-body-drained.ts
var drainBody = /* @__PURE__ */ __name(async (request, env, _ctx, middlewareCtx) => {
  try {
    return await middlewareCtx.next(request, env);
  } finally {
    try {
      if (request.body !== null && !request.bodyUsed) {
        const reader = request.body.getReader();
        while (!(await reader.read()).done) {
        }
      }
    } catch (e) {
      console.error("Failed to drain the unused request body.", e);
    }
  }
}, "drainBody");
var middleware_ensure_req_body_drained_default = drainBody;

// ../../AppData/Roaming/npm/node_modules/wrangler/templates/middleware/middleware-miniflare3-json-error.ts
function reduceError(e) {
  return {
    name: e?.name,
    message: e?.message ?? String(e),
    stack: e?.stack,
    cause: e?.cause === void 0 ? void 0 : reduceError(e.cause)
  };
}
__name(reduceError, "reduceError");
var jsonError = /* @__PURE__ */ __name(async (request, env, _ctx, middlewareCtx) => {
  try {
    return await middlewareCtx.next(request, env);
  } catch (e) {
    const error = reduceError(e);
    const body = JSON.stringify(error);
    const headers = {
      "Content-Type": "application/json",
      "MF-Experimental-Error-Stack": "true"
    };
    const encoded = encodeURIComponent(body);
    if (encoded.length <= 8192) {
      headers["MF-Experimental-Error-Stack-Payload"] = encoded;
    }
    return new Response(body, { status: 500, headers });
  }
}, "jsonError");
var middleware_miniflare3_json_error_default = jsonError;

// .wrangler/tmp/bundle-DSTlil/middleware-insertion-facade.js
var __INTERNAL_WRANGLER_MIDDLEWARE__ = [
  middleware_ensure_req_body_drained_default,
  middleware_miniflare3_json_error_default
];
var middleware_insertion_facade_default = src_default;

// ../../AppData/Roaming/npm/node_modules/wrangler/templates/middleware/common.ts
var __facade_middleware__ = [];
function __facade_register__(...args) {
  __facade_middleware__.push(...args.flat());
}
__name(__facade_register__, "__facade_register__");
function __facade_invokeChain__(request, env, ctx, dispatch, middlewareChain) {
  const [head, ...tail] = middlewareChain;
  const middlewareCtx = {
    dispatch,
    next(newRequest, newEnv) {
      return __facade_invokeChain__(newRequest, newEnv, ctx, dispatch, tail);
    }
  };
  return head(request, env, ctx, middlewareCtx);
}
__name(__facade_invokeChain__, "__facade_invokeChain__");
function __facade_invoke__(request, env, ctx, dispatch, finalMiddleware) {
  return __facade_invokeChain__(request, env, ctx, dispatch, [
    ...__facade_middleware__,
    finalMiddleware
  ]);
}
__name(__facade_invoke__, "__facade_invoke__");

// .wrangler/tmp/bundle-DSTlil/middleware-loader.entry.ts
var __Facade_ScheduledController__ = class ___Facade_ScheduledController__ {
  constructor(scheduledTime, cron, noRetry) {
    this.scheduledTime = scheduledTime;
    this.cron = cron;
    this.#noRetry = noRetry;
  }
  scheduledTime;
  cron;
  static {
    __name(this, "__Facade_ScheduledController__");
  }
  #noRetry;
  noRetry() {
    if (!(this instanceof ___Facade_ScheduledController__)) {
      throw new TypeError("Illegal invocation");
    }
    this.#noRetry();
  }
};
function wrapExportedHandler(worker) {
  if (__INTERNAL_WRANGLER_MIDDLEWARE__ === void 0 || __INTERNAL_WRANGLER_MIDDLEWARE__.length === 0) {
    return worker;
  }
  for (const middleware of __INTERNAL_WRANGLER_MIDDLEWARE__) {
    __facade_register__(middleware);
  }
  const fetchDispatcher = /* @__PURE__ */ __name(function(request, env, ctx) {
    if (worker.fetch === void 0) {
      throw new Error("Handler does not export a fetch() function.");
    }
    return worker.fetch(request, env, ctx);
  }, "fetchDispatcher");
  return {
    ...worker,
    fetch(request, env, ctx) {
      const dispatcher = /* @__PURE__ */ __name(function(type, init) {
        if (type === "scheduled" && worker.scheduled !== void 0) {
          const controller = new __Facade_ScheduledController__(
            Date.now(),
            init.cron ?? "",
            () => {
            }
          );
          return worker.scheduled(controller, env, ctx);
        }
      }, "dispatcher");
      return __facade_invoke__(request, env, ctx, dispatcher, fetchDispatcher);
    }
  };
}
__name(wrapExportedHandler, "wrapExportedHandler");
function wrapWorkerEntrypoint(klass) {
  if (__INTERNAL_WRANGLER_MIDDLEWARE__ === void 0 || __INTERNAL_WRANGLER_MIDDLEWARE__.length === 0) {
    return klass;
  }
  for (const middleware of __INTERNAL_WRANGLER_MIDDLEWARE__) {
    __facade_register__(middleware);
  }
  return class extends klass {
    #fetchDispatcher = /* @__PURE__ */ __name((request, env, ctx) => {
      this.env = env;
      this.ctx = ctx;
      if (super.fetch === void 0) {
        throw new Error("Entrypoint class does not define a fetch() function.");
      }
      return super.fetch(request);
    }, "#fetchDispatcher");
    #dispatcher = /* @__PURE__ */ __name((type, init) => {
      if (type === "scheduled" && super.scheduled !== void 0) {
        const controller = new __Facade_ScheduledController__(
          Date.now(),
          init.cron ?? "",
          () => {
          }
        );
        return super.scheduled(controller);
      }
    }, "#dispatcher");
    fetch(request) {
      return __facade_invoke__(
        request,
        this.env,
        this.ctx,
        this.#dispatcher,
        this.#fetchDispatcher
      );
    }
  };
}
__name(wrapWorkerEntrypoint, "wrapWorkerEntrypoint");
var WRAPPED_ENTRY;
if (typeof middleware_insertion_facade_default === "object") {
  WRAPPED_ENTRY = wrapExportedHandler(middleware_insertion_facade_default);
} else if (typeof middleware_insertion_facade_default === "function") {
  WRAPPED_ENTRY = wrapWorkerEntrypoint(middleware_insertion_facade_default);
}
var middleware_loader_entry_default = WRAPPED_ENTRY;
export {
  __INTERNAL_WRANGLER_MIDDLEWARE__,
  middleware_loader_entry_default as default
};
//# sourceMappingURL=index.js.map
