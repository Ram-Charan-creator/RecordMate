// Authentication & security helpers (Workers-safe: crypto.subtle only, no bcrypt)
const ENC = new TextEncoder();
const DEC = new TextDecoder();

export function b64urlEncode(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function b64urlDecode(str) {
  let s = str.replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  const binary = atob(s);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

async function importHmacKey(secret) {
  return crypto.subtle.importKey(
    'jwk',
    { kty: 'oct', k: b64urlEncode(ENC.encode(secret)), alg: 'HS256', ext: true },
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify']
  );
}

export async function signJwt(payload, secret) {
  const header = b64urlEncode(ENC.encode(JSON.stringify({ alg: 'HS256', typ: 'JWT' })));
  const body = b64urlEncode(ENC.encode(JSON.stringify(payload)));
  const signingInput = ENC.encode(`${header}.${body}`);
  const key = await importHmacKey(secret);
  const sig = await crypto.subtle.sign('HMAC', key, signingInput);
  return `${header}.${body}.${b64urlEncode(new Uint8Array(sig))}`;
}

export async function verifyJwt(token, secret) {
  try {
    const parts = String(token).split('.');
    if (parts.length !== 3) return null;
    const [header, body, sig] = parts;
    const signingInput = ENC.encode(`${header}.${body}`);
    const key = await importHmacKey(secret);
    const sigBytes = b64urlDecode(sig);
    const ok = await crypto.subtle.verify('HMAC', key, sigBytes, signingInput);
    if (!ok) return null;
    const payload = JSON.parse(DEC.decode(b64urlDecode(body)));
    if (payload.exp && payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch {
    return null;
  }
}

export function generateOtp() {
  const arr = new Uint32Array(1);
  crypto.getRandomValues(arr);
  return String(100000 + (arr[0] % 900000)); // 6-digit
}

export async function hashOtp(otp) {
  const hash = await crypto.subtle.digest('SHA-256', ENC.encode(String(otp)));
  return b64urlEncode(new Uint8Array(hash));
}

export async function otpMatches(otp, storedHash) {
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

export function cookieOptions(request, env) {
  const url = new URL(request.url);
  const isHttps = url.protocol === 'https:' || env.COOKIE_SECURE === 'true';
  const domain = env.COOKIE_DOMAIN ? String(env.COOKIE_DOMAIN).trim() : '';
  return { isHttps, domain };
}

export function setSessionCookie(token, opts = {}) {
  const { isHttps = true, domain = '' } = typeof opts === 'boolean' ? { isHttps: opts } : opts;
  const parts = [`rm_sess=${token}`, 'HttpOnly', 'Path=/', 'Max-Age=2592000'];
  if (domain) {
    parts.push(`Domain=${domain}`);
    parts.push('SameSite=Lax');
    if (isHttps) parts.push('Secure');
  } else if (isHttps) {
    parts.push('SameSite=None');
    parts.push('Secure');
  } else {
    parts.push('SameSite=Lax');
  }
  return parts.join('; ');
}

export function clearSessionCookie(opts = {}) {
  const { isHttps = true, domain = '' } = typeof opts === 'boolean' ? { isHttps: opts } : opts;
  const parts = ['rm_sess=', 'HttpOnly', 'Path=/', 'Max-Age=0'];
  if (domain) {
    parts.push(`Domain=${domain}`);
    parts.push('SameSite=Lax');
    if (isHttps) parts.push('Secure');
  } else if (isHttps) {
    parts.push('SameSite=None');
    parts.push('Secure');
  } else {
    parts.push('SameSite=Lax');
  }
  return parts.join('; ');
}

export async function sendOtpEmail({ to, otp, env }) {
  const provider = (env.EMAIL_PROVIDER || 'log').toLowerCase();
  const isDev = String(env.DEV_MODE || '').toLowerCase() === 'true';

  if (provider === 'resend' && env.RESEND_API_KEY) {
    const res = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${env.RESEND_API_KEY}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        from: env.EMAIL_FROM || 'RecordMate <noreply@recordmate.proveit.co.in>',
        to,
        subject: 'Your RecordMate login OTP',
        html: `<p>Your 6-digit OTP is <b>${otp}</b>. It expires in 10 minutes.</p>`,
      }),
    });
    return { accepted: res.ok, devOtp: isDev ? otp : undefined };
  }

  if (provider === 'brevo' && env.BREVO_API_KEY) {
    const res = await fetch('https://api.brevo.com/v3/smtp/email', {
      method: 'POST',
      headers: {
        'api-key': env.BREVO_API_KEY,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        sender: { name: 'RecordMate', email: env.EMAIL_FROM_ADDR || 'noreply@recordmate.proveit.co.in' },
        to: [{ email: to }],
        subject: 'Your RecordMate login OTP',
        htmlContent: `<p>Your 6-digit OTP is <b>${otp}</b>. It expires in 10 minutes.</p>`,
      }),
    });
    return { accepted: res.ok, devOtp: isDev ? otp : undefined };
  }

  if (provider === 'log' || isDev) {
    console.log(`[DEV OTP] To: ${to} | OTP: ${otp} | expires in 10 min`);
    return { accepted: true, devOtp: otp };
  }

  return { accepted: false };
}

export const CATEGORIES = ['FORMATTING', 'DIAGRAMS', 'TRANSCRIPTION', 'NOTES'];
export const HANDOVER_SPOTS = ['MAIN_GATE', 'LIBRARY', 'CANTEEN', 'DEPT_LOBBY'];
export const ROLES = ['USER', 'ADMIN'];
export const UPI_REGEX = /^[a-zA-Z0-9.\-_]{2,256}@[a-zA-Z]{2,64}$/;
export const IFSC_REGEX = /^[A-Z]{4}0[A-Z0-9]{6}$/;
export const BANK_ACC_REGEX = /^\d{9,18}$/;

export function isValidUpiId(upi) {
  return typeof upi === 'string' && UPI_REGEX.test(upi.trim());
}

export function isValidIfsc(ifsc) {
  return typeof ifsc === 'string' && IFSC_REGEX.test(ifsc.trim().toUpperCase());
}

export function isValidBankAccount(acc) {
  return typeof acc === 'string' && BANK_ACC_REGEX.test(acc.trim());
}

export function getCommissionPercent(env) {
  const n = Number(env && env.PLATFORM_COMMISSION_PERCENT !== undefined ? env.PLATFORM_COMMISSION_PERCENT : 12);
  if (!Number.isFinite(n) || n < 0 || n > 50) return 12;
  return n;
}

export function computeSplitAmounts(totalAmount, env) {
  const total = Math.round(Number(totalAmount || 0));
  const pct = getCommissionPercent(env);
  const platformFee = Math.round(total * (pct / 100));
  const workerPayout = Math.max(0, total - platformFee);
  return { totalAmount: total, platformFee, workerPayout };
}

export function getBookingFeeInr(env) {
  const n = Number(env && env.BOOKING_FEE_INR !== undefined ? env.BOOKING_FEE_INR : 10);
  if (!Number.isFinite(n) || n < 1) return 10;
  return Math.round(n);
}

export function buildUpiPayLink({ upiId, payeeName, amountInr, orderId }) {
  if (!isValidUpiId(upiId)) return null;
  const amount = Number(amountInr);
  if (!Number.isFinite(amount) || amount <= 0) return null;
  const pa = encodeURIComponent(upiId.trim());
  const pn = encodeURIComponent(String(payeeName || 'RecordMate Worker').slice(0, 40));
  const am = amount.toFixed(2);
  const tn = encodeURIComponent(`RecordMate Order ${String(orderId || '').slice(0, 8)}`);
  return `upi://pay?pa=${pa}&pn=${pn}&am=${am}&cu=INR&tn=${tn}`;
}

export function isOrderParticipant(user, order) {
  return Boolean(
    user &&
      order &&
      (user.id === order.customer_id ||
        user.id === order.worker_id ||
        user.role === 'ADMIN')
  );
}

export function isCustomer(user, order) {
  return Boolean(user && order && user.id === order.customer_id);
}

export function isWorker(user, order) {
  return Boolean(user && order && user.id === order.worker_id);
}

export function maskChatBody(body) {
  if (!body) return body;
  return body
    .replace(/[6-9]\d{9}/g, '[REDACTED]')
    .replace(/[a-zA-Z0-9._-]*@(ok|ybl|paytm|upi|ibl|axl)[a-zA-Z0-9]*/gi, '[REDACTED]')
    .replace(/https?:\/\/\S+/gi, '[REDACTED]');
}

export function hasOffPlatformContact(body) {
  if (!body) return false;
  return (
    /[6-9]\d{9}/.test(body) ||
    /@(ok|ybl|paytm|upi|ibl|axl)/i.test(body) ||
    /https?:\/\/\S+/i.test(body)
  );
}
