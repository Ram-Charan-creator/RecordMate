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
  const parts = String(token).split('.');
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  const signingInput = ENC.encode(`${header}.${body}`);
  const key = await importHmacKey(secret);
  const sigBytes = b64urlDecode(sig);
  const ok = await crypto.subtle.verify('HMAC', key, sigBytes, signingInput); // timing-safe
  if (!ok) return null;
  try {
    const payload = JSON.parse(DEC.decode(b64urlDecode(body)));
    if (payload.exp && payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch {
    return null;
  }
}

export function generateOtp() {
  return String(Math.floor(100000 + Math.random() * 900000)); // 6-digit
}

export async function hashOtp(otp) {
  const hash = await crypto.subtle.digest('SHA-256', ENC.encode(String(otp)));
  return b64urlEncode(new Uint8Array(hash));
}

export async function otpMatches(otp, storedHash) {
  const computed = await hashOtp(otp);
  const a = b64urlDecode(computed);
  const b = b64urlDecode(storedHash);
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i]; // timing-safe compare
  return diff === 0;
}

export function setSessionCookie(token, secure) {
  return `rm_sess=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=604800${secure === 'true' || secure === true ? '; Secure' : ''}`;
}

export function clearSessionCookie() {
  return `rm_sess=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0`;
}

export async function sendOtpEmail({ to, otp, env }) {
  const provider = (env.EMAIL_PROVIDER || 'log').toLowerCase();
  if (provider === 'log') {
    console.log(`[DEV OTP] To: ${to} | OTP: ${otp} | expires in 10 min`);
    return { accepted: true, devOtp: otp };
  }
  if (provider === 'resend') {
    const res = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${env.RESEND_API_KEY}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        from: 'RecordMate <noreply@recordmate.proveit.co.in>',
        to,
        subject: 'Your RecordMate login OTP',
        html: `<p>Your 6-digit OTP is <b>${otp}</b>. It expires in 10 minutes.</p><p>If you did not request this, ignore this email.</p>`,
      }),
    });
    return { accepted: res.ok };
  }
  if (provider === 'brevo') {
    const res = await fetch('https://api.brevo.com/v3/smtp/email', {
      method: 'POST',
      headers: {
        'api-key': env.BREVO_API_KEY,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        sender: { name: 'RecordMate', email: 'noreply@recordmate.proveit.co.in' },
        to: [{ email: to }],
        subject: 'Your RecordMate login OTP',
        htmlContent: `<p>Your 6-digit OTP is <b>${otp}</b>. It expires in 10 minutes.</p>`,
      }),
    });
    return { accepted: res.ok };
  }
  return { accepted: false };
}

export const CATEGORIES = ['FORMATTING', 'DIAGRAMS', 'TRANSCRIPTION', 'NOTES'];
export const HANDOVER_SPOTS = ['MAIN_GATE', 'LIBRARY', 'CANTEEN', 'DEPT_LOBBY'];
export const ROLES = ['USER', 'ADMIN'];

export function computePlatformFee(amountInr) {
  // 12% platform fee, minimum ₹20
  return Math.max(20, Math.round(amountInr * 0.12));
}

export function isOrderParticipant(user, order) {
  return (
    user &&
    (user.id === order.customer_id ||
      user.id === order.worker_id ||
      user.role === 'ADMIN')
  );
}

export function isCustomer(user, order) {
  return user && user.id === order.customer_id;
}

export function isWorker(user, order) {
  return user && user.id === order.worker_id;
}

export function maskChatBody(body) {
  if (!body) return body;
  return body
    .replace(/[6-9]\d{9}/g, '[REDACTED]')        // 10-digit Indian phone numbers
    .replace(/@(ok|ybl|paytm|upi|ibl|axl)/gi, '[REDACTED]') // UPI IDs
    .replace(/https?:\/\/\S+/gi, '[REDACTED]');   // URLs
}

export function hasOffPlatformContact(body) {
  if (!body) return false;
  return /[6-9]\d{9}/.test(body) || /@(ok|ybl|paytm|upi|ibl|axl)/i.test(body) || /https?:\/\/\S+/i.test(body);
}