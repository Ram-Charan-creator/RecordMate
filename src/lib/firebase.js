// Workers-safe Firebase ID token verifier using Web Crypto (RS256) and Google JWKs.
import { b64urlDecode } from './auth.js';

const GOOGLE_JWK_URL =
  'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';
const DEC = new TextDecoder();
const ENC = new TextEncoder();

let cachedJwks = null;
let cachedUntil = 0;

async function getGoogleJwks() {
  const nowMs = Date.now();
  if (cachedJwks && nowMs < cachedUntil) {
    return cachedJwks;
  }
  const res = await fetch(GOOGLE_JWK_URL);
  if (!res.ok) {
    throw new Error(`Failed to fetch Firebase public keys (${res.status})`);
  }
  const data = await res.json();
  const keys = (data && data.keys) || [];
  const cc = res.headers.get('cache-control') || '';
  const m = cc.match(/max-age=(\d+)/i);
  const maxAgeSec = m ? Number(m[1]) : 3600;
  cachedJwks = keys;
  cachedUntil = nowMs + Math.max(60, maxAgeSec) * 1000;
  return keys;
}

export async function verifyFirebaseIdToken(idToken, projectId, { jwks = null, allowPhoneOnly = false } = {}) {
  if (!idToken || !projectId) return null;
  const parts = String(idToken).split('.');
  if (parts.length !== 3) return null;

  let header;
  let payload;
  try {
    header = JSON.parse(DEC.decode(b64urlDecode(parts[0])));
    payload = JSON.parse(DEC.decode(b64urlDecode(parts[1])));
  } catch {
    return null;
  }

  if (!header || header.alg !== 'RS256' || !header.kid) return null;

  const nowSec = Math.floor(Date.now() / 1000);
  if (payload.aud !== projectId) return null;
  if (payload.iss !== `https://securetoken.google.com/${projectId}`) return null;
  if (typeof payload.sub !== 'string' || !payload.sub || payload.sub.length > 128) return null;
  if (Number(payload.exp || 0) <= nowSec) return null;
  if (Number(payload.iat || 0) > nowSec + 300) return null;
  if (Number(payload.auth_time || 0) > nowSec + 300) return null;

  const email = typeof payload.email === 'string' ? payload.email.trim().toLowerCase() : '';
  const phoneNumber = typeof payload.phone_number === 'string' ? payload.phone_number.trim() : '';
  if (!allowPhoneOnly && (!email || !email.includes('@'))) return null;
  if (allowPhoneOnly && (!email || !email.includes('@')) && !phoneNumber) return null;

  const keys = jwks || (await getGoogleJwks());
  const jwk = keys.find((k) => k.kid === header.kid);
  if (!jwk) return null;

  try {
    const key = await crypto.subtle.importKey(
      'jwk',
      jwk,
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify']
    );
    const sigBytes = b64urlDecode(parts[2]);
    const signingInput = ENC.encode(`${parts[0]}.${parts[1]}`);
    const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, sigBytes, signingInput);
    if (!ok) return null;
  } catch {
    return null;
  }

  return {
    uid: payload.sub,
    email,
    emailVerified: Boolean(payload.email_verified),
    phoneNumber,
    name: typeof payload.name === 'string' ? payload.name.trim() : '',
  };
}
