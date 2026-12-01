// Razorpay Route (RBI-compliant split) integration.
// Env: RAZORPAY_KEY_ID, RAZORPAY_KEY_SECRET, RAZORPAY_WEBHOOK_SECRET, PAYMENTS_MODE
import { b64urlEncode } from './auth.js';
const BASE = 'https://api.razorpay.com/v1';

function razorpayAuth(keyId, keySecret) {
  const token = btoa(`${keyId}:${keySecret}`);
  return { Authorization: `Basic ${token}`, 'Content-Type': 'application/json' };
}

export async function razorpayRequest(env, method, path, body) {
  if (!env.RAZORPAY_KEY_ID || !env.RAZORPAY_KEY_SECRET) {
    throw new Error('Razorpay credentials not configured');
  }
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers: razorpayAuth(env.RAZORPAY_KEY_ID, env.RAZORPAY_KEY_SECRET),
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let data = null;
  try {
    data = JSON.parse(text);
  } catch {
    data = { raw: text };
  }
  if (!res.ok) {
    const err = new Error(`Razorpay API error (${res.status}): ${JSON.stringify(data)}`);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

export function verifyRazorpaySignature(env, body, signature) {
  // HMAC-SHA256 over raw body using webhook secret, timing-safe via crypto.subtle
  const keyData = new TextEncoder().encode(env.RAZORPAY_WEBHOOK_SECRET || '');
  const msgData = new TextEncoder().encode(body);
  return crypto.subtle
    .importKey(
      'jwk',
      { kty: 'oct', k: b64urlEncode(keyData), alg: 'HS256', ext: true },
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['verify']
    )
    .then((key) =>
      crypto.subtle.verify(
        'HMAC',
        key,
        new Uint8Array(Array.from(atob(signature), (c) => c.charCodeAt(0))),
        msgData
      )
    )
    .catch(() => false);
}

export async function createRazorpayOrder(env, { amountInr, receipt, notes }) {
  // amount in paise
  const amountPaise = Math.round(amountInr * 100);
  return razorpayRequest(env, 'POST', '/orders', {
    amount: amountPaise,
    currency: 'INR',
    receipt,
    notes,
  });
}

export async function releaseHoldToWorker(env, workerGatewayAccountId, amountInr, orderId) {
  if (!workerGatewayAccountId) return { skipped: true, reason: 'no gateway account' };
  // Razorpay Route transfer of held funds to vendor linked account
  return razorpayRequest(env, 'POST', '/transfers', {
    account: workerGatewayAccountId,
    amount: Math.round(amountInr * 100),
    currency: 'INR',
    notes: { recordmate_order_id: orderId },
  });
}

export async function triggerRefund(env, paymentId, amountInr) {
  return razorpayRequest(env, 'POST', `/payments/${paymentId}/refund`, {
    amount: Math.round(amountInr * 100),
  });
}