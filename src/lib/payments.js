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

export async function verifyRazorpaySignature(env, body, signature) {
  // Razorpay sends X-Razorpay-Signature as hex-encoded HMAC-SHA256 over raw body
  const secret = env.RAZORPAY_WEBHOOK_SECRET || '';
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
      'jwk',
      { kty: 'oct', k: b64urlEncode(keyData), alg: 'HS256', ext: true },
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['verify']
    );
    return await crypto.subtle.verify('HMAC', key, sigBytes, msgData);
  } catch {
    return false;
  }
}

export async function createRazorpayOrder(env, { amountInr, platformFeeInr, workerGatewayAccountId, receipt, notes }) {
  const payload = {
    amount: Math.round(amountInr * 100),
    currency: 'INR',
    receipt,
    notes,
  };
  if (workerGatewayAccountId) {
    const workerPayout = Math.max(1, amountInr - (platformFeeInr || 0));
    payload.transfers = [
      {
        account: workerGatewayAccountId,
        amount: Math.round(workerPayout * 100),
        currency: 'INR',
        notes,
        on_hold: true,
      },
    ];
  }
  return razorpayRequest(env, 'POST', '/orders', payload);
}

export async function releaseHoldToWorker(env, workerGatewayAccountId, amountInr, orderId, paymentId) {
  if (!workerGatewayAccountId) return { skipped: true, reason: 'no gateway account' };
  if (paymentId) {
    try {
      const transfersRes = await razorpayRequest(env, 'GET', `/payments/${paymentId}/transfers`);
      const items = (transfersRes && transfersRes.items) || [];
      const held = items.find((t) => t.recipient === workerGatewayAccountId || t.on_hold);
      if (held && held.id) {
        return razorpayRequest(env, 'PATCH', `/transfers/${held.id}`, { on_hold: false });
      }
    } catch {
      // Fallback to direct transfer below
    }
  }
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
