// Cashfree Payment Gateway integration (Booking Fee collection) + timing-safe HMAC webhook verification.
// Env: CASHFREE_APP_ID, CASHFREE_SECRET_KEY, CASHFREE_ENV ('production' | 'sandbox'), PAYMENTS_MODE ('PILOT_OFFLINE' | 'CASHFREE')
import { b64urlEncode } from './auth.js';

const ENC = new TextEncoder();

function cashfreeBaseUrl(env) {
  const mode = String((env && env.CASHFREE_ENV) || 'production').toLowerCase();
  return mode === 'sandbox' ? 'https://sandbox.cashfree.com/pg' : 'https://api.cashfree.com/pg';
}

export async function cashfreeRequest(env, method, path, body) {
  const appId = String((env && env.CASHFREE_APP_ID) || '').trim();
  const secretKey = String((env && env.CASHFREE_SECRET_KEY) || '').trim();
  if (!appId || !secretKey) {
    throw new Error('Cashfree credentials not configured');
  }
  const res = await fetch(`${cashfreeBaseUrl(env)}${path}`, {
    method,
    headers: {
      'x-client-id': appId,
      'x-client-secret': secretKey,
      'x-api-version': '2023-08-01',
      'Content-Type': 'application/json',
    },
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
    const err = new Error(`Cashfree API error (${res.status}): ${JSON.stringify(data)}`);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

/**
 * Verify Cashfree Webhook v2 signature:
 * expected = base64(HMAC-SHA256(CASHFREE_SECRET_KEY, x-webhook-timestamp + rawBody))
 * Verified with crypto.subtle.verify (timing-safe).
 */
export async function verifyCashfreeWebhookSignature(env, timestamp, rawBody, signature) {
  const secret = String((env && env.CASHFREE_SECRET_KEY) || '').trim();
  if (!secret || !timestamp || !signature) return false;
  try {
    const bin = atob(String(signature).trim());
    const sigBytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) sigBytes[i] = bin.charCodeAt(i);

    const key = await crypto.subtle.importKey(
      'jwk',
      { kty: 'oct', k: b64urlEncode(ENC.encode(secret)), alg: 'HS256', ext: true },
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['verify']
    );
    const payload = ENC.encode(`${String(timestamp)}${String(rawBody)}`);
    return await crypto.subtle.verify('HMAC', key, sigBytes, payload);
  } catch {
    return false;
  }
}

export async function createCashfreeOrder(
  env,
  { cfOrderId, amountInr, customerId, customerEmail, customerName, returnUrl, notifyUrl }
) {
  return cashfreeRequest(env, 'POST', '/orders', {
    order_id: cfOrderId,
    order_amount: Number(amountInr),
    order_currency: 'INR',
    customer_details: {
      customer_id: String(customerId).replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 48) || 'student',
      customer_email: customerEmail,
      customer_name: String(customerName || 'Student').slice(0, 80),
      customer_phone: '9999999999',
    },
    order_meta: {
      return_url: returnUrl,
      notify_url: notifyUrl,
    },
  });
}

export async function getCashfreeOrder(env, cfOrderId) {
  return cashfreeRequest(env, 'GET', `/orders/${encodeURIComponent(cfOrderId)}`);
}

export async function getCashfreeOrderPayments(env, cfOrderId) {
  return cashfreeRequest(env, 'GET', `/orders/${encodeURIComponent(cfOrderId)}/payments`);
}

export async function triggerCashfreeRefund(env, cfOrderId, amountInr, refundId) {
  return cashfreeRequest(env, 'POST', `/orders/${encodeURIComponent(cfOrderId)}/refunds`, {
    refund_amount: Number(amountInr),
    refund_id: refundId,
    refund_note: 'RecordMate admin dispute resolution refund',
  });
}
