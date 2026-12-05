// Cashfree PG (v2023-08-01) + Cashfree Payouts V2 (v2024-01-01) integration.
// Env secrets: CASHFREE_PG_APP_ID, CASHFREE_PG_SECRET_KEY, CASHFREE_PAYOUT_CLIENT_ID, CASHFREE_PAYOUT_CLIENT_SECRET
// Env vars: CASHFREE_ENV ('sandbox' | 'production')
import { b64urlEncode, isValidUpiId } from './auth.js';

const ENC = new TextEncoder();

export function cashfreePgBaseUrl(env) {
  const mode = String((env && env.CASHFREE_ENV) || 'sandbox').toLowerCase();
  return mode === 'production' ? 'https://api.cashfree.com/pg' : 'https://sandbox.cashfree.com/pg';
}

export function cashfreePayoutBaseUrl(env) {
  const mode = String((env && env.CASHFREE_ENV) || 'sandbox').toLowerCase();
  return mode === 'production' ? 'https://api.cashfree.com/payout' : 'https://sandbox.cashfree.com/payout';
}

export function getPgCredentials(env) {
  const appId = String((env && (env.CASHFREE_PG_APP_ID || env.CASHFREE_APP_ID)) || '').trim();
  const secretKey = String((env && (env.CASHFREE_PG_SECRET_KEY || env.CASHFREE_SECRET_KEY)) || '').trim();
  return { appId, secretKey };
}

export function getPayoutCredentials(env) {
  const clientId = String((env && env.CASHFREE_PAYOUT_CLIENT_ID) || '').trim();
  const clientSecret = String((env && env.CASHFREE_PAYOUT_CLIENT_SECRET) || '').trim();
  return { clientId, clientSecret };
}

export async function cashfreeRequest(env, method, path, body) {
  const { appId, secretKey } = getPgCredentials(env);
  if (!appId || !secretKey) {
    throw new Error('Cashfree PG credentials not configured');
  }
  const res = await fetch(`${cashfreePgBaseUrl(env)}${path}`, {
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
    const err = new Error(`Cashfree PG error (${res.status}): ${(data && data.message) || 'request failed'}`);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

/**
 * Verify Cashfree PG webhook signature:
 * expected = base64(HMAC-SHA256(CASHFREE_PG_SECRET_KEY, x-webhook-timestamp + rawBody))
 */
export async function verifyCashfreeWebhookSignature(env, timestamp, rawBody, signature) {
  const { secretKey } = getPgCredentials(env);
  if (!secretKey || !timestamp || !signature) return false;
  try {
    const bin = atob(String(signature).trim());
    const sigBytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) sigBytes[i] = bin.charCodeAt(i);

    const key = await crypto.subtle.importKey(
      'jwk',
      { kty: 'oct', k: b64urlEncode(ENC.encode(secretKey)), alg: 'HS256', ext: true },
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

/**
 * Cashfree Payouts V2 Standard Transfer (POST /payout/transfers).
 * Sends worker_payout to worker's payout_upi_id (UPI) or payout_bank_account + payout_ifsc (IMPS).
 * Detects insufficient wallet balance gracefully so caller can queue PAYOUT_QUEUED.
 */
export async function initiateCashfreePayoutTransfer(env, { transferId, amountInr, worker }) {
  const { clientId, clientSecret } = getPayoutCredentials(env);
  if (!clientId || !clientSecret) {
    return {
      ok: false,
      insufficientBalance: true,
      code: 'PAYOUT_CREDENTIALS_MISSING',
      message: 'Payout credentials not configured yet; payout queued',
    };
  }

  const upi = worker && (worker.payout_upi_id || worker.payout_upi || '').trim();
  const bankAcc = worker && (worker.payout_bank_account || '').trim();
  const ifsc = worker && (worker.payout_ifsc || '').trim().toUpperCase();
  const useUpi = isValidUpiId(upi);

  if (!useUpi && (!bankAcc || !ifsc)) {
    return {
      ok: false,
      insufficientBalance: false,
      code: 'MISSING_BENEFICIARY',
      message: 'Worker payout UPI ID or bank account/IFSC is missing',
    };
  }

  const beneficiaryName = String(
    (worker && (worker.payout_name || worker.display_name)) || 'RecordMate Worker'
  ).slice(0, 80);

  const payload = {
    transfer_id: transferId,
    transfer_amount: Number(amountInr),
    transfer_mode: useUpi ? 'upi' : 'imps',
    beneficiary_details: {
      beneficiary_name: beneficiaryName,
      beneficiary_instrument_details: useUpi
        ? { vpa: upi }
        : { bank_account_number: bankAcc, bank_ifsc: ifsc },
    },
  };

  const res = await fetch(`${cashfreePayoutBaseUrl(env)}/transfers`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'x-api-version': '2024-01-01',
      'x-client-id': clientId,
      'x-client-secret': clientSecret,
    },
    body: JSON.stringify(payload),
  });

  const text = await res.text();
  let data = null;
  try {
    data = JSON.parse(text);
  } catch {
    data = { raw: text };
  }

  const statusVal = String((data && data.status) || '').toUpperCase();
  if (res.ok && (statusVal === 'RECEIVED' || statusVal === 'SUCCESS' || statusVal === 'PENDING')) {
    return {
      ok: true,
      status: statusVal,
      cf_transfer_id: String((data && data.cf_transfer_id) || transferId),
      data,
    };
  }

  const errCode = String((data && (data.code || data.type || data.status_code)) || '').toUpperCase();
  const errMsg = String((data && (data.message || data.status_description)) || 'Payout transfer failed');
  const isInsufficient =
    res.status === 402 ||
    errCode.includes('INSUFFICIENT') ||
    errCode.includes('BALANCE') ||
    /insufficient|low balance|fund/i.test(errMsg);

  return {
    ok: false,
    insufficientBalance: isInsufficient,
    httpStatus: res.status,
    code: errCode || `HTTP_${res.status}`,
    message: errMsg,
  };
}
