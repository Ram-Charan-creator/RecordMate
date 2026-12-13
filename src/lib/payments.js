// Cashfree PG (v2023-08-01) + Cashfree Payouts V2 (v2024-01-01) integration.
// Env secrets: CASHFREE_PG_APP_ID, CASHFREE_PG_SECRET_KEY, CASHFREE_PAYOUT_CLIENT_ID, CASHFREE_PAYOUT_CLIENT_SECRET
// Env vars: CASHFREE_ENV ('sandbox' | 'production')
import { b64urlEncode, isValidUpiId } from './auth.js';

const ENC = new TextEncoder();

export function cashfreePgBaseUrl(env, forceSandbox = false) {
  const mode = forceSandbox ? 'sandbox' : String((env && env.CASHFREE_ENV) || 'sandbox').toLowerCase();
  return mode === 'production' ? 'https://api.cashfree.com/pg' : 'https://sandbox.cashfree.com/pg';
}

export function cashfreePayoutBaseUrl(env) {
  const mode = String((env && env.CASHFREE_ENV) || 'sandbox').toLowerCase();
  return mode === 'production' ? 'https://api.cashfree.com/payout' : 'https://sandbox.cashfree.com/payout';
}

export function getSandboxPgCredentials(env) {
  const appId = String((env && env.CASHFREE_APP_ID) || '').trim();
  const secretKey = String((env && env.CASHFREE_SECRET_KEY) || '').trim();
  return { appId, secretKey };
}

export function getPgCredentials(env, forceSandbox = false) {
  const mode = forceSandbox ? 'sandbox' : String((env && env.CASHFREE_ENV) || 'sandbox').toLowerCase();
  if (mode === 'sandbox') {
    const appId = String((env && (env.CASHFREE_APP_ID || env.CASHFREE_PG_APP_ID)) || '').trim();
    const secretKey = String((env && (env.CASHFREE_SECRET_KEY || env.CASHFREE_PG_SECRET_KEY)) || '').trim();
    return { appId, secretKey };
  }
  const appId = String((env && (env.CASHFREE_PG_APP_ID || env.CASHFREE_APP_ID)) || '').trim();
  const secretKey = String((env && (env.CASHFREE_PG_SECRET_KEY || env.CASHFREE_SECRET_KEY)) || '').trim();
  return { appId, secretKey };
}

export function getPayoutCredentials(env) {
  const clientId = String((env && env.CASHFREE_PAYOUT_CLIENT_ID) || '').trim();
  const clientSecret = String((env && env.CASHFREE_PAYOUT_CLIENT_SECRET) || '').trim();
  return { clientId, clientSecret };
}

export async function cashfreeRequest(env, method, path, body, { forceSandbox = false } = {}) {
  const creds = forceSandbox ? getSandboxPgCredentials(env) : getPgCredentials(env, false);
  const { appId, secretKey } = creds;
  if (!appId || !secretKey) {
    throw new Error(forceSandbox ? 'Cashfree Sandbox credentials (CASHFREE_APP_ID / CASHFREE_SECRET_KEY) not configured' : 'Cashfree PG credentials not configured');
  }
  const res = await fetch(`${cashfreePgBaseUrl(env, forceSandbox)}${path}`, {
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
 * Cashfree Easy Split: Create/Fetch Vendor (POST /pg/easy-split/vendors)
 */
export async function ensureEasySplitVendor(env, worker, { forceSandbox = false } = {}) {
  const cleanId = String((worker && worker.id) || 'vendor')
    .replace(/[^a-zA-Z0-9_]/g, '')
    .slice(0, 20);
  const vendorId = (worker && worker.gateway_account_id) || `rm_v_${cleanId}`;
  const upi = worker && (worker.payout_upi_id || worker.payout_upi || '').trim();
  const bankAcc = worker && (worker.payout_bank_account || '').trim();
  const ifsc = worker && (worker.payout_ifsc || '').trim().toUpperCase();
  const holderName = String((worker && (worker.payout_name || worker.anon_tag)) || 'RecordMate Helper').slice(0, 80);

  const payload = {
    vendor_id: vendorId,
    status: 'ACTIVE',
    name: holderName,
    email: (worker && worker.email) || 'vendor@recordmate.proveit.co.in',
    phone: Number(String((worker && worker.phone) || '9999999999').replace(/\D/g, '').slice(-10)) || 9999999999,
    verify_account: false,
    dashboard_access: false,
    schedule_option: 1,
  };
  if (isValidUpiId(upi)) {
    payload.upi = { vpa: upi, account_holder: holderName };
  } else if (bankAcc && ifsc) {
    payload.bank = { account_number: bankAcc, account_holder: holderName, ifsc };
  } else {
    throw new Error('Helper UPI ID or Bank Account + IFSC required for Easy Split vendor');
  }

  try {
    const res = await cashfreeRequest(env, 'POST', '/easy-split/vendors', payload, { forceSandbox });
    return { vendor_id: res.vendor_id || vendorId, vendor: res };
  } catch (e) {
    if (e.status === 409) {
      const existing = await cashfreeRequest(env, 'GET', `/easy-split/vendors/${encodeURIComponent(vendorId)}`, null, { forceSandbox });
      return { vendor_id: existing.vendor_id || vendorId, vendor: existing };
    }
    throw e;
  }
}

/**
 * Cashfree Easy Split: Create Order with order_splits or Split After Payment
 */
export async function createEasySplitSandboxOrder(
  env,
  { cfOrderId, amountInr, vendorId, splitPercentage = 88, returnUrl, notifyUrl }
) {
  return cashfreeRequest(
    env,
    'POST',
    '/orders',
    {
      order_id: cfOrderId,
      order_amount: Number(amountInr),
      order_currency: 'INR',
      customer_details: {
        customer_id: 'rm_sandbox_test',
        customer_email: 'sandbox-test@recordmate.proveit.co.in',
        customer_name: 'RecordMate Test',
        customer_phone: '9999999999',
      },
      order_meta: {
        return_url: returnUrl,
        notify_url: notifyUrl,
      },
      order_splits: [
        {
          vendor_id: vendorId,
          percentage: Number(splitPercentage),
          tags: { platform: 'RecordMate', mode: 'sandbox_test' },
        },
      ],
    },
    { forceSandbox: true }
  );
}

export async function splitOrderViaEasySplit(env, { cfOrderId, vendorId, workerPayoutInr, forceSandbox = false }) {
  return cashfreeRequest(
    env,
    'POST',
    `/easy-split/orders/${encodeURIComponent(cfOrderId)}/split`,
    {
      split: [
        {
          vendor_id: vendorId,
          amount: Number(workerPayoutInr),
          tags: { platform: 'RecordMate' },
        },
      ],
      disable_split: true,
    },
    { forceSandbox }
  );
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
