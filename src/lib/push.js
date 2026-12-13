// Workers-native Web Push sender (RFC 8291 aes128gcm + VAPID ES256) using crypto.subtle only.
import { b64urlEncode, b64urlDecode } from './auth.js';

const ENC = new TextEncoder();

function concatBytes(...arrays) {
  const total = arrays.reduce((sum, a) => sum + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

async function hmacSha256(keyBytes, dataBytes) {
  const key = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, dataBytes);
  return new Uint8Array(sig);
}

async function signVapidJwt(audience, subject, privateKeyJwk) {
  const header = b64urlEncode(ENC.encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const exp = Math.floor(Date.now() / 1000) + 12 * 3600;
  const payload = b64urlEncode(ENC.encode(JSON.stringify({ aud: audience, exp, sub: subject })));
  const input = ENC.encode(`${header}.${payload}`);

  const jwk = typeof privateKeyJwk === 'string' ? JSON.parse(privateKeyJwk) : privateKeyJwk;
  const key = await crypto.subtle.importKey(
    'jwk',
    { ...jwk, key_ops: ['sign'], ext: true },
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign']
  );
  // Web Crypto ECDSA sign returns raw 64-byte IEEE P1363 (r || s) required by JWS ES256
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, input);
  return `${header}.${payload}.${b64urlEncode(new Uint8Array(sig))}`;
}

async function encryptWebPushPayload(payloadText, uaPublicB64, authB64) {
  const uaPublicBytes = b64urlDecode(uaPublicB64);
  const authSecret = b64urlDecode(authB64);
  if (uaPublicBytes.length !== 65 || authSecret.length < 16) {
    throw new Error('Invalid push subscription key material');
  }

  const uaKey = await crypto.subtle.importKey(
    'raw',
    uaPublicBytes,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    []
  );

  const localPair = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits']
  );

  const asPublicBytes = new Uint8Array(await crypto.subtle.exportKey('raw', localPair.publicKey));
  const sharedBits = await crypto.subtle.deriveBits(
    { name: 'ECDH', public: uaKey },
    localPair.privateKey,
    256
  );
  const sharedSecret = new Uint8Array(sharedBits);

  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);

  // RFC 8291 key derivation
  const prkKey = await hmacSha256(authSecret, sharedSecret);
  const keyInfo = concatBytes(ENC.encode('WebPush: info\0'), uaPublicBytes, asPublicBytes, new Uint8Array([0x01]));
  const ikm = (await hmacSha256(prkKey, keyInfo)).slice(0, 32);

  const prk = await hmacSha256(salt, ikm);
  const cekInfo = concatBytes(ENC.encode('Content-Encoding: aes128gcm\0'), new Uint8Array([0x01]));
  const nonceInfo = concatBytes(ENC.encode('Content-Encoding: nonce\0'), new Uint8Array([0x01]));
  const cek = (await hmacSha256(prk, cekInfo)).slice(0, 16);
  const nonce = (await hmacSha256(prk, nonceInfo)).slice(0, 12);

  const aesKey = await crypto.subtle.importKey('raw', cek, { name: 'AES-GCM' }, false, ['encrypt']);
  const plaintext = concatBytes(ENC.encode(payloadText), new Uint8Array([0x02]));
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, tagLength: 128 }, aesKey, plaintext)
  );

  // aes128gcm 86-byte content header: salt(16) || rs(4 BE = 4096) || idlen(1 = 65) || asPublic(65)
  const header = new Uint8Array(16 + 4 + 1 + 65);
  header.set(salt, 0);
  new DataView(header.buffer).setUint32(16, 4096, false);
  header[20] = 65;
  header.set(asPublicBytes, 21);

  return concatBytes(header, ciphertext);
}

export async function sendWebPush(env, subscription, payloadObj) {
  const pubKey = String((env && env.VAPID_PUBLIC_KEY) || '').trim();
  const privKey = String((env && env.VAPID_PRIVATE_KEY) || '').trim();
  if (!pubKey || !privKey || !subscription || !subscription.endpoint) {
    return { ok: false, skipped: true };
  }

  try {
    const endpointUrl = new URL(subscription.endpoint);
    const subject = String((env && env.VAPID_SUBJECT) || 'mailto:proveit.contactus@gmail.com');
    const jwt = await signVapidJwt(endpointUrl.origin, subject, privKey);
    const body = await encryptWebPushPayload(
      JSON.stringify(payloadObj || {}),
      subscription.p256dh,
      subscription.auth
    );

    const res = await fetch(subscription.endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/octet-stream',
        'Content-Encoding': 'aes128gcm',
        TTL: '86400',
        Authorization: `vapid t=${jwt}, k=${pubKey}`,
      },
      body,
    });

    if (res.status === 404 || res.status === 410) {
      return { ok: false, gone: true, status: res.status };
    }
    return { ok: res.ok, status: res.status };
  } catch (e) {
    console.warn('Web push error:', e && e.message);
    return { ok: false, error: e && e.message };
  }
}
