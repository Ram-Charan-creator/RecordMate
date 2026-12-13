// R2 private image upload + authenticated proxy + verification photo cleanup.
// Bucket is PRIVATE; all access goes through this Worker with strict IDOR/admin checks.
const MAX_BYTES = 1 * 1024 * 1024; // 1 MB

export function validateImage(data) {
  if (!data || data.byteLength < 12) {
    return { ok: false, error: 'Empty or invalid image file' };
  }
  if (data.byteLength > MAX_BYTES) {
    return { ok: false, error: 'Image too large (max 1 MB)' };
  }
  const b = new Uint8Array(data.slice(0, 12));
  let kind = null;
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) {
    kind = 'image/jpeg';
  } else if (b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) {
    kind = 'image/png';
  } else if (
    b[0] === 0x52 &&
    b[1] === 0x49 &&
    b[2] === 0x46 &&
    b[3] === 0x46 &&
    b[8] === 0x57 &&
    b[9] === 0x45 &&
    b[10] === 0x42 &&
    b[11] === 0x50
  ) {
    kind = 'image/webp';
  }

  if (!kind) {
    return { ok: false, error: 'Only JPEG, PNG and WebP images are allowed' };
  }
  return {
    ok: true,
    kind,
    ext: kind === 'image/jpeg' ? 'jpg' : kind === 'image/png' ? 'png' : 'webp',
  };
}

export function imageKeyFor(orderId) {
  const rand = crypto.randomUUID().replace(/-/g, '').slice(0, 12);
  return `images/${orderId}/${rand}`;
}

export async function uploadImage(env, orderId, data, fileName) {
  const check = validateImage(data, fileName);
  if (!check.ok) {
    const err = new Error(check.error);
    err.status = 400;
    throw err;
  }
  const key = `${imageKeyFor(orderId)}.${check.ext}`;
  await env.BUCKET.put(key, data, {
    httpMetadata: { contentType: check.kind },
    customMetadata: { orderId, uploadedAt: String(Date.now()) },
  });
  return { key, contentType: check.kind, size: data.byteLength };
}

export async function uploadVerificationImage(env, userId, data, fileName) {
  const check = validateImage(data, fileName);
  if (!check.ok) {
    const err = new Error(check.error);
    err.status = 400;
    throw err;
  }
  const rand = crypto.randomUUID().replace(/-/g, '').slice(0, 12);
  const key = `verifications/${userId}/${rand}.${check.ext}`;
  await env.BUCKET.put(key, data, {
    httpMetadata: { contentType: check.kind },
    customMetadata: { userId, kind: 'verification', uploadedAt: String(Date.now()) },
  });
  return { key, contentType: check.kind, size: data.byteLength };
}

export async function getImage(env, key) {
  const obj = await env.BUCKET.get(key);
  if (!obj) return null;
  return obj;
}

export async function deleteImage(env, key) {
  if (!key || !env || !env.BUCKET) return false;
  try {
    await env.BUCKET.delete(key);
    return true;
  } catch {
    return false;
  }
}

// Parse orderId from key "images/<orderId>/<rand>.<ext>" safely
export function orderIdFromKey(key) {
  if (typeof key !== 'string' || key.includes('..')) return null;
  const parts = key.split('/');
  if (parts.length !== 3 || parts[0] !== 'images' || !parts[1] || !parts[2]) return null;
  return parts[1];
}
