// R2 private image upload + authenticated proxy.
// Bucket is PRIVATE; all access goes through this Worker with IDOR checks.
const MAX_BYTES = 1 * 1024 * 1024; // 1 MB

const MAGIC = {
  jpeg: [0xff, 0xd8, 0xff],
  png: [0x89, 0x50, 0x4e, 0x47],
  webp: [0x52, 0x49, 0x46, 0x46], // RIFF
};

function magicBytes(data) {
  const bytes = new Uint8Array(data.slice(0, 12));
  return bytes;
}

export function validateImage(data, fileName) {
  if (data.byteLength > MAX_BYTES) {
    return { ok: false, error: 'Image too large (max 1 MB)' };
  }
  const b = magicBytes(data);
  let kind = null;
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) kind = 'image/jpeg';
  else if (
    b[0] === 0x89 &&
    b[1] === 0x50 &&
    b[2] === 0x4e &&
    b[3] === 0x47
  ) {
    kind = 'image/png';
  } else if (b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46) {
    // WebP files are RIFF containers with "WEBP" at offset 8
    if (data.byteLength >= 12) {
      const r = new Uint8Array(data.slice(8, 12));
      if (r[0] === 0x57 && r[1] === 0x45 && r[2] === 0x42 && r[3] === 0x50) {
        kind = 'image/webp';
      }
    }
    if (!kind) kind = 'image/webp'; // accept RIFF per PRD magic bytes
  }
  if (!kind) {
    return { ok: false, error: 'Only JPEG, PNG and WebP images are allowed' };
  }
  return { ok: true, kind, ext: kind === 'image/jpeg' ? 'jpg' : kind === 'image/png' ? 'png' : 'webp' };
}

export function imageKeyFor(orderId) {
  const rand = crypto.randomUUID().replace(/-/g, '').slice(0, 12);
  return `images/${orderId}/${rand}`;
}

export async function uploadImage(env, orderId, data, fileName) {
  const check = validateImage(data, fileName);
  if (!check.ok) throw new Error(check.error);
  const ext = check.ext;
  const key = `${imageKeyFor(orderId)}.${ext}`;
  await env.BUCKET.put(key, data, {
    httpMetadata: { contentType: check.kind },
    customMetadata: { orderId, uploadedAt: String(Date.now()) },
  });
  return { key, contentType: check.kind, size: data.byteLength };
}

export async function getImage(env, key) {
  const obj = await env.BUCKET.get(key);
  if (!obj) return null;
  return obj;
}

// Parse orderId from key "images/<orderId>/<rand>.ext"
export function orderIdFromKey(key) {
  const parts = key.split('/');
  if (parts.length < 3 || parts[0] !== 'images') return null;
  return parts[1] || null;
}