// Simple in-memory rate limiter (per Worker isolate).
// Production: also enforce via Cloudflare Rate Limiting rules on /api/auth/*.
const buckets = new Map();

export function rateLimit(key, limit, windowMs = 60000) {
  const now = Date.now();
  if (buckets.size > 1000) {
    for (const [k, v] of buckets.entries()) {
      if (now > v.resetAt) buckets.delete(k);
    }
  }
  let rec = buckets.get(key);
  if (!rec || now > rec.resetAt) {
    rec = { count: 0, resetAt: now + windowMs };
    buckets.set(key, rec);
  }
  rec.count += 1;
  return { allowed: rec.count <= limit, remaining: Math.max(0, limit - rec.count) };
}

export function clientIp(request) {
  const cfIp = request.headers.get('CF-Connecting-IP');
  if (cfIp) return cfIp;
  const xff = request.headers.get('X-Forwarded-For');
  if (xff) return xff.split(',')[0].trim();
  const cf = request.cf || {};
  return cf.clientIp || 'unknown';
}
