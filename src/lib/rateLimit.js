// Simple in-memory rate limiter (per Worker isolate).
// Production: enforce via Cloudflare Rate Limiting rules on the route.
const buckets = new Map();

export function rateLimit(key, limit, windowMs = 60000) {
  const now = Date.now();
  let rec = buckets.get(key);
  if (!rec || now > rec.resetAt) {
    rec = { count: 0, resetAt: now + windowMs };
    buckets.set(key, rec);
  }
  rec.count += 1;
  return { allowed: rec.count <= limit, remaining: Math.max(0, limit - rec.count) };
}

export function clientIp(request) {
  const cf = request.cf || {};
  return cf.clientIp || 'unknown';
}