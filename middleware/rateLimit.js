// Lightweight per-process rate limiter for the lab deployment.
// For multi-instance production deployments, use a shared Redis-backed limiter.
const buckets = new Map();

function rateLimit({ windowMs = 15 * 60 * 1000, max = 10, message = 'Too many requests. Please try again later.' } = {}) {
  return function rateLimitMiddleware(req, res, next) {
    const key = String(req.ip || req.socket?.remoteAddress || 'unknown');
    const now = Date.now();
    let bucket = buckets.get(key);
    if (!bucket || bucket.resetAt <= now) {
      bucket = { count: 0, resetAt: now + windowMs };
      buckets.set(key, bucket);
    }
    if (bucket.count >= max) {
      res.set('Retry-After', String(Math.max(1, Math.ceil((bucket.resetAt - now) / 1000))));
      return res.status(429).json({ message });
    }
    bucket.count++;
    if (buckets.size > 10000) {
      for (const [bucketKey, item] of buckets) {
        if (item.resetAt <= now) buckets.delete(bucketKey);
      }
    }
    next();
  };
}

module.exports = rateLimit;
