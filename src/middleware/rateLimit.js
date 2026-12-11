export function createRateLimiter({ windowMs = 60_000, max = 30, disabled = false } = {}) {
  const buckets = new Map();

  return (req, res, next) => {
    if (disabled) {
      return next();
    }

    const now = Date.now();
    const key = req.ip || req.socket?.remoteAddress || 'unknown';
    const entry = buckets.get(key);

    if (!entry || now > entry.resetAt) {
      buckets.set(key, { count: 1, resetAt: now + windowMs });
      return next();
    }

    entry.count += 1;
    if (entry.count > max) {
      const retryAfterSec = Math.ceil((entry.resetAt - now) / 1000);
      res.set('Retry-After', String(Math.max(retryAfterSec, 1)));
      return res.status(429).json({ error: 'Too many requests, please try again later' });
    }

    return next();
  };
}
