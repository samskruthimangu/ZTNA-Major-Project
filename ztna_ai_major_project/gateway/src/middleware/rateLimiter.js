/**
 * Simple sliding-window login rate limiter to mitigate credential brute-force.
 */
function createLoginRateLimiter({ windowMs = 60_000, maxAttempts = 10 } = {}) {
  const buckets = new Map();

  function middleware(req, res, next) {
    const key = `${req.ip || '127.0.0.1'}:${String(req.body?.username || '').toLowerCase()}`;
    const now = Date.now();
    const cutoff = now - windowMs;
    const timestamps = (buckets.get(key) || []).filter((ts) => ts >= cutoff);

    if (timestamps.length >= maxAttempts) {
      return res.status(429).json({
        error: 'TOO_MANY_LOGIN_ATTEMPTS',
        message: 'Too many login attempts. Please wait before trying again.',
      });
    }

    timestamps.push(now);
    buckets.set(key, timestamps);
    next();
  }

  middleware._reset = () => buckets.clear();
  return middleware;
}

module.exports = { createLoginRateLimiter };
