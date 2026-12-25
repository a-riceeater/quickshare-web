/** Minimal fixed-window in-memory rate limiter keyed by client IP. */
export function rateLimit({ windowMs, max, name }) {
  const hits = new Map();
  const sweep = setInterval(() => {
    const now = Date.now();
    for (const [k, v] of hits) if (v.reset <= now) hits.delete(k);
  }, Math.min(windowMs, 60_000));
  sweep.unref();

  const middleware = (req, res, next) => {
    const now = Date.now();
    const key = req.ip || 'unknown';
    let entry = hits.get(key);
    if (!entry || entry.reset <= now) {
      entry = { count: 0, reset: now + windowMs };
      hits.set(key, entry);
    }
    entry.count++;
    if (entry.count > max) {
      res.set('Retry-After', String(Math.ceil((entry.reset - now) / 1000)));
      res.set('Connection', 'close'); // don't read a pending request body
      return res.status(429).json({ error: `Too many requests (${name}). Try again later.` });
    }
    next();
  };
  middleware.stop = () => clearInterval(sweep);
  return middleware;
}
