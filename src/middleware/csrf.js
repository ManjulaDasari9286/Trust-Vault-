const UNSAFE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

/**
 * Defense-in-depth CSRF check complementing SameSite=Lax HttpOnly session cookies.
 * Blocks cross-site browser requests while allowing same-origin UI and CLI/API clients
 * that do not send browser cross-site headers.
 */
export function csrfGuard(config) {
  return (req, res, next) => {
    if (!UNSAFE_METHODS.has(req.method)) {
      return next();
    }

    const secFetchSite = req.get('sec-fetch-site');
    if (secFetchSite === 'cross-site') {
      return res.status(403).json({ error: 'Cross-site request blocked' });
    }

    const origin = req.get('origin');
    if (origin) {
      const expectedHost = req.get('host');
      const expectedOrigin = config.appOrigin || (expectedHost ? `${req.protocol}://${expectedHost}` : '');
      if (expectedOrigin && origin !== expectedOrigin) {
        return res.status(403).json({ error: 'Origin mismatch' });
      }
    }

    return next();
  };
}
