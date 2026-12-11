import { authenticateSession } from '../services/authService.js';

export function getRequestContext(req) {
  return {
    ip: req.ip || req.socket?.remoteAddress || null,
    userAgent: req.get('user-agent') || null,
  };
}

export function requireAuth(db, config) {
  return async (req, res, next) => {
    try {
      const token = req.cookies?.[config.sessionCookieName];
      const auth = await authenticateSession(db, token);
      if (!auth) {
        return res.status(401).json({ error: 'Authentication required' });
      }
      req.user = auth.user;
      req.sessionId = auth.sessionId;
      return next();
    } catch (err) {
      return next(err);
    }
  };
}
