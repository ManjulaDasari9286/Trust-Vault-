import { Router } from 'express';
import { asyncHandler } from '../middleware/errorHandler.js';
import { getRequestContext, requireAuth } from '../middleware/auth.js';
import { createRateLimiter } from '../middleware/rateLimit.js';
import { loginUser, logoutSession, registerUser } from '../services/authService.js';

function setSessionCookie(res, config, token, expiresAt) {
  res.cookie(config.sessionCookieName, token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: config.cookieSecure,
    expires: new Date(expiresAt),
    path: '/',
  });
}

export function createAuthRouter(db, config) {
  const router = Router();
  const authLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 25,
    disabled: config.disableRateLimit,
  });

  router.post(
    '/register',
    authLimiter,
    asyncHandler(async (req, res) => {
      const { user, sessionToken, expiresAt } = await registerUser(
        db,
        config,
        req.body ?? {},
        getRequestContext(req)
      );
      setSessionCookie(res, config, sessionToken, expiresAt);
      res.status(201).json({ user });
    })
  );

  router.post(
    '/login',
    authLimiter,
    asyncHandler(async (req, res) => {
      const { user, sessionToken, expiresAt } = await loginUser(
        db,
        config,
        req.body ?? {},
        getRequestContext(req)
      );
      setSessionCookie(res, config, sessionToken, expiresAt);
      res.json({ user });
    })
  );

  router.post(
    '/logout',
    requireAuth(db, config),
    asyncHandler(async (req, res) => {
      await logoutSession(db, req.sessionId, req.user, getRequestContext(req));
      res.clearCookie(config.sessionCookieName, {
        httpOnly: true,
        sameSite: 'lax',
        secure: config.cookieSecure,
        path: '/',
      });
      res.json({ ok: true });
    })
  );

  router.get(
    '/me',
    requireAuth(db, config),
    (req, res) => {
      res.set('Cache-Control', 'no-store');
      res.json({ user: req.user });
    }
  );

  return router;
}
