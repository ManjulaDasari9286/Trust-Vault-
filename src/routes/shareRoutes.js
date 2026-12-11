import { Router } from 'express';
import { asyncHandler } from '../middleware/errorHandler.js';
import { getRequestContext, requireAuth } from '../middleware/auth.js';
import { getDownloadHeaders, getSafeViewHeaders } from '../services/documentService.js';
import {
  accessViaShareToken,
  grantOrUpdateShare,
  listDocumentShares,
  revokeShare,
} from '../services/shareService.js';

export function createDocumentShareRouter(db, config) {
  const router = Router({ mergeParams: true });
  router.use(requireAuth(db, config));

  router.get(
    '/',
    asyncHandler(async (req, res) => {
      res.set('Cache-Control', 'no-store');
      const shares = await listDocumentShares(
        db,
        req.user,
        req.params.id,
        getRequestContext(req)
      );
      res.json({ shares });
    })
  );

  router.post(
    '/',
    asyncHandler(async (req, res) => {
      const result = await grantOrUpdateShare(
        db,
        req.user,
        req.params.id,
        req.body ?? {},
        getRequestContext(req)
      );
      const status = result.created ? 201 : 200;
      res.status(status).json(result);
    })
  );

  router.delete(
    '/:shareId',
    asyncHandler(async (req, res) => {
      const result = await revokeShare(
        db,
        req.user,
        req.params.id,
        req.params.shareId,
        getRequestContext(req)
      );
      res.json(result);
    })
  );

  return router;
}

export function createShareTokenRouter(db, config) {
  const router = Router();
  router.use(requireAuth(db, config));

  router.get(
    '/t/:token',
    asyncHandler(async (req, res) => {
      res.set('Cache-Control', 'no-store');
      const result = await accessViaShareToken(
        db,
        config,
        req.user,
        req.params.token,
        'metadata',
        getRequestContext(req)
      );
      res.json(result);
    })
  );

  router.get(
    '/t/:token/view',
    asyncHandler(async (req, res) => {
      const { doc, buffer } = await accessViaShareToken(
        db,
        config,
        req.user,
        req.params.token,
        'view',
        getRequestContext(req)
      );
      const headers = getSafeViewHeaders(doc);
      res.set({
        'Content-Type': headers.contentType,
        'Content-Disposition': headers.disposition,
        'Content-Security-Policy': headers.csp,
        'X-Content-Type-Options': 'nosniff',
        'Cache-Control': 'no-store, no-cache, must-revalidate, private',
        Pragma: 'no-cache',
        Expires: '0',
      });
      res.send(buffer);
    })
  );

  router.get(
    '/t/:token/download',
    asyncHandler(async (req, res) => {
      const { doc, buffer } = await accessViaShareToken(
        db,
        config,
        req.user,
        req.params.token,
        'download',
        getRequestContext(req)
      );
      const headers = getDownloadHeaders(doc);
      res.set({
        'Content-Type': headers.contentType,
        'Content-Disposition': headers.disposition,
        'X-Content-Type-Options': 'nosniff',
        'Cache-Control': 'no-store, no-cache, must-revalidate, private',
        Pragma: 'no-cache',
        Expires: '0',
      });
      res.send(buffer);
    })
  );

  return router;
}
