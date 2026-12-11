import { Router } from 'express';
import { asyncHandler } from '../middleware/errorHandler.js';
import { getRequestContext, requireAuth } from '../middleware/auth.js';
import { listAuditLogsForUser, verifyAuditChain } from '../services/auditService.js';
import { authorizeDocument } from '../services/documentService.js';

export function createAuditRouter(db, config) {
  const router = Router();
  router.use(requireAuth(db, config));

  router.get(
    '/',
    asyncHandler(async (req, res) => {
      res.set('Cache-Control', 'no-store');
      const entries = await listAuditLogsForUser(db, req.user, {
        documentId: req.query.documentId || null,
        action: req.query.action || null,
        limit: req.query.limit,
      });
      res.json({ entries });
    })
  );

  router.get(
    '/verify',
    asyncHandler(async (_req, res) => {
      res.set('Cache-Control', 'no-store');
      const report = await verifyAuditChain(db);
      res.json(report);
    })
  );

  // Explicitly refuse any attempt to mutate or delete audit records via the API.
  router.all('*', (req, res, next) => {
    if (['PUT', 'PATCH', 'DELETE', 'POST'].includes(req.method)) {
      return res.status(405).json({
        error: 'Audit logs are strictly append-only and cannot be modified or deleted',
      });
    }
    return next();
  });

  return router;
}

export function createDocumentAuditRouter(db, config) {
  const router = Router({ mergeParams: true });
  router.use(requireAuth(db, config));

  router.get(
    '/',
    asyncHandler(async (req, res) => {
      res.set('Cache-Control', 'no-store');
      await authorizeDocument(db, req.user, req.params.id, 'audit_read', getRequestContext(req));
      const entries = await listAuditLogsForUser(db, req.user, {
        documentId: req.params.id,
        limit: req.query.limit,
      });
      res.json({ entries });
    })
  );

  return router;
}
