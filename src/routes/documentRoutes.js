import { Router } from 'express';
import multer from 'multer';
import { asyncHandler } from '../middleware/errorHandler.js';
import { getRequestContext, requireAuth } from '../middleware/auth.js';
import {
  createDocument,
  deleteDocument,
  fetchDocumentForAction,
  getDocumentMetadata,
  getDownloadHeaders,
  getSafeViewHeaders,
  listUserDocuments,
} from '../services/documentService.js';

export function createDocumentRouter(db, config) {
  const router = Router();
  const upload = multer({
    storage: multer.memoryStorage(),
    limits: { fileSize: config.maxUploadBytes, files: 1 },
  });

  router.use(requireAuth(db, config));

  router.get(
    '/',
    asyncHandler(async (req, res) => {
      res.set('Cache-Control', 'no-store');
      const docs = await listUserDocuments(db, req.user);
      res.json(docs);
    })
  );

  router.post(
    '/',
    upload.single('file'),
    asyncHandler(async (req, res) => {
      const document = await createDocument(
        db,
        config,
        req.user,
        { title: req.body?.title, file: req.file },
        getRequestContext(req)
      );
      res.status(201).json({ document });
    })
  );

  router.get(
    '/:id',
    asyncHandler(async (req, res) => {
      res.set('Cache-Control', 'no-store');
      const document = await getDocumentMetadata(
        db,
        req.user,
        req.params.id,
        getRequestContext(req)
      );
      res.json({ document });
    })
  );

  router.get(
    '/:id/view',
    asyncHandler(async (req, res) => {
      const { doc, buffer } = await fetchDocumentForAction(
        db,
        config,
        req.user,
        req.params.id,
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
    '/:id/download',
    asyncHandler(async (req, res) => {
      const { doc, buffer } = await fetchDocumentForAction(
        db,
        config,
        req.user,
        req.params.id,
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

  router.delete(
    '/:id',
    asyncHandler(async (req, res) => {
      const result = await deleteDocument(
        db,
        config,
        req.user,
        req.params.id,
        getRequestContext(req)
      );
      res.json(result);
    })
  );

  return router;
}
