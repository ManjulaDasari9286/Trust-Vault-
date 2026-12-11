import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import cookieParser from 'cookie-parser';
import helmet from 'helmet';
import { csrfGuard } from './middleware/csrf.js';
import { errorHandler } from './middleware/errorHandler.js';
import { createAuthRouter } from './routes/authRoutes.js';
import { createDocumentRouter } from './routes/documentRoutes.js';
import { createDocumentShareRouter, createShareTokenRouter } from './routes/shareRoutes.js';
import { createAuditRouter, createDocumentAuditRouter } from './routes/auditRoutes.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, '../public');

export function createApp(db, config) {
  const app = express();

  if (config.trustProxy) {
    app.set('trust proxy', 1);
  }

  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'", "'unsafe-inline'"],
          imgSrc: ["'self'", 'data:', 'blob:'],
          objectSrc: ["'self'"],
          frameSrc: ["'self'"],
          frameAncestors: ["'self'"],
          baseUri: ["'self'"],
          formAction: ["'self'"],
        },
      },
      crossOriginEmbedderPolicy: false,
    })
  );

  app.use(express.json({ limit: '1mb' }));
  app.use(cookieParser());
  app.use(csrfGuard(config));

  app.get('/api/health', async (_req, res, next) => {
    try {
      await db.get('SELECT 1 AS ok');
      res.json({ status: 'ok', dialect: db.dialect });
    } catch (err) {
      next(err);
    }
  });

  app.use('/api/auth', createAuthRouter(db, config));
  app.use('/api/documents', createDocumentRouter(db, config));
  app.use('/api/documents/:id/shares', createDocumentShareRouter(db, config));
  app.use('/api/documents/:id/audit', createDocumentAuditRouter(db, config));
  app.use('/api/shares', createShareTokenRouter(db, config));
  app.use('/api/audit-logs', createAuditRouter(db, config));

  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API endpoint not found' });
  });

  app.use(express.static(PUBLIC_DIR));

  app.get('*', (_req, res) => {
    res.sendFile(path.join(PUBLIC_DIR, 'index.html'));
  });

  app.use(errorHandler);

  return app;
}
