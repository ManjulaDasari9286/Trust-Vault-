import multer from 'multer';

export function asyncHandler(fn) {
  return (req, res, next) => {
    Promise.resolve(fn(req, res, next)).catch(next);
  };
}

export function errorHandler(err, req, res, _next) {
  if (err instanceof multer.MulterError) {
    if (err.code === 'LIMIT_FILE_SIZE') {
      return res.status(413).json({ error: 'Uploaded file exceeds maximum allowed size' });
    }
    return res.status(400).json({ error: err.message });
  }

  const status = Number(err?.status) || 500;
  if (status >= 500) {
    console.error('[TrustVault Error]', err);
    return res.status(500).json({ error: 'Internal server error' });
  }

  return res.status(status).json({ error: err.message || 'Request failed' });
}
