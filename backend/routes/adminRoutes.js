const express = require('express');
const { AuditLog } = require('../models/AuditLog');
const { requireRole } = require('../middleware/authenticate');
const { auditQuerySchema, validateQuery } = require('../middleware/validate');

function createAdminRouter({ authenticate }) {
  const router = express.Router();

  router.use((_req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  });

  // Read-only audit log inspection strictly restricted to authenticated admins
  router.get(
    '/audit-logs',
    authenticate,
    requireRole('admin'),
    validateQuery(auditQuerySchema),
    async (req, res, next) => {
      try {
        const { limit, eventType } = req.validatedQuery;
        const filter = eventType ? { eventType } : {};
        const logs = await AuditLog.find(filter)
          .sort({ createdAt: -1 })
          .limit(limit)
          .lean();

        return res.status(200).json({ logs });
      } catch (err) {
        return next(err);
      }
    }
  );

  return router;
}

module.exports = {
  createAdminRouter,
};
