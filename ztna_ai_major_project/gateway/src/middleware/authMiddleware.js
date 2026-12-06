const jwt = require('jsonwebtoken');
const config = require('../config/env');
const Session = require('../models/Session');
const User = require('../models/User');

async function authenticateJwtAndSession(req, res, next) {
  const authHeader = req.header('Authorization') || '';
  if (!authHeader.startsWith('Bearer ')) {
    return res.status(401).json({
      error: 'AUTH_REQUIRED',
      message: 'Missing or malformed Authorization header.',
    });
  }

  const token = authHeader.slice(7).trim();
  let decoded;
  try {
    decoded = jwt.verify(token, config.jwtSecret);
  } catch (err) {
    return res.status(401).json({
      error: 'INVALID_OR_EXPIRED_JWT',
      message: 'Authentication token is invalid or expired.',
    });
  }

  const session = await Session.findOne({ sessionId: decoded.sessionId });
  if (!session) {
    return res.status(401).json({
      error: 'SESSION_NOT_FOUND',
      message: 'Server-side session does not exist.',
    });
  }

  if (session.status === 'REVOKED') {
    return res.status(401).json({
      error: 'SESSION_REVOKED',
      message: `Session has been revoked: ${session.revokedReason || 'Security policy'}.`,
    });
  }

  if (session.status !== 'ACTIVE' || new Date(session.expiresAt) <= new Date()) {
    if (session.status === 'ACTIVE') {
      await Session.updateOne({ sessionId: session.sessionId }, { $set: { status: 'EXPIRED' } });
    }
    return res.status(401).json({
      error: 'SESSION_EXPIRED',
      message: 'Session has expired. Please log in again.',
    });
  }

  const user = await User.findById(session.userId);
  if (!user) {
    return res.status(401).json({
      error: 'USER_NOT_FOUND',
      message: 'Authenticated user no longer exists.',
    });
  }

  // Track observed IP changes and device identifier on the session
  const observedIp = req.ip || req.socket?.remoteAddress || '127.0.0.1';
  const deviceHeader = req.header('X-Device-Id');
  const updates = { lastActivityAt: new Date() };
  if (observedIp && session.lastObservedIp && observedIp !== session.lastObservedIp) {
    updates.ipChanged = true;
    updates.lastObservedIp = observedIp;
    session.ipChanged = true;
    session.lastObservedIp = observedIp;
  }
  if (deviceHeader && deviceHeader !== session.deviceId) {
    updates.deviceId = deviceHeader;
    const isKnown = (user.knownDevices || []).includes(deviceHeader);
    updates.unfamiliarDevice = !isKnown;
    session.deviceId = deviceHeader;
    session.unfamiliarDevice = !isKnown;
  }
  await Session.updateOne({ sessionId: session.sessionId }, { $set: updates });

  req.auth = {
    user,
    session,
    role: user.role, // Never trust frontend-supplied role
  };
  next();
}

function requireRole(...allowedRoles) {
  return (req, res, next) => {
    if (!req.auth || !allowedRoles.includes(req.auth.role)) {
      return res.status(403).json({
        error: 'FORBIDDEN_ROLE',
        message: 'Insufficient role permissions for this operation.',
      });
    }
    next();
  };
}

module.exports = {
  authenticateJwtAndSession,
  requireRole,
};
