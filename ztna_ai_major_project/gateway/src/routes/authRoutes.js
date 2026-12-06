const crypto = require('crypto');
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const config = require('../config/env');
const User = require('../models/User');
const Session = require('../models/Session');
const MfaChallenge = require('../models/MfaChallenge');
const { authenticateJwtAndSession } = require('../middleware/authMiddleware');
const { createLoginRateLimiter } = require('../middleware/rateLimiter');
const {
  generateBase32Secret,
  verifyTotp,
  buildOtpAuthUri,
} = require('../services/totpService');
const auditService = require('../services/auditService');
const policyEngine = require('../services/policyEngine');
const sessionLock = require('../services/sessionLockService');

const router = express.Router();
const loginRateLimiter = createLoginRateLimiter({ windowMs: 60_000, maxAttempts: 12 });

router.post('/login', loginRateLimiter, async (req, res) => {
  try {
    const { username, password, deviceId } = req.body || {};
    if (!username || !password) {
      return res.status(400).json({
        error: 'MISSING_CREDENTIALS',
        message: 'Username and password are required.',
      });
    }

    const user = await User.findOne({ username: String(username).trim() });
    if (!user) {
      await auditService.recordAuditEvent({
        timestamp: new Date(),
        username: String(username).trim(),
        role: 'UNKNOWN',
        requestId: `auth-${crypto.randomUUID()}`,
        endpoint: '/api/auth/login',
        method: 'POST',
        enforcedPolicyAction: 'AUTH_EVENT',
        decisionReasons: ['Login failed: unknown username.'],
        httpStatus: 401,
        isAccessDecision: false,
      });
      return res.status(401).json({
        error: 'INVALID_CREDENTIALS',
        message: 'Invalid username or password.',
      });
    }

    const validPassword = await bcrypt.compare(String(password), user.passwordHash);
    if (!validPassword) {
      await User.updateOne(
        { _id: user._id },
        { $inc: { failedAuthAttempts: 1 }, $set: { lastFailedAuthAt: new Date() } }
      );
      await auditService.recordAuditEvent({
        timestamp: new Date(),
        userId: user._id,
        username: user.username,
        role: user.role,
        requestId: `auth-${crypto.randomUUID()}`,
        endpoint: '/api/auth/login',
        method: 'POST',
        enforcedPolicyAction: 'AUTH_EVENT',
        decisionReasons: ['Login failed: invalid password.'],
        httpStatus: 401,
        isAccessDecision: false,
      });
      return res.status(401).json({
        error: 'INVALID_CREDENTIALS',
        message: 'Invalid username or password.',
      });
    }

    const sessionId = `sess-${crypto.randomUUID()}`;
    const observedIp = req.ip || req.socket?.remoteAddress || '127.0.0.1';
    const effectiveDeviceId = String(deviceId || req.header('X-Device-Id') || 'workstation-default');
    const isKnownDevice = (user.knownDevices || []).includes(effectiveDeviceId);

    const session = await Session.create({
      sessionId,
      userId: user._id,
      username: user.username,
      role: user.role,
      status: 'ACTIVE',
      expiresAt: new Date(Date.now() + 2 * 60 * 60 * 1000),
      deviceId: effectiveDeviceId,
      initialIp: observedIp,
      lastObservedIp: observedIp,
      ipChanged: false,
      unfamiliarDevice: !isKnownDevice,
    });

    const token = jwt.sign(
      {
        sub: String(user._id),
        username: user.username,
        role: user.role,
        sessionId: session.sessionId,
      },
      config.jwtSecret,
      { expiresIn: config.jwtExpiresIn }
    );

    auditService.emitToAdmins('session_updated', session);
    await auditService.recordAuditEvent({
      timestamp: new Date(),
      userId: user._id,
      username: user.username,
      role: user.role,
      sessionId: session.sessionId,
      requestId: `auth-${crypto.randomUUID()}`,
      endpoint: '/api/auth/login',
      method: 'POST',
      enforcedPolicyAction: 'AUTH_EVENT',
      decisionReasons: ['User authenticated and server-side session created.'],
      httpStatus: 200,
      isAccessDecision: false,
    });

    res.json({
      token,
      user: {
        username: user.username,
        email: user.email,
        role: user.role,
        department: user.department,
        mfaEnabled: user.mfaEnabled,
      },
      session: {
        sessionId: session.sessionId,
        status: session.status,
        expiresAt: session.expiresAt,
        deviceId: session.deviceId,
      },
    });
  } catch (err) {
    res.status(500).json({ error: 'LOGIN_ERROR', message: err.message });
  }
});

router.post('/logout', authenticateJwtAndSession, async (req, res) => {
  await policyEngine.revokeSession(req.auth.session, 'USER_LOGOUT');
  res.json({ message: 'Logged out and session revoked.' });
});

router.get('/me', authenticateJwtAndSession, async (req, res) => {
  const { user, session } = req.auth;
  res.json({
    user: {
      username: user.username,
      email: user.email,
      role: user.role,
      department: user.department,
      mfaEnabled: user.mfaEnabled,
    },
    session: {
      sessionId: session.sessionId,
      status: session.status,
      expiresAt: session.expiresAt,
      deviceId: session.deviceId,
      latestRiskScore: session.latestRiskScore,
      latestPolicyAction: session.latestPolicyAction,
      stepUpVerifiedUntil: session.stepUpVerifiedUntil,
    },
  });
});

router.post('/mfa/enroll', authenticateJwtAndSession, async (req, res) => {
  const { user } = req.auth;
  // Prevent untrusted replacement of an already-enrolled factor without verification
  if (user.mfaEnabled && user.totpSecret) {
    const { currentCode } = req.body || {};
    if (!currentCode || !verifyTotp(user.totpSecret, currentCode)) {
      return res.status(403).json({
        error: 'MFA_ALREADY_ENROLLED',
        message: 'Provide a valid current TOTP code to rotate your MFA factor.',
      });
    }
  }

  const secret = generateBase32Secret(20);
  await User.updateOne(
    { _id: user._id },
    { $set: { totpSecret: secret, mfaEnabled: false } }
  );

  res.json({
    secret,
    otpauthUri: buildOtpAuthUri(user.username, secret),
    message: 'Scan the URI or enter the secret in your authenticator app, then confirm with a 6-digit code.',
  });
});

router.post('/mfa/confirm-enroll', authenticateJwtAndSession, async (req, res) => {
  const { user } = req.auth;
  const { code } = req.body || {};
  const freshUser = await User.findById(user._id);
  if (!freshUser || !freshUser.totpSecret) {
    return res.status(400).json({
      error: 'MFA_NOT_INITIALIZED',
      message: 'Call /api/auth/mfa/enroll first.',
    });
  }
  if (!verifyTotp(freshUser.totpSecret, code)) {
    return res.status(401).json({
      error: 'INVALID_TOTP_CODE',
      message: 'Invalid TOTP verification code.',
    });
  }

  await User.updateOne({ _id: user._id }, { $set: { mfaEnabled: true } });
  res.json({ mfaEnabled: true, message: 'TOTP MFA successfully enrolled.' });
});

router.post('/mfa/verify', authenticateJwtAndSession, async (req, res) => {
  const { user, session } = req.auth;
  const { challengeId, code } = req.body || {};

  if (!challengeId || !code) {
    return res.status(400).json({
      error: 'MISSING_MFA_FIELDS',
      message: 'challengeId and 6-digit TOTP code are required.',
    });
  }

  if (!user.mfaEnabled || !user.totpSecret) {
    return res.status(400).json({
      error: 'MFA_NOT_ENROLLED',
      message: 'User has not enrolled TOTP MFA.',
    });
  }

  return sessionLock.runExclusive(session.sessionId, async () => {
    const challenge = await MfaChallenge.findOne({ challengeId });
    if (!challenge || challenge.sessionId !== session.sessionId) {
      return res.status(404).json({
        error: 'CHALLENGE_NOT_FOUND',
        message: 'MFA challenge not found for this session.',
      });
    }

    if (challenge.status === 'VERIFIED') {
      return res.status(409).json({
        error: 'CHALLENGE_ALREADY_USED',
        message: 'This MFA challenge has already been consumed.',
      });
    }

    if (challenge.status === 'FAILED' || challenge.attempts >= challenge.maxAttempts) {
      return res.status(403).json({
        error: 'CHALLENGE_LOCKED',
        message: 'Maximum MFA verification attempts exceeded.',
      });
    }

    if (new Date(challenge.expiresAt) <= new Date()) {
      await MfaChallenge.updateOne({ challengeId }, { $set: { status: 'EXPIRED' } });
      return res.status(410).json({
        error: 'CHALLENGE_EXPIRED',
        message: 'MFA challenge has expired.',
      });
    }

    const isValid = verifyTotp(user.totpSecret, code);
    if (!isValid) {
      const nextAttempts = challenge.attempts + 1;
      const exhausted = nextAttempts >= challenge.maxAttempts;
      await MfaChallenge.updateOne(
        { challengeId },
        {
          $set: {
            attempts: nextAttempts,
            status: exhausted ? 'FAILED' : 'PENDING',
          },
        }
      );
      await Session.updateOne(
        { sessionId: session.sessionId },
        { $inc: { failedMfaAttempts: 1 } }
      );
      if (exhausted) {
        await auditService.recordSecurityAlert({
          severity: 'HIGH',
          type: 'MFA_FAILURE_THRESHOLD',
          username: user.username,
          sessionId: session.sessionId,
          requestId: challenge.requestId,
          message: `MFA challenge ${challengeId} failed after ${nextAttempts} attempts.`,
        });
      }
      return res.status(401).json({
        error: 'INVALID_TOTP_CODE',
        message: 'Incorrect TOTP verification code.',
        attemptsRemaining: Math.max(challenge.maxAttempts - nextAttempts, 0),
      });
    }

    // Mark single-use challenge verified
    await MfaChallenge.updateOne(
      { challengeId },
      { $set: { status: 'VERIFIED', verifiedAt: new Date() } }
    );

    const stepUpUntil = new Date(Date.now() + config.stepUpMfaValiditySeconds * 1000);
    const updatedSession = await Session.findOneAndUpdate(
      { sessionId: session.sessionId },
      { $set: { stepUpVerifiedUntil: stepUpUntil } },
      { new: true }
    );

    // Trigger a fresh risk assessment after MFA verification
    const reassessment = await policyEngine.evaluateProtectedAccess({
      session: updatedSession,
      user,
      requestId: `mfa-reassess-${crypto.randomUUID()}`,
      endpoint: challenge.endpoint,
      method: 'GET',
      reqBytes: 128,
    });

    if (reassessment.action === 'DENY') {
      return res.status(403).json({
        error: 'ACCESS_DENIED_AFTER_MFA',
        message: 'High-risk assessment denied access despite MFA verification.',
        decision: reassessment.action,
        riskScore: reassessment.aiResult?.overall_risk_score,
      });
    }

    if (reassessment.action === 'SERVICE_UNAVAILABLE') {
      return res.status(503).json({
        error: 'AI_SERVICE_UNAVAILABLE',
        message: reassessment.message,
      });
    }

    return res.json({
      verified: true,
      decision: reassessment.action,
      stepUpVerifiedUntil: stepUpUntil,
      riskScore: reassessment.aiResult?.overall_risk_score,
      message: 'MFA verified and fresh risk assessment passed.',
    });
  });
});

router._resetRateLimiter = loginRateLimiter._reset;

module.exports = router;
