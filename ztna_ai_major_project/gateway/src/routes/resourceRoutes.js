const crypto = require('crypto');
const express = require('express');
const axios = require('axios');
const config = require('../config/env');
const { authenticateJwtAndSession } = require('../middleware/authMiddleware');
const policyEngine = require('../services/policyEngine');
const sessionLock = require('../services/sessionLockService');

const router = express.Router();

// Experimental evaluation mode flag (admin-controlled only, default AI_ENFORCED)
let activeEvaluationMode = 'AI_ENFORCED';

function setEvaluationMode(mode) {
  if (mode === 'AI_ENFORCED' || mode === 'BASELINE_STATIC') {
    activeEvaluationMode = mode;
  }
}

function getEvaluationMode() {
  return activeEvaluationMode;
}

router.get('/', authenticateJwtAndSession, async (req, res) => {
  try {
    const response = await axios.get(`${config.protectedResourceUrl}/api/resources`, {
      headers: {
        'X-Gateway-Token': config.gatewayInternalToken,
        'X-User-Role': req.auth.role,
      },
      timeout: 3000,
    });
    res.json(response.data);
  } catch (err) {
    res.status(503).json({
      error: 'RESOURCE_SERVICE_UNAVAILABLE',
      message: 'Protected resource service is unavailable.',
    });
  }
});

router.get('/:id', authenticateJwtAndSession, async (req, res) => {
  const { user, session, role } = req.auth;
  const resourceId = req.params.id;
  const endpoint = `/api/resources/${resourceId}`;
  const requestId = `req-${crypto.randomUUID()}`;

  return sessionLock.runExclusive(session.sessionId, async () => {
    // Re-check session status inside exclusive lock
    if (session.status !== 'ACTIVE') {
      return res.status(401).json({
        error: 'SESSION_REVOKED',
        message: 'Session is no longer active.',
      });
    }

    // Step 1: Verify resource-level RBAC permission via protected-resource service metadata or forward check
    let resourceResponse;
    try {
      resourceResponse = await axios.get(
        `${config.protectedResourceUrl}/api/resources/${encodeURIComponent(resourceId)}`,
        {
          headers: {
            'X-Gateway-Token': config.gatewayInternalToken,
            'X-User-Role': role,
          },
          timeout: 3000,
          validateStatus: () => true,
        }
      );
    } catch (err) {
      return res.status(503).json({
        error: 'RESOURCE_SERVICE_UNAVAILABLE',
        message: 'Protected resource service is unavailable.',
      });
    }

    if (resourceResponse.status === 404) {
      return res.status(404).json(resourceResponse.data);
    }
    if (resourceResponse.status === 403) {
      return res.status(403).json({
        error: 'INSUFFICIENT_RESOURCE_PERMISSION',
        message: resourceResponse.data?.message || 'Role is not permitted to access this resource.',
      });
    }

    // Step 2: AI Risk Assessment & Policy Enforcement (PEP)
    const responseBytes = JSON.stringify(resourceResponse.data || {}).length;
    const evaluation = await policyEngine.evaluateProtectedAccess({
      session,
      user,
      requestId,
      endpoint,
      method: 'GET',
      reqBytes: responseBytes,
      evaluationMode: activeEvaluationMode,
    });

    if (evaluation.httpStatus === 503) {
      return res.status(503).json({
        error: evaluation.errorCode || 'AI_SERVICE_UNAVAILABLE',
        message: evaluation.message,
        policyAction: 'DENY',
      });
    }

    if (evaluation.action === 'CHALLENGE') {
      return res.status(428).json({
        error: 'MFA_CHALLENGE_REQUIRED',
        policyAction: 'CHALLENGE',
        challengeId: evaluation.challengeId,
        mfaEnrolled: evaluation.mfaEnrolled,
        riskScore: evaluation.aiResult?.overall_risk_score,
        reasons: evaluation.audit?.decisionReasons || [],
        message: evaluation.mfaEnrolled
          ? 'Medium risk detected. Complete TOTP MFA challenge to proceed.'
          : 'Medium risk detected. Enroll TOTP MFA in your portal to proceed.',
      });
    }

    if (evaluation.action === 'DENY') {
      return res.status(403).json({
        error: evaluation.errorCode || 'ACCESS_DENIED',
        policyAction: 'DENY',
        sessionRevoked: Boolean(evaluation.audit?.sessionRevoked),
        riskScore: evaluation.aiResult?.overall_risk_score ?? null,
        reasons: evaluation.audit?.decisionReasons || [],
        message:
          evaluation.message ||
          'High-risk access denied and session revoked by Zero Trust policy.',
      });
    }

    // ALLOW: Return actual protected resource content
    return res.status(200).json({
      policyAction: 'ALLOW',
      riskScore: evaluation.aiResult?.overall_risk_score ?? 0,
      decisionLatencyMs: evaluation.audit?.decisionLatencyMs,
      resource: resourceResponse.data.resource,
    });
  });
});

router._setEvaluationMode = setEvaluationMode;
router._getEvaluationMode = getEvaluationMode;

module.exports = router;
