const crypto = require('crypto');
const axios = require('axios');
const config = require('../config/env');
const Session = require('../models/Session');
const TelemetryEvent = require('../models/TelemetryEvent');
const ReplayAssignment = require('../models/ReplayAssignment');
const MfaChallenge = require('../models/MfaChallenge');
const appTelemetry = require('./appTelemetryService');
const aiClient = require('./aiClient');
const auditService = require('./auditService');

async function stopReplayForSession(sessionId, reason) {
  const activeAssignments = await ReplayAssignment.find({ sessionId, status: 'ACTIVE' });
  if (activeAssignments.length === 0) return;

  await ReplayAssignment.updateMany(
    { sessionId, status: 'ACTIVE' },
    { $set: { status: 'STOPPED', stoppedAt: new Date(), stopReason: reason } }
  );

  for (const assignment of activeAssignments) {
    try {
      await axios.post(
        `${config.replayServiceUrl}/stop`,
        { assignment_id: assignment.assignmentId, reason },
        {
          headers: { 'X-Service-Token': config.replayServiceToken },
          timeout: 2000,
        }
      );
    } catch (_err) {
      // Replay service may not be running in unit/integration tests
    }
    auditService.emitToAdmins('replay_status', {
      assignmentId: assignment.assignmentId,
      sessionId,
      status: 'STOPPED',
      reason,
    });
  }
}

async function revokeSession(session, reason, details = {}) {
  const now = new Date();
  const updated = await Session.findOneAndUpdate(
    { sessionId: session.sessionId, status: 'ACTIVE' },
    {
      $set: {
        status: 'REVOKED',
        revokedReason: reason,
        revokedAt: now,
        latestPolicyAction: 'DENY',
      },
    },
    { new: true }
  );

  appTelemetry.clearSession(session.sessionId);
  await stopReplayForSession(session.sessionId, reason);

  if (updated) {
    auditService.emitToAdmins('session_updated', updated);
    await auditService.recordSecurityAlert({
      severity: 'CRITICAL',
      type: 'SESSION_REVOKED',
      username: updated.username,
      sessionId: updated.sessionId,
      overallRiskScore: updated.latestRiskScore,
      message: `Session ${updated.sessionId} revoked: ${reason}`,
      details,
    });
  }
  return updated || session;
}

async function getLatestFreshTelemetry(sessionId) {
  const latest = await TelemetryEvent.findOne({ sessionId }).sort({
    receivedAt: -1,
    sequenceNumber: -1,
  });
  if (!latest) {
    return { valid: false, reason: 'TELEMETRY_MISSING', event: null };
  }
  const ageSeconds = (Date.now() - new Date(latest.receivedAt).getTime()) / 1000;
  if (ageSeconds > config.telemetryFreshnessSeconds) {
    return {
      valid: false,
      reason: 'TELEMETRY_STALE',
      ageSeconds: Math.round(ageSeconds),
      event: latest,
    };
  }
  return { valid: true, event: latest };
}

async function evaluateProtectedAccess({
  session,
  user,
  requestId,
  endpoint,
  method = 'GET',
  reqBytes = 256,
  evaluationMode = 'AI_ENFORCED',
}) {
  const t0 = Date.now();
  const appMetrics = appTelemetry.recordRequest(session.sessionId, endpoint, reqBytes);

  // Experimental baseline comparison mode (admin-controlled only)
  if (evaluationMode === 'BASELINE_STATIC') {
    const latency = Date.now() - t0;
    const audit = await auditService.recordAuditEvent({
      timestamp: new Date(),
      userId: user._id,
      username: user.username,
      role: user.role,
      sessionId: session.sessionId,
      requestId,
      endpoint,
      method,
      requestsIn10sWindow: appMetrics.requestsIn10sWindow,
      appByteRate: appMetrics.appByteRate,
      telemetrySource: 'NONE_BASELINE_STATIC',
      enforcedPolicyAction: 'ALLOW',
      recommendedPolicyAction: 'ALLOW',
      decisionReasons: ['Baseline static RBAC mode: JWT, session, and role permissions verified.'],
      httpStatus: 200,
      decisionLatencyMs: latency,
      sessionRevoked: false,
      evaluationMode: 'BASELINE_STATIC',
      isAccessDecision: true,
    });
    return { action: 'ALLOW', httpStatus: 200, audit };
  }

  // Verify fresh network-flow telemetry exists for this session
  const telemetryCheck = await getLatestFreshTelemetry(session.sessionId);
  if (!telemetryCheck.valid) {
    const latency = Date.now() - t0;
    const reasonText =
      telemetryCheck.reason === 'TELEMETRY_MISSING'
        ? 'No network-flow telemetry initialized for this session. Administrator must start controlled replay.'
        : `Network-flow telemetry is stale (${telemetryCheck.ageSeconds}s > ${config.telemetryFreshnessSeconds}s).`;

    const audit = await auditService.recordAuditEvent({
      timestamp: new Date(),
      userId: user._id,
      username: user.username,
      role: user.role,
      sessionId: session.sessionId,
      requestId,
      endpoint,
      method,
      requestsIn10sWindow: appMetrics.requestsIn10sWindow,
      appByteRate: appMetrics.appByteRate,
      telemetrySource: telemetryCheck.reason,
      enforcedPolicyAction: 'DENY',
      recommendedPolicyAction: 'DENY',
      decisionReasons: [reasonText],
      httpStatus: 403,
      decisionLatencyMs: latency,
      sessionRevoked: false,
      evaluationMode: 'AI_ENFORCED',
      isAccessDecision: true,
    });

    await auditService.recordSecurityAlert({
      severity: 'MEDIUM',
      type: 'TELEMETRY_MISSING_OR_STALE',
      username: user.username,
      sessionId: session.sessionId,
      requestId,
      message: reasonText,
      details: { reason: telemetryCheck.reason },
    });

    return {
      action: 'DENY',
      httpStatus: 403,
      errorCode: telemetryCheck.reason,
      message: reasonText,
      audit,
    };
  }

  const telemetryEvent = telemetryCheck.event;
  let aiResult;
  try {
    aiResult = await aiClient.assessRisk({
      request_id: requestId,
      session_id: session.sessionId,
      replay_record_id: telemetryEvent.recordId,
      features: telemetryEvent.features,
      context: {
        requests_in_10s_window: appMetrics.requestsIn10sWindow,
        failed_auth_attempts: user.failedAuthAttempts || 0,
        failed_mfa_attempts: session.failedMfaAttempts || 0,
        unfamiliar_device: Boolean(session.unfamiliarDevice),
        ip_changed: Boolean(session.ipChanged),
        device_id: session.deviceId,
        observed_ip: session.lastObservedIp,
      },
      telemetry_timestamp: new Date(telemetryEvent.replayTimestamp).toISOString(),
      telemetry_source: telemetryEvent.telemetrySource || 'CICIDS2017_REPLAY',
    });
  } catch (err) {
    // Fail-closed when AI service is unavailable
    const latency = Date.now() - t0;
    const audit = await auditService.recordAuditEvent({
      timestamp: new Date(),
      userId: user._id,
      username: user.username,
      role: user.role,
      sessionId: session.sessionId,
      requestId,
      endpoint,
      method,
      requestsIn10sWindow: appMetrics.requestsIn10sWindow,
      appByteRate: appMetrics.appByteRate,
      telemetrySource: telemetryEvent.telemetrySource,
      replayRecordId: telemetryEvent.recordId,
      enforcedPolicyAction: 'DENY',
      recommendedPolicyAction: 'UNAVAILABLE',
      decisionReasons: ['AI risk-assessment service unavailable (fail-closed enforcement).'],
      httpStatus: 503,
      decisionLatencyMs: latency,
      sessionRevoked: false,
      evaluationMode: 'AI_ENFORCED',
      isAccessDecision: true,
    });
    return {
      action: 'SERVICE_UNAVAILABLE',
      httpStatus: 503,
      errorCode: 'AI_SERVICE_UNAVAILABLE',
      message: 'AI risk-assessment service is unavailable. Access denied (fail-closed).',
      audit,
    };
  }

  const latency = Date.now() - t0;
  let enforcedAction = aiResult.recommended_decision;
  let httpStatus = 200;
  let challenge = null;
  let sessionRevoked = false;
  const reasons = [...(aiResult.decision_reasons || [])];

  if (enforcedAction === 'CHALLENGE') {
    const now = new Date();
    if (session.stepUpVerifiedUntil && new Date(session.stepUpVerifiedUntil) > now) {
      enforcedAction = 'ALLOW';
      httpStatus = 200;
      reasons.push('Step-up MFA validity window active; access allowed.');
    } else if (!user.mfaEnabled || !user.totpSecret) {
      enforcedAction = 'CHALLENGE';
      httpStatus = 428;
      reasons.push('MFA step-up required, but user must enroll TOTP MFA first.');
    } else {
      enforcedAction = 'CHALLENGE';
      httpStatus = 428;
      challenge = await MfaChallenge.create({
        challengeId: `mfa-${crypto.randomUUID()}`,
        sessionId: session.sessionId,
        userId: user._id,
        requestId,
        endpoint,
        status: 'PENDING',
        attempts: 0,
        maxAttempts: 3,
        expiresAt: new Date(Date.now() + 120 * 1000),
      });
    }
  } else if (enforcedAction === 'DENY') {
    httpStatus = 403;
    sessionRevoked = true;
  }

  await Session.updateOne(
    { sessionId: session.sessionId },
    {
      $set: {
        latestRiskScore: aiResult.overall_risk_score,
        latestPolicyAction: enforcedAction,
        lastActivityAt: new Date(),
      },
    }
  );

  const audit = await auditService.recordAuditEvent({
    timestamp: new Date(),
    userId: user._id,
    username: user.username,
    role: user.role,
    sessionId: session.sessionId,
    requestId,
    endpoint,
    method,
    requestsIn10sWindow: appMetrics.requestsIn10sWindow,
    appByteRate: appMetrics.appByteRate,
    telemetrySource: telemetryEvent.telemetrySource,
    replayRecordId: telemetryEvent.recordId,
    rawAnomalyScore: aiResult.raw_anomaly_score,
    normalizedAnomalyIndicator: aiResult.normalized_anomaly_indicator,
    contextualRisk: aiResult.contextual_risk,
    overallRiskScore: aiResult.overall_risk_score,
    recommendedPolicyAction: aiResult.recommended_decision,
    enforcedPolicyAction: enforcedAction,
    decisionReasons: reasons,
    explanation: aiResult.explanation,
    httpStatus,
    decisionLatencyMs: latency,
    sessionRevoked,
    evaluationMode: 'AI_ENFORCED',
    isAccessDecision: true,
  });

  if (enforcedAction === 'DENY') {
    await auditService.recordSecurityAlert({
      severity: 'HIGH',
      type: 'HIGH_RISK_DENY',
      username: user.username,
      sessionId: session.sessionId,
      requestId,
      overallRiskScore: aiResult.overall_risk_score,
      message: `High-risk access denied (${aiResult.overall_risk_score.toFixed(3)}) on ${endpoint}`,
      details: { reasons },
    });
    await revokeSession(session, 'HIGH_RISK_ACCESS_DENIED', {
      overallRiskScore: aiResult.overall_risk_score,
      endpoint,
    });
  } else {
    const refreshedSession = await Session.findOne({ sessionId: session.sessionId });
    if (refreshedSession) {
      auditService.emitToAdmins('session_updated', refreshedSession);
    }
  }

  return {
    action: enforcedAction,
    httpStatus,
    aiResult,
    challengeId: challenge ? challenge.challengeId : null,
    mfaEnrolled: Boolean(user.mfaEnabled && user.totpSecret),
    audit,
  };
}

async function reassessSessionOnTelemetry(session, user, telemetryEvent) {
  const appMetrics = appTelemetry.getWindowMetrics(session.sessionId);
  const requestId = `cont-${crypto.randomUUID()}`;
  const t0 = Date.now();

  let aiResult;
  try {
    aiResult = await aiClient.assessRisk({
      request_id: requestId,
      session_id: session.sessionId,
      replay_record_id: telemetryEvent.recordId,
      features: telemetryEvent.features,
      context: {
        requests_in_10s_window: appMetrics.requestsIn10sWindow,
        failed_auth_attempts: user ? user.failedAuthAttempts || 0 : 0,
        failed_mfa_attempts: session.failedMfaAttempts || 0,
        unfamiliar_device: Boolean(session.unfamiliarDevice),
        ip_changed: Boolean(session.ipChanged),
        device_id: session.deviceId,
        observed_ip: session.lastObservedIp,
      },
      telemetry_timestamp: new Date(telemetryEvent.replayTimestamp).toISOString(),
      telemetry_source: telemetryEvent.telemetrySource || 'CICIDS2017_REPLAY',
    });
  } catch (_err) {
    return null;
  }

  const latency = Date.now() - t0;
  const decision = aiResult.recommended_decision;

  await Session.updateOne(
    { sessionId: session.sessionId },
    {
      $set: {
        latestRiskScore: aiResult.overall_risk_score,
        latestPolicyAction: decision,
      },
    }
  );

  if (decision === 'DENY') {
    const audit = await auditService.recordAuditEvent({
      timestamp: new Date(),
      userId: session.userId,
      username: session.username,
      role: session.role,
      sessionId: session.sessionId,
      requestId,
      endpoint: '/continuous-verification',
      method: 'TELEMETRY',
      requestsIn10sWindow: appMetrics.requestsIn10sWindow,
      appByteRate: appMetrics.appByteRate,
      telemetrySource: telemetryEvent.telemetrySource,
      replayRecordId: telemetryEvent.recordId,
      rawAnomalyScore: aiResult.raw_anomaly_score,
      normalizedAnomalyIndicator: aiResult.normalized_anomaly_indicator,
      contextualRisk: aiResult.contextual_risk,
      overallRiskScore: aiResult.overall_risk_score,
      recommendedPolicyAction: 'DENY',
      enforcedPolicyAction: 'DENY',
      decisionReasons: [
        'Continuous verification triggered high-risk DENY on incoming telemetry.',
        ...(aiResult.decision_reasons || []),
      ],
      explanation: aiResult.explanation,
      httpStatus: 403,
      decisionLatencyMs: latency,
      sessionRevoked: true,
      evaluationMode: 'AI_ENFORCED',
      isAccessDecision: true,
    });

    await auditService.recordSecurityAlert({
      severity: 'CRITICAL',
      type: 'CONTINUOUS_VERIFICATION_BLOCK',
      username: session.username,
      sessionId: session.sessionId,
      requestId,
      overallRiskScore: aiResult.overall_risk_score,
      message: `Continuous verification detected high-risk telemetry (${aiResult.overall_risk_score.toFixed(3)}) and revoked session.`,
      details: { replayRecordId: telemetryEvent.recordId },
    });

    await revokeSession(session, 'CONTINUOUS_VERIFICATION_HIGH_RISK', {
      overallRiskScore: aiResult.overall_risk_score,
      replayRecordId: telemetryEvent.recordId,
    });

    return { decision, aiResult, audit };
  }

  const refreshed = await Session.findOne({ sessionId: session.sessionId });
  if (refreshed) {
    auditService.emitToAdmins('session_updated', refreshed);
  }
  return { decision, aiResult };
}

module.exports = {
  revokeSession,
  stopReplayForSession,
  getLatestFreshTelemetry,
  evaluateProtectedAccess,
  reassessSessionOnTelemetry,
};
