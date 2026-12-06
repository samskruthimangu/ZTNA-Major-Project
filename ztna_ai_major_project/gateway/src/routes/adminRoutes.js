const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const express = require('express');
const axios = require('axios');
const config = require('../config/env');
const { authenticateJwtAndSession, requireRole } = require('../middleware/authMiddleware');
const AuditLog = require('../models/AuditLog');
const SecurityAlert = require('../models/SecurityAlert');
const Session = require('../models/Session');
const ReplayAssignment = require('../models/ReplayAssignment');
const auditService = require('../services/auditService');
const policyEngine = require('../services/policyEngine');
const sessionLock = require('../services/sessionLockService');
const resourceRoutes = require('./resourceRoutes');

const router = express.Router();

router.use(authenticateJwtAndSession, requireRole('ADMIN'));

router.get('/overview', async (_req, res) => {
  const [counters, auditLogs, alerts, sessions, assignments] = await Promise.all([
    auditService.getSummaryCounters(),
    AuditLog.find({ isAccessDecision: true }).sort({ timestamp: -1 }).limit(100),
    SecurityAlert.find().sort({ timestamp: -1 }).limit(50),
    Session.find().sort({ createdAt: -1 }).limit(50),
    ReplayAssignment.find().sort({ createdAt: -1 }).limit(30),
  ]);

  res.json({
    counters,
    auditLogs,
    alerts,
    sessions,
    assignments,
    evaluationMode: resourceRoutes._getEvaluationMode(),
  });
});

router.get('/audit-logs', async (req, res) => {
  const limit = Math.min(parseInt(req.query.limit || '100', 10), 500);
  const filter = {};
  if (req.query.action) {
    filter.enforcedPolicyAction = req.query.action;
  }
  const logs = await AuditLog.find(filter).sort({ timestamp: -1 }).limit(limit);
  res.json({ logs });
});

router.get('/alerts', async (_req, res) => {
  const alerts = await SecurityAlert.find().sort({ timestamp: -1 }).limit(100);
  res.json({ alerts });
});

router.post('/alerts/:alertId/ack', async (req, res) => {
  const updated = await SecurityAlert.findOneAndUpdate(
    { alertId: req.params.alertId },
    { $set: { acknowledged: true } },
    { new: true }
  );
  if (!updated) {
    return res.status(404).json({ error: 'ALERT_NOT_FOUND' });
  }
  res.json({ alert: updated });
});

router.get('/sessions', async (_req, res) => {
  const sessions = await Session.find().sort({ createdAt: -1 }).limit(100);
  res.json({ sessions });
});

router.post('/sessions/:sessionId/revoke', async (req, res) => {
  const { sessionId } = req.params;
  const reason = req.body?.reason || `ADMIN_REVOKED_BY_${req.auth.user.username}`;
  return sessionLock.runExclusive(sessionId, async () => {
    const session = await Session.findOne({ sessionId });
    if (!session) {
      return res.status(404).json({ error: 'SESSION_NOT_FOUND' });
    }
    const updated = await policyEngine.revokeSession(session, reason);
    res.json({ session: updated });
  });
});

router.post('/evaluation-mode', (req, res) => {
  const { mode } = req.body || {};
  if (!['AI_ENFORCED', 'BASELINE_STATIC'].includes(mode)) {
    return res.status(400).json({ error: 'INVALID_MODE' });
  }
  resourceRoutes._setEvaluationMode(mode);
  res.json({ evaluationMode: resourceRoutes._getEvaluationMode() });
});

router.post('/replay/start', async (req, res) => {
  const { sessionId, scenario = 'NORMAL', intervalMs = 2000, recordId } = req.body || {};
  if (!sessionId) {
    return res.status(400).json({ error: 'MISSING_SESSION_ID' });
  }
  const session = await Session.findOne({ sessionId, status: 'ACTIVE' });
  if (!session) {
    return res.status(404).json({ error: 'ACTIVE_SESSION_NOT_FOUND' });
  }

  // Stop any prior active assignment on this session
  await policyEngine.stopReplayForSession(sessionId, 'REPLACED_BY_NEW_ASSIGNMENT');

  const assignmentId = `asgn-${crypto.randomUUID()}`;
  const assignment = await ReplayAssignment.create({
    assignmentId,
    sessionId,
    username: session.username,
    assignedBy: req.auth.user.username,
    scenario,
    status: 'ACTIVE',
    intervalMs,
  });

  try {
    await axios.post(
      `${config.replayServiceUrl}/start`,
      {
        assignment_id: assignmentId,
        session_id: sessionId,
        scenario,
        interval_ms: intervalMs,
        record_id: recordId || null,
      },
      {
        headers: { 'X-Service-Token': config.replayServiceToken },
        timeout: 4000,
      }
    );
  } catch (err) {
    await ReplayAssignment.updateOne(
      { assignmentId },
      { $set: { status: 'STOPPED', stoppedAt: new Date(), stopReason: 'REPLAY_SERVICE_UNAVAILABLE' } }
    );
    return res.status(503).json({
      error: 'REPLAY_SERVICE_UNAVAILABLE',
      message: 'Controlled telemetry replay service is not reachable.',
    });
  }

  auditService.emitToAdmins('replay_status', assignment);
  res.status(201).json({ assignment });
});

router.post('/replay/stop', async (req, res) => {
  const { sessionId, assignmentId } = req.body || {};
  if (assignmentId) {
    const assignment = await ReplayAssignment.findOne({ assignmentId });
    if (!assignment) {
      return res.status(404).json({ error: 'ASSIGNMENT_NOT_FOUND' });
    }
    await policyEngine.stopReplayForSession(assignment.sessionId, 'ADMIN_STOPPED');
    return res.json({ status: 'stopped', assignmentId });
  }
  if (sessionId) {
    await policyEngine.stopReplayForSession(sessionId, 'ADMIN_STOPPED');
    return res.json({ status: 'stopped', sessionId });
  }
  return res.status(400).json({ error: 'MISSING_IDENTIFIER' });
});

router.get('/replay/scenarios', async (_req, res) => {
  try {
    const response = await axios.get(`${config.replayServiceUrl}/scenarios`, {
      headers: { 'X-Service-Token': config.replayServiceToken },
      timeout: 3000,
    });
    res.json(response.data);
  } catch (_err) {
    res.status(503).json({ error: 'REPLAY_SERVICE_UNAVAILABLE' });
  }
});

router.get('/evaluation-results', (_req, res) => {
  const mlPath = path.resolve(__dirname, '../../../ai-service/results/ml_evaluation_results.json');
  const policyPath = path.resolve(__dirname, '../../../evaluation/results/policy_comparison.json');
  const fixedRulePath = path.resolve(__dirname, '../../../evaluation/results/fixed_rule_comparison.json');

  const readJsonIfExists = (p) => {
    if (fs.existsSync(p)) {
      return JSON.parse(fs.readFileSync(p, 'utf-8'));
    }
    return null;
  };

  res.json({
    mlEvaluation: readJsonIfExists(mlPath),
    policyComparison: readJsonIfExists(policyPath),
    fixedRuleComparison: readJsonIfExists(fixedRulePath),
  });
});

module.exports = router;
