const express = require('express');
const config = require('../config/env');
const Session = require('../models/Session');
const User = require('../models/User');
const ReplayAssignment = require('../models/ReplayAssignment');
const TelemetryEvent = require('../models/TelemetryEvent');
const policyEngine = require('../services/policyEngine');
const sessionLock = require('../services/sessionLockService');

const router = express.Router();

function requireReplayServiceToken(req, res, next) {
  const token = req.header('X-Service-Token');
  if (!token || token !== config.replayServiceToken) {
    return res.status(401).json({
      error: 'INVALID_SERVICE_TOKEN',
      message: 'Unauthorized telemetry replay sender.',
    });
  }
  next();
}

router.post('/replay', requireReplayServiceToken, async (req, res) => {
  const {
    event_id: eventId,
    record_id: recordId,
    assignment_id: assignmentId,
    session_id: sessionId,
    sequence_number: sequenceNumber,
    replay_timestamp: replayTimestamp,
    telemetry_source: telemetrySource,
    features,
    label,
    is_attack,
  } = req.body || {};

  // Never allow dataset labels in runtime telemetry payloads
  if (label !== undefined || is_attack !== undefined) {
    return res.status(400).json({
      error: 'LABELS_FORBIDDEN_AT_RUNTIME',
      message: 'Dataset labels must never be transmitted in runtime telemetry.',
    });
  }

  if (
    !eventId ||
    !recordId ||
    !assignmentId ||
    !sessionId ||
    typeof sequenceNumber !== 'number' ||
    !replayTimestamp ||
    !features
  ) {
    return res.status(400).json({
      error: 'INVALID_TELEMETRY_PAYLOAD',
      message: 'Missing required replay telemetry fields.',
    });
  }

  const parsedTs = new Date(replayTimestamp);
  if (Number.isNaN(parsedTs.getTime())) {
    return res.status(400).json({
      error: 'INVALID_TIMESTAMP',
      message: 'replay_timestamp must be a valid ISO-8601 timestamp.',
    });
  }

  const ageSeconds = (Date.now() - parsedTs.getTime()) / 1000;
  if (ageSeconds > config.telemetryFreshnessSeconds) {
    return res.status(400).json({
      error: 'STALE_TELEMETRY_EVENT',
      message: `Replay event is stale (${Math.round(ageSeconds)}s old).`,
    });
  }

  return sessionLock.runExclusive(sessionId, async () => {
    const assignment = await ReplayAssignment.findOne({ assignmentId });
    if (!assignment || assignment.sessionId !== sessionId || assignment.status !== 'ACTIVE') {
      return res.status(403).json({
        error: 'INVALID_OR_INACTIVE_ASSIGNMENT',
        message: 'Replay assignment is missing, mismatched, or no longer active.',
      });
    }

    const session = await Session.findOne({ sessionId });
    if (!session || session.status !== 'ACTIVE') {
      await policyEngine.stopReplayForSession(sessionId, 'SESSION_NOT_ACTIVE');
      return res.status(409).json({
        error: 'SESSION_INACTIVE',
        message: 'Target session is not active; replay stopped.',
      });
    }

    // Duplicate event check
    const existingEvent = await TelemetryEvent.findOne({ eventId });
    if (existingEvent) {
      return res.status(409).json({
        error: 'DUPLICATE_EVENT',
        message: `Telemetry event ${eventId} already processed.`,
      });
    }

    // Out-of-order check per assignment
    const latestForAssignment = await TelemetryEvent.findOne({ assignmentId }).sort({
      sequenceNumber: -1,
    });
    if (latestForAssignment && sequenceNumber <= latestForAssignment.sequenceNumber) {
      return res.status(409).json({
        error: 'OUT_OF_ORDER_EVENT',
        message: `Sequence ${sequenceNumber} <= last processed ${latestForAssignment.sequenceNumber}.`,
      });
    }

    const savedEvent = await TelemetryEvent.create({
      eventId,
      recordId,
      assignmentId,
      sessionId,
      sequenceNumber,
      replayTimestamp: parsedTs,
      receivedAt: new Date(),
      telemetrySource: telemetrySource || 'CICIDS2017_REPLAY',
      features: {
        flow_duration: Number(features.flow_duration),
        total_fwd_packets: Number(features.total_fwd_packets),
        flow_bytes_s: Number(features.flow_bytes_s),
        packet_length_mean: Number(features.packet_length_mean),
      },
    });

    const user = await User.findById(session.userId);
    const reassessment = await policyEngine.reassessSessionOnTelemetry(
      session,
      user,
      savedEvent
    );

    return res.status(202).json({
      status: 'accepted',
      eventId: savedEvent.eventId,
      sessionId,
      reassessment: reassessment
        ? {
            decision: reassessment.decision,
            overallRiskScore: reassessment.aiResult?.overall_risk_score,
          }
        : null,
    });
  });
});

module.exports = router;
