const crypto = require('crypto');
const AuditLog = require('../models/AuditLog');
const SecurityAlert = require('../models/SecurityAlert');

let ioInstance = null;

function setSocketIO(io) {
  ioInstance = io;
}

function emitToAdmins(event, payload) {
  if (ioInstance) {
    ioInstance.to('admins').emit(event, payload);
  }
}

async function getSummaryCounters() {
  const [totalInspected, allowedCount, challengedCount, deniedCount] = await Promise.all([
    AuditLog.countDocuments({ isAccessDecision: true }),
    AuditLog.countDocuments({ isAccessDecision: true, enforcedPolicyAction: 'ALLOW' }),
    AuditLog.countDocuments({ isAccessDecision: true, enforcedPolicyAction: 'CHALLENGE' }),
    AuditLog.countDocuments({ isAccessDecision: true, enforcedPolicyAction: 'DENY' }),
  ]);

  return {
    totalInspected,
    allowedCount,
    challengedCount,
    deniedCount,
  };
}

async function recordAuditEvent(entry) {
  const eventId = entry.eventId || `evt-${crypto.randomUUID()}`;
  const doc = await AuditLog.findOneAndUpdate(
    { eventId },
    { $setOnInsert: { ...entry, eventId } },
    { upsert: true, new: true }
  );

  if (doc.isAccessDecision) {
    const counters = await getSummaryCounters();
    emitToAdmins('access_decision', {
      audit: doc,
      counters,
    });
  }
  return doc;
}

async function recordSecurityAlert(alert) {
  const alertId = alert.alertId || `alt-${crypto.randomUUID()}`;
  const doc = await SecurityAlert.findOneAndUpdate(
    { alertId },
    { $setOnInsert: { ...alert, alertId } },
    { upsert: true, new: true }
  );
  emitToAdmins('security_alert', doc);
  return doc;
}

module.exports = {
  setSocketIO,
  emitToAdmins,
  getSummaryCounters,
  recordAuditEvent,
  recordSecurityAlert,
};
