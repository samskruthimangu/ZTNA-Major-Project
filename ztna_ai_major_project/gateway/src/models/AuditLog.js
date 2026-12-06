const mongoose = require('mongoose');

const auditLogSchema = new mongoose.Schema(
  {
    eventId: { type: String, required: true, unique: true, index: true },
    timestamp: { type: Date, default: Date.now, index: true },
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', default: null },
    username: { type: String, required: true, index: true },
    role: { type: String, default: 'UNKNOWN' },
    sessionId: { type: String, default: null, index: true },
    requestId: { type: String, required: true, index: true },
    endpoint: { type: String, required: true },
    method: { type: String, default: 'GET' },
    requestsIn10sWindow: { type: Number, default: 0 },
    appByteRate: { type: Number, default: 0 },
    telemetrySource: { type: String, default: 'NONE' },
    replayRecordId: { type: String, default: null },
    rawAnomalyScore: { type: Number, default: null },
    normalizedAnomalyIndicator: { type: Number, default: null },
    contextualRisk: { type: Number, default: null },
    overallRiskScore: { type: Number, default: null },
    recommendedPolicyAction: { type: String, default: null },
    enforcedPolicyAction: {
      type: String,
      enum: ['ALLOW', 'CHALLENGE', 'DENY', 'AUTH_EVENT'],
      required: true,
      index: true,
    },
    decisionReasons: { type: [String], default: [] },
    explanation: { type: mongoose.Schema.Types.Mixed, default: null },
    httpStatus: { type: Number, required: true },
    decisionLatencyMs: { type: Number, default: 0 },
    sessionRevoked: { type: Boolean, default: false },
    evaluationMode: {
      type: String,
      enum: ['AI_ENFORCED', 'BASELINE_STATIC'],
      default: 'AI_ENFORCED',
    },
    isAccessDecision: { type: Boolean, default: true, index: true },
  },
  { timestamps: false }
);

module.exports = mongoose.model('AuditLog', auditLogSchema);
