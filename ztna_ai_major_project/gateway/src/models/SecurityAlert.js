const mongoose = require('mongoose');

const securityAlertSchema = new mongoose.Schema(
  {
    alertId: { type: String, required: true, unique: true, index: true },
    timestamp: { type: Date, default: Date.now, index: true },
    severity: {
      type: String,
      enum: ['MEDIUM', 'HIGH', 'CRITICAL'],
      default: 'HIGH',
      index: true,
    },
    type: {
      type: String,
      enum: [
        'HIGH_RISK_DENY',
        'SESSION_REVOKED',
        'CONTINUOUS_VERIFICATION_BLOCK',
        'MFA_FAILURE_THRESHOLD',
        'TELEMETRY_MISSING_OR_STALE',
        'UNAUTHORIZED_ACCESS_ATTEMPT',
      ],
      required: true,
    },
    username: { type: String, required: true },
    sessionId: { type: String, default: null, index: true },
    requestId: { type: String, default: null },
    overallRiskScore: { type: Number, default: null },
    message: { type: String, required: true },
    details: { type: mongoose.Schema.Types.Mixed, default: {} },
    acknowledged: { type: Boolean, default: false },
  },
  { timestamps: false }
);

module.exports = mongoose.model('SecurityAlert', securityAlertSchema);
