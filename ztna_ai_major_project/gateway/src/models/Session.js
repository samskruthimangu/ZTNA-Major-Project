const mongoose = require('mongoose');

const sessionSchema = new mongoose.Schema(
  {
    sessionId: { type: String, required: true, unique: true, index: true },
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
    username: { type: String, required: true, index: true },
    role: { type: String, enum: ['EMPLOYEE', 'MANAGER', 'ADMIN'], required: true },
    status: {
      type: String,
      enum: ['ACTIVE', 'REVOKED', 'EXPIRED'],
      default: 'ACTIVE',
      index: true,
    },
    revokedReason: { type: String, default: null },
    revokedAt: { type: Date, default: null },
    expiresAt: { type: Date, required: true, index: true },
    deviceId: { type: String, default: 'unknown-device' },
    initialIp: { type: String, default: '127.0.0.1' },
    lastObservedIp: { type: String, default: '127.0.0.1' },
    ipChanged: { type: Boolean, default: false },
    unfamiliarDevice: { type: Boolean, default: false },
    failedMfaAttempts: { type: Number, default: 0 },
    stepUpVerifiedUntil: { type: Date, default: null },
    latestRiskScore: { type: Number, default: null },
    latestPolicyAction: { type: String, default: null },
    lastActivityAt: { type: Date, default: Date.now },
  },
  { timestamps: true }
);

module.exports = mongoose.model('Session', sessionSchema);
