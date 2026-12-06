const mongoose = require('mongoose');

const mfaChallengeSchema = new mongoose.Schema(
  {
    challengeId: { type: String, required: true, unique: true, index: true },
    sessionId: { type: String, required: true, index: true },
    userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
    requestId: { type: String, required: true },
    endpoint: { type: String, required: true },
    status: {
      type: String,
      enum: ['PENDING', 'VERIFIED', 'FAILED', 'EXPIRED'],
      default: 'PENDING',
    },
    attempts: { type: Number, default: 0 },
    maxAttempts: { type: Number, default: 3 },
    expiresAt: { type: Date, required: true, index: true },
    verifiedAt: { type: Date, default: null },
  },
  { timestamps: true }
);

module.exports = mongoose.model('MfaChallenge', mfaChallengeSchema);
