const mongoose = require('mongoose');

const replayAssignmentSchema = new mongoose.Schema(
  {
    assignmentId: { type: String, required: true, unique: true, index: true },
    sessionId: { type: String, required: true, index: true },
    username: { type: String, required: true },
    assignedBy: { type: String, required: true },
    scenario: {
      type: String,
      enum: ['NORMAL', 'MODERATE_ANOMALY', 'HIGH_ANOMALY', 'NORMAL_TO_SUSPICIOUS'],
      required: true,
    },
    status: {
      type: String,
      enum: ['ACTIVE', 'STOPPED', 'COMPLETED'],
      default: 'ACTIVE',
      index: true,
    },
    intervalMs: { type: Number, default: 2000 },
    stoppedAt: { type: Date, default: null },
    stopReason: { type: String, default: null },
  },
  { timestamps: true }
);

module.exports = mongoose.model('ReplayAssignment', replayAssignmentSchema);
