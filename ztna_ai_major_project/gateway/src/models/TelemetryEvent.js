const mongoose = require('mongoose');

const telemetryEventSchema = new mongoose.Schema(
  {
    eventId: { type: String, required: true, unique: true, index: true },
    recordId: { type: String, required: true },
    assignmentId: { type: String, required: true, index: true },
    sessionId: { type: String, required: true, index: true },
    sequenceNumber: { type: Number, required: true },
    replayTimestamp: { type: Date, required: true },
    receivedAt: { type: Date, default: Date.now, index: true },
    telemetrySource: { type: String, default: 'CICIDS2017_REPLAY' },
    features: {
      flow_duration: { type: Number, required: true },
      total_fwd_packets: { type: Number, required: true },
      flow_bytes_s: { type: Number, required: true },
      packet_length_mean: { type: Number, required: true },
    },
  },
  { timestamps: false }
);

module.exports = mongoose.model('TelemetryEvent', telemetryEventSchema);
