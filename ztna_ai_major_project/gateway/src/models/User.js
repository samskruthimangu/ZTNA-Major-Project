const mongoose = require('mongoose');

const userSchema = new mongoose.Schema(
  {
    username: { type: String, required: true, unique: true, trim: true, index: true },
    email: { type: String, required: true, trim: true },
    passwordHash: { type: String, required: true },
    role: {
      type: String,
      enum: ['EMPLOYEE', 'MANAGER', 'ADMIN'],
      default: 'EMPLOYEE',
      required: true,
    },
    department: { type: String, default: 'Engineering' },
    totpSecret: { type: String, default: null },
    mfaEnabled: { type: Boolean, default: false },
    knownDevices: { type: [String], default: [] },
    failedAuthAttempts: { type: Number, default: 0 },
    lastFailedAuthAt: { type: Date, default: null },
  },
  { timestamps: true }
);

module.exports = mongoose.model('User', userSchema);
