const path = require('path');
require('dotenv').config({ path: path.resolve(__dirname, '../../.env') });

const config = {
  port: parseInt(process.env.PORT || '5000', 10),
  mongoUri: process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/ztna_ai_db',
  jwtSecret: process.env.JWT_SECRET || 'dev-ztna-jwt-secret-change-in-prod',
  jwtExpiresIn: process.env.JWT_EXPIRES_IN || '2h',
  aiServiceUrl: process.env.AI_SERVICE_URL || 'http://127.0.0.1:8000',
  aiServiceToken: process.env.AI_SERVICE_TOKEN || 'dev-ai-internal-token',
  protectedResourceUrl: process.env.PROTECTED_RESOURCE_URL || 'http://127.0.0.1:4001',
  gatewayInternalToken: process.env.GATEWAY_INTERNAL_TOKEN || 'dev-gateway-resource-token',
  replayServiceUrl: process.env.REPLAY_SERVICE_URL || 'http://127.0.0.1:8010',
  replayServiceToken: process.env.REPLAY_SERVICE_TOKEN || 'dev-replay-internal-token',
  telemetryFreshnessSeconds: parseInt(process.env.TELEMETRY_FRESHNESS_SECONDS || '120', 10),
  stepUpMfaValiditySeconds: parseInt(process.env.STEP_UP_MFA_VALIDITY_SECONDS || '300', 10),
  corsOrigins: (process.env.CORS_ORIGINS || 'http://localhost:5173,http://localhost:5174,http://127.0.0.1:5173,http://127.0.0.1:5174')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean),
};

module.exports = config;
