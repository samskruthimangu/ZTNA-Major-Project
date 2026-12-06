const axios = require('axios');
const config = require('../config/env');

async function assessRisk(payload) {
  const response = await axios.post(`${config.aiServiceUrl}/predict-risk`, payload, {
    headers: {
      'Content-Type': 'application/json',
      'X-Service-Token': config.aiServiceToken,
    },
    timeout: 5000,
  });

  const data = response.data;
  if (
    !data ||
    typeof data.overall_risk_score !== 'number' ||
    !['ALLOW', 'CHALLENGE', 'DENY'].includes(data.recommended_decision)
  ) {
    throw new Error('Invalid AI service response schema');
  }
  return data;
}

async function checkAiHealth() {
  const response = await axios.get(`${config.aiServiceUrl}/health`, { timeout: 3000 });
  return response.data;
}

module.exports = {
  assessRisk,
  checkAiHealth,
};
