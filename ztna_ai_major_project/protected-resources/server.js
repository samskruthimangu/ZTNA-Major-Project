require('dotenv').config();
const express = require('express');
const fs = require('fs');
const path = require('path');

const app = express();
const HOST = process.env.HOST || '127.0.0.1';
const PORT = parseInt(process.env.PORT || '4001', 10);
const GATEWAY_INTERNAL_TOKEN = process.env.GATEWAY_INTERNAL_TOKEN || 'dev-gateway-resource-token';

const resourcesPath = path.join(__dirname, 'resources', 'enterprise_data.json');
const resources = JSON.parse(fs.readFileSync(resourcesPath, 'utf-8'));

app.use(express.json());

// Health check for startup orchestration
app.get('/health', (_req, res) => {
  res.json({ status: 'ok', service: 'protected-resources', resourceCount: resources.length });
});

// Internal gateway credential check — blocks direct browser/client bypass
function requireGatewayAuth(req, res, next) {
  const token = req.header('X-Gateway-Token');
  if (!token || token !== GATEWAY_INTERNAL_TOKEN) {
    return res.status(403).json({
      error: 'DIRECT_ACCESS_FORBIDDEN',
      message: 'Protected resources are only accessible through the authenticated ZTNA Gateway.',
    });
  }
  next();
}

app.use('/api', requireGatewayAuth);

app.get('/api/resources', (req, res) => {
  const role = req.header('X-User-Role') || 'EMPLOYEE';
  const catalog = resources.map((r) => ({
    id: r.id,
    title: r.title,
    category: r.category,
    classification: r.classification,
    allowedRoles: r.allowedRoles,
    permittedForRole: r.allowedRoles.includes(role),
    summary: r.summary,
  }));
  res.json({ resources: catalog });
});

app.get('/api/resources/:id', (req, res) => {
  const resource = resources.find((r) => r.id === req.params.id);
  if (!resource) {
    return res.status(404).json({ error: 'RESOURCE_NOT_FOUND', message: 'Resource not found.' });
  }
  const role = req.header('X-User-Role') || '';
  if (!resource.allowedRoles.includes(role)) {
    return res.status(403).json({
      error: 'INSUFFICIENT_RESOURCE_PERMISSION',
      message: `Role ${role || 'UNKNOWN'} is not permitted to access ${resource.id}.`,
    });
  }
  res.json({
    resource: {
      id: resource.id,
      title: resource.title,
      category: resource.category,
      classification: resource.classification,
      summary: resource.summary,
      content: resource.content,
    },
  });
});

if (require.main === module) {
  app.listen(PORT, HOST, () => {
    console.log(`[protected-resources] Listening on http://${HOST}:${PORT}`);
  });
}

module.exports = { app };
