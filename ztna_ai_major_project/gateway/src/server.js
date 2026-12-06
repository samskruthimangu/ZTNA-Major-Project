const http = require('http');
const express = require('express');
const cors = require('cors');
const { Server } = require('socket.io');
const jwt = require('jsonwebtoken');

const config = require('./config/env');
const { connectDB } = require('./config/db');
const Session = require('./models/Session');
const auditService = require('./services/auditService');
const aiClient = require('./services/aiClient');

const authRoutes = require('./routes/authRoutes');
const resourceRoutes = require('./routes/resourceRoutes');
const internalTelemetryRoutes = require('./routes/internalTelemetryRoutes');
const adminRoutes = require('./routes/adminRoutes');

function createApp() {
  const app = express();

  app.use(
    cors({
      origin: config.corsOrigins,
      credentials: true,
    })
  );
  app.use(express.json({ limit: '1mb' }));

  app.get('/health', async (_req, res) => {
    let aiStatus = { status: 'unreachable' };
    try {
      aiStatus = await aiClient.checkAiHealth();
    } catch (_err) {
      aiStatus = { status: 'unreachable' };
    }
    res.json({
      status: 'ok',
      service: 'ztna-gateway',
      aiService: aiStatus,
    });
  });

  app.use('/api/auth', authRoutes);
  app.use('/api/resources', resourceRoutes);
  app.use('/internal/telemetry', internalTelemetryRoutes);
  app.use('/api/admin', adminRoutes);

  app.use((err, _req, res, _next) => {
    console.error('[gateway] Unhandled error:', err);
    res.status(500).json({ error: 'INTERNAL_GATEWAY_ERROR', message: err.message });
  });

  return app;
}

function attachSocketIO(httpServer) {
  const io = new Server(httpServer, {
    cors: {
      origin: config.corsOrigins,
      credentials: true,
    },
  });

  io.use(async (socket, next) => {
    try {
      const token =
        socket.handshake.auth?.token ||
        (socket.handshake.headers?.authorization || '').replace(/^Bearer\s+/i, '');
      if (!token) {
        return next(new Error('AUTH_REQUIRED'));
      }
      const decoded = jwt.verify(token, config.jwtSecret);
      if (decoded.role !== 'ADMIN') {
        return next(new Error('ADMIN_ROLE_REQUIRED'));
      }
      const session = await Session.findOne({ sessionId: decoded.sessionId, status: 'ACTIVE' });
      if (!session || new Date(session.expiresAt) <= new Date()) {
        return next(new Error('SESSION_INACTIVE'));
      }
      socket.user = decoded;
      next();
    } catch (err) {
      next(new Error('INVALID_TOKEN'));
    }
  });

  io.on('connection', (socket) => {
    socket.join('admins');
    socket.emit('connected', { username: socket.user.username, role: socket.user.role });
  });

  auditService.setSocketIO(io);
  return io;
}

async function startServer() {
  await connectDB();
  const app = createApp();
  const server = http.createServer(app);
  attachSocketIO(server);

  server.listen(config.port, '127.0.0.1', () => {
    console.log(`[ztna-gateway] Listening on http://127.0.0.1:${config.port}`);
  });
  return { app, server };
}

if (require.main === module) {
  startServer().catch((err) => {
    console.error('[ztna-gateway] Failed to start:', err);
    process.exit(1);
  });
}

module.exports = { createApp, attachSocketIO, startServer };
