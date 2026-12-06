const http = require('http');
const crypto = require('crypto');
const request = require('supertest');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

process.env.MONGO_URI = 'mongodb://127.0.0.1:27017/ztna_ai_test_db';
process.env.JWT_SECRET = 'test-jwt-secret';
process.env.AI_SERVICE_TOKEN = 'dev-ai-internal-token';
process.env.GATEWAY_INTERNAL_TOKEN = 'dev-gateway-resource-token';
process.env.REPLAY_SERVICE_TOKEN = 'dev-replay-internal-token';
process.env.TELEMETRY_FRESHNESS_SECONDS = '60';

const config = require('../src/config/env');
const { connectDB, disconnectDB } = require('../src/config/db');
const User = require('../src/models/User');
const Session = require('../src/models/Session');
const AuditLog = require('../src/models/AuditLog');
const SecurityAlert = require('../src/models/SecurityAlert');
const ReplayAssignment = require('../src/models/ReplayAssignment');
const TelemetryEvent = require('../src/models/TelemetryEvent');
const MfaChallenge = require('../src/models/MfaChallenge');
const { generateBase32Secret, generateCurrentTotp } = require('../src/services/totpService');
const aiClient = require('../src/services/aiClient');
const { createApp } = require('../src/server');
const { app: resourceApp } = require('../../protected-resources/server');
const authRoutes = require('../src/routes/authRoutes');

let gatewayApp;
let resourceServer;
let resourcePort;

let empToken;
let empSessionId;
let empSecret;
let adminToken;
let adminSessionId;

beforeAll(async () => {
  await connectDB(process.env.MONGO_URI);
  await Promise.all([
    User.deleteMany({}),
    Session.deleteMany({}),
    AuditLog.deleteMany({}),
    SecurityAlert.deleteMany({}),
    ReplayAssignment.deleteMany({}),
    TelemetryEvent.deleteMany({}),
    MfaChallenge.deleteMany({}),
  ]);

  resourceServer = http.createServer(resourceApp);
  await new Promise((resolve) => {
    resourceServer.listen(0, '127.0.0.1', () => {
      resourcePort = resourceServer.address().port;
      config.protectedResourceUrl = `http://127.0.0.1:${resourcePort}`;
      resolve();
    });
  });

  gatewayApp = createApp();

  empSecret = generateBase32Secret(20);
  await User.create({
    username: 'test_emp',
    email: 'emp@test.local',
    passwordHash: await bcrypt.hash('Pass@1234', 10),
    role: 'EMPLOYEE',
    knownDevices: ['dev-1'],
    totpSecret: empSecret,
    mfaEnabled: true,
  });

  await User.create({
    username: 'test_admin',
    email: 'admin@test.local',
    passwordHash: await bcrypt.hash('Admin@1234', 10),
    role: 'ADMIN',
    knownDevices: ['admin-dev-1'],
    totpSecret: generateBase32Secret(20),
    mfaEnabled: true,
  });
});

afterAll(async () => {
  jest.restoreAllMocks();
  await Promise.all([
    User.deleteMany({}),
    Session.deleteMany({}),
    AuditLog.deleteMany({}),
    SecurityAlert.deleteMany({}),
    ReplayAssignment.deleteMany({}),
    TelemetryEvent.deleteMany({}),
    MfaChallenge.deleteMany({}),
  ]);
  await disconnectDB();
  if (resourceServer) {
    await new Promise((resolve) => resourceServer.close(resolve));
  }
});

describe('Protected Resource Bypass Prevention', () => {
  test('Direct access to protected-resources without gateway token is blocked (403)', async () => {
    const res = await request(`http://127.0.0.1:${resourcePort}`).get('/api/resources/employee-handbook');
    expect(res.status).toBe(403);
    expect(res.body.error).toBe('DIRECT_ACCESS_FORBIDDEN');
  });
});

describe('Authentication, JWT, RBAC & Rate Limiting', () => {
  test('Invalid login returns 401 and valid login returns JWT + session', async () => {
    const bad = await request(gatewayApp)
      .post('/api/auth/login')
      .send({ username: 'test_emp', password: 'wrong' });
    expect(bad.status).toBe(401);

    const ok = await request(gatewayApp)
      .post('/api/auth/login')
      .send({ username: 'test_emp', password: 'Pass@1234', deviceId: 'dev-1' });
    expect(ok.status).toBe(200);
    expect(ok.body.token).toBeTruthy();
    empToken = ok.body.token;
    empSessionId = ok.body.session.sessionId;

    const adm = await request(gatewayApp)
      .post('/api/auth/login')
      .send({ username: 'test_admin', password: 'Admin@1234', deviceId: 'admin-dev-1' });
    expect(adm.status).toBe(200);
    adminToken = adm.body.token;
    adminSessionId = adm.body.session.sessionId;
  });

  test('Expired JWT is rejected (401)', async () => {
    const expired = jwt.sign(
      { sub: 'x', username: 'test_emp', role: 'EMPLOYEE', sessionId: empSessionId },
      process.env.JWT_SECRET,
      { expiresIn: -10 }
    );
    const res = await request(gatewayApp)
      .get('/api/auth/me')
      .set('Authorization', `Bearer ${expired}`);
    expect(res.status).toBe(401);
  });

  test('Ordinary employee cannot access admin endpoints (403)', async () => {
    const res = await request(gatewayApp)
      .get('/api/admin/overview')
      .set('Authorization', `Bearer ${empToken}`);
    expect(res.status).toBe(403);
  });

  test('Employee cannot access ADMIN-only protected resource (403)', async () => {
    const res = await request(gatewayApp)
      .get('/api/resources/internal-audit-ledger')
      .set('Authorization', `Bearer ${empToken}`);
    expect(res.status).toBe(403);
    expect(res.body.error).toBe('INSUFFICIENT_RESOURCE_PERMISSION');
  });

  test('Login rate limiter returns 429 after repeated attempts', async () => {
    authRoutes._resetRateLimiter();
    for (let i = 0; i < 12; i += 1) {
      await request(gatewayApp)
        .post('/api/auth/login')
        .send({ username: 'rate_user', password: 'bad' });
    }
    const blocked = await request(gatewayApp)
      .post('/api/auth/login')
      .send({ username: 'rate_user', password: 'bad' });
    expect(blocked.status).toBe(429);
    authRoutes._resetRateLimiter();
  });
});

describe('Telemetry Replay Validation & Fail-Closed Behaviour', () => {
  test('Missing telemetry denies protected access (403 TELEMETRY_MISSING)', async () => {
    const res = await request(gatewayApp)
      .get('/api/resources/employee-handbook')
      .set('Authorization', `Bearer ${empToken}`);
    expect(res.status).toBe(403);
    expect(res.body.error).toBe('TELEMETRY_MISSING');
  });

  test('Unauthorized replay event without service token returns 401', async () => {
    const res = await request(gatewayApp).post('/internal/telemetry/replay').send({});
    expect(res.status).toBe(401);
  });

  test('Replay event containing dataset label is rejected (400)', async () => {
    const res = await request(gatewayApp)
      .post('/internal/telemetry/replay')
      .set('X-Service-Token', process.env.REPLAY_SERVICE_TOKEN)
      .send({ label: 'BENIGN' });
    expect(res.status).toBe(400);
    expect(res.body.error).toBe('LABELS_FORBIDDEN_AT_RUNTIME');
  });

  test('Authorized replay, duplicate-event, out-of-order, and stale rejection', async () => {
    await ReplayAssignment.create({
      assignmentId: 'asgn-test-1',
      sessionId: empSessionId,
      username: 'test_emp',
      assignedBy: 'test_admin',
      scenario: 'NORMAL',
      status: 'ACTIVE',
    });

    const spy = jest.spyOn(aiClient, 'assessRisk').mockResolvedValue({
      raw_anomaly_score: 0.42,
      normalized_anomaly_indicator: 0.12,
      contextual_risk: 0.0,
      overall_risk_score: 0.12,
      risk_level: 'LOW',
      recommended_decision: 'ALLOW',
      decision_reasons: ['Normal flow'],
      explanation: { explanation_type: 'sensitivity_based_not_causal' },
    });

    const validEvt = {
      event_id: 'evt-test-1',
      record_id: 'rec-1',
      assignment_id: 'asgn-test-1',
      session_id: empSessionId,
      sequence_number: 2,
      replay_timestamp: new Date().toISOString(),
      telemetry_source: 'CICIDS2017_REPLAY',
      features: {
        flow_duration: 120,
        total_fwd_packets: 2,
        flow_bytes_s: 5000,
        packet_length_mean: 40,
      },
    };

    const ok = await request(gatewayApp)
      .post('/internal/telemetry/replay')
      .set('X-Service-Token', process.env.REPLAY_SERVICE_TOKEN)
      .send(validEvt);
    expect(ok.status).toBe(202);

    // Duplicate event rejected
    const dup = await request(gatewayApp)
      .post('/internal/telemetry/replay')
      .set('X-Service-Token', process.env.REPLAY_SERVICE_TOKEN)
      .send(validEvt);
    expect(dup.status).toBe(409);
    expect(dup.body.error).toBe('DUPLICATE_EVENT');

    // Out-of-order sequence rejected
    const ooo = await request(gatewayApp)
      .post('/internal/telemetry/replay')
      .set('X-Service-Token', process.env.REPLAY_SERVICE_TOKEN)
      .send({ ...validEvt, event_id: 'evt-test-2', sequence_number: 1 });
    expect(ooo.status).toBe(409);
    expect(ooo.body.error).toBe('OUT_OF_ORDER_EVENT');

    // Stale event rejected
    const stale = await request(gatewayApp)
      .post('/internal/telemetry/replay')
      .set('X-Service-Token', process.env.REPLAY_SERVICE_TOKEN)
      .send({
        ...validEvt,
        event_id: 'evt-test-3',
        sequence_number: 3,
        replay_timestamp: new Date(Date.now() - 300_000).toISOString(),
      });
    expect(stale.status).toBe(400);
    expect(stale.body.error).toBe('STALE_TELEMETRY_EVENT');

    spy.mockRestore();
  });
});

describe('Policy Enforcement (ALLOW, CHALLENGE + MFA, DENY + Revocation, 503 Fail-Closed)', () => {
  test('AI service failure returns 503 fail-closed', async () => {
    const spy = jest.spyOn(aiClient, 'assessRisk').mockRejectedValue(new Error('ECONNREFUSED'));
    const res = await request(gatewayApp)
      .get('/api/resources/employee-handbook')
      .set('Authorization', `Bearer ${empToken}`);
    expect(res.status).toBe(503);
    expect(res.body.error).toBe('AI_SERVICE_UNAVAILABLE');
    spy.mockRestore();
  });

  test('Low-risk ALLOW returns HTTP 200 and actual resource content', async () => {
    const spy = jest.spyOn(aiClient, 'assessRisk').mockResolvedValue({
      raw_anomaly_score: 0.41,
      normalized_anomaly_indicator: 0.1,
      contextual_risk: 0.0,
      overall_risk_score: 0.1,
      risk_level: 'LOW',
      recommended_decision: 'ALLOW',
      decision_reasons: ['Low risk'],
      explanation: {},
    });

    const res = await request(gatewayApp)
      .get('/api/resources/employee-handbook')
      .set('Authorization', `Bearer ${empToken}`);
    expect(res.status).toBe(200);
    expect(res.body.policyAction).toBe('ALLOW');
    expect(res.body.resource.id).toBe('employee-handbook');
    spy.mockRestore();
  });

  test('Medium-risk CHALLENGE returns HTTP 428 and genuine TOTP verifies + prevents replay', async () => {
    const spy = jest.spyOn(aiClient, 'assessRisk').mockResolvedValue({
      raw_anomaly_score: 0.55,
      normalized_anomaly_indicator: 0.52,
      contextual_risk: 0.0,
      overall_risk_score: 0.52,
      risk_level: 'MEDIUM',
      recommended_decision: 'CHALLENGE',
      decision_reasons: ['Moderate anomaly'],
      explanation: {},
    });

    const chalRes = await request(gatewayApp)
      .get('/api/resources/employee-handbook')
      .set('Authorization', `Bearer ${empToken}`);
    expect(chalRes.status).toBe(428);
    const { challengeId } = chalRes.body;
    expect(challengeId).toBeTruthy();

    // Wrong TOTP code rejected
    const badMfa = await request(gatewayApp)
      .post('/api/auth/mfa/verify')
      .set('Authorization', `Bearer ${empToken}`)
      .send({ challengeId, code: '000000' });
    expect(badMfa.status).toBe(401);

    // Valid TOTP code accepted + triggers fresh risk assessment
    const validCode = generateCurrentTotp(empSecret);
    const okMfa = await request(gatewayApp)
      .post('/api/auth/mfa/verify')
      .set('Authorization', `Bearer ${empToken}`)
      .send({ challengeId, code: validCode });
    expect(okMfa.status).toBe(200);
    expect(okMfa.body.verified).toBe(true);

    // Replaying consumed challenge is rejected
    const replayMfa = await request(gatewayApp)
      .post('/api/auth/mfa/verify')
      .set('Authorization', `Bearer ${empToken}`)
      .send({ challengeId, code: validCode });
    expect(replayMfa.status).toBe(409);

    spy.mockRestore();
  });

  test('High-risk DENY returns 403, revokes session, and blocks subsequent requests', async () => {
    const spy = jest.spyOn(aiClient, 'assessRisk').mockResolvedValue({
      raw_anomaly_score: 0.88,
      normalized_anomaly_indicator: 0.92,
      contextual_risk: 0.2,
      overall_risk_score: 0.936,
      risk_level: 'HIGH',
      recommended_decision: 'DENY',
      decision_reasons: ['High anomaly indicator'],
      explanation: {},
    });

    const denyRes = await request(gatewayApp)
      .get('/api/resources/employee-handbook')
      .set('Authorization', `Bearer ${empToken}`);
    expect(denyRes.status).toBe(403);
    expect(denyRes.body.sessionRevoked).toBe(true);

    // Subsequent request with same JWT must fail with 401 SESSION_REVOKED
    const afterRes = await request(gatewayApp)
      .get('/api/resources/employee-handbook')
      .set('Authorization', `Bearer ${empToken}`);
    expect(afterRes.status).toBe(401);
    expect(afterRes.body.error).toBe('SESSION_REVOKED');

    // Admin overview reflects persisted audit counters
    const ov = await request(gatewayApp)
      .get('/api/admin/overview')
      .set('Authorization', `Bearer ${adminToken}`);
    expect(ov.status).toBe(200);
    expect(ov.body.counters.totalInspected).toBeGreaterThanOrEqual(4);
    expect(ov.body.counters.deniedCount).toBeGreaterThanOrEqual(2);

    spy.mockRestore();
  });
});
