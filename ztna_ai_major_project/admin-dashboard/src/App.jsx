import React, { useEffect, useRef, useState } from 'react';
import { io } from 'socket.io-client';
import { api, GATEWAY_URL, setAdminToken } from './api';

export default function App() {
  const [token, setToken] = useState(() => localStorage.getItem('ztna_admin_token') || '');
  const [adminUser, setAdminUser] = useState(null);
  const [socketConnected, setSocketConnected] = useState(false);

  const [username, setUsername] = useState('socadmin');
  const [password, setPassword] = useState('');
  const [loginError, setLoginError] = useState('');

  const [activeTab, setActiveTab] = useState('live');
  const [counters, setCounters] = useState({
    totalInspected: 0,
    allowedCount: 0,
    challengedCount: 0,
    deniedCount: 0,
  });
  const [auditLogs, setAuditLogs] = useState([]);
  const [liveLogs, setLiveLogs] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [sessions, setSessions] = useState([]);
  const [assignments, setAssignments] = useState([]);
  const [scenarios, setScenarios] = useState([]);
  const [evalResults, setEvalResults] = useState(null);

  // Replay form
  const [selectedSessionId, setSelectedSessionId] = useState('');
  const [selectedScenario, setSelectedScenario] = useState('NORMAL');
  const [intervalMs, setIntervalMs] = useState(2000);
  const [replayMsg, setReplayMsg] = useState('');

  // Selected audit row for explanation drawer
  const [selectedAudit, setSelectedAudit] = useState(null);

  const socketRef = useRef(null);

  useEffect(() => {
    if (!token) return;
    setAdminToken(token);
    loadAllData();

    const sock = io(GATEWAY_URL, {
      auth: { token },
      transports: ['websocket', 'polling'],
    });
    socketRef.current = sock;

    sock.on('connect', () => {
      setSocketConnected(true);
      loadOverview();
    });

    sock.on('disconnect', () => {
      setSocketConnected(false);
    });

    sock.on('access_decision', ({ audit, counters: nextCounters }) => {
      if (nextCounters) setCounters(nextCounters);
      if (audit) {
        setAuditLogs((prev) => {
          if (prev.some((item) => item.eventId === audit.eventId)) return prev;
          return [audit, ...prev].slice(0, 200);
        });
        setLiveLogs((prev) => {
          if (prev.some((item) => item.eventId === audit.eventId)) return prev;
          return [audit, ...prev].slice(0, 50);
        });
      }
    });

    sock.on('security_alert', (alert) => {
      if (alert) {
        setAlerts((prev) => {
          if (prev.some((a) => a.alertId === alert.alertId)) return prev;
          return [alert, ...prev].slice(0, 100);
        });
      }
    });

    sock.on('session_updated', (sess) => {
      if (!sess) return;
      setSessions((prev) => {
        const idx = prev.findIndex((s) => s.sessionId === sess.sessionId);
        if (idx === -1) return [sess, ...prev];
        const copy = [...prev];
        copy[idx] = sess;
        return copy;
      });
    });

    sock.on('replay_status', (asgn) => {
      if (!asgn) return;
      setAssignments((prev) => {
        const idx = prev.findIndex((a) => a.assignmentId === asgn.assignmentId);
        if (idx === -1) return [asgn, ...prev];
        const copy = [...prev];
        copy[idx] = { ...copy[idx], ...asgn };
        return copy;
      });
    });

    return () => {
      sock.disconnect();
      socketRef.current = null;
    };
  }, [token]);

  async function loadAllData() {
    await Promise.all([loadOverview(), loadScenarios(), loadEvalResults()]);
  }

  async function loadOverview() {
    try {
      const [meRes, ovRes] = await Promise.all([
        api.get('/api/auth/me'),
        api.get('/api/admin/overview'),
      ]);
      if (meRes.data.user.role !== 'ADMIN') {
        handleLogout();
        setLoginError('Administrator role required.');
        return;
      }
      setAdminUser(meRes.data.user);
      setCounters(ovRes.data.counters || {});
      setAuditLogs(ovRes.data.auditLogs || []);
      setLiveLogs(ovRes.data.auditLogs || []);
      setAlerts(ovRes.data.alerts || []);
      setSessions(ovRes.data.sessions || []);
      setAssignments(ovRes.data.assignments || []);
    } catch (err) {
      if (err?.response?.status === 401 || err?.response?.status === 403) {
        handleLogout();
      }
    }
  }

  async function loadScenarios() {
    try {
      const res = await api.get('/api/admin/replay/scenarios');
      setScenarios(res.data.scenarios || []);
    } catch (_err) {
      setScenarios([]);
    }
  }

  async function loadEvalResults() {
    try {
      const res = await api.get('/api/admin/evaluation-results');
      setEvalResults(res.data);
    } catch (_err) {
      setEvalResults(null);
    }
  }

  async function handleLogin(e) {
    e.preventDefault();
    setLoginError('');
    try {
      const res = await api.post('/api/auth/login', {
        username,
        password,
        deviceId: 'soc-console-01',
      });
      if (res.data.user.role !== 'ADMIN') {
        setLoginError('Access denied: ADMIN role required for SOC Dashboard.');
        return;
      }
      localStorage.setItem('ztna_admin_token', res.data.token);
      setAdminToken(res.data.token);
      setToken(res.data.token);
      setPassword('');
    } catch (err) {
      setLoginError(err?.response?.data?.message || err.message);
    }
  }

  async function handleLogout() {
    try {
      await api.post('/api/auth/logout');
    } catch (_err) {
      // ignore
    }
    localStorage.removeItem('ztna_admin_token');
    setToken('');
    setAdminToken(null);
    setAdminUser(null);
  }

  async function handleStartReplay(e) {
    e.preventDefault();
    setReplayMsg('');
    if (!selectedSessionId) {
      setReplayMsg('Select an active employee session first.');
      return;
    }
    try {
      const res = await api.post('/api/admin/replay/start', {
        sessionId: selectedSessionId,
        scenario: selectedScenario,
        intervalMs: Number(intervalMs),
      });
      setReplayMsg(`Started assignment ${res.data.assignment.assignmentId} (${selectedScenario}).`);
      await loadOverview();
    } catch (err) {
      setReplayMsg(err?.response?.data?.message || err.message);
    }
  }

  async function handleStopReplay(assignmentId) {
    try {
      await api.post('/api/admin/replay/stop', { assignmentId });
      await loadOverview();
    } catch (_err) {
      // ignore
    }
  }

  async function handleRevokeSession(sessionId) {
    try {
      await api.post(`/api/admin/sessions/${sessionId}/revoke`, {
        reason: 'REVOKED_BY_SOC_ADMIN',
      });
      await loadOverview();
    } catch (_err) {
      // ignore
    }
  }

  async function handleAckAlert(alertId) {
    try {
      await api.post(`/api/admin/alerts/${alertId}/ack`);
      setAlerts((prev) => prev.map((a) => (a.alertId === alertId ? { ...a, acknowledged: true } : a)));
    } catch (_err) {
      // ignore
    }
  }

  if (!token || !adminUser) {
    return (
      <div className="soc-shell" style={{ maxWidth: 440, marginTop: 70 }}>
        <div className="panel">
          <div className="soc-title" style={{ marginBottom: 6 }}>ZTNA AI — SOC LOGIN</div>
          <p className="soc-subtitle" style={{ marginTop: 0 }}>
            Administrator authentication required to access the Security Operations Center.
          </p>
          {loginError && (
            <div style={{ color: 'var(--red)', marginBottom: 12, fontSize: '0.88rem' }}>
              {loginError}
            </div>
          )}
          <form onSubmit={handleLogin} style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <label style={{ fontSize: '0.82rem', color: 'var(--muted)' }}>Admin Username</label>
            <input className="input" value={username} onChange={(e) => setUsername(e.target.value)} required />
            <label style={{ fontSize: '0.82rem', color: 'var(--muted)' }}>Password</label>
            <input className="input" type="password" value={password} onChange={(e) => setPassword(e.target.value)} required />
            <button className="btn" style={{ marginTop: 6 }}>Authenticate to SOC</button>
          </form>
        </div>
      </div>
    );
  }

  const activeEmployeeSessions = sessions.filter((s) => s.status === 'ACTIVE');

  return (
    <div className="soc-shell">
      <div className="soc-topbar">
        <div>
          <div className="soc-title">ZERO TRUST AI — SECURITY OPERATIONS CENTER</div>
          <div className="soc-subtitle">
            Operator: <strong>{adminUser.username}</strong> • Socket.IO:{' '}
            <span style={{ color: socketConnected ? 'var(--green)' : 'var(--amber)' }}>
              {socketConnected ? 'LIVE CONNECTED' : 'RECONNECTING'}
            </span>
          </div>
        </div>
        <div style={{ display: 'flex', gap: 10 }}>
          <button className="btn btn-secondary" onClick={loadAllData}>Refresh</button>
          <button className="btn btn-danger" onClick={handleLogout}>Logout</button>
        </div>
      </div>

      {/* Four Primary Summary Cards */}
      <div className="summary-grid">
        <div className="summary-card">
          <div className="summary-label">TOTAL INSPECTED</div>
          <div className="summary-value">{counters.totalInspected ?? 0}</div>
        </div>
        <div className="summary-card allow">
          <div className="summary-label">ALLOWED (HTTP 200)</div>
          <div className="summary-value" style={{ color: 'var(--green)' }}>
            {counters.allowedCount ?? 0}
          </div>
        </div>
        <div className="summary-card challenge">
          <div className="summary-label">CHALLENGED MFA (HTTP 428)</div>
          <div className="summary-value" style={{ color: 'var(--amber)' }}>
            {counters.challengedCount ?? 0}
          </div>
        </div>
        <div className="summary-card deny">
          <div className="summary-label">BLOCKED OUTLIERS (HTTP 403)</div>
          <div className="summary-value" style={{ color: 'var(--red)' }}>
            {counters.deniedCount ?? 0}
          </div>
        </div>
      </div>

      {/* Navigation Tabs */}
      <div className="tabs">
        {[
          ['live', 'Live Connection Stream & Alerts'],
          ['sessions', `Active Sessions (${activeEmployeeSessions.length})`],
          ['replay', 'Controlled Replay Control'],
          ['audit', 'Audit History & Explainability'],
          ['eval', 'Research Evaluation Results'],
        ].map(([id, label]) => (
          <button
            key={id}
            className={`tab-btn ${activeTab === id ? 'active' : ''}`}
            onClick={() => setActiveTab(id)}
          >
            {label}
          </button>
        ))}
      </div>

      {activeTab === 'live' && (
        <div className="split-2">
          <div className="panel">
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
              <h3 className="panel-heading" style={{ margin: 0 }}>Live Connection Stream</h3>
              <button
                className="btn btn-secondary"
                style={{ padding: '4px 12px', fontSize: '0.8rem' }}
                disabled={liveLogs.length === 0}
                onClick={() => {
                  if (window.confirm('Clear displayed live connection logs? Permanent audit history in the database will not be affected.')) {
                    setLiveLogs([]);
                  }
                }}
              >
                Clear Logs
              </button>
            </div>
            <div style={{ overflowX: 'auto' }}>
              <table>
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Identity</th>
                    <th>Endpoint</th>
                    <th>Reqs in 10s Window</th>
                    <th>Byte Rate</th>
                    <th>AI Risk Score</th>
                    <th>Policy Action</th>
                  </tr>
                </thead>
                <tbody>
                  {liveLogs.slice(0, 25).map((log) => (
                    <tr key={log.eventId}>
                      <td>{new Date(log.timestamp).toLocaleTimeString()}</td>
                      <td>{log.username}</td>
                      <td><code>{log.endpoint}</code></td>
                      <td>{log.requestsIn10sWindow ?? 0}</td>
                      <td>{log.appByteRate ?? 0} B/s</td>
                      <td>
                        {log.overallRiskScore !== null && log.overallRiskScore !== undefined
                          ? log.overallRiskScore.toFixed(3)
                          : 'N/A'}
                      </td>
                      <td>
                        <span className={`badge badge-${log.enforcedPolicyAction}`}>
                          {log.enforcedPolicyAction}
                        </span>
                      </td>
                    </tr>
                  ))}
                  {auditLogs.length === 0 && (
                    <tr><td colSpan={7} style={{ color: 'var(--muted)' }}>No inspected access decisions yet.</td></tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>

          <div className="panel">
            <h3 className="panel-heading">Security Alerts</h3>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10, maxHeight: 480, overflowY: 'auto' }}>
              {alerts.map((al) => (
                <div
                  key={al.alertId}
                  style={{
                    background: 'var(--panel-alt)',
                    border: '1px solid var(--border)',
                    borderRadius: 8,
                    padding: 12,
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
                    <span className={`badge badge-${al.severity}`}>{al.severity} • {al.type}</span>
                    <span style={{ fontSize: '0.75rem', color: 'var(--muted)' }}>
                      {new Date(al.timestamp).toLocaleTimeString()}
                    </span>
                  </div>
                  <div style={{ fontSize: '0.84rem', marginBottom: 6 }}>{al.message}</div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span style={{ fontSize: '0.75rem', color: 'var(--muted)' }}>User: {al.username}</span>
                    {!al.acknowledged ? (
                      <button className="btn btn-secondary" style={{ padding: '4px 10px', fontSize: '0.75rem' }} onClick={() => handleAckAlert(al.alertId)}>
                        Acknowledge
                      </button>
                    ) : (
                      <span style={{ fontSize: '0.75rem', color: 'var(--green)' }}>Acknowledged</span>
                    )}
                  </div>
                </div>
              ))}
              {alerts.length === 0 && <div style={{ color: 'var(--muted)' }}>No security alerts recorded.</div>}
            </div>
          </div>
        </div>
      )}

      {activeTab === 'sessions' && (
        <div className="panel">
          <h3 className="panel-heading">Server-Side Sessions</h3>
          <table>
            <thead>
              <tr>
                <th>Session ID</th>
                <th>User</th>
                <th>Role</th>
                <th>Status</th>
                <th>Latest Risk</th>
                <th>Latest Policy</th>
                <th>Device / IP</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {sessions.map((s) => (
                <tr key={s.sessionId}>
                  <td><code>{s.sessionId}</code></td>
                  <td>{s.username}</td>
                  <td>{s.role}</td>
                  <td><span className={`badge badge-${s.status}`}>{s.status}</span></td>
                  <td>{s.latestRiskScore !== null && s.latestRiskScore !== undefined ? s.latestRiskScore.toFixed(3) : 'N/A'}</td>
                  <td>{s.latestPolicyAction || '-'}</td>
                  <td style={{ fontSize: '0.78rem', color: 'var(--muted)' }}>{s.deviceId} ({s.lastObservedIp})</td>
                  <td>
                    {s.status === 'ACTIVE' && (
                      <button className="btn btn-danger" style={{ padding: '4px 10px', fontSize: '0.75rem' }} onClick={() => handleRevokeSession(s.sessionId)}>
                        Revoke
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {activeTab === 'replay' && (
        <div className="panel">
          <h3 className="panel-heading">Controlled CICIDS2017 Telemetry Replay Control</h3>
          <p style={{ color: 'var(--muted)', fontSize: '0.85rem', marginTop: 0 }}>
            Assign held-out CICIDS2017 feature records to an active authenticated session. Dataset labels are never transmitted to the runtime risk engine.
          </p>
          <form onSubmit={handleStartReplay} style={{ display: 'flex', flexWrap: 'wrap', gap: 12, alignItems: 'end', marginBottom: 18 }}>
            <div>
              <div style={{ fontSize: '0.78rem', color: 'var(--muted)', marginBottom: 4 }}>Target Active Session</div>
              <select value={selectedSessionId} onChange={(e) => setSelectedSessionId(e.target.value)}>
                <option value="">-- Select Active Session --</option>
                {activeEmployeeSessions.map((s) => (
                  <option key={s.sessionId} value={s.sessionId}>
                    {s.username} ({s.role}) — {s.sessionId.slice(0, 18)}...
                  </option>
                ))}
              </select>
            </div>
            <div>
              <div style={{ fontSize: '0.78rem', color: 'var(--muted)', marginBottom: 4 }}>Replay Scenario</div>
              <select value={selectedScenario} onChange={(e) => setSelectedScenario(e.target.value)}>
                {scenarios.length > 0 ? (
                  scenarios.map((sc) => (
                    <option key={sc.name} value={sc.name}>{sc.name}</option>
                  ))
                ) : (
                  <>
                    <option value="NORMAL">NORMAL</option>
                    <option value="MODERATE_ANOMALY">MODERATE_ANOMALY</option>
                    <option value="HIGH_ANOMALY">HIGH_ANOMALY</option>
                    <option value="NORMAL_TO_SUSPICIOUS">NORMAL_TO_SUSPICIOUS</option>
                  </>
                )}
              </select>
            </div>
            <div>
              <div style={{ fontSize: '0.78rem', color: 'var(--muted)', marginBottom: 4 }}>Interval (ms)</div>
              <input className="input" type="number" min={250} max={30000} value={intervalMs} onChange={(e) => setIntervalMs(e.target.value)} style={{ width: 110 }} />
            </div>
            <button className="btn">Start Controlled Replay</button>
          </form>
          {replayMsg && <div style={{ color: 'var(--cyan)', marginBottom: 14, fontSize: '0.88rem' }}>{replayMsg}</div>}

          <h4 style={{ color: 'var(--cyan)', marginBottom: 8 }}>Replay Assignments</h4>
          <table>
            <thead>
              <tr>
                <th>Assignment ID</th>
                <th>User</th>
                <th>Session ID</th>
                <th>Scenario</th>
                <th>Status</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {assignments.map((a) => (
                <tr key={a.assignmentId}>
                  <td><code>{a.assignmentId}</code></td>
                  <td>{a.username}</td>
                  <td><code>{a.sessionId}</code></td>
                  <td>{a.scenario}</td>
                  <td><span className={`badge badge-${a.status}`}>{a.status}</span></td>
                  <td>
                    {a.status === 'ACTIVE' && (
                      <button className="btn btn-danger" style={{ padding: '4px 10px', fontSize: '0.75rem' }} onClick={() => handleStopReplay(a.assignmentId)}>
                        Stop
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {activeTab === 'audit' && (
        <div className="panel">
          <h3 className="panel-heading">Persisted Audit History &amp; Decision Explainability</h3>
          <table>
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>User</th>
                <th>Endpoint</th>
                <th>Telemetry</th>
                <th>Anomaly (A)</th>
                <th>Context (C)</th>
                <th>Overall (R)</th>
                <th>Action</th>
                <th>Details</th>
              </tr>
            </thead>
            <tbody>
              {auditLogs.map((log) => (
                <tr key={log.eventId}>
                  <td>{new Date(log.timestamp).toLocaleString()}</td>
                  <td>{log.username}</td>
                  <td><code>{log.endpoint}</code></td>
                  <td style={{ fontSize: '0.75rem' }}>{log.replayRecordId || log.telemetrySource}</td>
                  <td>{log.normalizedAnomalyIndicator !== null && log.normalizedAnomalyIndicator !== undefined ? log.normalizedAnomalyIndicator.toFixed(3) : '-'}</td>
                  <td>{log.contextualRisk !== null && log.contextualRisk !== undefined ? log.contextualRisk.toFixed(3) : '-'}</td>
                  <td>{log.overallRiskScore !== null && log.overallRiskScore !== undefined ? log.overallRiskScore.toFixed(3) : '-'}</td>
                  <td><span className={`badge badge-${log.enforcedPolicyAction}`}>{log.enforcedPolicyAction}</span></td>
                  <td>
                    <button className="btn btn-secondary" style={{ padding: '4px 10px', fontSize: '0.75rem' }} onClick={() => setSelectedAudit(log)}>
                      Inspect
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>

          {selectedAudit && (
            <div
              onClick={() => setSelectedAudit(null)}
              style={{
                position: 'fixed',
                inset: 0,
                background: 'rgba(2, 6, 23, 0.78)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                padding: 20,
                zIndex: 1000,
              }}
            >
              <div
                className="panel"
                onClick={(e) => e.stopPropagation()}
                style={{
                  width: '100%',
                  maxWidth: 720,
                  maxHeight: '85vh',
                  overflowY: 'auto',
                  background: 'var(--panel)',
                  border: '1px solid var(--border)',
                  boxShadow: '0 20px 50px rgba(0, 0, 0, 0.5)',
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 16 }}>
                  <h4 style={{ margin: 0, color: 'var(--cyan)' }}>
                    Audit Record Details {selectedAudit.requestId ? `(${selectedAudit.requestId})` : ''}
                  </h4>
                  <button className="btn btn-secondary" onClick={() => setSelectedAudit(null)}>Close</button>
                </div>

                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 12, marginBottom: 16 }}>
                  <div>
                    <div style={{ fontSize: '0.75rem', color: 'var(--muted)' }}>TIMESTAMP</div>
                    <div>{new Date(selectedAudit.timestamp).toLocaleString()}</div>
                  </div>
                  <div>
                    <div style={{ fontSize: '0.75rem', color: 'var(--muted)' }}>USER</div>
                    <div>{selectedAudit.username}</div>
                  </div>
                  <div>
                    <div style={{ fontSize: '0.75rem', color: 'var(--muted)' }}>ENDPOINT</div>
                    <div><code>{selectedAudit.endpoint}</code></div>
                  </div>
                  <div>
                    <div style={{ fontSize: '0.75rem', color: 'var(--muted)' }}>TELEMETRY</div>
                    <div>{selectedAudit.replayRecordId || selectedAudit.telemetrySource || 'N/A'}</div>
                  </div>
                  <div>
                    <div style={{ fontSize: '0.75rem', color: 'var(--muted)' }}>ANOMALY (A)</div>
                    <div>
                      {selectedAudit.normalizedAnomalyIndicator !== null && selectedAudit.normalizedAnomalyIndicator !== undefined
                        ? selectedAudit.normalizedAnomalyIndicator.toFixed(3)
                        : '-'}
                    </div>
                  </div>
                  <div>
                    <div style={{ fontSize: '0.75rem', color: 'var(--muted)' }}>CONTEXTUAL RISK (C)</div>
                    <div>
                      {selectedAudit.contextualRisk !== null && selectedAudit.contextualRisk !== undefined
                        ? selectedAudit.contextualRisk.toFixed(3)
                        : '-'}
                    </div>
                  </div>
                  <div>
                    <div style={{ fontSize: '0.75rem', color: 'var(--muted)' }}>OVERALL RISK (R)</div>
                    <div>
                      {selectedAudit.overallRiskScore !== null && selectedAudit.overallRiskScore !== undefined
                        ? selectedAudit.overallRiskScore.toFixed(3)
                        : '-'}
                    </div>
                  </div>
                  <div>
                    <div style={{ fontSize: '0.75rem', color: 'var(--muted)' }}>POLICY DECISION</div>
                    <div>
                      <span className={`badge badge-${selectedAudit.enforcedPolicyAction}`}>
                        {selectedAudit.enforcedPolicyAction}
                      </span>
                    </div>
                  </div>
                </div>

                <div style={{ fontSize: '0.75rem', color: 'var(--muted)', marginBottom: 6 }}>DECISION REASONS &amp; EXPLANATION</div>
                <pre style={{ background: '#050a14', padding: 12, borderRadius: 6, overflowX: 'auto', fontSize: '0.8rem', margin: 0 }}>
                  {JSON.stringify({
                    reasons: selectedAudit.decisionReasons,
                    explanation: selectedAudit.explanation,
                  }, null, 2)}
                </pre>
              </div>
            </div>
          )}
        </div>
      )}

      {activeTab === 'eval' && (
        <div className="panel">
          <h3 className="panel-heading">Research &amp; Performance Evaluation Results</h3>
          {!evalResults ? (
            <div style={{ color: 'var(--muted)' }}>Evaluation results not loaded yet.</div>
          ) : (
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(340px, 1fr))', gap: 16 }}>
              <div className="panel" style={{ background: 'var(--panel-alt)' }}>
                <h4 style={{ color: 'var(--cyan)', marginTop: 0 }}>Isolation Forest (Untouched CICIDS2017 Test Set)</h4>
                {evalResults.mlEvaluation ? (
                  <pre style={{ background: '#050a14', padding: 12, borderRadius: 6, fontSize: '0.8rem', overflowX: 'auto' }}>
                    {JSON.stringify(evalResults.mlEvaluation.metrics, null, 2)}
                  </pre>
                ) : (
                  <div style={{ color: 'var(--muted)' }}>NOT EXECUTED</div>
                )}
              </div>
              <div className="panel" style={{ background: 'var(--panel-alt)' }}>
                <h4 style={{ color: 'var(--cyan)', marginTop: 0 }}>Static RBAC vs AI-Assisted Access Control</h4>
                {evalResults.policyComparison ? (
                  <pre style={{ background: '#050a14', padding: 12, borderRadius: 6, fontSize: '0.8rem', overflowX: 'auto' }}>
                    {JSON.stringify(evalResults.policyComparison.summary, null, 2)}
                  </pre>
                ) : (
                  <div style={{ color: 'var(--muted)' }}>Run evaluation/compare_policies.py to generate.</div>
                )}
              </div>
              <div className="panel" style={{ background: 'var(--panel-alt)' }}>
                <h4 style={{ color: 'var(--cyan)', marginTop: 0 }}>Fixed-Rule Detector vs Isolation Forest</h4>
                {evalResults.fixedRuleComparison ? (
                  <pre style={{ background: '#050a14', padding: 12, borderRadius: 6, fontSize: '0.8rem', overflowX: 'auto' }}>
                    {JSON.stringify(evalResults.fixedRuleComparison.comparison, null, 2)}
                  </pre>
                ) : (
                  <div style={{ color: 'var(--muted)' }}>Run evaluation/compare_policies.py to generate.</div>
                )}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
