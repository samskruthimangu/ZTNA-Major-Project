import React, { useEffect, useState } from 'react';
import { api, setAuthToken } from './api';

export default function App() {
  const [token, setToken] = useState(() => localStorage.getItem('ztna_emp_token') || '');
  const [user, setUser] = useState(null);
  const [session, setSession] = useState(null);
  const [resources, setResources] = useState([]);
  const [activeResource, setActiveResource] = useState(null);

  const [username, setUsername] = useState('alice');
  const [password, setPassword] = useState('');
  const [deviceId, setDeviceId] = useState('workstation-alice-01');

  const [statusBanner, setStatusBanner] = useState(null);
  const [loading, setLoading] = useState(false);

  // MFA enrollment state
  const [enrollData, setEnrollData] = useState(null);
  const [enrollCode, setEnrollCode] = useState('');

  // MFA challenge state
  const [challenge, setChallenge] = useState(null);
  const [challengeCode, setChallengeCode] = useState('');

  useEffect(() => {
    if (token) {
      setAuthToken(token);
      loadSessionAndResources();
    }
  }, [token]);

  async function loadSessionAndResources() {
    try {
      const [meRes, resList] = await Promise.all([
        api.get('/api/auth/me'),
        api.get('/api/resources'),
      ]);
      setUser(meRes.data.user);
      setSession(meRes.data.session);
      setResources(resList.data.resources || []);
    } catch (err) {
      handleAuthError(err);
    }
  }

  function handleAuthError(err) {
    const status = err?.response?.status;
    const code = err?.response?.data?.error;
    const msg = err?.response?.data?.message || err.message;
    if (status === 401) {
      setToken('');
      localStorage.removeItem('ztna_emp_token');
      setAuthToken(null);
      setUser(null);
      setSession(null);
      setResources([]);
      setActiveResource(null);
      setStatusBanner({
        type: 'error',
        title: code === 'SESSION_REVOKED' ? 'Session Revoked' : 'Authentication Required',
        message: msg,
      });
    } else {
      setStatusBanner({ type: 'error', title: code || 'Error', message: msg });
    }
  }

  async function handleLogin(e) {
    e.preventDefault();
    setLoading(true);
    setStatusBanner(null);
    try {
      const res = await api.post('/api/auth/login', { username, password, deviceId });
      const newToken = res.data.token;
      localStorage.setItem('ztna_emp_token', newToken);
      setAuthToken(newToken);
      setToken(newToken);
      setUser(res.data.user);
      setSession(res.data.session);
      setPassword('');
    } catch (err) {
      setStatusBanner({
        type: 'error',
        title: 'Login Failed',
        message: err?.response?.data?.message || err.message,
      });
    } finally {
      setLoading(false);
    }
  }

  async function handleLogout() {
    try {
      await api.post('/api/auth/logout');
    } catch (_err) {
      // Ignore if already revoked
    }
    localStorage.removeItem('ztna_emp_token');
    setToken('');
    setAuthToken(null);
    setUser(null);
    setSession(null);
    setResources([]);
    setActiveResource(null);
    setChallenge(null);
    setEnrollData(null);
    setStatusBanner({ type: 'success', title: 'Logged Out', message: 'Your session has been closed.' });
  }

  async function startMfaEnroll() {
    setStatusBanner(null);
    try {
      const res = await api.post('/api/auth/mfa/enroll', {});
      setEnrollData(res.data);
    } catch (err) {
      handleAuthError(err);
    }
  }

  async function confirmMfaEnroll(e) {
    e.preventDefault();
    try {
      await api.post('/api/auth/mfa/confirm-enroll', { code: enrollCode });
      setEnrollData(null);
      setEnrollCode('');
      setStatusBanner({ type: 'success', title: 'MFA Enrolled', message: 'TOTP MFA is now active.' });
      await loadSessionAndResources();
    } catch (err) {
      setStatusBanner({
        type: 'error',
        title: 'Enrollment Failed',
        message: err?.response?.data?.message || err.message,
      });
    }
  }

  async function requestResource(resourceId) {
    setLoading(true);
    setStatusBanner(null);
    setActiveResource(null);
    try {
      const res = await api.get(`/api/resources/${resourceId}`, {
        headers: { 'X-Device-Id': deviceId },
      });
      setActiveResource(res.data);
      setStatusBanner({
        type: 'success',
        title: 'Access Allowed (HTTP 200)',
        message: `Risk score: ${Number(res.data.riskScore || 0).toFixed(3)} — Policy: ${res.data.policyAction}`,
      });
      await loadSessionAndResources();
    } catch (err) {
      const status = err?.response?.status;
      const data = err?.response?.data || {};
      if (status === 428) {
        setChallenge({
          challengeId: data.challengeId,
          resourceId,
          mfaEnrolled: data.mfaEnrolled,
          riskScore: data.riskScore,
          reasons: data.reasons || [],
        });
        setStatusBanner({
          type: 'warn',
          title: 'MFA Challenge Required (HTTP 428)',
          message: data.message,
        });
      } else if (status === 403) {
        setStatusBanner({
          type: 'error',
          title: `Access Denied (HTTP 403 — ${data.error || 'DENY'})`,
          message: data.message,
        });
        if (data.sessionRevoked) {
          await loadSessionAndResources();
        }
      } else if (status === 503) {
        setStatusBanner({
          type: 'error',
          title: 'Service Unavailable (HTTP 503 — Fail-Closed)',
          message: data.message || 'AI risk engine unavailable.',
        });
      } else {
        handleAuthError(err);
      }
    } finally {
      setLoading(false);
    }
  }

  async function submitMfaChallenge(e) {
    e.preventDefault();
    if (!challenge) return;
    setLoading(true);
    try {
      const res = await api.post('/api/auth/mfa/verify', {
        challengeId: challenge.challengeId,
        code: challengeCode,
      });
      setChallengeCode('');
      const targetId = challenge.resourceId;
      setChallenge(null);
      setStatusBanner({
        type: 'success',
        title: 'MFA Verified',
        message: `Fresh risk assessment: ${res.data.decision} (${Number(res.data.riskScore || 0).toFixed(3)}). Retrying resource...`,
      });
      await requestResource(targetId);
    } catch (err) {
      const status = err?.response?.status;
      const data = err?.response?.data || {};
      setStatusBanner({
        type: 'error',
        title: `MFA Verification Failed (${status || 'ERR'})`,
        message: data.message || err.message,
      });
    } finally {
      setLoading(false);
    }
  }

  if (!token || !user) {
    return (
      <div className="container" style={{ maxWidth: 460, marginTop: 60 }}>
        <div className="card">
          <div className="brand" style={{ marginBottom: 8 }}>ZTNA Employee Portal</div>
          <p style={{ color: 'var(--muted)', fontSize: '0.9rem', marginTop: 0 }}>
            Authenticate through the Zero Trust Gateway to access enterprise resources.
          </p>
          {statusBanner && (
            <div className={`banner banner-${statusBanner.type}`}>
              <strong>{statusBanner.title}</strong>
              <div>{statusBanner.message}</div>
            </div>
          )}
          <form onSubmit={handleLogin}>
            <label>Username</label>
            <input className="input" value={username} onChange={(e) => setUsername(e.target.value)} required />
            <label>Password</label>
            <input className="input" type="password" value={password} onChange={(e) => setPassword(e.target.value)} required />
            <label>Device Identifier</label>
            <input className="input" value={deviceId} onChange={(e) => setDeviceId(e.target.value)} required />
            <button className="btn" style={{ width: '100%' }} disabled={loading}>
              {loading ? 'Signing in...' : 'Sign In'}
            </button>
          </form>
        </div>
      </div>
    );
  }

  return (
    <div className="container">
      <div className="header">
        <div>
          <div className="brand">ZTNA Employee Portal</div>
          <div style={{ color: 'var(--muted)', fontSize: '0.85rem' }}>
            Signed in as <strong>{user.username}</strong> ({user.role}) • {user.department}
          </div>
        </div>
        <div style={{ display: 'flex', gap: 10 }}>
          {!user.mfaEnabled && (
            <button className="btn btn-secondary" onClick={startMfaEnroll}>
              Enroll TOTP MFA
            </button>
          )}
          <button className="btn btn-danger" onClick={handleLogout}>
            Logout
          </button>
        </div>
      </div>

      {statusBanner && (
        <div className={`banner banner-${statusBanner.type}`}>
          <strong>{statusBanner.title}</strong>
          <div>{statusBanner.message}</div>
        </div>
      )}

      {session && (
        <div className="card">
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 20, justifyContent: 'space-between', alignItems: 'center' }}>
            <div>
              <div style={{ fontSize: '0.8rem', color: 'var(--muted)' }}>SESSION ID</div>
              <code style={{ color: 'var(--cyan)' }}>{session.sessionId}</code>
            </div>
            <div>
              <div style={{ fontSize: '0.8rem', color: 'var(--muted)' }}>STATUS</div>
              <span className={`badge ${session.status === 'ACTIVE' ? 'badge-allow' : 'badge-deny'}`}>
                {session.status}
              </span>
            </div>
            <div>
              <div style={{ fontSize: '0.8rem', color: 'var(--muted)' }}>MFA</div>
              <span className={`badge ${user.mfaEnabled ? 'badge-allow' : 'badge-challenge'}`}>
                {user.mfaEnabled ? 'ENROLLED' : 'NOT ENROLLED'}
              </span>
            </div>
            <div>
              <div style={{ fontSize: '0.8rem', color: 'var(--muted)' }}>LATEST RISK SCORE</div>
              <strong>
                {session.latestRiskScore !== null && session.latestRiskScore !== undefined
                  ? session.latestRiskScore.toFixed(3)
                  : 'N/A'}
              </strong>
            </div>
            <div>
              <div style={{ fontSize: '0.8rem', color: 'var(--muted)' }}>POLICY ACTION</div>
              <span
                className={`badge ${
                  session.latestPolicyAction === 'ALLOW'
                    ? 'badge-allow'
                    : session.latestPolicyAction === 'CHALLENGE'
                    ? 'badge-challenge'
                    : session.latestPolicyAction === 'DENY'
                    ? 'badge-deny'
                    : 'badge-info'
                }`}
              >
                {session.latestPolicyAction || 'PENDING TELEMETRY'}
              </span>
            </div>
          </div>
        </div>
      )}

      {enrollData && (
        <div className="card">
          <h3 style={{ marginTop: 0, color: 'var(--cyan)' }}>TOTP MFA Enrollment</h3>
          <p style={{ fontSize: '0.9rem', color: 'var(--muted)' }}>{enrollData.message}</p>
          <p>
            <strong>Secret:</strong> <code>{enrollData.secret}</code>
          </p>
          <p style={{ wordBreak: 'break-all', fontSize: '0.8rem', color: 'var(--muted)' }}>
            <strong>OTPAuth URI:</strong> {enrollData.otpauthUri}
          </p>
          <form onSubmit={confirmMfaEnroll} style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
            <input
              className="input"
              style={{ maxWidth: 200, margin: 0 }}
              placeholder="6-digit TOTP code"
              value={enrollCode}
              onChange={(e) => setEnrollCode(e.target.value)}
              required
            />
            <button className="btn">Confirm Enrollment</button>
          </form>
        </div>
      )}

      {challenge && (
        <div className="card" style={{ borderColor: 'var(--amber)' }}>
          <h3 style={{ marginTop: 0, color: 'var(--amber)' }}>Step-Up MFA Verification Required</h3>
          <p style={{ fontSize: '0.9rem' }}>
            Challenge ID: <code>{challenge.challengeId}</code> • Risk Score:{' '}
            <strong>{Number(challenge.riskScore || 0).toFixed(3)}</strong>
          </p>
          {challenge.reasons?.length > 0 && (
            <ul style={{ fontSize: '0.85rem', color: 'var(--muted)' }}>
              {challenge.reasons.map((r, idx) => (
                <li key={idx}>{r}</li>
              ))}
            </ul>
          )}
          {!challenge.mfaEnrolled ? (
            <div>
              <p style={{ color: '#fcd34d' }}>You must enroll TOTP MFA before completing this challenge.</p>
              <button className="btn" onClick={startMfaEnroll}>Enroll TOTP MFA Now</button>
            </div>
          ) : (
            <form onSubmit={submitMfaChallenge} style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
              <input
                className="input"
                style={{ maxWidth: 200, margin: 0 }}
                placeholder="Enter 6-digit TOTP"
                value={challengeCode}
                onChange={(e) => setChallengeCode(e.target.value)}
                required
              />
              <button className="btn" disabled={loading}>Verify &amp; Retry Access</button>
            </form>
          )}
        </div>
      )}

      <h3 style={{ color: 'var(--cyan)' }}>Enterprise Protected Resources</h3>
      <div className="grid">
        {resources.map((res) => (
          <div className="card" key={res.id}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'start' }}>
              <span className="badge badge-info">{res.category}</span>
              <span className="badge badge-secondary">{res.classification}</span>
            </div>
            <h4 style={{ marginBottom: 6 }}>{res.title}</h4>
            <p style={{ color: 'var(--muted)', fontSize: '0.85rem', minHeight: 40 }}>{res.summary}</p>
            <div style={{ fontSize: '0.78rem', color: 'var(--muted)', marginBottom: 12 }}>
              Allowed Roles: {res.allowedRoles.join(', ')}
            </div>
            <button
              className="btn"
              disabled={loading || !res.permittedForRole}
              onClick={() => requestResource(res.id)}
            >
              {res.permittedForRole ? 'Access Resource' : 'Role Not Permitted'}
            </button>
          </div>
        ))}
      </div>

      {activeResource?.resource && (
        <div className="card" style={{ borderColor: 'var(--green)' }}>
          <h3 style={{ marginTop: 0, color: 'var(--green)' }}>
            {activeResource.resource.title} ({activeResource.resource.classification})
          </h3>
          <p>{activeResource.resource.summary}</p>
          <pre>{JSON.stringify(activeResource.resource.content, null, 2)}</pre>
        </div>
      )}
    </div>
  );
}
