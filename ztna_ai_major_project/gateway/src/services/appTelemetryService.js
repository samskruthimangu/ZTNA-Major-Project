/**
 * Actual Application Telemetry Tracker (10-second sliding observation window).
 *
 * Tracks HTTP request timestamps, request frequency, requested endpoints, and
 * application-level byte rate per authenticated session. Kept strictly separate
 * from CICIDS2017 network-flow telemetry.
 */

const WINDOW_MS = 10_000;

class AppTelemetryTracker {
  constructor() {
    this.sessions = new Map();
  }

  recordRequest(sessionId, endpoint, bytesTransferred = 0, nowMs = Date.now()) {
    if (!this.sessions.has(sessionId)) {
      this.sessions.set(sessionId, []);
    }
    const entries = this.sessions.get(sessionId);
    entries.push({
      ts: nowMs,
      endpoint,
      bytes: Number(bytesTransferred) || 0,
    });
    this._prune(sessionId, nowMs);
    return this.getWindowMetrics(sessionId, nowMs);
  }

  _prune(sessionId, nowMs = Date.now()) {
    const entries = this.sessions.get(sessionId);
    if (!entries) return [];
    const cutoff = nowMs - WINDOW_MS;
    const kept = entries.filter((e) => e.ts >= cutoff);
    this.sessions.set(sessionId, kept);
    return kept;
  }

  getWindowMetrics(sessionId, nowMs = Date.now()) {
    const kept = this._prune(sessionId, nowMs);
    const totalBytes = kept.reduce((acc, e) => acc + e.bytes, 0);
    const byteRate = Number((totalBytes / (WINDOW_MS / 1000)).toFixed(2));
    return {
      requestsIn10sWindow: kept.length,
      appByteRate: byteRate,
      recentEndpoints: [...new Set(kept.map((e) => e.endpoint))],
    };
  }

  clearSession(sessionId) {
    this.sessions.delete(sessionId);
  }
}

module.exports = new AppTelemetryTracker();
