/**
 * Per-session serialization lock to prevent concurrent requests or background
 * telemetry reassessments from acting on stale session/revocation state.
 */
class SessionLockService {
  constructor() {
    this.queues = new Map();
  }

  runExclusive(sessionId, fn) {
    const prev = this.queues.get(sessionId) || Promise.resolve();
    const next = prev
      .catch(() => {})
      .then(() => fn());

    const cleanup = next.finally(() => {
      if (this.queues.get(sessionId) === cleanup) {
        this.queues.delete(sessionId);
      }
    });

    this.queues.set(sessionId, cleanup);
    return next;
  }
}

module.exports = new SessionLockService();
