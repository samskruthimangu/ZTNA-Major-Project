"""
Deterministic Contextual Risk & Combined Access-Risk Calculation Engine.

Combined risk formula:
    R = A + (1 - A) * C
where:
    A = normalized anomaly indicator in [0, 1]
    C = contextual risk in [0, 1]
    R = overall access-risk score in [0, 1]
"""

from __future__ import annotations

from typing import Dict, List, Tuple

from schemas import GatewayContext


DEFAULT_POLICY_CONFIG: Dict = {
    "model_version": "1.0.0",
    "combined_risk_formula": "R = A + (1 - A) * C",
    "access_policy_thresholds": {
        "allow_below": 0.40,
        "challenge_below": 0.70,
        "deny_at_or_above": 0.70,
    },
    "contextual_weights": {
        "request_frequency": 0.30,
        "failed_auth_attempts": 0.25,
        "failed_mfa_attempts": 0.25,
        "unfamiliar_device": 0.10,
        "ip_change": 0.10,
    },
    "contextual_limits": {
        "window_seconds": 10,
        "req_freq_low": 5,
        "req_freq_high": 25,
        "failed_auth_saturation": 3,
        "failed_mfa_saturation": 3,
    },
}


def compute_contextual_risk(
    context: GatewayContext,
    policy_config: Dict | None = None,
) -> Tuple[float, Dict[str, float], List[str]]:
    """
    Compute deterministic contextual risk C in [0, 1] and per-factor contributions.
    """
    cfg = policy_config or DEFAULT_POLICY_CONFIG
    weights = cfg.get("contextual_weights", DEFAULT_POLICY_CONFIG["contextual_weights"])
    limits = cfg.get("contextual_limits", DEFAULT_POLICY_CONFIG["contextual_limits"])

    req_low = float(limits.get("req_freq_low", 5))
    req_high = float(limits.get("req_freq_high", 25))
    auth_sat = max(float(limits.get("failed_auth_saturation", 3)), 1.0)
    mfa_sat = max(float(limits.get("failed_mfa_saturation", 3)), 1.0)

    # Normalized factor scores in [0, 1]
    if context.requests_in_10s_window <= req_low:
        freq_norm = 0.0
    elif context.requests_in_10s_window >= req_high:
        freq_norm = 1.0
    else:
        freq_norm = (context.requests_in_10s_window - req_low) / max(req_high - req_low, 1.0)

    auth_norm = min(context.failed_auth_attempts / auth_sat, 1.0)
    mfa_norm = min(context.failed_mfa_attempts / mfa_sat, 1.0)
    device_norm = 1.0 if context.unfamiliar_device else 0.0
    ip_norm = 1.0 if context.ip_changed else 0.0

    contributions = {
        "request_frequency": round(weights.get("request_frequency", 0.30) * freq_norm, 4),
        "failed_auth_attempts": round(weights.get("failed_auth_attempts", 0.25) * auth_norm, 4),
        "failed_mfa_attempts": round(weights.get("failed_mfa_attempts", 0.25) * mfa_norm, 4),
        "unfamiliar_device": round(weights.get("unfamiliar_device", 0.10) * device_norm, 4),
        "ip_change": round(weights.get("ip_change", 0.10) * ip_norm, 4),
    }

    contextual_risk = min(max(sum(contributions.values()), 0.0), 1.0)

    factors: List[str] = []
    if freq_norm > 0:
        factors.append(
            f"Elevated request frequency ({context.requests_in_10s_window} reqs in 10s window)"
        )
    if context.failed_auth_attempts > 0:
        factors.append(
            f"Recent failed authentication attempts ({context.failed_auth_attempts})"
        )
    if context.failed_mfa_attempts > 0:
        factors.append(
            f"Recent failed MFA attempts ({context.failed_mfa_attempts})"
        )
    if context.unfamiliar_device:
        factors.append("Unfamiliar application-level device identifier")
    if context.ip_changed:
        factors.append("Observed IP address changed during session")

    return round(contextual_risk, 4), contributions, factors


def compute_combined_risk(anomaly_indicator: float, contextual_risk: float) -> float:
    """Compute R = A + (1 - A) * C, bounded in [0, 1]."""
    a = min(max(float(anomaly_indicator), 0.0), 1.0)
    c = min(max(float(contextual_risk), 0.0), 1.0)
    r = a + (1.0 - a) * c
    return round(min(max(r, 0.0), 1.0), 4)


def recommend_policy(
    overall_risk: float,
    policy_config: Dict | None = None,
) -> Tuple[str, str]:
    """Return (recommended_decision, risk_level) from configured thresholds."""
    cfg = policy_config or DEFAULT_POLICY_CONFIG
    thresholds = cfg.get(
        "access_policy_thresholds", DEFAULT_POLICY_CONFIG["access_policy_thresholds"]
    )
    allow_below = float(thresholds.get("allow_below", 0.40))
    challenge_below = float(thresholds.get("challenge_below", 0.70))

    if overall_risk < allow_below:
        return "ALLOW", "LOW"
    if overall_risk < challenge_below:
        return "CHALLENGE", "MEDIUM"
    return "DENY", "HIGH"
